from __future__ import annotations

import asyncio
import base64
import binascii
from fnmatch import fnmatchcase
import hashlib
import json
import os
import pwd
import shlex
import signal
import stat
import tempfile
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Awaitable, Callable, Protocol

from sentinel_bs_shared.lifecycle import LIFECYCLE_UPDATE_TIMEOUT_SECONDS, LifecycleDownloadV1
from sentinel_bs_shared.read_range import file_version, range_payload

from .policy import LocalPolicy, PolicyDenied


_MAX_DISCOVERY_SCAN_ENTRIES = 5000
_MAX_CONTENT_SEARCH_FILE_BYTES = 256 * 1024
_MAX_CONTENT_SEARCH_TOTAL_BYTES = 8 * 1024 * 1024
_MAX_INLINE_TRANSFER_BYTES = 512 * 1024
_MAX_INLINE_GIT_PATCH_BYTES = 512 * 1024
_MAX_GIT_ADD_PATHS = 128


class ExecutionStatus(StrEnum):
    SUCCESS = "success"
    FAILED = "failed"
    TIMED_OUT = "timed_out"


ProgressCallback = Callable[[str, bytes], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class OperationRequest:
    operation: str
    args: dict[str, Any]
    timeout_seconds: float | None = None
    progress: ProgressCallback | None = None


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    status: ExecutionStatus
    exit_code: int | None
    stdout: str
    stderr: str
    truncated: bool
    duration_ms: int
    error_code: str | None = None


class PrivilegedClient(Protocol):
    async def execute(self, request: OperationRequest) -> ExecutionResult: ...


class _OutputBudget:
    def __init__(self, limit: int) -> None:
        self.remaining = limit
        self.truncated = False

    def consume(self, chunk: bytes) -> bytes:
        if not chunk:
            return b""
        if self.remaining <= 0:
            self.truncated = True
            return b""
        kept = chunk[: self.remaining]
        self.remaining -= len(kept)
        if len(kept) != len(chunk):
            self.truncated = True
        return kept


class OperationExecutor:
    def __init__(
        self,
        policy: LocalPolicy,
        *,
        privileged_client: PrivilegedClient | None = None,
        execution_context: str = "agent",
    ) -> None:
        if execution_context not in {"agent", "privileged"}:
            raise ValueError("invalid execution_context")
        self.policy = policy
        self.privileged_client = privileged_client
        self.execution_context = execution_context

    def with_policy(self, policy: LocalPolicy) -> "OperationExecutor":
        return OperationExecutor(
            policy,
            privileged_client=self.privileged_client,
            execution_context=self.execution_context,
        )

    async def _route_privileged(
        self,
        request: OperationRequest,
        *,
        privileged: bool,
        started: float,
    ) -> ExecutionResult | None:
        if self.execution_context == "privileged":
            if not privileged:
                raise PolicyDenied("operation is not marked privileged")
            return None
        if not privileged:
            return None
        if self.privileged_client is None:
            return self._failure_result("privileged_helper_unavailable", started)
        return await self.privileged_client.execute(request)

    async def execute(self, request: OperationRequest) -> ExecutionResult:
        started = time.monotonic()
        try:
            handler = {
                "exec": self._exec,
                "script_run": self._script_run,
                "read": self._read,
                "edit": self._edit,
                "service": self._service,
                "git": self._git,
                "lifecycle_update": self._lifecycle_update,
            }.get(request.operation)
            if handler is None:
                return self._failure_result("unsupported_operation", started)
            return await handler(request, started)
        except PolicyDenied as exc:
            return self._failure_result("policy_denied", started, stderr=str(exc))
        except PermissionError as exc:
            if request.operation == "read" and self.execution_context != "privileged":
                routed = await self._route_privileged(
                    request, privileged=True, started=started
                )
                if routed is not None:
                    return routed
            return self._failure_result("os_error", started, stderr=str(exc))
        except (TypeError, ValueError, KeyError) as exc:
            return self._failure_result("invalid_request", started, stderr=str(exc))
        except OSError as exc:
            return self._failure_result("os_error", started, stderr=str(exc))

    def _effective_timeout(self, requested: float | None) -> float:
        maximum = float(self.policy.limits.max_timeout_seconds)
        if requested is None:
            return maximum
        if isinstance(requested, bool) or not isinstance(requested, (int, float)):
            raise ValueError("timeout_seconds must be numeric")
        if requested <= 0:
            raise ValueError("timeout_seconds must be positive")
        return min(float(requested), maximum)

    async def _lifecycle_update(
        self, request: OperationRequest, started: float
    ) -> ExecutionResult:
        self.policy.require_capability("lifecycle_update")
        if set(request.args) not in ({"release_id", "archive_sha256"}, {"release_id", "archive_sha256", "download"}):
            raise ValueError("invalid lifecycle update arguments")
        forwarded = dict(request.args)
        if "download" in forwarded:
            try:
                forwarded["download"] = LifecycleDownloadV1.model_validate(forwarded["download"]).model_dump()
            except ValueError:
                raise ValueError("invalid lifecycle download") from None
        release_id = request.args.get("release_id")
        archive_sha256 = request.args.get("archive_sha256")
        if (
            not isinstance(release_id, str)
            or len(release_id) != 40
            or any(char not in "0123456789abcdef" for char in release_id)
        ):
            raise ValueError("invalid lifecycle release_id")
        if (
            not isinstance(archive_sha256, str)
            or len(archive_sha256) != 64
            or any(char not in "0123456789abcdef" for char in archive_sha256)
        ):
            raise ValueError("invalid lifecycle archive_sha256")
        if self.execution_context == "privileged":
            raise PolicyDenied("lifecycle update requires dedicated helper path")
        if self.privileged_client is None:
            return self._failure_result("privileged_helper_unavailable", started)
        return await self.privileged_client.execute(
            OperationRequest(
                operation="lifecycle_update",
                args=forwarded,
                timeout_seconds=LIFECYCLE_UPDATE_TIMEOUT_SECONDS,
            )
        )

    async def _exec(self, request: OperationRequest, started: float) -> ExecutionResult:
        argv = request.args.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(v, str) for v in argv):
            raise ValueError("exec.argv must be a non-empty string list")
        rule = self.policy.resolve_exec_rule(argv)
        self.policy.authorize_cp_paths(argv, rule)
        routed = await self._route_privileged(
            request, privileged=rule.privileged, started=started
        )
        if routed is not None:
            return routed
        return await self._run_process(
            argv,
            timeout_seconds=self._effective_timeout(request.timeout_seconds),
            progress=request.progress,
        )

    async def _script_run(self, request: OperationRequest, started: float) -> ExecutionResult:
        interpreter = request.args.get("interpreter")
        content = request.args.get("content")
        if not isinstance(interpreter, str) or not interpreter:
            raise ValueError("script interpreter is required")
        if not isinstance(content, str):
            raise ValueError("script content must be text")
        encoded = content.encode("utf-8")
        if len(encoded) > self.policy.limits.max_write_bytes:
            return self._failure_result("input_too_large", started)
        self.policy.authorize_script(interpreter)
        routed = await self._route_privileged(
            request, privileged="host_admin_v1" in self.policy.capabilities, started=started
        )
        if routed is not None:
            return routed
        return await self._run_process(
            [interpreter],
            timeout_seconds=self._effective_timeout(request.timeout_seconds),
            stdin=encoded,
            progress=request.progress,
        )

    async def _read(self, request: OperationRequest, started: float) -> ExecutionResult:
        path = request.args.get("path")
        if not isinstance(path, str):
            raise ValueError("read.path is required")
        mode = request.args.get("mode", "read")
        if mode not in {"read", "stat", "list", "search", "project_snapshot", "download"}:
            raise ValueError("read.mode must be read, stat, list, search, project_snapshot, or download")
        target = self.policy.authorize_read(path)

        if mode == "read":
            requested = request.args.get("max_bytes", self.policy.limits.max_read_bytes)
            if isinstance(requested, bool) or not isinstance(requested, int) or requested <= 0:
                raise ValueError("max_bytes must be positive integer")
            limit = min(requested, self.policy.limits.max_read_bytes)
            if "byte_offset" in request.args:
                offset = request.args["byte_offset"]
                expected = request.args.get("file_version")
                if type(offset) is not int or offset < 0 or (expected is not None and not isinstance(expected, str)):
                    raise ValueError("invalid byte_offset or file_version")
                return self._read_text_range(target, started, offset=offset, limit=limit,
                                             expected_version=expected)
            return self._read_text_file(target, started, limit=limit)

        if mode == "download":
            requested = request.args.get("max_bytes", self.policy.limits.max_read_bytes)
            if isinstance(requested, bool) or not isinstance(requested, int) or requested <= 0:
                raise ValueError("max_bytes must be positive integer")
            # Root-only parent directories cannot be traversed by the service
            # account. Keep the helper's no-follow and regular-file checks.
            if "host_admin_v1" in self.policy.capabilities:
                routed = await self._route_privileged(request, privileged=True, started=started)
                if routed is not None:
                    return routed
            return self._download_binary(
                target,
                started,
                limit=min(requested, self.policy.limits.max_read_bytes, _MAX_INLINE_TRANSFER_BYTES),
            )

        if mode == "stat":
            metadata = self._path_metadata(target, str(target))
            return self._structured_read_result(
                {"operation": "stat", **metadata},
                started,
            )

        if self.execution_context == "privileged":
            return await self._privileged_directory_read(
                request, target, mode=mode, started=started
            )

        if not target.is_dir():
            return self._failure_result("not_directory", started)
        max_entries = request.args.get("max_entries", 200)
        if (
            isinstance(max_entries, bool)
            or not isinstance(max_entries, int)
            or not 1 <= max_entries <= 1000
        ):
            raise ValueError("max_entries must be 1..1000")

        if mode == "project_snapshot":
            max_depth = request.args.get("max_depth", 3)
            if (
                isinstance(max_depth, bool)
                or not isinstance(max_depth, int)
                or not 1 <= max_depth <= 8
            ):
                raise ValueError("max_depth must be 1..8")
            return await self._project_snapshot(
                target,
                started,
                max_depth=max_depth,
                max_entries=max_entries,
                timeout_seconds=self._effective_timeout(request.timeout_seconds),
            )

        if mode == "list":
            entries: list[dict[str, object]] = []
            truncated = False
            with os.scandir(target) as iterator:
                for entry in iterator:
                    entries.append(self._direntry_metadata(entry, entry.name))
                    if len(entries) > max_entries:
                        truncated = True
                        entries = entries[:max_entries]
                        break
            entries.sort(key=lambda item: str(item["path"]))
            return self._structured_read_result(
                {
                    "operation": "list",
                    "path": str(target),
                    "entries": entries,
                    "truncated": truncated,
                },
                started,
                collection_key="entries",
            )

        pattern = request.args.get("pattern")
        if not isinstance(pattern, str) or not pattern or len(pattern) > 256:
            raise ValueError("search.pattern must be 1..256 characters")
        max_depth = request.args.get("max_depth", 3)
        if (
            isinstance(max_depth, bool)
            or not isinstance(max_depth, int)
            or not 1 <= max_depth <= 8
        ):
            raise ValueError("max_depth must be 1..8")
        content_term = self._search_content_term(pattern)
        content_budget = _MAX_CONTENT_SEARCH_TOTAL_BYTES
        matches: list[dict[str, object]] = []
        queue: list[tuple[Path, int]] = [(target, 1)]
        scanned = 0
        truncated = False
        while queue:
            directory, depth = queue.pop(0)
            remaining_scan = _MAX_DISCOVERY_SCAN_ENTRIES - scanned
            if remaining_scan <= 0:
                truncated = True
                break
            children: list[os.DirEntry[str]] = []
            scan_budget_exhausted = False
            with os.scandir(directory) as iterator:
                for entry in iterator:
                    if len(children) >= remaining_scan:
                        scan_budget_exhausted = True
                        truncated = True
                        break
                    children.append(entry)
            children.sort(key=lambda item: item.name)
            for entry in children:
                scanned += 1
                relative = str(Path(entry.path).relative_to(target))
                is_dir = entry.is_dir(follow_symlinks=False)
                filename_hit = not pattern.startswith("content:") and (
                    fnmatchcase(entry.name, pattern) or fnmatchcase(relative, pattern)
                )
                hit = self._direntry_metadata(entry, relative) if filename_hit else None
                if (
                    hit is None and not is_dir and not entry.is_symlink()
                    and content_term is not None and content_budget > 0
                ):
                    detail, scanned_bytes = self._content_search_match(
                        entry.path, content_term,
                        limit=min(content_budget, _MAX_CONTENT_SEARCH_FILE_BYTES),
                    )
                    content_budget -= scanned_bytes
                    if detail is not None:
                        hit = {**self._direntry_metadata(entry, relative), **detail}
                if hit is not None:
                    matches.append(hit)
                    if len(matches) > max_entries:
                        matches = matches[:max_entries]
                        truncated = True
                        queue.clear()
                        break
                if is_dir and depth < max_depth and not scan_budget_exhausted:
                    queue.append((Path(entry.path), depth + 1))
            if scan_budget_exhausted:
                queue.clear()
        return self._structured_read_result(
            {
                "operation": "search",
                "path": str(target),
                "pattern": pattern,
                "max_depth": max_depth,
                "matches": matches,
                "truncated": truncated,
            },
            started,
            collection_key="matches",
        )

    async def _privileged_directory_read(
        self,
        request: OperationRequest,
        target: Path,
        *,
        mode: str,
        started: float,
    ) -> ExecutionResult:
        max_entries = request.args.get("max_entries", 200)
        if (
            isinstance(max_entries, bool)
            or not isinstance(max_entries, int)
            or not 1 <= max_entries <= 1000
        ):
            raise ValueError("max_entries must be 1..1000")

        root_fd = self._open_directory_no_symlinks(target)
        try:
            if mode == "list":
                rows, truncated = self._scan_directory_fd(
                    root_fd, limit=max_entries
                )
                entries = [
                    self._stat_metadata(info, name) for name, info in rows
                ]
                entries.sort(key=lambda item: str(item["path"]))
                return self._structured_read_result(
                    {
                        "operation": "list",
                        "path": str(target),
                        "entries": entries,
                        "truncated": truncated,
                    },
                    started,
                    collection_key="entries",
                )

            max_depth = request.args.get("max_depth", 3)
            if (
                isinstance(max_depth, bool)
                or not isinstance(max_depth, int)
                or not 1 <= max_depth <= 8
            ):
                raise ValueError("max_depth must be 1..8")

            if mode == "project_snapshot":
                top_level_dirs, extensions, truncated = self._project_scan_fd(
                    root_fd,
                    max_depth=max_depth,
                    max_entries=max_entries,
                )
                return self._structured_read_result(
                    {
                        "operation": "project_snapshot",
                        "path": str(target),
                        "kind": "directory",
                        "git": None,
                        "changes": None,
                        "diff": None,
                        "tracked_files": None,
                        "top_level_dirs": top_level_dirs,
                        "extensions": extensions,
                        "truncated": truncated,
                    },
                    started,
                )

            pattern = request.args.get("pattern")
            if not isinstance(pattern, str) or not pattern or len(pattern) > 256:
                raise ValueError("search.pattern must be 1..256 characters")
            content_term = self._search_content_term(pattern)
            content_budget = _MAX_CONTENT_SEARCH_TOTAL_BYTES
            matches: list[dict[str, object]] = []
            queue: list[tuple[tuple[str, ...], int]] = [((), 1)]
            scanned = 0
            truncated = False
            while queue:
                parts, depth = queue.pop(0)
                remaining_scan = _MAX_DISCOVERY_SCAN_ENTRIES - scanned
                if remaining_scan <= 0:
                    truncated = True
                    break
                directory_fd = self._open_relative_directory_no_symlinks(
                    root_fd, parts
                )
                try:
                    children, scan_budget_exhausted = self._scan_directory_fd(
                        directory_fd, limit=remaining_scan
                    )
                finally:
                    os.close(directory_fd)
                children.sort(key=lambda item: item[0])
                for name, info in children:
                    scanned += 1
                    relative_parts = (*parts, name)
                    relative = str(Path(*relative_parts))
                    is_dir = stat.S_ISDIR(info.st_mode)
                    filename_hit = not pattern.startswith("content:") and (
                        fnmatchcase(name, pattern) or fnmatchcase(relative, pattern)
                    )
                    hit = self._stat_metadata(info, relative) if filename_hit else None
                    if (
                        hit is None and stat.S_ISREG(info.st_mode)
                        and content_term is not None and content_budget > 0
                    ):
                        child_fd = self._open_relative_directory_no_symlinks(root_fd, parts)
                        try:
                            detail, scanned_bytes = self._content_search_match(
                                name, content_term,
                                dir_fd=child_fd,
                                limit=min(content_budget, _MAX_CONTENT_SEARCH_FILE_BYTES),
                            )
                        finally:
                            os.close(child_fd)
                        content_budget -= scanned_bytes
                        if detail is not None:
                            hit = {**self._stat_metadata(info, relative), **detail}
                    if hit is not None:
                        matches.append(hit)
                        if len(matches) > max_entries:
                            matches = matches[:max_entries]
                            truncated = True
                            queue.clear()
                            break
                    if is_dir and depth < max_depth and not scan_budget_exhausted:
                        queue.append((relative_parts, depth + 1))
                if scan_budget_exhausted:
                    queue.clear()
            return self._structured_read_result(
                {
                    "operation": "search",
                    "path": str(target),
                    "pattern": pattern,
                    "max_depth": max_depth,
                    "matches": matches,
                    "truncated": truncated,
                },
                started,
                collection_key="matches",
            )
        finally:
            os.close(root_fd)

    @classmethod
    def _project_scan_fd(
        cls,
        root_fd: int,
        *,
        max_depth: int,
        max_entries: int,
    ) -> tuple[list[str], dict[str, int], bool]:
        noise = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache", "dist", "build"}
        top_level_dirs: list[str] = []
        extensions: dict[str, int] = {}
        truncated = False
        scanned = 0
        counted_files = 0
        queue: list[tuple[tuple[str, ...], int]] = [((), 1)]
        while queue:
            parts, depth = queue.pop(0)
            remaining_scan = _MAX_DISCOVERY_SCAN_ENTRIES - scanned
            if remaining_scan <= 0:
                truncated = True
                break
            directory_fd = cls._open_relative_directory_no_symlinks(root_fd, parts)
            try:
                children, scan_budget_exhausted = cls._scan_directory_fd(
                    directory_fd, limit=remaining_scan
                )
            finally:
                os.close(directory_fd)
            children.sort(key=lambda item: item[0])
            for name, info in children:
                scanned += 1
                is_dir = stat.S_ISDIR(info.st_mode)
                if not parts and is_dir and name not in noise:
                    if len(top_level_dirs) < max_entries:
                        top_level_dirs.append(name)
                    else:
                        truncated = True
                if is_dir:
                    if (
                        name not in noise
                        and depth < max_depth
                        and not scan_budget_exhausted
                        and scanned < _MAX_DISCOVERY_SCAN_ENTRIES
                    ):
                        queue.append(((*parts, name), depth + 1))
                    continue
                if stat.S_ISLNK(info.st_mode):
                    continue
                if counted_files >= max_entries:
                    truncated = True
                    queue.clear()
                    break
                counted_files += 1
                suffix = Path(name).suffix.lower()
                if suffix:
                    extensions[suffix] = extensions.get(suffix, 0) + 1
            if scan_budget_exhausted:
                truncated = True
                queue.clear()
        top_level_dirs.sort()
        return top_level_dirs, dict(sorted(extensions.items())), truncated

    @staticmethod
    def _search_content_term(pattern: str) -> str | None:
        # Wildcard patterns retain the original filename-only behavior.
        if pattern.startswith("content:"):
            term = pattern[len("content:"):]
            if not term:
                raise ValueError("search content term must not be empty")
            return term
        return None if any(char in pattern for char in "*?[]") else pattern

    @staticmethod
    def _content_search_match(
        filename: str,
        term: str,
        *,
        dir_fd: int | None = None,
        limit: int,
    ) -> tuple[dict[str, object] | None, int]:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(filename, flags, dir_fd=dir_fd)
        except (OSError, ValueError):
            return None, 0
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None, 0
            data = os.read(fd, limit)
        except OSError:
            return None, 0
        finally:
            os.close(fd)
        if b"\x00" in data:
            return None, len(data)
        for line_no, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
            if term in line:
                return {
                    "match_type": "content",
                    "line_number": line_no,
                    "preview": line.strip()[:240],
                }, len(data)
        return None, len(data)

    @staticmethod
    def _scan_directory_fd(
        directory_fd: int, *, limit: int
    ) -> tuple[list[tuple[str, os.stat_result]], bool]:
        rows: list[tuple[str, os.stat_result]] = []
        truncated = False
        with os.scandir(directory_fd) as iterator:
            for entry in iterator:
                if len(rows) >= limit:
                    truncated = True
                    break
                try:
                    info = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                rows.append((entry.name, info))
        return rows, truncated

    @staticmethod
    def _open_directory_no_symlinks(target: Path) -> int:
        try:
            parent_fd, name = OperationExecutor._open_parent_no_symlinks(target)
        except PolicyDenied as exc:
            raise PolicyDenied("unsafe directory target") from exc
        flags = (
            os.O_RDONLY
            | os.O_DIRECTORY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            try:
                fd = os.open(name, flags, dir_fd=parent_fd)
            except OSError as exc:
                raise PolicyDenied("unsafe directory target") from exc
            if not stat.S_ISDIR(os.fstat(fd).st_mode):
                os.close(fd)
                raise PolicyDenied("read target must be a directory")
            return fd
        finally:
            os.close(parent_fd)

    @staticmethod
    def _open_relative_directory_no_symlinks(
        root_fd: int, parts: tuple[str, ...]
    ) -> int:
        flags = (
            os.O_RDONLY
            | os.O_DIRECTORY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        fd = os.dup(root_fd)
        try:
            for component in parts:
                if component in {"", ".", ".."} or "/" in component:
                    raise PolicyDenied("unsafe directory traversal")
                try:
                    next_fd = os.open(component, flags, dir_fd=fd)
                except OSError as exc:
                    raise PolicyDenied("unsafe directory traversal") from exc
                os.close(fd)
                fd = next_fd
            return fd
        except Exception:
            os.close(fd)
            raise

    @classmethod
    def _stat_metadata(
        cls, info: os.stat_result, display_path: str
    ) -> dict[str, object]:
        return {
            "path": display_path,
            "kind": cls._path_kind(info.st_mode),
            "size": info.st_size,
            "mode": f"{stat.S_IMODE(info.st_mode):04o}",
            "mtime_ns": info.st_mtime_ns,
        }

    @staticmethod
    def _path_kind(mode: int) -> str:
        if stat.S_ISREG(mode):
            return "file"
        if stat.S_ISDIR(mode):
            return "directory"
        if stat.S_ISLNK(mode):
            return "symlink"
        return "other"

    @classmethod
    def _path_metadata(cls, target: Path, display_path: str) -> dict[str, object]:
        info = target.lstat()
        return {
            "path": display_path,
            "kind": cls._path_kind(info.st_mode),
            "size": info.st_size,
            "mode": f"{stat.S_IMODE(info.st_mode):04o}",
            "mtime_ns": info.st_mtime_ns,
        }

    @classmethod
    def _direntry_metadata(cls, entry: os.DirEntry[str], display_path: str) -> dict[str, object]:
        info = entry.stat(follow_symlinks=False)
        return {
            "path": display_path,
            "kind": cls._path_kind(info.st_mode),
            "size": info.st_size,
            "mode": f"{stat.S_IMODE(info.st_mode):04o}",
            "mtime_ns": info.st_mtime_ns,
        }

    def _read_text_file(
        self,
        target: Path,
        started: float,
        *,
        limit: int,
    ) -> ExecutionResult:
        parent_fd, name = self._open_parent_no_symlinks(
            target, preserve_permission_error=True
        )
        fd = -1
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            try:
                fd = os.open(name, flags, dir_fd=parent_fd)
            except (PermissionError, FileNotFoundError):
                raise
            except OSError as exc:
                raise PolicyDenied("unsafe read target") from exc
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise PolicyDenied("read target must be a regular file")
            remaining = limit + 1
            chunks: list[bytes] = []
            while remaining > 0:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
            truncated = len(data) > limit
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout=data[:limit].decode("utf-8", errors="replace"),
                stderr="",
                truncated=truncated,
                duration_ms=self._duration_ms(started),
            )
        finally:
            if fd >= 0:
                os.close(fd)
            os.close(parent_fd)

    def _read_text_range(self, target: Path, started: float, *, offset: int,
                         limit: int, expected_version: str | None) -> ExecutionResult:
        parent_fd, name = self._open_parent_no_symlinks(target, preserve_permission_error=True)
        fd = -1
        try:
            fd = os.open(name, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) |
                         getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
                         dir_fd=parent_fd)
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                raise PolicyDenied("read target must be a regular file")
            version = file_version(before)
            if expected_version is not None and expected_version != version:
                return self._failure_result("file_changed", started)
            if offset > before.st_size:
                return self._failure_result("byte_offset_out_of_range", started)
            os.lseek(fd, offset, os.SEEK_SET)
            data = os.read(fd, min(limit + 4, before.st_size - offset))
            after = os.fstat(fd)
            if file_version(after) != version:
                return self._failure_result("file_changed", started)
            try:
                payload = range_payload(data, offset=offset, total_bytes=before.st_size,
                                        max_bytes=limit, version=version)
            except ValueError as exc:
                return self._failure_result(str(exc), started)
            payload["path"] = str(target)
            return self._structured_read_result(payload, started)
        finally:
            if fd >= 0:
                os.close(fd)
            os.close(parent_fd)

    def _download_binary(
        self,
        target: Path,
        started: float,
        *,
        limit: int,
    ) -> ExecutionResult:
        parent_fd, name = self._open_parent_no_symlinks(target)
        fd = -1
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            try:
                fd = os.open(name, flags, dir_fd=parent_fd)
            except OSError as exc:
                raise PolicyDenied("unsafe download target") from exc
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                raise PolicyDenied("download target must be a regular file")
            if before.st_size > limit:
                return self._failure_result("download_too_large", started)
            remaining = before.st_size
            chunks: list[bytes] = []
            while remaining > 0:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    return self._failure_result("source_changed", started)
                chunks.append(chunk)
                remaining -= len(chunk)
            after = os.fstat(fd)
            fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
            if any(getattr(after, field) != getattr(before, field) for field in fields):
                return self._failure_result("source_changed", started)
            data = b"".join(chunks)
            return self._structured_read_result(
                {
                    "operation": "download",
                    "path": str(target),
                    "encoding": "base64",
                    "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "content_base64": base64.b64encode(data).decode("ascii"),
                },
                started,
            )
        finally:
            if fd >= 0:
                os.close(fd)
            os.close(parent_fd)

    async def _project_snapshot(
        self,
        target: Path,
        started: float,
        *,
        max_depth: int,
        max_entries: int,
        timeout_seconds: float,
    ) -> ExecutionResult:
        top_level_dirs, extensions, scan_truncated = self._project_scan(
            target,
            max_depth=max_depth,
            max_entries=max_entries,
        )
        payload: dict[str, object] = {
            "operation": "project_snapshot",
            "path": str(target),
            "kind": "directory",
            "git": None,
            "changes": None,
            "diff": None,
            "tracked_files": None,
            "top_level_dirs": top_level_dirs,
            "extensions": extensions,
            "truncated": scan_truncated,
        }

        git_marker = target / ".git"
        if git_marker.exists() or git_marker.is_symlink():
            try:
                repo = self.policy.authorize_git(target, "status")
            except PolicyDenied:
                repo = None
            if repo is not None:
                base = [
                    "git",
                    "-c",
                    f"safe.directory={repo}",
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "submodule.recurse=false",
                    "-C",
                    str(repo),
                ]
                head = await self._run_process(
                    base + ["rev-parse", "HEAD"],
                    timeout_seconds=timeout_seconds,
                )
                status_result = await self._run_process(
                    base + ["status", "--porcelain=v1", "-z", "--untracked-files=all"],
                    timeout_seconds=timeout_seconds,
                )
                if head.status is ExecutionStatus.SUCCESS and status_result.status is ExecutionStatus.SUCCESS:
                    branch_result = await self._run_process(
                        base + ["symbolic-ref", "--short", "-q", "HEAD"],
                        timeout_seconds=timeout_seconds,
                    )
                    tracked_result = await self._run_process(
                        base + ["ls-files", "-z"],
                        timeout_seconds=timeout_seconds,
                    )
                    upstream_result = await self._run_process(
                        base + ["rev-list", "--left-right", "--count", "HEAD...@{upstream}"],
                        timeout_seconds=timeout_seconds,
                    )
                    unstaged_numstat = await self._run_process(
                        base + ["diff", "--no-ext-diff", "--no-textconv", "--numstat"],
                        timeout_seconds=timeout_seconds,
                    )
                    staged_numstat = await self._run_process(
                        base
                        + ["diff", "--cached", "--no-ext-diff", "--no-textconv", "--numstat"],
                        timeout_seconds=timeout_seconds,
                    )
                    staged, unstaged, untracked = self._parse_git_status_counts(status_result.stdout)
                    insertions, deletions = self._parse_numstat(unstaged_numstat.stdout)
                    staged_insertions, staged_deletions = self._parse_numstat(staged_numstat.stdout)
                    ahead: int | None = None
                    behind: int | None = None
                    if upstream_result.status is ExecutionStatus.SUCCESS:
                        parts = upstream_result.stdout.strip().split()
                        if len(parts) == 2 and all(part.isdigit() for part in parts):
                            ahead = int(parts[0])
                            behind = int(parts[1])
                    tracked_files: int | None = None
                    if tracked_result.status is ExecutionStatus.SUCCESS:
                        tracked_files = len([item for item in tracked_result.stdout.split("\x00") if item])
                    payload.update(
                        {
                            "kind": "git",
                            "git": {
                                "branch": (
                                    branch_result.stdout.strip()
                                    if branch_result.status is ExecutionStatus.SUCCESS
                                    and branch_result.stdout.strip()
                                    else None
                                ),
                                "head": head.stdout.strip(),
                                "detached": branch_result.status is not ExecutionStatus.SUCCESS,
                                "dirty": any((staged, unstaged, untracked)),
                                "ahead": ahead,
                                "behind": behind,
                            },
                            "changes": {
                                "staged": staged,
                                "unstaged": unstaged,
                                "untracked": untracked,
                            },
                            "diff": {
                                "insertions": insertions + staged_insertions,
                                "deletions": deletions + staged_deletions,
                            },
                            "tracked_files": tracked_files,
                            "truncated": bool(
                                scan_truncated
                                or status_result.truncated
                                or tracked_result.truncated
                                or unstaged_numstat.truncated
                                or staged_numstat.truncated
                            ),
                        }
                    )

        return self._structured_read_result(payload, started)

    @staticmethod
    def _project_scan(
        target: Path,
        *,
        max_depth: int,
        max_entries: int,
    ) -> tuple[list[str], dict[str, int], bool]:
        noise = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache", "dist", "build"}
        top_level_dirs: list[str] = []
        extensions: dict[str, int] = {}
        truncated = False
        scanned = 0
        counted_files = 0
        queue: list[tuple[Path, int]] = [(target, 1)]
        while queue:
            directory, depth = queue.pop(0)
            children: list[os.DirEntry[str]] = []
            with os.scandir(directory) as iterator:
                for entry in iterator:
                    if scanned >= _MAX_DISCOVERY_SCAN_ENTRIES:
                        truncated = True
                        queue.clear()
                        break
                    scanned += 1
                    children.append(entry)
            children.sort(key=lambda item: item.name)
            for entry in children:
                is_dir = entry.is_dir(follow_symlinks=False)
                if directory == target and is_dir and entry.name not in noise:
                    if len(top_level_dirs) < max_entries:
                        top_level_dirs.append(entry.name)
                    else:
                        truncated = True
                if is_dir:
                    if (
                        entry.name not in noise
                        and depth < max_depth
                        and scanned < _MAX_DISCOVERY_SCAN_ENTRIES
                    ):
                        queue.append((Path(entry.path), depth + 1))
                    continue
                if entry.is_symlink():
                    continue
                if counted_files >= max_entries:
                    truncated = True
                    queue.clear()
                    break
                counted_files += 1
                suffix = Path(entry.name).suffix.lower()
                if suffix:
                    extensions[suffix] = extensions.get(suffix, 0) + 1
        top_level_dirs.sort()
        return top_level_dirs, dict(sorted(extensions.items())), truncated

    @staticmethod
    def _parse_git_status_counts(value: str) -> tuple[int, int, int]:
        staged = 0
        unstaged = 0
        untracked = 0
        for record in value.split("\x00"):
            if len(record) < 3:
                continue
            xy = record[:2]
            if xy == "??":
                untracked += 1
                continue
            if xy[0] != " ":
                staged += 1
            if xy[1] != " ":
                unstaged += 1
        return staged, unstaged, untracked

    @staticmethod
    def _parse_numstat(value: str) -> tuple[int, int]:
        insertions = 0
        deletions = 0
        for line in value.splitlines():
            parts = line.split("\t", 2)
            if len(parts) < 2:
                continue
            if parts[0].isdigit():
                insertions += int(parts[0])
            if parts[1].isdigit():
                deletions += int(parts[1])
        return insertions, deletions

    def _structured_read_result(
        self,
        payload: dict[str, object],
        started: float,
        *,
        collection_key: str | None = None,
    ) -> ExecutionResult:
        limit = self.policy.limits.max_output_bytes
        encoded = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        while len(encoded) > limit and collection_key is not None:
            collection = payload.get(collection_key)
            if not isinstance(collection, list) or not collection:
                break
            collection.pop()
            payload["truncated"] = True
            encoded = json.dumps(
                payload,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        if len(encoded) > limit:
            return self._failure_result("output_too_large", started)
        return ExecutionResult(
            status=ExecutionStatus.SUCCESS,
            exit_code=0,
            stdout=encoded.decode("utf-8"),
            stderr="",
            truncated=bool(payload.get("truncated", False)),
            duration_ms=self._duration_ms(started),
        )

    async def _edit(self, request: OperationRequest, started: float) -> ExecutionResult:
        path = request.args.get("path")
        mode = request.args.get("mode")
        if not isinstance(path, str) or mode not in {
            "write",
            "append",
            "replace",
            "copy",
            "move",
            "delete",
            "chmod",
            "chown",
            "upload",
        }:
            raise ValueError("invalid edit path/mode")

        if mode == "upload":
            encoded = request.args.get("content_base64")
            expected_sha256 = request.args.get("sha256")
            overwrite = request.args.get("overwrite", False)
            if not isinstance(encoded, str):
                raise ValueError("upload.content_base64 is required")
            if type(overwrite) is not bool:
                raise ValueError("upload.overwrite must be boolean")
            transfer_limit = min(
                self.policy.limits.max_write_bytes,
                _MAX_INLINE_TRANSFER_BYTES,
            )
            max_encoded = 4 * ((transfer_limit + 2) // 3)
            if len(encoded) > max_encoded:
                return self._failure_result("input_too_large", started)
            try:
                data = base64.b64decode(encoded, validate=True)
            except (binascii.Error, ValueError):
                raise ValueError("upload.content_base64 must be canonical base64")
            if base64.b64encode(data).decode("ascii") != encoded:
                raise ValueError("upload.content_base64 must be canonical base64")
            if len(data) > transfer_limit:
                return self._failure_result("input_too_large", started)
            digest = hashlib.sha256(data).hexdigest()
            if expected_sha256 is not None:
                if (
                    not isinstance(expected_sha256, str)
                    or len(expected_sha256) != 64
                    or any(char not in "0123456789abcdef" for char in expected_sha256)
                ):
                    raise ValueError("upload.sha256 must be lowercase hex sha256")
                if digest != expected_sha256:
                    return self._failure_result("checksum_mismatch", started)
            target = self.policy.authorize_write(path)
            if self.execution_context != "privileged" and self.privileged_client is not None:
                routed = await self._route_privileged(
                    request, privileged=True, started=started
                )
                if routed is not None:
                    return routed
            return self._upload_binary(
                target,
                data,
                overwrite=overwrite,
                started=started,
            )

        if mode in {"chmod", "chown"}:
            target = self.policy.authorize_write(path)
            if mode == "chmod":
                metadata_value: int | tuple[int, int] = self._parse_safe_file_mode(
                    request.args.get("file_mode")
                )
            else:
                uid = request.args.get("uid")
                gid = request.args.get("gid")
                if uid is None and gid is None:
                    raise ValueError("chown requires uid or gid")
                for name, value in (("uid", uid), ("gid", gid)):
                    if value is not None and (
                        type(value) is not int or not 0 <= value <= 2**31 - 1
                    ):
                        raise ValueError(f"invalid chown {name}")
                metadata_value = (
                    -1 if uid is None else uid,
                    -1 if gid is None else gid,
                )
            routed = await self._route_privileged(
                request,
                privileged=True,
                started=started,
            )
            if routed is not None:
                return routed
            return self._privileged_metadata_mutation(
                target,
                mode=mode,
                value=metadata_value,
                started=started,
            )

        if mode == "delete":
            backup_path = request.args.get("backup_path")
            if not isinstance(backup_path, str) or not backup_path:
                raise ValueError("edit.backup_path is required")
            source = self.policy.authorize_write(path)
            backup = self.policy.authorize_write(backup_path)
            if source == backup:
                raise ValueError("source and backup must differ")
            if self.execution_context != "privileged" and self.privileged_client is not None:
                routed = await self._route_privileged(
                    request, privileged=True, started=started
                )
                if routed is not None:
                    return routed
            return self._file_transfer(
                source,
                backup,
                mode="move",
                overwrite=False,
                started=started,
            )

        if mode in {"copy", "move"}:
            destination = request.args.get("destination")
            overwrite = request.args.get("overwrite", False)
            if not isinstance(destination, str) or not destination:
                raise ValueError("edit.destination is required")
            if type(overwrite) is not bool:
                raise ValueError("edit.overwrite must be boolean")
            source = (
                self.policy.authorize_write(path)
                if mode == "move"
                else self.policy.authorize_read(path)
            )
            target = self.policy.authorize_write(destination)
            if source == target:
                raise ValueError("source and destination must differ")
            if self.execution_context != "privileged" and self.privileged_client is not None:
                routed = await self._route_privileged(
                    request, privileged=True, started=started
                )
                if routed is not None:
                    return routed
            return self._file_transfer(
                source,
                target,
                mode=mode,
                overwrite=overwrite,
                started=started,
            )

        content = request.args.get("content")
        if not isinstance(content, str):
            raise ValueError("edit.content must be text")
        if len(content.encode("utf-8")) > self.policy.limits.max_write_bytes:
            return self._failure_result("input_too_large", started)
        target = self.policy.authorize_write(path)
        if self.execution_context != "privileged" and self.privileged_client is not None:
            routed = await self._route_privileged(
                request, privileged=True, started=started
            )
            if routed is not None:
                return routed
        if self.execution_context == "privileged":
            return self._privileged_edit(target, mode, content, request, started)
        if not target.parent.exists():
            raise ValueError("target parent does not exist")

        if mode == "write":
            self._atomic_write(target, content)
        elif mode == "append":
            with target.open("a", encoding="utf-8") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
        else:
            old = request.args.get("old")
            if not isinstance(old, str) or not old:
                raise ValueError("replace.old must be non-empty text")
            current = target.read_text(encoding="utf-8")
            if old not in current:
                return self._failure_result("replace_not_found", started)
            updated = current.replace(old, content, 1)
            if len(updated.encode("utf-8")) > self.policy.limits.max_write_bytes:
                return self._failure_result("result_too_large", started)
            self._atomic_write(target, updated)

        return self._success_result(started_at=started)

    def _upload_binary(
        self,
        target: Path,
        data: bytes,
        *,
        overwrite: bool,
        started: float,
    ) -> ExecutionResult:
        parent_fd, name = self._open_parent_no_symlinks(target)
        temp_name = f".{name}.upload.{os.getpid()}.{time.monotonic_ns()}"
        fd = -1
        try:
            existing = self._existing_file_stat(parent_fd, name)
            if existing is not None and not overwrite:
                return self._failure_result("destination_exists", started)
            owner_stat = existing if existing is not None else os.fstat(parent_fd)
            target_mode = stat.S_IMODE(existing.st_mode) if existing is not None else 0o644
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
            fd = os.open(temp_name, flags, 0o600, dir_fd=parent_fd)
            if self.execution_context == "privileged":
                os.fchown(fd, owner_stat.st_uid, owner_stat.st_gid)
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
            os.fchmod(fd, target_mode)
            os.close(fd)
            fd = -1
            if overwrite:
                os.replace(
                    temp_name,
                    name,
                    src_dir_fd=parent_fd,
                    dst_dir_fd=parent_fd,
                )
                temp_name = ""
            else:
                try:
                    os.link(
                        temp_name,
                        name,
                        src_dir_fd=parent_fd,
                        dst_dir_fd=parent_fd,
                        follow_symlinks=False,
                    )
                except FileExistsError:
                    return self._failure_result("destination_exists", started)
                os.unlink(temp_name, dir_fd=parent_fd)
                temp_name = ""
            return self._success_result(started_at=started)
        finally:
            if fd >= 0:
                os.close(fd)
            if temp_name:
                try:
                    os.unlink(temp_name, dir_fd=parent_fd)
                except FileNotFoundError:
                    pass
            os.close(parent_fd)

    @staticmethod
    def _parse_safe_file_mode(value: object) -> int:
        if not isinstance(value, str):
            raise ValueError("chmod file_mode is required")
        digits = value[1:] if len(value) == 4 and value.startswith("0") else value
        if len(digits) != 3 or any(char not in "01234567" for char in digits):
            raise ValueError("chmod file_mode must be 000..777 with optional leading zero")
        return int(digits, 8)

    def _privileged_metadata_mutation(
        self,
        target: Path,
        *,
        mode: str,
        value: int | tuple[int, int],
        started: float,
    ) -> ExecutionResult:
        parent_fd, name = self._open_parent_no_symlinks(target)
        fd = -1
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            try:
                fd = os.open(name, flags, dir_fd=parent_fd)
            except OSError as exc:
                raise PolicyDenied("unsafe metadata target") from exc
            info = os.fstat(fd)
            if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                raise PolicyDenied("metadata target must be a regular file or directory")
            if mode == "chmod":
                if type(value) is not int:
                    raise ValueError("invalid chmod value")
                os.fchmod(fd, value)
            else:
                if not isinstance(value, tuple) or len(value) != 2:
                    raise ValueError("invalid chown value")
                os.fchown(fd, value[0], value[1])
            return self._success_result(started_at=started)
        finally:
            if fd >= 0:
                os.close(fd)
            os.close(parent_fd)

    def _file_transfer(
        self,
        source: Path,
        destination: Path,
        *,
        mode: str,
        overwrite: bool,
        started: float,
    ) -> ExecutionResult:
        if mode == "move" and overwrite:
            return self._failure_result("overwrite_not_supported", started)
        source_parent_fd, source_name = self._open_parent_no_symlinks(source)
        destination_parent_fd, destination_name = self._open_parent_no_symlinks(destination)
        source_fd = -1
        temp_name: str | None = None
        try:
            source_flags = (
                os.O_RDONLY
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NOFOLLOW", 0)
            )
            try:
                source_fd = os.open(source_name, source_flags, dir_fd=source_parent_fd)
            except OSError as exc:
                raise PolicyDenied("unsafe copy source") from exc
            source_stat = os.fstat(source_fd)
            if not stat.S_ISREG(source_stat.st_mode):
                raise PolicyDenied("copy source must be a regular file")
            transfer_limit = min(
                self.policy.limits.max_read_bytes,
                self.policy.limits.max_write_bytes,
            )
            if source_stat.st_size > transfer_limit:
                return self._failure_result("input_too_large", started)

            existing = self._existing_file_stat(destination_parent_fd, destination_name)
            if existing is not None and not overwrite:
                return self._failure_result("destination_exists", started)

            temp_name = self._stage_copy_fd_at(
                source_fd,
                source_stat,
                destination_parent_fd,
                destination_name,
                existing=existing,
                preserve_source_owner=mode == "move",
            )

            if mode == "move" and not self._source_matches_snapshot(
                source_parent_fd,
                source_name,
                source_fd,
                source_stat,
            ):
                return self._failure_result("source_changed", started)

            try:
                if overwrite:
                    os.replace(
                        temp_name,
                        destination_name,
                        src_dir_fd=destination_parent_fd,
                        dst_dir_fd=destination_parent_fd,
                    )
                    temp_name = None
                else:
                    os.link(
                        temp_name,
                        destination_name,
                        src_dir_fd=destination_parent_fd,
                        dst_dir_fd=destination_parent_fd,
                        follow_symlinks=False,
                    )
            except FileExistsError:
                return self._failure_result("destination_exists", started)

            if mode == "move":
                temp_stat = os.stat(
                    temp_name,
                    dir_fd=destination_parent_fd,
                    follow_symlinks=False,
                )
                if not self._source_matches_snapshot(
                    source_parent_fd,
                    source_name,
                    source_fd,
                    source_stat,
                ):
                    self._unlink_if_same_inode(
                        destination_parent_fd,
                        destination_name,
                        temp_stat,
                    )
                    return self._failure_result("source_changed", started)
                os.unlink(source_name, dir_fd=source_parent_fd)

            if temp_name is not None:
                os.unlink(temp_name, dir_fd=destination_parent_fd)
                temp_name = None
            return self._success_result(started_at=started)
        finally:
            if temp_name is not None:
                try:
                    os.unlink(temp_name, dir_fd=destination_parent_fd)
                except FileNotFoundError:
                    pass
            if source_fd >= 0:
                os.close(source_fd)
            os.close(source_parent_fd)
            os.close(destination_parent_fd)

    @staticmethod
    def _source_matches_snapshot(
        source_parent_fd: int,
        source_name: str,
        source_fd: int,
        expected,
    ) -> bool:
        try:
            opened = os.fstat(source_fd)
            named = os.stat(
                source_name,
                dir_fd=source_parent_fd,
                follow_symlinks=False,
            )
        except OSError:
            return False
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        return (
            stat.S_ISREG(opened.st_mode)
            and stat.S_ISREG(named.st_mode)
            and all(getattr(opened, field) == getattr(expected, field) for field in fields)
            and all(getattr(named, field) == getattr(expected, field) for field in fields)
        )

    @staticmethod
    def _unlink_if_same_inode(parent_fd: int, name: str, expected) -> None:
        try:
            current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        if current.st_dev == expected.st_dev and current.st_ino == expected.st_ino:
            os.unlink(name, dir_fd=parent_fd)

    def _stage_copy_fd_at(
        self,
        source_fd: int,
        source_stat,
        destination_parent_fd: int,
        destination_name: str,
        *,
        existing,
        preserve_source_owner: bool,
    ) -> str:
        owner_stat = (
            source_stat
            if preserve_source_owner
            else existing if existing is not None else os.fstat(destination_parent_fd)
        )
        if preserve_source_owner:
            destination_mode = stat.S_IMODE(source_stat.st_mode)
        elif existing is not None:
            destination_mode = stat.S_IMODE(existing.st_mode) & 0o777
        else:
            destination_mode = stat.S_IMODE(source_stat.st_mode) & 0o777
        temp_name = f".{destination_name}.copy.{os.getpid()}.{time.monotonic_ns()}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
        destination_fd = os.open(
            temp_name,
            flags,
            0o600,
            dir_fd=destination_parent_fd,
        )
        try:
            if self.execution_context == "privileged":
                os.fchown(destination_fd, owner_stat.st_uid, owner_stat.st_gid)
            os.lseek(source_fd, 0, os.SEEK_SET)
            remaining = source_stat.st_size
            while remaining > 0:
                chunk = os.read(source_fd, min(65536, remaining))
                if not chunk:
                    raise PolicyDenied("copy source changed")
                remaining -= len(chunk)
                view = memoryview(chunk)
                while view:
                    written = os.write(destination_fd, view)
                    view = view[written:]
            os.fsync(destination_fd)
            os.fchmod(destination_fd, destination_mode)
            os.close(destination_fd)
            destination_fd = -1
            return temp_name
        except Exception:
            try:
                os.unlink(temp_name, dir_fd=destination_parent_fd)
            except FileNotFoundError:
                pass
            raise
        finally:
            if destination_fd >= 0:
                os.close(destination_fd)

    async def _service(self, request: OperationRequest, started: float) -> ExecutionResult:
        service = request.args.get("service")
        action = request.args.get("action")
        if not isinstance(service, str) or not isinstance(action, str):
            raise ValueError("service and action are required")
        rule = self.policy.resolve_service_rule(service, action)
        routed = await self._route_privileged(
            request, privileged=rule.privileged, started=started
        )
        if routed is not None:
            return routed
        return await self._run_process(
            ["systemctl", action, rule.unit],
            timeout_seconds=self._effective_timeout(request.timeout_seconds),
        )

    async def _git(self, request: OperationRequest, started: float) -> ExecutionResult:
        repo_path = request.args.get("repo_path")
        action = request.args.get("action")
        if not isinstance(repo_path, str) or not isinstance(action, str):
            raise ValueError("git repo_path/action are required")
        repo = self.policy.authorize_git(repo_path, action)
        routed = await self._route_privileged(
            request, privileged="host_admin_v1" in self.policy.capabilities, started=started
        )
        if routed is not None:
            return routed
        git_prefix: list[str] = []
        if os.geteuid() == 0:
            repo_owner = repo.stat().st_uid
            if repo_owner != 0:
                try:
                    owner_name = pwd.getpwuid(repo_owner).pw_name
                except KeyError as exc:
                    raise PolicyDenied("repository owner does not have a Unix account") from exc
                # Git (including its object store and index) must use the repo
                # owner's identity, not the privileged Agent's root identity.
                git_prefix = ["runuser", "-u", owner_name, "--"]
        base = [
            *git_prefix,
            "git",
            "-c",
            f"safe.directory={repo}",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "submodule.recurse=false",
            "-c",
            "commit.gpgSign=false",
            "-c",
            "log.showSignature=false",
            "-C",
            str(repo),
        ]

        if action == "status":
            argv = base + ["status", "--short"]
        elif action == "diff":
            argv = base + ["diff", "--no-ext-diff", "--no-textconv"]
            if request.args.get("staged") is True:
                argv.append("--cached")
        elif action == "log":
            limit = request.args.get("limit", 20)
            if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
                raise ValueError("git log limit must be 1..100")
            argv = base + ["log", "--oneline", f"-{limit}"]
        elif action == "rev-parse":
            ref = request.args.get("ref", "HEAD")
            if not isinstance(ref, str) or not ref or ref.startswith("-"):
                raise ValueError("invalid git ref")
            argv = base + ["rev-parse", ref]
        elif action == "add":
            paths = request.args.get("paths")
            if not isinstance(paths, list) or not paths or not all(isinstance(p, str) for p in paths):
                raise ValueError("git add paths required")
            if len(paths) > _MAX_GIT_ADD_PATHS:
                raise ValueError("git add path limit exceeded")
            safe_paths = [self._safe_repo_relative(repo, value) for value in paths]
            timeout = self._effective_timeout(request.timeout_seconds)
            deadline = time.monotonic() + timeout

            def remaining_timeout() -> float | None:
                remaining = deadline - time.monotonic()
                return remaining if remaining > 0 else None

            def timed_out() -> ExecutionResult:
                return ExecutionResult(
                    status=ExecutionStatus.TIMED_OUT,
                    exit_code=None,
                    stdout="",
                    stderr="",
                    truncated=False,
                    duration_ms=self._duration_ms(started),
                    error_code="timeout",
                )

            remaining = remaining_timeout()
            if remaining is None:
                return timed_out()
            object_format = await self._run_process(
                base + ["rev-parse", "--show-object-format"],
                timeout_seconds=remaining,
            )
            if object_format.status is not ExecutionStatus.SUCCESS:
                return object_format
            format_name = object_format.stdout.strip()
            if format_name == "sha1":
                object_id_length = 40
            elif format_name == "sha256":
                object_id_length = 64
            else:
                return self._failure_result("invalid_git_object_format", started)
            zero_object_id = "0" * object_id_length
            index_info: list[bytes] = []
            aggregate_bytes = 0
            for value in safe_paths:
                try:
                    data, file_mode = self._read_git_stage_file(
                        repo / value,
                        limit=self.policy.limits.max_read_bytes,
                    )
                except FileNotFoundError:
                    remaining = remaining_timeout()
                    if remaining is None:
                        return timed_out()
                    tracked = await self._run_process(
                        base + ["ls-files", "--error-unmatch", "--", value],
                        timeout_seconds=remaining,
                    )
                    if tracked.status is not ExecutionStatus.SUCCESS:
                        return tracked
                    index_info.append(
                        f"0 {zero_object_id}\t{value}".encode("utf-8") + b"\x00"
                    )
                    continue
                if data is None:
                    return self._failure_result("input_too_large", started)
                aggregate_bytes += len(data)
                if aggregate_bytes > self.policy.limits.max_read_bytes:
                    return self._failure_result("input_too_large", started)
                remaining = remaining_timeout()
                if remaining is None:
                    return timed_out()
                hashed = await self._run_process(
                    base + ["hash-object", "-w", "--stdin"],
                    timeout_seconds=remaining,
                    stdin=data,
                )
                if hashed.status is not ExecutionStatus.SUCCESS:
                    return hashed
                object_id = hashed.stdout.strip()
                if (
                    len(object_id) != object_id_length
                    or any(char not in "0123456789abcdef" for char in object_id)
                ):
                    return self._failure_result("invalid_git_object", started)
                index_info.append(
                    f"{file_mode} {object_id}\t{value}".encode("utf-8") + b"\x00"
                )
            remaining = remaining_timeout()
            if remaining is None:
                return timed_out()
            return await self._run_process(
                base + ["update-index", "-z", "--index-info"],
                timeout_seconds=remaining,
                stdin=b"".join(index_info),
            )
        elif action == "commit":
            message = request.args.get("message")
            if not isinstance(message, str) or not message.strip() or len(message) > 2000:
                raise ValueError("invalid commit message")
            argv = base + ["commit", "-m", message]
        elif action == "apply-patch":
            patch = request.args.get("patch")
            if not isinstance(patch, str) or not patch:
                raise ValueError("git patch is required")
            encoded = patch.encode("utf-8")
            limit = min(self.policy.limits.max_write_bytes, _MAX_INLINE_GIT_PATCH_BYTES)
            if len(encoded) > limit:
                return self._failure_result("input_too_large", started)
            self._validate_git_patch_text(patch)
            timeout = self._effective_timeout(request.timeout_seconds)
            checked = await self._run_process(
                base + ["apply", "--check"],
                timeout_seconds=timeout,
                stdin=encoded,
            )
            if checked.status is not ExecutionStatus.SUCCESS:
                return checked
            return await self._run_process(
                base + ["apply"],
                timeout_seconds=timeout,
                stdin=encoded,
            )
        else:
            raise PolicyDenied("git action denied")

        return await self._run_process(
            argv, timeout_seconds=self._effective_timeout(request.timeout_seconds)
        )

    @staticmethod
    def _validate_git_patch_text(patch: str) -> None:
        if "\x00" in patch:
            raise ValueError("git patch contains NUL")
        candidate_paths: list[str] = []
        for line in patch.splitlines():
            if line.startswith("diff --git "):
                raw = line[len("diff --git ") :]
                if raw.startswith('"'):
                    try:
                        parts = shlex.split(raw)
                    except ValueError as exc:
                        raise ValueError("invalid git patch header") from exc
                    if len(parts) != 2:
                        raise ValueError("invalid git patch header")
                    candidate_paths.extend(parts)
                else:
                    parts = raw.split()
                    if len(parts) == 2:
                        candidate_paths.extend(parts)
            elif line.startswith(("--- ", "+++ ")):
                raw = line[4:].split("\t", 1)[0]
                if raw.startswith('"'):
                    try:
                        parts = shlex.split(raw)
                    except ValueError as exc:
                        raise ValueError("invalid git patch path") from exc
                    if len(parts) != 1:
                        raise ValueError("invalid git patch path")
                    raw = parts[0]
                candidate_paths.append(raw)
            elif line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
                raw = line.split(" ", 2)[2]
                if raw.startswith('"'):
                    try:
                        parts = shlex.split(raw)
                    except ValueError as exc:
                        raise ValueError("invalid git patch path") from exc
                    if len(parts) != 1:
                        raise ValueError("invalid git patch path")
                    raw = parts[0]
                candidate_paths.append(raw)
            elif line in {"new file mode 120000", "old mode 120000"}:
                raise ValueError("git patch symlink mode denied")

        for value in candidate_paths:
            if value == "/dev/null":
                continue
            if value.startswith(("a/", "b/")):
                value = value[2:]
            item = Path(value)
            if (
                not value
                or item.is_absolute()
                or ".." in item.parts
                or ".git" in item.parts
            ):
                raise ValueError("unsafe git patch path")

    @staticmethod
    def _read_git_stage_file(target: Path, *, limit: int) -> tuple[bytes | None, str]:
        parent_fd, name = OperationExecutor._open_parent_no_symlinks(target)
        fd = -1
        flags = (
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            try:
                fd = os.open(name, flags, dir_fd=parent_fd)
            except FileNotFoundError:
                raise
            except OSError as exc:
                raise PolicyDenied("unsafe git add target") from exc
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                raise PolicyDenied("git add target must be a regular file")
            if before.st_size > limit:
                return None, ""
            remaining = before.st_size
            chunks: list[bytes] = []
            while remaining > 0:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    raise PolicyDenied("git add source changed")
                chunks.append(chunk)
                remaining -= len(chunk)
            after = os.fstat(fd)
            fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
            if any(getattr(after, field) != getattr(before, field) for field in fields):
                raise PolicyDenied("git add source changed")
            mode = "100755" if stat.S_IMODE(before.st_mode) & 0o111 else "100644"
            return b"".join(chunks), mode
        finally:
            if fd >= 0:
                os.close(fd)
            os.close(parent_fd)

    @staticmethod
    def _safe_repo_relative(repo: Path, value: str) -> str:
        item = Path(value)
        if (
            item.is_absolute()
            or value in {"", ".", ".."}
            or "\x00" in value
            or ".git" in item.parts
        ):
            raise ValueError("invalid git path")
        resolved = (repo / item).resolve(strict=False)
        if resolved != repo and repo not in resolved.parents:
            raise ValueError("git path escapes repository")
        return value

    @staticmethod
    def _open_parent_no_symlinks(
        target: Path, *, preserve_permission_error: bool = False
    ) -> tuple[int, str]:
        if not target.is_absolute() or target.name in {"", ".", ".."}:
            raise PolicyDenied("unsafe write path")
        # O_PATH traverses execute-only ancestors without requiring directory-read
        # permission. O_DIRECTORY|O_NOFOLLOW keep every component a real directory.
        # The returned dirfd still supports openat/statat/renameat/unlinkat for
        # the final target, where the kernel enforces the normal file permissions.
        flags = getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        fd = os.open("/", flags | nofollow)
        try:
            for component in target.parts[1:-1]:
                try:
                    next_fd = os.open(
                        component,
                        flags | nofollow,
                        dir_fd=fd,
                    )
                except PermissionError:
                    if preserve_permission_error:
                        raise
                    raise PolicyDenied("unsafe write path")
                except OSError as exc:
                    raise PolicyDenied("unsafe write path") from exc
                os.close(fd)
                fd = next_fd
            return fd, target.name
        except Exception:
            os.close(fd)
            raise

    @staticmethod
    def _existing_file_stat(parent_fd: int, name: str):
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            fd = os.open(name, flags, dir_fd=parent_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise PolicyDenied("unsafe write target") from exc
        try:
            value = os.fstat(fd)
            if not stat.S_ISREG(value.st_mode):
                raise PolicyDenied("write target must be a regular file")
            return value
        finally:
            os.close(fd)

    def _atomic_write_at(self, parent_fd: int, name: str, content: str) -> None:
        existing = self._existing_file_stat(parent_fd, name)
        owner_stat = existing if existing is not None else os.fstat(parent_fd)
        existing_mode = owner_stat.st_mode & 0o777 if existing is not None else 0o644
        temp_name = f".{name}.{os.getpid()}.{time.monotonic_ns()}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(temp_name, flags, 0o600, dir_fd=parent_fd)
        try:
            os.fchown(fd, owner_stat.st_uid, owner_stat.st_gid)
            with os.fdopen(fd, "w", encoding="utf-8", closefd=False) as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.fchmod(fd, existing_mode)
            os.close(fd)
            fd = -1
            os.replace(temp_name, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        finally:
            if fd >= 0:
                os.close(fd)
            try:
                os.unlink(temp_name, dir_fd=parent_fd)
            except FileNotFoundError:
                pass

    @staticmethod
    def _open_append_at(parent_fd: int, name: str) -> int:
        flags = (
            os.O_WRONLY
            | os.O_APPEND
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            fd = os.open(name, flags, dir_fd=parent_fd)
        except FileNotFoundError:
            parent_stat = os.fstat(parent_fd)
            try:
                fd = os.open(
                    name,
                    flags | os.O_CREAT | os.O_EXCL,
                    0o600,
                    dir_fd=parent_fd,
                )
            except FileExistsError:
                try:
                    fd = os.open(name, flags, dir_fd=parent_fd)
                except OSError as exc:
                    raise PolicyDenied("unsafe write target") from exc
            except OSError as exc:
                raise PolicyDenied("unsafe write target") from exc
            else:
                try:
                    os.fchown(fd, parent_stat.st_uid, parent_stat.st_gid)
                    os.fchmod(fd, 0o644)
                except Exception:
                    os.close(fd)
                    try:
                        os.unlink(name, dir_fd=parent_fd)
                    except OSError:
                        pass
                    raise
        except OSError as exc:
            raise PolicyDenied("unsafe write target") from exc

        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise PolicyDenied("write target must be a regular file")
        return fd

    def _privileged_edit(
        self,
        target: Path,
        mode: str,
        content: str,
        request: OperationRequest,
        started: float,
    ) -> ExecutionResult:
        parent_fd, name = self._open_parent_no_symlinks(target)
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        cloexec = getattr(os, "O_CLOEXEC", 0)
        try:
            if mode == "write":
                self._atomic_write_at(parent_fd, name, content)
            elif mode == "append":
                fd = self._open_append_at(parent_fd, name)
                try:
                    with os.fdopen(fd, "a", encoding="utf-8", closefd=False) as handle:
                        handle.write(content)
                        handle.flush()
                        os.fsync(handle.fileno())
                finally:
                    os.close(fd)
            else:
                old = request.args.get("old")
                if not isinstance(old, str) or not old:
                    raise ValueError("replace.old must be non-empty text")
                try:
                    fd = os.open(
                        name,
                        os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | nofollow | cloexec,
                        dir_fd=parent_fd,
                    )
                except OSError as exc:
                    raise PolicyDenied("unsafe write target") from exc
                try:
                    if not stat.S_ISREG(os.fstat(fd).st_mode):
                        raise PolicyDenied("write target must be a regular file")
                    with os.fdopen(fd, "r", encoding="utf-8", closefd=False) as handle:
                        current = handle.read()
                finally:
                    os.close(fd)
                if old not in current:
                    return self._failure_result("replace_not_found", started)
                updated = current.replace(old, content, 1)
                if len(updated.encode("utf-8")) > self.policy.limits.max_write_bytes:
                    return self._failure_result("result_too_large", started)
                self._atomic_write_at(parent_fd, name, updated)
            return self._success_result(started_at=started)
        finally:
            os.close(parent_fd)

    def _atomic_write(self, target: Path, content: str) -> None:
        exists = target.exists()
        owner_stat = target.stat() if exists else target.parent.stat()
        existing_mode = owner_stat.st_mode & 0o777 if exists else 0o644
        fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
        temp = Path(temp_name)
        try:
            if self.execution_context == "privileged":
                os.fchown(fd, owner_stat.st_uid, owner_stat.st_gid)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temp, existing_mode)
            os.replace(temp, target)
        finally:
            if temp.exists():
                temp.unlink()

    async def _run_process(
        self,
        argv: list[str],
        *,
        timeout_seconds: float,
        stdin: bytes | None = None,
        progress: ProgressCallback | None = None,
    ) -> ExecutionResult:
        started = time.monotonic()
        try:
            process = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                start_new_session=True,
            )
        except FileNotFoundError as exc:
            return self._failure_result("not_found", started, stderr=str(exc))
        except PermissionError as exc:
            return self._failure_result("permission_denied_os", started, stderr=str(exc))

        budget = _OutputBudget(self.policy.limits.max_output_bytes)

        async def drain(stream: asyncio.StreamReader | None, stream_name: str) -> bytes:
            if stream is None:
                return b""
            kept: list[bytes] = []
            while True:
                chunk = await stream.read(4096)
                if not chunk:
                    break
                selected = budget.consume(chunk)
                if selected:
                    kept.append(selected)
                    if progress is not None:
                        await progress(stream_name, selected)
            return b"".join(kept)

        async def communicate() -> tuple[int, bytes, bytes]:
            if stdin is not None and process.stdin is not None:
                process.stdin.write(stdin)
                await process.stdin.drain()
                process.stdin.close()
            stdout_task = asyncio.create_task(drain(process.stdout, "stdout"))
            stderr_task = asyncio.create_task(drain(process.stderr, "stderr"))
            return_code = await process.wait()
            stdout, stderr = await asyncio.gather(stdout_task, stderr_task)
            return return_code, stdout, stderr

        try:
            return_code, stdout, stderr = await asyncio.wait_for(
                communicate(), timeout=timeout_seconds
            )
        except asyncio.CancelledError:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                if process.returncode is None:
                    process.kill()
            await process.wait()
            raise
        except TimeoutError:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                if process.returncode is None:
                    process.kill()
            await process.wait()
            return ExecutionResult(
                status=ExecutionStatus.TIMED_OUT,
                exit_code=None,
                stdout="",
                stderr="",
                truncated=budget.truncated,
                duration_ms=self._duration_ms(started),
                error_code="timeout",
            )

        status = ExecutionStatus.SUCCESS if return_code == 0 else ExecutionStatus.FAILED
        return ExecutionResult(
            status=status,
            exit_code=return_code,
            stdout=stdout.decode("utf-8", errors="replace"),
            stderr=stderr.decode("utf-8", errors="replace"),
            truncated=budget.truncated,
            duration_ms=self._duration_ms(started),
            error_code=None if return_code == 0 else "exit_nonzero",
        )

    def _success_result(self, *, stdout: str = "", started_at: float) -> ExecutionResult:
        return ExecutionResult(
            status=ExecutionStatus.SUCCESS,
            exit_code=0,
            stdout=stdout,
            stderr="",
            truncated=False,
            duration_ms=self._duration_ms(started_at),
        )

    def _failure_result(
        self, error_code: str, started_at: float, *, stderr: str = ""
    ) -> ExecutionResult:
        return ExecutionResult(
            status=ExecutionStatus.FAILED,
            exit_code=None,
            stdout="",
            stderr=stderr,
            truncated=False,
            duration_ms=self._duration_ms(started_at),
            error_code=error_code,
        )

    @staticmethod
    def _duration_ms(started_at: float) -> int:
        return max(0, int((time.monotonic() - started_at) * 1000))
