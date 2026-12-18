from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
from collections import deque
from fnmatch import fnmatchcase
import stat
import os
import signal
import shutil
import sys
import re
import tempfile
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path, PureWindowsPath
from typing import Any, Awaitable, Callable, Protocol

from sentinel_bs_shared.lifecycle import LifecycleDownloadV1
from sentinel_bs_shared.read_range import file_version, range_payload

from .policy import LocalPolicy, PolicyDenied, trusted_windows_executable, validate_local_windows_path
from .windows_files import locked_parents, locked_directory, read_verified, read_verified_range, rename_verified, locked_executable


def _windows_service_helper_action(action: str, unit: str) -> str:
    return (
        "queue-restart"
        if action == "restart" and unit.casefold() == "sentinelbs"
        else action
    )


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


def _normalize_windows_command_result(
    argv: list[str], result: ExecutionResult
) -> ExecutionResult:
    """Translate documented non-fatal Windows tool exit codes without hiding failures."""
    if (
        argv
        and result.exit_code is not None
        and PureWindowsPath(argv[0]).name.casefold() in {"robocopy", "robocopy.exe"}
        and (result.status is ExecutionStatus.SUCCESS
             or (result.status is ExecutionStatus.FAILED and result.error_code == "exit_nonzero"))
        and 0 <= result.exit_code <= 7
    ):
        return ExecutionResult(
            status=ExecutionStatus.SUCCESS,
            exit_code=result.exit_code,
            stdout=result.stdout,
            stderr=result.stderr,
            truncated=result.truncated,
            duration_ms=result.duration_ms,
            error_code=None,
        )
    return result


class LifecycleClient(Protocol):
    async def stage(
        self, release_id: str, archive_sha256: str, download: LifecycleDownloadV1
    ) -> str: ...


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
        lifecycle_client: LifecycleClient | None = None,
        execution_context: str = "agent",
    ) -> None:
        if execution_context not in {"agent", "privileged"}:
            raise ValueError("invalid execution_context")
        self.policy = policy
        self.privileged_client = privileged_client
        self.lifecycle_client = lifecycle_client
        self.execution_context = execution_context

    def with_policy(self, policy: LocalPolicy) -> "OperationExecutor":
        return OperationExecutor(
            policy,
            privileged_client=self.privileged_client,
            lifecycle_client=self.lifecycle_client,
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
        if set(request.args) != {"release_id", "archive_sha256", "download"}:
            raise ValueError("invalid lifecycle update arguments")
        if self.lifecycle_client is None:
            return self._failure_result("windows_ota_unavailable", started)
        try:
            download = LifecycleDownloadV1.model_validate(request.args["download"])
        except ValueError:
            raise ValueError("invalid lifecycle download") from None
        release_id = request.args.get("release_id")
        archive_sha256 = request.args.get("archive_sha256")
        if not isinstance(release_id, str) or re.fullmatch(r"[0-9a-f]{40}", release_id) is None:
            raise ValueError("invalid lifecycle release_id")
        if not isinstance(archive_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", archive_sha256) is None:
            raise ValueError("invalid lifecycle archive_sha256")
        try:
            updated = await self.lifecycle_client.stage(
                release_id, archive_sha256, download
            )
        except Exception as exc:
            code = str(exc)
            if not code or len(code) > 96 or re.fullmatch(r"[a-z0-9_]+", code) is None:
                code = "windows_ota_failed"
            return self._failure_result(code, started)
        return ExecutionResult(
            status=ExecutionStatus.SUCCESS,
            exit_code=0,
            stdout=json.dumps(
                {"release_id": updated, "restart_required": True, "queued": True},
                sort_keys=True,
                separators=(",", ":"),
            ),
            stderr="",
            truncated=False,
            duration_ms=self._duration_ms(started),
            error_code=None,
        )

    async def _exec(self, request: OperationRequest, started: float) -> ExecutionResult:
        argv = request.args.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(v, str) for v in argv):
            raise ValueError("exec.argv must be a non-empty string list")
        rule = self.policy.resolve_exec_rule(argv)
        routed = await self._route_privileged(
            request, privileged=rule.privileged, started=started
        )
        if routed is not None:
            return routed
        if os.name == "nt":
            if rule.executable_path is None:
                return self._failure_result("not_found", started, stderr="Windows command requires an approved executable path")
            argv = [rule.executable_path, *argv[1:]]
        with locked_executable(Path(argv[0])):
            result = await self._run_process(
                argv,
                timeout_seconds=self._effective_timeout(request.timeout_seconds),
                progress=request.progress,
            )
        return _normalize_windows_command_result(argv, result)

    async def _script_run(self, request: OperationRequest, started: float) -> ExecutionResult:
        if self.execution_context == "privileged":
            raise PolicyDenied("privileged helper does not run scripts")
        interpreter = request.args.get("interpreter")
        content = request.args.get("content")
        if not isinstance(interpreter, str) or not interpreter:
            raise ValueError("script interpreter is required")
        if not isinstance(content, str):
            raise ValueError("script content must be text")
        encoded = content.encode("utf-8")
        if len(encoded) > self.policy.limits.max_write_bytes:
            return self._failure_result("input_too_large", started)
        rule = self.policy.authorize_script(interpreter)
        if os.name == "nt" and rule.executable_path is None:
            return self._failure_result("not_found", started, stderr="Windows interpreter requires an approved executable path")
        argv = [rule.executable_path or interpreter]
        if os.name == "nt" and Path(interpreter).name.lower() in {
            "powershell", "powershell.exe", "pwsh", "pwsh.exe",
        }:
            # Windows PowerShell's "-Command -" consumes stdin as interactive
            # command input. Multi-line constructs (if/try/functions, here
            # strings, etc.) can therefore be accepted without ever executing
            # as one script and may even exit 0 with no output. Read the whole
            # bounded stdin payload first, compile it once, then invoke it.
            argv.extend(
                [
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "& ([scriptblock]::Create([Console]::In.ReadToEnd()))",
                ]
            )
        with locked_executable(Path(argv[0])):
            return await self._run_process(
                argv,
                timeout_seconds=self._effective_timeout(request.timeout_seconds),
                stdin=encoded,
                progress=request.progress,
            )

    async def _read(self, request: OperationRequest, started: float) -> ExecutionResult:
        if self.execution_context == "privileged":
            raise PolicyDenied("operation unsupported by privileged helper")
        path = request.args.get("path")
        if not isinstance(path, str):
            raise ValueError("read.path is required")
        target = self.policy.authorize_read(path)
        mode = request.args.get("mode", "read")
        if mode not in {"read", "stat", "list", "download", "search", "project_snapshot"}:
            return self._failure_result("unsupported_operation", started)
        if mode in {"search", "project_snapshot"}:
            return self._discover(target, request, started, mode)
        if mode == "stat":
            with locked_parents(target):
                if os.name == "nt":
                    validate_local_windows_path(target)
                metadata = self._metadata(target.lstat(), str(target))
            return self._structured_result({"operation": "stat", **metadata}, started)
        if mode == "list":
            maximum = request.args.get("max_entries", 200)
            if type(maximum) is not int or not 1 <= maximum <= 1000:
                raise ValueError("max_entries must be 1..1000")
            entries = []
            truncated = False
            with locked_directory(target), os.scandir(target) as iterator:
                for entry in iterator:
                    if len(entries) >= maximum:
                        truncated = True
                        break
                    entries.append(self._metadata(entry.stat(follow_symlinks=False), entry.name))
            entries.sort(key=lambda row: str(row["path"]))
            return self._structured_result(
                {"operation": "list", "path": str(target), "entries": entries, "truncated": truncated},
                started, collection_key="entries",
            )
        requested = request.args.get("max_bytes", self.policy.limits.max_read_bytes)
        if isinstance(requested, bool) or not isinstance(requested, int) or requested <= 0:
            raise ValueError("max_bytes must be positive integer")
        limit = min(requested, self.policy.limits.max_read_bytes)
        if mode == "read" and "byte_offset" in request.args:
            offset = request.args["byte_offset"]
            expected = request.args.get("file_version")
            if type(offset) is not int or offset < 0 or (expected is not None and not isinstance(expected, str)):
                raise ValueError("invalid byte_offset or file_version")
            with locked_parents(target):
                data, before, after = read_verified_range(target, offset, limit + 4)
            if not stat.S_ISREG(before.st_mode):
                return self._failure_result("not_regular_file", started)
            version = file_version(before)
            if version != file_version(after) or (expected is not None and expected != version):
                return self._failure_result("file_changed", started)
            if offset > before.st_size:
                return self._failure_result("byte_offset_out_of_range", started)
            try:
                payload = range_payload(data, offset=offset, total_bytes=before.st_size,
                                        max_bytes=limit, version=version)
            except ValueError as exc:
                return self._failure_result(str(exc), started)
            payload["path"] = str(target)
            return self._structured_result(payload, started)
        if mode == "download":
            limit = min(limit, 512 * 1024)
        with locked_parents(target):
            data = read_verified(target, limit + 1)
        if mode == "download":
            if len(data) > limit:
                return self._failure_result("download_too_large", started)
            return self._structured_result({
                "operation": "download", "path": str(target), "encoding": "base64",
                "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                "content_base64": base64.b64encode(data).decode("ascii"),
            }, started)
        truncated = len(data) > limit
        data = data[:limit]
        return ExecutionResult(
            status=ExecutionStatus.SUCCESS,
            exit_code=0,
            stdout=data.decode("utf-8", errors="replace"),
            stderr="",
            truncated=truncated,
            duration_ms=self._duration_ms(started),
        )

    def _discover(self, target: Path, request: OperationRequest,
                  started: float, mode: str) -> ExecutionResult:
        max_depth = request.args.get("max_depth", 3)
        max_entries = request.args.get("max_entries", 200)
        if type(max_depth) is not int or not 1 <= max_depth <= 8:
            raise ValueError("max_depth must be 1..8")
        if type(max_entries) is not int or not 1 <= max_entries <= 1000:
            raise ValueError("max_entries must be 1..1000")
        pattern = request.args.get("pattern")
        if mode == "search" and (not isinstance(pattern, str) or not 1 <= len(pattern) <= 256):
            raise ValueError("invalid search pattern")
        # Content search remains unsupported until an explicit content budget
        # and encoding contract are implemented. Never substitute name search.
        if mode == "search" and pattern.startswith("content:"):
            return self._failure_result("unsupported_operation", started)
        noise = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache", "dist", "build"}
        queue = deque([(target, 1)])
        matches, directories = [], []
        extensions = {}
        scanned = counted = 0
        truncated = False
        deadline = started + self._effective_timeout(request.timeout_seconds)
        while queue:
            directory, depth = queue.popleft()
            # Reauthorize every directory and verify its native handle.
            try:
                directory = self.policy.authorize_read(directory)
                with locked_directory(directory), os.scandir(directory) as entries:
                    for entry in entries:
                        if scanned >= 10000 or time.monotonic() >= deadline:
                            truncated = True
                            queue.clear()
                            break
                        scanned += 1
                        child = Path(entry.path)
                        relative = str(child.relative_to(target)).replace(chr(92), "/")
                        try:
                            self.policy.authorize_read(child)
                            info = entry.stat(follow_symlinks=False)
                        except (PolicyDenied, OSError):
                            continue
                        metadata = self._metadata(info, relative)
                        kind = metadata["kind"]
                        if kind not in {"directory", "file"}:
                            continue
                        if mode == "search":
                            if fnmatchcase(entry.name.casefold(), pattern.casefold()) or fnmatchcase(relative.casefold(), pattern.casefold()):
                                if len(matches) >= max_entries:
                                    truncated = True
                                    queue.clear()
                                    break
                                matches.append(metadata)
                        elif kind == "directory" and depth == 1 and entry.name not in noise:
                            if len(directories) < max_entries:
                                directories.append(entry.name)
                            else:
                                truncated = True
                        elif kind == "file":
                            if counted >= max_entries:
                                truncated = True
                                queue.clear()
                                break
                            counted += 1
                            suffix = child.suffix.lower()
                            if suffix:
                                extensions[suffix] = extensions.get(suffix, 0) + 1
                        if kind == "directory" and depth < max_depth and (mode == "search" or entry.name not in noise):
                            queue.append((child, depth + 1))
            except (PolicyDenied, OSError):
                if directory == target:
                    raise
                truncated = True
        if mode == "search":
            return self._structured_result({
                "operation": "search", "path": str(target), "pattern": pattern,
                "max_depth": max_depth, "matches": sorted(matches, key=lambda row: row["path"]),
                "truncated": truncated,
            }, started, collection_key="matches")
        return self._structured_result({
            "operation": "project_snapshot", "path": str(target), "kind": "directory",
            "git": None, "changes": None, "diff": None, "tracked_files": None,
            "top_level_dirs": sorted(directories), "extensions": dict(sorted(extensions.items())),
            "truncated": truncated,
        }, started)

    @staticmethod
    def _metadata(info, path: str) -> dict[str, object]:
        if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            kind = "symlink"
        elif stat.S_ISDIR(info.st_mode):
            kind = "directory"
        elif stat.S_ISREG(info.st_mode):
            kind = "file"
        else:
            kind = "other"
        return {"path": path, "kind": kind, "size": info.st_size,
                "mode": f"{stat.S_IMODE(info.st_mode):04o}", "mtime_ns": info.st_mtime_ns}

    def _structured_result(self, payload: dict[str, Any], started: float,
                           *, collection_key: str | None = None) -> ExecutionResult:
        limit = self.policy.limits.max_output_bytes
        while True:
            data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if len(data) <= limit:
                return ExecutionResult(ExecutionStatus.SUCCESS, 0, data.decode("utf-8"), "",
                                       bool(payload.get("truncated", False)), self._duration_ms(started))
            if collection_key is None or not payload.get(collection_key):
                return self._failure_result("output_too_large", started)
            payload[collection_key].pop()
            payload["truncated"] = True

    def _upload(self, target: Path, args: dict[str, Any], started: float) -> ExecutionResult:
        encoded = args.get("content_base64")
        digest = args.get("sha256")
        overwrite = args.get("overwrite", False)
        if not isinstance(encoded, str) or type(overwrite) is not bool:
            raise ValueError("invalid upload arguments")
        limit = min(self.policy.limits.max_write_bytes, 512 * 1024)
        if len(encoded) > 4 * ((limit + 2) // 3):
            return self._failure_result("input_too_large", started)
        try:
            data = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error):
            raise ValueError("invalid base64") from None
        if base64.b64encode(data).decode("ascii") != encoded:
            raise ValueError("noncanonical base64")
        if len(data) > limit:
            return self._failure_result("input_too_large", started)
        if not isinstance(digest, str) or hashlib.sha256(data).hexdigest() != digest:
            return self._failure_result("checksum_mismatch", started)
        with locked_parents(target):
            if os.name == "nt":
                validate_local_windows_path(target)
            if target.exists() and not overwrite:
                return self._failure_result("destination_exists", started)
            fd, name = tempfile.mkstemp(prefix=".sb-upload-", dir=target.parent)
            temp = Path(name)
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                if overwrite:
                    os.replace(temp, target)
                elif os.name == "nt":
                    try:
                        os.rename(temp, target)
                    except FileExistsError:
                        return self._failure_result("destination_exists", started)
                else:
                    try:
                        os.link(temp, target)
                    except FileExistsError:
                        return self._failure_result("destination_exists", started)
            finally:
                temp.unlink(missing_ok=True)
        return self._success_result(started_at=started)

    def _transfer_file(self, source_path: str, mode: str,
                       args: dict[str, Any], started: float) -> ExecutionResult:
        destination = args.get("backup_path" if mode == "delete" else "destination")
        overwrite = args.get("overwrite", False)
        if not isinstance(destination, str) or not destination or type(overwrite) is not bool:
            raise ValueError("invalid transfer destination or overwrite")
        if mode in {"move", "delete"} and overwrite:
            return self._failure_result("overwrite_not_supported", started)
        source = (self.policy.authorize_read(source_path) if mode == "copy"
                  else self.policy.authorize_write(source_path))
        target = self.policy.authorize_write(destination)
        if source == target:
            raise ValueError("source and destination must differ")
        if os.name != "nt":
            return self._failure_result("unsupported_operation", started)
        with locked_parents(source), locked_parents(target):
            validate_local_windows_path(source)
            validate_local_windows_path(target)
            if target.exists() and not overwrite:
                return self._failure_result("destination_exists", started)
            if mode == "copy":
                limit = min(self.policy.limits.max_read_bytes, self.policy.limits.max_write_bytes, 512 * 1024)
                data = read_verified(source, limit + 1)
                if len(data) > limit:
                    return self._failure_result("input_too_large", started)
                return self._upload(target, {
                    "content_base64": base64.b64encode(data).decode("ascii"),
                    "sha256": hashlib.sha256(data).hexdigest(), "overwrite": overwrite,
                }, started)
            if source.drive.casefold() != target.drive.casefold():
                return self._failure_result("cross_volume_move_not_supported", started)
            try:
                rename_verified(source, target)
            except FileExistsError:
                return self._failure_result("destination_exists", started)
        return self._success_result(started_at=started)

    async def _edit(self, request: OperationRequest, started: float) -> ExecutionResult:
        if self.execution_context == "privileged":
            raise PolicyDenied("operation unsupported by privileged helper")
        path = request.args.get("path")
        mode = request.args.get("mode")
        content = request.args.get("content")
        if not isinstance(path, str):
            raise ValueError("invalid edit path")
        if mode == "upload":
            return self._upload(self.policy.authorize_write(path), request.args, started)
        if mode in {"copy", "move", "delete"}:
            return self._transfer_file(path, mode, request.args, started)
        if mode not in {"write", "append", "replace"}:
            return self._failure_result("unsupported_operation", started)
        if not isinstance(content, str):
            raise ValueError("edit.content must be text")
        if len(content.encode("utf-8")) > self.policy.limits.max_write_bytes:
            return self._failure_result("input_too_large", started)
        target = self.policy.authorize_write(path)
        if not target.parent.exists():
            raise ValueError("target parent does not exist")

        with locked_parents(target):
            if os.name == "nt":
                validate_local_windows_path(target)
            if mode == "write":
                self._atomic_write(target, content)
            else:
                limit = self.policy.limits.max_write_bytes
                try:
                    current_bytes = read_verified(target, limit + 1)
                except FileNotFoundError:
                    if mode != "append":
                        raise
                    current_bytes = b""
                if len(current_bytes) > limit:
                    return self._failure_result("result_too_large", started)
                if mode == "append":
                    current = current_bytes.decode("utf-8")
                    updated = current + content
                else:
                    old = request.args.get("old")
                    if not isinstance(old, str) or not old:
                        raise ValueError("replace.old must be non-empty text")
                    current = current_bytes.decode("utf-8")
                    if old not in current:
                        return self._failure_result("replace_not_found", started)
                    updated = current.replace(old, content, 1)
                if len(updated.encode("utf-8")) > limit:
                    return self._failure_result("result_too_large", started)
                self._atomic_write(target, updated)

        return self._success_result(started_at=started)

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
        if os.name == "nt":
            if action == "reload":
                return self._failure_result("unsupported_operation", started)
            helper_action = _windows_service_helper_action(action, rule.unit)
            argv = [sys._base_executable, "-I", "-B", "-S",
                    str(Path(__file__).with_name("windows_services.py")), helper_action, rule.unit]
        else:
            argv = ["systemctl", action, rule.unit]
        return await self._run_process(
            argv,
            timeout_seconds=self._effective_timeout(request.timeout_seconds),
        )

    async def _git(self, request: OperationRequest, started: float) -> ExecutionResult:
        if self.execution_context == "privileged":
            raise PolicyDenied("operation unsupported by privileged helper")
        repo_path = request.args.get("repo_path")
        action = request.args.get("action")
        if not isinstance(repo_path, str) or not isinstance(action, str):
            raise ValueError("git repo_path/action are required")
        repo = self.policy.authorize_git(repo_path, action)
        git = "git"
        if os.name == "nt":
            git = trusted_windows_executable("git.exe")
            if git is None:
                return self._failure_result("not_found", started, stderr="trusted Windows Git executable not found")
        base = [git, "-C", str(repo)]

        if action == "status":
            argv = base + ["status", "--short"]
        elif action == "diff":
            argv = base + ["diff"]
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
            safe_paths = [self._safe_repo_relative(repo, value) for value in paths]
            argv = base + ["add", "--", *safe_paths]
        elif action == "commit":
            message = request.args.get("message")
            if not isinstance(message, str) or not message.strip() or len(message) > 2000:
                raise ValueError("invalid commit message")
            argv = base + ["commit", "-m", message]
        else:
            raise PolicyDenied("git action denied")

        return await self._run_process(
            argv, timeout_seconds=self._effective_timeout(request.timeout_seconds)
        )

    @staticmethod
    def _safe_repo_relative(repo: Path, value: str) -> str:
        item = Path(value)
        if item.is_absolute() or value in {"", ".", ".."}:
            raise ValueError("invalid git path")
        resolved = (repo / item).resolve(strict=False)
        if resolved != repo and repo not in resolved.parents:
            raise ValueError("git path escapes repository")
        return value

    def _atomic_write(self, target: Path, content: str) -> None:
        existing_mode = target.stat().st_mode & 0o777 if target.exists() else 0o644
        fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
        temp = Path(temp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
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
        if os.name == "nt":
            executable = shutil.which(argv[0])
            if executable is None:
                return self._failure_result("not_found", started, stderr="executable not found")
            if Path(executable).suffix.lower() not in {".exe", ".com"}:
                return self._failure_result("policy_denied", started, stderr="Windows requires a native executable")
            # Use the real Python executable, not the Windows venv redirector:
            # the process we kill must be the one owning the Job Object.
            argv = [
                sys._base_executable,
                "-I",
                "-B",
                "-S",
                str(Path(__file__).with_name("windows_process.py")),
                str(Path(executable).resolve()),
                *argv[1:],
            ]
        try:
            process = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                start_new_session=os.name != "nt",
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

        stdout_task = asyncio.create_task(drain(process.stdout, "stdout"))
        stderr_task = asyncio.create_task(drain(process.stderr, "stderr"))

        async def communicate() -> tuple[int, bytes, bytes]:
            if stdin is not None and process.stdin is not None:
                try:
                    process.stdin.write(stdin)
                    await process.stdin.drain()
                except (BrokenPipeError, ConnectionResetError):
                    pass
                finally:
                    process.stdin.close()
            return_code = await process.wait()
            stdout, stderr = await asyncio.gather(
                asyncio.shield(stdout_task), asyncio.shield(stderr_task)
            )
            return return_code, stdout, stderr

        async def terminate() -> None:
            try:
                if os.name != "nt":
                    os.killpg(process.pid, signal.SIGKILL)
                elif process.returncode is None:
                    process.kill()
            except (ProcessLookupError, PermissionError):
                if process.returncode is None:
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
            if process.stdin is not None:
                process.stdin.close()
            try:
                await asyncio.wait_for(
                    asyncio.gather(process.wait(), stdout_task, stderr_task),
                    timeout=5,
                )
            finally:
                for task in (stdout_task, stderr_task):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)

        try:
            return_code, stdout, stderr = await asyncio.wait_for(
                communicate(), timeout=timeout_seconds
            )
        except asyncio.CancelledError:
            await terminate()
            raise
        except TimeoutError:
            await terminate()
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
