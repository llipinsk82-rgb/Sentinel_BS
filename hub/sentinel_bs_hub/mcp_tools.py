from __future__ import annotations

import base64
import binascii
from datetime import UTC, datetime, timedelta
import hashlib
import re
from typing import Any

from sentinel_bs_shared.release_runtime import running_release_id

from .host_update import HostUpdateError, prepare_host_update
from .panel.agent_downloads import DEFAULT_ROOT, load_packages
from .broker import JobDispatchError
from .jobs import JobRecord
from .project_memory import ProjectMemory, normalize_context
from .mcp_oauth import actor_from_principal, get_oauth_principal


_MAX_INLINE_TRANSFER_BYTES = 512 * 1024
_MAX_INLINE_GIT_PATCH_BYTES = 512 * 1024
_READ_ONLY_SERVICE_ACTIONS = frozenset({"status", "is-active", "is-enabled"})
_READ_ONLY_GIT_ACTIONS = frozenset({"status", "diff", "log", "rev-parse"})
_MUTATING_GIT_ACTIONS = frozenset({"add", "commit", "apply-patch"})
_GIT_ACTIONS = _READ_ONLY_GIT_ACTIONS | _MUTATING_GIT_ACTIONS
_SERVICE_ACTIONS = _READ_ONLY_SERVICE_ACTIONS | frozenset({"start", "stop", "restart", "reload"})


class MCPToolError(ValueError):
    pass


class MCPToolService:
    def __init__(
        self, storage, registry, jobs, *, actor: str = "mcp:internal",
        lifecycle=None, download_tickets=None, agent_download_root=DEFAULT_ROOT,
    ) -> None:
        self.storage = storage
        self.registry = registry
        self.jobs = jobs
        self.actor = actor
        self.lifecycle = lifecycle
        self.download_tickets = download_tickets
        self.agent_download_root = agent_download_root

    def with_actor(self, actor: str) -> "MCPToolService":
        if not isinstance(actor, str) or not actor or len(actor) > 320:
            raise MCPToolError("invalid_actor")
        return type(self)(
            self.storage, self.registry, self.jobs, actor=actor, lifecycle=self.lifecycle,
            download_tickets=self.download_tickets, agent_download_root=self.agent_download_root,
        )

    @staticmethod
    def _require_scope(required: str) -> None:
        principal = get_oauth_principal()
        if principal is not None and required not in principal.scopes:
            raise MCPToolError("insufficient_scope")

    def _actor(self) -> str:
        principal = get_oauth_principal()
        return self.actor if principal is None else actor_from_principal(principal)

    def hosts_list(self) -> list[dict[str, object]]:
        self._require_scope("sentinel:read")
        return [self._json_safe_dict(item) for item in self.registry.public_hosts()]

    def host_capabilities(self, host_id: str) -> dict[str, object]:
        self._require_scope("sentinel:read")
        host = self.storage.get_host(host_id)
        if host is None:
            raise MCPToolError("unknown host")
        public = next(
            (item for item in self.registry.public_hosts() if item["host_id"] == host_id),
            None,
        )
        if public is None:
            raise MCPToolError("unknown host")
        return self._json_safe_dict(public)

    async def host_update(
        self, host_id: str, *, project_context: dict[str, str] | None = None,
    ) -> dict[str, object]:
        self._require_scope("sentinel:write")
        try:
            context = normalize_context(project_context)
        except ValueError as exc:
            raise MCPToolError(str(exc)) from exc
        if self.lifecycle is None or self.download_tickets is None:
            raise MCPToolError("lifecycle_update_unavailable")
        try:
            host = next((h for h in self.registry.public_hosts() if h["host_id"] == host_id), None)
            kwargs = await prepare_host_update(
                host, lifecycle=self.lifecycle, jobs=self.jobs,
                release_reader=running_release_id,
                package_reader=lambda: load_packages(self.agent_download_root),
                tickets=self.download_tickets,
                source=None,
            )
            job = await self.lifecycle.update_host(
                host_id, actor=self._actor(), project_context=context, **kwargs
            )
        except HostUpdateError as exc:
            raise MCPToolError(str(exc)) from None
        except JobDispatchError as exc:
            raise MCPToolError(exc.code) from None
        except Exception:
            raise MCPToolError("lifecycle_update_unavailable") from None
        return {"job_id": job.job_id, "status": job.status.value,
                "release_id": kwargs["release_id"]}

    async def host_exec(
        self,
        host_id: str,
        argv: list[str],
        *,
        timeout_seconds: float = 30,
        operation_key: str | None = None,
        project_context: dict[str, str] | None = None,
    ) -> dict[str, object]:
        self._require_scope("sentinel:write")
        self._validate_operation_key(operation_key)
        if not argv or not all(isinstance(value, str) and value for value in argv):
            raise MCPToolError("argv must be a non-empty list of strings")
        return await self._submit(
            host_id, "exec", {"argv": argv}, timeout_seconds=timeout_seconds, idempotency_key=operation_key, project_context=project_context
        )

    async def host_script_run(
        self,
        host_id: str,
        interpreter: str,
        content: str,
        *,
        timeout_seconds: float = 30,
        operation_key: str | None = None,
        project_context: dict[str, str] | None = None,
    ) -> dict[str, object]:
        self._require_scope("sentinel:write")
        self._validate_operation_key(operation_key)
        return await self._submit(
            host_id,
            "script_run",
            {"interpreter": interpreter, "content": content},
            timeout_seconds=timeout_seconds,
            idempotency_key=operation_key, project_context=project_context,
        )

    async def host_read(
        self,
        host_id: str,
        path: str,
        *,
        operation: str = "read",
        pattern: str | None = None,
        max_depth: int = 3,
        max_entries: int = 200,
        max_bytes: int | None = None,
        byte_offset: int | None = None,
        file_version: str | None = None,
        timeout_seconds: float = 30,
        project_context: dict[str, str] | None = None,
    ) -> dict[str, object]:
        self._require_scope("sentinel:read")
        if operation not in {"read", "stat", "list", "search", "project_snapshot", "download"}:
            raise MCPToolError("read operation must be read, stat, list, search, project_snapshot, or download")
        args: dict[str, Any] = {"path": path}
        if operation != "read":
            args["mode"] = operation
        if operation == "read":
            if max_bytes is not None:
                args["max_bytes"] = max_bytes
            if byte_offset is not None:
                if type(byte_offset) is not int or byte_offset < 0:
                    raise MCPToolError("byte_offset must be a nonnegative integer")
                args["byte_offset"] = byte_offset
            if file_version is not None:
                if byte_offset is None or not isinstance(file_version, str) or not file_version:
                    raise MCPToolError("file_version requires a byte_offset")
                args["file_version"] = file_version
        elif byte_offset is not None or file_version is not None:
            raise MCPToolError("byte_offset and file_version require operation=read")
        if operation == "download":
            effective_max = _MAX_INLINE_TRANSFER_BYTES if max_bytes is None else max_bytes
            if (
                isinstance(effective_max, bool)
                or not isinstance(effective_max, int)
                or not 1 <= effective_max <= _MAX_INLINE_TRANSFER_BYTES
            ):
                raise MCPToolError("download max_bytes must be 1..512 KiB")
            args["max_bytes"] = effective_max
        elif operation == "list":
            if isinstance(max_entries, bool) or not isinstance(max_entries, int) or not 1 <= max_entries <= 1000:
                raise MCPToolError("max_entries must be 1..1000")
            args["max_entries"] = max_entries
        elif operation == "search":
            if not isinstance(pattern, str) or not pattern or len(pattern) > 256:
                raise MCPToolError("search pattern must be 1..256 characters")
            if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not 1 <= max_depth <= 8:
                raise MCPToolError("max_depth must be 1..8")
            if isinstance(max_entries, bool) or not isinstance(max_entries, int) or not 1 <= max_entries <= 1000:
                raise MCPToolError("max_entries must be 1..1000")
            args.update(
                {
                    "pattern": pattern,
                    "max_depth": max_depth,
                    "max_entries": max_entries,
                }
            )
        elif operation == "project_snapshot":
            if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not 1 <= max_depth <= 8:
                raise MCPToolError("max_depth must be 1..8")
            if isinstance(max_entries, bool) or not isinstance(max_entries, int) or not 1 <= max_entries <= 1000:
                raise MCPToolError("max_entries must be 1..1000")
            args.update({"max_depth": max_depth, "max_entries": max_entries})
        return await self._submit(host_id, "read", args, timeout_seconds=timeout_seconds, project_context=project_context)

    async def host_edit(
        self,
        host_id: str,
        path: str,
        operation: str,
        content: str | None = None,
        *,
        old: str | None = None,
        destination: str | None = None,
        overwrite: bool = False,
        backup_path: str | None = None,
        file_mode: str | None = None,
        uid: int | None = None,
        gid: int | None = None,
        content_base64: str | None = None,
        sha256: str | None = None,
        timeout_seconds: float = 30,
        operation_key: str | None = None,
        project_context: dict[str, str] | None = None,
    ) -> dict[str, object]:
        self._require_scope("sentinel:write")
        self._validate_operation_key(operation_key)
        if operation not in {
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
            raise MCPToolError(
                "edit operation must be write, append, replace, copy, move, delete, chmod, or chown"
            )
        args: dict[str, Any] = {"path": path, "mode": operation}
        if operation != "upload" and (content_base64 is not None or sha256 is not None):
            raise MCPToolError("binary transfer fields require upload")
        if operation == "upload":
            if not isinstance(content_base64, str):
                raise MCPToolError("content_base64 is required for upload")
            if any(
                value is not None
                for value in (content, old, destination, backup_path, file_mode, uid, gid)
            ):
                raise MCPToolError("upload accepts only content_base64, sha256, and overwrite")
            if type(overwrite) is not bool:
                raise MCPToolError("overwrite must be boolean")
            max_encoded = 4 * ((_MAX_INLINE_TRANSFER_BYTES + 2) // 3)
            if len(content_base64) > max_encoded:
                raise MCPToolError("inline upload is limited to 512 KiB")
            try:
                data = base64.b64decode(content_base64, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise MCPToolError("content_base64 must be canonical base64") from exc
            if base64.b64encode(data).decode("ascii") != content_base64:
                raise MCPToolError("content_base64 must be canonical base64")
            if len(data) > _MAX_INLINE_TRANSFER_BYTES:
                raise MCPToolError("inline upload is limited to 512 KiB")
            digest = hashlib.sha256(data).hexdigest()
            if sha256 is not None:
                if (
                    not isinstance(sha256, str)
                    or len(sha256) != 64
                    or any(char not in "0123456789abcdef" for char in sha256)
                ):
                    raise MCPToolError("sha256 must be lowercase hex")
                if digest != sha256:
                    raise MCPToolError("sha256 mismatch")
            args["content_base64"] = content_base64
            args["sha256"] = digest
            args["overwrite"] = overwrite
        elif operation == "chmod":
            digits = (
                file_mode[1:]
                if isinstance(file_mode, str)
                and len(file_mode) == 4
                and file_mode.startswith("0")
                else file_mode
            )
            if (
                not isinstance(digits, str)
                or len(digits) != 3
                or any(char not in "01234567" for char in digits)
            ):
                raise MCPToolError("file_mode must be 000..777 with optional leading zero")
            if any(
                value is not None
                for value in (content, old, destination, backup_path, uid, gid)
            ) or overwrite:
                raise MCPToolError("chmod accepts only file_mode")
            args["file_mode"] = file_mode
        elif operation == "chown":
            if uid is None and gid is None:
                raise MCPToolError("uid or gid is required for chown")
            for name, value in (("uid", uid), ("gid", gid)):
                if value is not None and (
                    type(value) is not int or not 0 <= value <= 2**31 - 1
                ):
                    raise MCPToolError(f"invalid {name}")
            if any(
                value is not None
                for value in (content, old, destination, backup_path, file_mode)
            ) or overwrite:
                raise MCPToolError("chown accepts only uid/gid")
            if uid is not None:
                args["uid"] = uid
            if gid is not None:
                args["gid"] = gid
        elif operation == "delete":
            if not isinstance(backup_path, str) or not backup_path:
                raise MCPToolError("backup_path is required for delete")
            if (
                any(value is not None for value in (content, old, destination, file_mode, uid, gid))
                or overwrite
            ):
                raise MCPToolError("delete accepts only backup_path")
            args["backup_path"] = backup_path
        elif operation in {"copy", "move"}:
            if not isinstance(destination, str) or not destination:
                raise MCPToolError("destination is required for copy or move")
            if type(overwrite) is not bool:
                raise MCPToolError("overwrite must be boolean")
            if operation == "move" and overwrite:
                raise MCPToolError("move overwrite is not supported without recovery backup")
            if any(value is not None for value in (content, old, backup_path, file_mode, uid, gid)):
                raise MCPToolError("copy/move accepts only destination and overwrite")
            args["destination"] = destination
            args["overwrite"] = overwrite
        else:
            if not isinstance(content, str):
                raise MCPToolError("content is required for text edit")
            if any(value is not None for value in (destination, backup_path, file_mode, uid, gid)) or overwrite:
                raise MCPToolError("text edit received incompatible fields")
            args["content"] = content
            if old is not None:
                args["old"] = old
        return await self._submit(
            host_id,
            "edit",
            args,
            timeout_seconds=timeout_seconds,
            idempotency_key=operation_key, project_context=project_context,
        )

    async def host_service(
        self,
        host_id: str,
        service: str,
        action: str,
        *,
        timeout_seconds: float = 30,
        operation_key: str | None = None,
        project_context: dict[str, str] | None = None,
    ) -> dict[str, object]:
        if action not in _SERVICE_ACTIONS:
            raise MCPToolError("unsupported_service_action")
        if action in _READ_ONLY_SERVICE_ACTIONS:
            self._require_scope("sentinel:read")
            self._validate_operation_key(operation_key)
            return await self._submit(
                host_id,
                "service",
                {"service": service, "action": action},
                timeout_seconds=timeout_seconds,
                idempotency_key=operation_key, project_context=project_context,
            )
        self._require_scope("sentinel:write")
        self._validate_operation_key(operation_key)
        return await self._submit(
            host_id,
            "service",
            {"service": service, "action": action},
            timeout_seconds=timeout_seconds,
            idempotency_key=operation_key, project_context=project_context,
        )

    async def host_git(
        self,
        host_id: str,
        operation: str,
        path: str,
        *,
        paths: list[str] | None = None,
        message: str | None = None,
        staged: bool = False,
        limit: int = 20,
        ref: str = "HEAD",
        patch: str | None = None,
        timeout_seconds: float = 30,
        operation_key: str | None = None,
        project_context: dict[str, str] | None = None,
    ) -> dict[str, object]:
        if operation not in _GIT_ACTIONS:
            raise MCPToolError("unsupported_git_action")
        self._require_scope(
            "sentinel:read" if operation in _READ_ONLY_GIT_ACTIONS else "sentinel:write"
        )
        self._validate_operation_key(operation_key)
        args: dict[str, Any] = {"repo_path": path, "action": operation}
        if operation == "diff":
            if staged:
                args["staged"] = True
        elif operation == "log":
            if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
                raise MCPToolError("git log limit must be 1..100")
            args["limit"] = limit
        elif operation == "rev-parse":
            if not isinstance(ref, str) or not ref or ref.startswith("-"):
                raise MCPToolError("invalid git ref")
            args["ref"] = ref
        elif operation == "add":
            if not isinstance(paths, list) or not paths or not all(isinstance(item, str) for item in paths):
                raise MCPToolError("git add paths required")
            args["paths"] = paths
        elif operation == "commit":
            if not isinstance(message, str) or not message.strip() or len(message) > 2000:
                raise MCPToolError("invalid commit message")
            args["message"] = message
        elif operation == "apply-patch":
            if not isinstance(patch, str) or not patch:
                raise MCPToolError("git patch is required")
            if len(patch.encode("utf-8")) > _MAX_INLINE_GIT_PATCH_BYTES:
                raise MCPToolError("inline git patch is limited to 512 KiB")
            args["patch"] = patch
        return await self._submit(
            host_id,
            "git",
            args,
            timeout_seconds=timeout_seconds,
            idempotency_key=operation_key, project_context=project_context,
        )

    def job_get(self, job_id: str) -> dict[str, object]:
        self._require_scope("sentinel:read")
        job = self.jobs.get(job_id)
        if job is None:
            return {"found": False, "job_id": job_id}
        result = self._serialize_job(job)
        progress_reader = getattr(self.jobs, "progress_history", None)
        history = (
            progress_reader(job_id, limit=32)
            if callable(progress_reader)
            else []
        )
        progress = history[-1] if history else None
        now = datetime.now(UTC)
        started_at = None
        if history:
            try:
                started_at = datetime.fromisoformat(str(history[0]["recorded_at"]))
                # The first retained sample may be well into a long job.
                offset = history[0].get("execution_ms")
                if isinstance(offset, int) and offset >= 0:
                    started_at -= timedelta(milliseconds=offset)
                elif history[0].get("sequence", 1) > 1:
                    started_at = None
            except (KeyError, TypeError, ValueError, OverflowError):
                started_at = None
        if started_at is not None and started_at.tzinfo is None:
            started_at = started_at.replace(tzinfo=UTC)
        if started_at is not None:
            started_at = max(started_at, job.created_at)
            queue_wait_ms = max(0, int((started_at - job.created_at).total_seconds() * 1000))
        elif job.status.value in {"queued", "dispatched"}:
            queue_wait_ms = max(0, int((now - job.created_at).total_seconds() * 1000))
        else:
            queue_wait_ms = None
        progress_at = None
        if progress is not None:
            try:
                progress_at = datetime.fromisoformat(str(progress.get("recorded_at")))
            except (TypeError, ValueError):
                progress_at = None
            if progress_at is not None and progress_at.tzinfo is None:
                progress_at = progress_at.replace(tzinfo=UTC)
        if job.status.value in {"success", "failed", "timed_out", "cancelled"}:
            live_state = "finished"
        elif (
            progress is not None
            and progress.get("suspended") is True
        ) or (
            job.status.value == "running"
            and progress_at is not None
            and (now - progress_at).total_seconds() > 10
        ):
            live_state = "suspended"
        elif job.status.value in {"queued", "dispatched"}:
            live_state = "waiting"
        else:
            live_state = "active"
        metrics = progress or {}
        elapsed_ms = metrics.get("execution_ms")
        if live_state == "finished" and job.duration_ms is not None:
            elapsed_ms = job.duration_ms
        stage = metrics.get("stage") or ""
        item = stage.removeprefix("copy:") if stage.startswith("copy:") else None
        # Common job units: seconds, bytes and bytes per second. Keep the
        # original progress samples and millisecond fields for existing clients.
        result.update(
            {
                "found": True,
                "started_at": self._json_value(started_at) if started_at else None,
                "elapsed": elapsed_ms / 1000 if elapsed_ms is not None else None,
                "heartbeat": metrics.get("recorded_at"),
                "current_item": item or None,
                "current": metrics.get("bytes_done"),
                "total": metrics.get("bytes_total"),
                "bytes_done": metrics.get("bytes_done"),
                "bytes_total": metrics.get("bytes_total"),
                "percent": metrics.get("percent"),
                "speed": metrics.get("speed_bps"),
                "eta": metrics.get("eta_seconds"),
                "error": result.get("error_code"),
                "live_state": live_state,
                "queue_wait_ms": queue_wait_ms,
                "execution_ms": (
                    progress.get("execution_ms")
                    if progress is not None
                    else job.duration_ms
                ),
                "last_activity_at": (
                    progress.get("recorded_at")
                    if progress is not None
                    else self._json_value(job.updated_at)
                ),
                "progress": progress,
                "progress_history": history,
            }
        )
        return result

    async def job_wait(self, job_id: str, wait_seconds: float) -> dict[str, object]:
        self._require_scope("sentinel:read")
        await self.jobs.wait_terminal(job_id, wait_seconds)
        return self.job_get(job_id)

    async def job_cancel(self, job_id: str) -> dict[str, object]:
        self._require_scope("sentinel:write")
        try:
            job = await self.jobs.cancel(job_id)
        except KeyError as exc:
            raise MCPToolError("unknown_job") from exc
        except JobDispatchError as exc:
            raise MCPToolError(exc.code) from exc
        result = self._serialize_job(job)
        result["cancel_requested"] = job.status.value not in {
            "success", "failed", "timed_out", "cancelled"
        }
        return result

    def audit_recent(
        self,
        *,
        host_id: str | None = None,
        operation: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, object]]:
        self._require_scope("sentinel:read")
        events = self.jobs.audit.recent(
            host_id=host_id, operation=operation, limit=limit
        )
        return [
            {
                "timestamp": event.timestamp,
                "actor": event.actor,
                "host_id": event.host_id,
                "operation": event.operation,
                "args_summary": event.args_summary,
                "job_id": event.job_id,
                "result": event.result,
                "duration_ms": event.duration_ms,
                "correlation_id": event.correlation_id,
            }
            for event in events
        ]

    def project_memory(
        self, action: str = "checkpoint", *, project_id: str | None = None,
        operation_id: str | None = None, stage_id: str | None = None,
        task_id: str | None = None, host_id: str | None = None,
        since: str | None = None, until: str | None = None,
        execution_status: str | None = None, failures_only: bool = False,
        outcome: str | None = None,
        cursor: int | None = None, limit: int = 20,
    ) -> dict[str, object]:
        self._require_scope("sentinel:read")
        memory = ProjectMemory(self.storage)
        try:
            if action == "operation":
                if not operation_id:
                    raise ValueError("operation_id required")
                result = memory.operation(operation_id)
                if project_id is not None and result.get("project_id") != project_id:
                    return {"found": False, "operation_id": operation_id}
                return result
            if project_id is None:
                raise ValueError("project_id required")
            if action == "checkpoint":
                return memory.checkpoint(project_id)
            if action == "rejections":
                return memory.rejections(project_id, stage_id=stage_id, host_id=host_id, cursor=cursor, limit=limit)
            if action == "verifications":
                return memory.verifications(project_id, stage_id=stage_id, cursor=cursor, limit=limit)
            if action == "runner_history":
                from .runner_sync import runner_history
                if any(v is not None for v in (since, until, execution_status, outcome)) or failures_only:
                    raise ValueError("runner_history supports stage, task, host and cursor filters")
                return runner_history(self.storage, project_id, stage_id=stage_id, task_id=task_id, host_id=host_id, cursor=cursor, limit=limit)
            if action == "history":
                return memory.history(
                    project_id, stage_id=stage_id, task_id=task_id, host_id=host_id,
                    since=since, until=until, execution_status=execution_status,
                    failures_only=failures_only, outcome=outcome, cursor=cursor, limit=limit,
                )
            raise ValueError("invalid project memory action")
        except ValueError as exc:
            raise MCPToolError(str(exc)) from exc

    def project_verify_stage(
        self, project_id: str, stage_id: str, plan_revision: str,
        expected_criteria: list[str], results: list[dict[str, Any]],
    ) -> dict[str, object]:
        self._require_scope("sentinel:write")
        try:
            return ProjectMemory(self.storage).record_verification(
                project_id=project_id, stage_id=stage_id, plan_revision=plan_revision,
                expected_criteria=expected_criteria, results=results, actor=self._actor(),
            )
        except ValueError as exc:
            raise MCPToolError(str(exc)) from exc

    @staticmethod
    def _validate_operation_key(value: str | None) -> None:
        if value is None:
            return
        if re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", value) is None:
            raise MCPToolError("invalid_operation_key")

    async def _submit(
        self,
        host_id: str,
        operation: str,
        args: dict[str, Any],
        *,
        timeout_seconds: float,
        idempotency_key: str | None = None,
        project_context: dict[str, str] | None = None,
    ) -> dict[str, object]:
        try:
            context = normalize_context(project_context)
        except ValueError as exc:
            raise MCPToolError(str(exc)) from exc
        def record_rejection(code: str, known_host: bool = True) -> None:
            # Older in-process test adapters do not expose the production audit.
            if callable(getattr(getattr(self.jobs, "audit", None), "append", None)):
                ProjectMemory(self.storage).record_rejection(
                    actor=self._actor(), host_id=host_id if known_host else "UNKNOWN",
                    operation=operation, code=code, context=context,
                )
        if self.storage.get_host(host_id) is None:
            record_rejection("unknown_host", known_host=False)
            raise MCPToolError("unknown_host")
        if timeout_seconds <= 0:
            record_rejection("invalid_timeout")
            raise MCPToolError("timeout_seconds must be positive")
        try:
            job = await self.jobs.submit(
                host_id,
                operation,
                args,
                actor=self._actor(),
                timeout_seconds=timeout_seconds,
                idempotency_key=idempotency_key,
                **({"project_context": context} if context is not None else {}),
            )
        except JobDispatchError as exc:
            if exc.code in {"host_offline", "host_reconnecting", "unknown_host", "invalid_timeout", "idempotency_conflict"}:
                record_rejection(exc.code, known_host=exc.code != "unknown_host")
            raise MCPToolError(exc.code) from exc
        return self._serialize_job(job)

    @classmethod
    def _serialize_job(cls, job: JobRecord) -> dict[str, object]:
        return {
            "job_id": job.job_id,
            "host_id": job.host_id,
            "operation": job.operation,
            "args_summary": job.args_summary,
            "status": job.status.value,
            "created_at": cls._json_value(job.created_at),
            "updated_at": cls._json_value(job.updated_at),
            "timeout_seconds": job.timeout_seconds,
            "actor": job.actor,
            "correlation_id": job.correlation_id,
            "exit_code": job.exit_code,
            "stdout": job.stdout,
            "stderr": job.stderr,
            "truncated": job.truncated,
            "duration_ms": job.duration_ms,
            "error_code": job.error_code,
        }

    @classmethod
    def _json_safe_dict(cls, value: dict[str, object]) -> dict[str, object]:
        return {key: cls._json_value(item) for key, item in value.items()}

    @staticmethod
    def _json_value(value: object) -> object:
        if isinstance(value, datetime):
            return value.isoformat()
        return value
