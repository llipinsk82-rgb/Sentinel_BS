from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
import hashlib
import json
import sqlite3
from typing import Protocol

from pydantic import ValidationError

from sentinel_bs_shared.protocol import (
    Envelope,
    JobAckPayload,
    JobCancelPayload,
    JobDispatchPayload,
    JobProgressPayload,
    JobResultPayload,
    MessageType,
)
from sentinel_bs_shared.redaction import redact_text

from .audit import AuditEvent, AuditLog, safe_args_summary
from .project_memory import capture_project_payload, normalize_context
from .jobs import (
    FINAL_JOB_STATUSES,
    RETRYABLE_FINAL_JOB_STATUSES,
    JobIdempotencyConflict,
    JobRecord,
    JobTransitionError,
    JobStatus,
    JobStore,
)
from .models import HostStatus
from .sessions import SessionUnavailable
from .storage import SQLiteStorage


_LIFECYCLE_FAILURES_SAFE_TO_RESTORE_ONLINE = frozenset(
    {
        "privileged_helper_unavailable",
        "policy_denied",
        "invalid_request",
        "request_too_large",
        "invalid_update_request",
        "archive_unavailable",
        "archive_permissions",
        "archive_size_invalid",
        "archive_layout_invalid",
        "archive_extract_failed",
        "release_manifest_invalid",
        "release_id_mismatch",
        "archive_hash_mismatch",
        "download_origin_denied",
        "download_failed",
        "download_size_invalid",
        "download_timeout",
        "download_hash_mismatch",
        "download_layout_invalid",
        "running_release_unknown",
        "installer_unavailable",
        "installer_failed_restored",
        "dispatch_not_sent",
    }
)


class SessionSender(Protocol):
    def is_connected(self, host_id: str) -> bool: ...

    async def send(self, host_id: str, message: Envelope) -> None: ...


class HostLifecycle(Protocol):
    def mark_reconnecting(self, host_id: str) -> None: ...


class JobDispatchError(RuntimeError):
    def __init__(self, code: str, *, retryable: bool = False) -> None:
        self.code = code
        self.retryable = retryable
        super().__init__(code)


class JobProtocolError(ValueError):
    pass


class JobBroker:
    def __init__(
        self,
        storage: SQLiteStorage,
        sessions: SessionSender,
        *,
        registry: HostLifecycle | None = None,
    ) -> None:
        self.storage = storage
        self.sessions = sessions
        self.registry = registry
        self.store = JobStore(storage)
        self.store.initialize()
        self.audit = AuditLog(storage)
        self.audit.initialize()
        self._terminal_retry_tasks: dict[str, asyncio.Task[None]] = {}
        self._lifecycle_restore_tasks: dict[str, asyncio.Task[None]] = {}
        self._job_waiters: dict[str, set[asyncio.Event]] = {}

    def _notify_job_waiters(self, job_id: str) -> None:
        for waiter in self._job_waiters.get(job_id, ()):
            waiter.set()

    async def wait_terminal(self, job_id: str, timeout: float) -> JobRecord | None:
        """Wait for a committed terminal transition without holding a DB transaction."""
        current = self.store.get(job_id)
        if current is None or current.status in FINAL_JOB_STATUSES or timeout <= 0:
            return current
        waiter = asyncio.Event()
        self._job_waiters.setdefault(job_id, set()).add(waiter)
        try:
            # Registration precedes this read, closing the completion race.
            current = self.store.get(job_id)
            if current is not None and current.status not in FINAL_JOB_STATUSES:
                try:
                    await asyncio.wait_for(waiter.wait(), timeout=timeout)
                except TimeoutError:
                    pass
            return self.store.get(job_id)
        finally:
            waiters = self._job_waiters.get(job_id)
            if waiters is not None:
                waiters.discard(waiter)
                if not waiters:
                    self._job_waiters.pop(job_id, None)

    def _reserve_lifecycle_reconnect(self, host_id: str) -> None:
        self.storage.set_host_status(host_id, HostStatus.RECONNECTING)

    def _restore_online_after_failed_lifecycle(self, job: JobRecord) -> None:
        if (
            job.operation != "lifecycle_update"
            or job.status is not JobStatus.FAILED
            or job.error_code not in _LIFECYCLE_FAILURES_SAFE_TO_RESTORE_ONLINE
            or not self.sessions.is_connected(job.host_id)
        ):
            return
        try:
            self.storage.restore_host_online_after_lifecycle_failure(
                job.host_id, job.job_id
            )
        except (sqlite3.Error, OSError):
            self._schedule_lifecycle_online_restore(job.job_id)

    def _consume_lifecycle_restore(self, job_id: str, task: asyncio.Task[None]) -> None:
        if self._lifecycle_restore_tasks.get(job_id) is task:
            self._lifecycle_restore_tasks.pop(job_id, None)
        if not task.cancelled():
            task.exception()

    async def _retry_lifecycle_online_restore(self, job_id: str) -> None:
        delay = 0.05
        while True:
            try:
                job = self.store.get(job_id)
                if (
                    job is None
                    or job.operation != "lifecycle_update"
                    or job.status is not JobStatus.FAILED
                    or job.error_code not in _LIFECYCLE_FAILURES_SAFE_TO_RESTORE_ONLINE
                    or not self.sessions.is_connected(job.host_id)
                ):
                    return
                restored = self.storage.restore_host_online_after_lifecycle_failure(
                    job.host_id, job.job_id
                )
                if restored:
                    return
                # Either the host is no longer reconnecting or a newer lifecycle
                # reservation owns that state; in both cases this retry is stale.
                return
            except asyncio.CancelledError:
                raise
            except (sqlite3.Error, OSError):
                await asyncio.sleep(delay)
                delay = min(delay * 2, 5.0)

    def _schedule_lifecycle_online_restore(self, job_id: str) -> bool:
        existing = self._lifecycle_restore_tasks.get(job_id)
        if existing is not None and not existing.done():
            return True
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return False
        task = loop.create_task(self._retry_lifecycle_online_restore(job_id))
        self._lifecycle_restore_tasks[job_id] = task
        task.add_done_callback(
            lambda completed, restore_job_id=job_id: self._consume_lifecycle_restore(
                restore_job_id, completed
            )
        )
        return True

    def _persist_terminal_intent(
        self,
        job_id: str,
        status: JobStatus,
        *,
        exit_code: int | None = None,
        stdout: str = "",
        stderr: str = "",
        truncated: bool = False,
        duration_ms: int | None = None,
        error_code: str | None = None,
    ) -> None:
        if status not in FINAL_JOB_STATUSES:
            raise ValueError("terminal intent requires a final status")
        with self.storage.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                INSERT OR IGNORE INTO job_terminal_intents (
                    job_id, status, exit_code, stdout, stderr, truncated,
                    duration_ms, error_code, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    status.value,
                    exit_code,
                    stdout,
                    stderr,
                    int(truncated),
                    duration_ms,
                    error_code,
                    datetime.now(UTC).isoformat(),
                ),
            )

    def _apply_terminal_intent(self, job_id: str) -> JobRecord | None:
        with self.storage.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            intent = connection.execute(
                "SELECT * FROM job_terminal_intents WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            if intent is None:
                return None
            updated, changed = self.store.transition_in_transaction(
                connection,
                job_id,
                JobStatus(intent["status"]),
                exit_code=intent["exit_code"],
                stdout=intent["stdout"],
                stderr=intent["stderr"],
                truncated=bool(intent["truncated"]),
                duration_ms=intent["duration_ms"],
                error_code=intent["error_code"],
            )
            if changed:
                self.audit.append_in_transaction(connection, self._audit_event(updated))
            connection.execute(
                "DELETE FROM job_terminal_intents WHERE job_id = ?",
                (job_id,),
            )
        self._restore_online_after_failed_lifecycle(updated)
        self._notify_job_waiters(job_id)
        return updated

    def _recover_terminal_intents(self) -> int:
        with self.storage.connect() as connection:
            job_ids = tuple(
                str(row["job_id"])
                for row in connection.execute(
                    "SELECT job_id FROM job_terminal_intents ORDER BY created_at, job_id"
                ).fetchall()
            )
        recovered = 0
        for job_id in job_ids:
            if self._apply_terminal_intent(job_id) is not None:
                recovered += 1
        return recovered

    def _finalize_dispatch_failure(
        self, job: JobRecord, *, error_code: str = "dispatch_failed"
    ) -> None:
        try:
            failed = self._transition_with_audit(
                job.job_id,
                JobStatus.FAILED,
                error_code=error_code,
                duration_ms=0,
            )
            self._restore_online_after_failed_lifecycle(failed)
        except (sqlite3.Error, OSError):
            if not self._schedule_terminal_retry(
                job.job_id,
                JobStatus.FAILED,
                error_code=error_code,
                duration_ms=0,
            ):
                raise

    def _consume_terminal_retry(self, job_id: str, task: asyncio.Task[None]) -> None:
        if self._terminal_retry_tasks.get(job_id) is task:
            self._terminal_retry_tasks.pop(job_id, None)
        if not task.cancelled():
            task.exception()

    async def _retry_terminal_transition_with_audit(
        self,
        job_id: str,
        status: JobStatus,
        *,
        exit_code: int | None = None,
        stdout: str | None = None,
        stderr: str | None = None,
        truncated: bool | None = None,
        duration_ms: int | None = None,
        error_code: str | None = None,
    ) -> None:
        delay = 0.05
        while True:
            try:
                self._persist_terminal_intent(
                    job_id,
                    status,
                    exit_code=exit_code,
                    stdout=stdout or "",
                    stderr=stderr or "",
                    truncated=bool(truncated),
                    duration_ms=duration_ms,
                    error_code=error_code,
                )
                intent_result = self._apply_terminal_intent(job_id)
                if intent_result is not None:
                    return
                current = self.store.get(job_id)
                if current is None or current.status in FINAL_JOB_STATUSES:
                    return
                updated = self._transition_with_audit(
                    job_id,
                    status,
                    exit_code=exit_code,
                    stdout=stdout,
                    stderr=stderr,
                    truncated=truncated,
                    duration_ms=duration_ms,
                    error_code=error_code,
                )
                self._restore_online_after_failed_lifecycle(updated)
                return
            except asyncio.CancelledError:
                raise
            except (sqlite3.Error, OSError):
                await asyncio.sleep(delay)
                delay = min(delay * 2, 5.0)

    def _schedule_terminal_retry(
        self,
        job_id: str,
        status: JobStatus,
        *,
        exit_code: int | None = None,
        stdout: str | None = None,
        stderr: str | None = None,
        truncated: bool | None = None,
        duration_ms: int | None = None,
        error_code: str | None = None,
    ) -> bool:
        existing = self._terminal_retry_tasks.get(job_id)
        if existing is not None and not existing.done():
            return True
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return False
        task = loop.create_task(
            self._retry_terminal_transition_with_audit(
                job_id,
                status,
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                truncated=truncated,
                duration_ms=duration_ms,
                error_code=error_code,
            )
        )
        self._terminal_retry_tasks[job_id] = task
        task.add_done_callback(
            lambda completed, retry_job_id=job_id: self._consume_terminal_retry(
                retry_job_id, completed
            )
        )
        return True

    async def cancel_terminal_retries(self) -> None:
        terminal_tasks = tuple(self._terminal_retry_tasks.items())
        restore_tasks = tuple(self._lifecycle_restore_tasks.values())

        for task in restore_tasks:
            task.cancel()

        pending_terminal = dict(terminal_tasks)
        while pending_terminal:
            for job_id, task in tuple(pending_terminal.items()):
                if task.done():
                    pending_terminal.pop(job_id, None)
                    continue
                try:
                    with self.storage.connect() as connection:
                        durable = connection.execute(
                            "SELECT 1 FROM job_terminal_intents WHERE job_id = ?",
                            (job_id,),
                        ).fetchone()
                except (sqlite3.Error, OSError):
                    durable = None
                if durable is not None:
                    task.cancel()
                    pending_terminal.pop(job_id, None)
            if pending_terminal:
                await asyncio.sleep(0.05)

        tasks = tuple(task for _job_id, task in terminal_tasks) + restore_tasks
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    def recover_nonfinal_after_restart(self) -> int:
        recovered = self._recover_terminal_intents()
        now = datetime.now(UTC).isoformat()
        nonfinal = (
            JobStatus.QUEUED.value,
            JobStatus.DISPATCHED.value,
            JobStatus.RUNNING.value,
        )
        with self.storage.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                """
                SELECT job_id, host_id, operation, args_summary_json, actor,
                       correlation_id
                FROM jobs
                WHERE status IN (?, ?, ?)
                ORDER BY created_at, job_id
                """,
                nonfinal,
            ).fetchall()
            for row in rows:
                updated = connection.execute(
                    """
                    UPDATE jobs
                    SET status = ?, updated_at = ?, duration_ms = COALESCE(duration_ms, 0),
                        error_code = ?
                    WHERE job_id = ? AND status IN (?, ?, ?)
                    """,
                    (
                        JobStatus.FAILED.value,
                        now,
                        "hub_restart_outcome_unknown",
                        row["job_id"],
                        *nonfinal,
                    ),
                )
                if updated.rowcount != 1:
                    continue
                connection.execute(
                    """
                    INSERT INTO audit_events (
                        timestamp, actor, host_id, operation, args_summary_json,
                        job_id, result, duration_ms, correlation_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        now,
                        row["actor"],
                        row["host_id"],
                        row["operation"],
                        row["args_summary_json"],
                        row["job_id"],
                        JobStatus.FAILED.value,
                        0,
                        row["correlation_id"],
                    ),
                )
                recovered += 1
        return recovered

    def reconcile_orphaned_jobs(self, *, now: datetime | None = None) -> int:
        """Finalize lost ordinary job results conservatively, without redispatch.

        Allow the execution timeout plus a reconnect/result-delivery grace.
        Never claim that an unknown remote operation was cancelled or failed
        remotely. Fresh progress, pending terminal writes, and legitimate
        admission queues take precedence over age. Lifecycle/idempotent
        jobs retain their dedicated reconciliation and verification paths.
        """
        now = now or datetime.now(UTC)
        grace = timedelta(seconds=120)
        finalized = 0
        with self.storage.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                """
                SELECT j.*, EXISTS(
                    SELECT 1 FROM job_terminal_intents i
                    WHERE i.job_id = j.job_id
                ) AS terminal_pending,
                (SELECT MAX(p.recorded_at) FROM job_progress p
                 WHERE p.job_id = j.job_id) AS progress_at
                FROM jobs j WHERE j.status IN ('queued','dispatched','running')
                ORDER BY j.created_at, j.job_id
                """
            ).fetchall()
            expired = []
            busy_hosts = set()
            for row in rows:
                job = self.store._row_to_record(row)
                task = self._terminal_retry_tasks.get(job.job_id)
                progress_at = (
                    datetime.fromisoformat(row["progress_at"])
                    if row["progress_at"] else job.updated_at
                )
                # ACK sets updated_at when execution begins; progress can
                # continue while a long-running operation is completing.
                deadline = max(
                    job.updated_at + timedelta(seconds=job.timeout_seconds),
                    progress_at,
                ) + grace
                if (
                    row["terminal_pending"] or (task is not None and not task.done())
                    or job.operation == "lifecycle_update" or row["idempotency_key"] is not None
                    or now < deadline
                ):
                    busy_hosts.add(job.host_id)
                    continue
                expired.append(job)
            for job in expired:
                if job.status in {JobStatus.QUEUED, JobStatus.DISPATCHED}:
                    # An agent may ACK only after its execution admission
                    # queue opens. Do not finalize waiting work while the
                    # host has another credible in-flight operation.
                    if job.host_id in busy_hosts:
                        continue
                updated, changed = self.store.transition_in_transaction(
                    connection, job.job_id, JobStatus.FAILED,
                    error_code="job_result_missing_outcome_unknown",
                    duration_ms=job.duration_ms,
                )
                if changed:
                    self.audit.append_in_transaction(connection, self._audit_event(updated))
                    finalized += 1
        return finalized

    def _active_disconnect_job_ids(
        self, host_id: str, *, include_idempotent: bool
    ) -> tuple[str, ...]:
        active = (JobStatus.DISPATCHED.value, JobStatus.RUNNING.value)
        scope = (
            "(operation = 'lifecycle_update' OR idempotency_key IS NOT NULL)"
            if include_idempotent
            else "operation = 'lifecycle_update'"
        )
        with self.storage.connect() as connection:
            rows = connection.execute(
                f"""
                SELECT job_id
                FROM jobs
                WHERE host_id = ? AND {scope}
                  AND status IN (?, ?)
                ORDER BY created_at, job_id
                """,
                (host_id, *active),
            ).fetchall()
        return tuple(str(row["job_id"]) for row in rows)

    def active_lifecycle_job_ids(self, host_id: str) -> tuple[str, ...]:
        return self._active_disconnect_job_ids(host_id, include_idempotent=False)

    def active_disconnect_sensitive_job_ids(self, host_id: str) -> tuple[str, ...]:
        return self._active_disconnect_job_ids(host_id, include_idempotent=True)

    def _fail_jobs_for_disconnect(
        self,
        host_id: str,
        *,
        include_idempotent: bool,
        job_ids: tuple[str, ...] | None = None,
        created_before: datetime | None = None,
    ) -> int:
        now = datetime.now(UTC).isoformat()
        active = (JobStatus.DISPATCHED.value, JobStatus.RUNNING.value)
        scope = (
            "(operation = 'lifecycle_update' OR idempotency_key IS NOT NULL)"
            if include_idempotent
            else "operation = 'lifecycle_update'"
        )
        failed = 0
        with self.storage.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if job_ids is None:
                if created_before is None:
                    rows = connection.execute(
                        f"""
                        SELECT job_id, host_id, operation, args_summary_json, actor,
                               correlation_id
                        FROM jobs
                        WHERE host_id = ? AND {scope}
                          AND status IN (?, ?)
                        ORDER BY created_at, job_id
                        """,
                        (host_id, *active),
                    ).fetchall()
                else:
                    rows = connection.execute(
                        f"""
                        SELECT job_id, host_id, operation, args_summary_json, actor,
                               correlation_id
                        FROM jobs
                        WHERE host_id = ? AND {scope}
                          AND status IN (?, ?)
                          AND created_at <= ?
                        ORDER BY created_at, job_id
                        """,
                        (host_id, *active, created_before.isoformat()),
                    ).fetchall()
            else:
                rows = []
                for job_id in job_ids:
                    row = connection.execute(
                        f"""
                        SELECT job_id, host_id, operation, args_summary_json, actor,
                               correlation_id
                        FROM jobs
                        WHERE job_id = ? AND host_id = ? AND {scope}
                          AND status IN (?, ?)
                        """,
                        (job_id, host_id, *active),
                    ).fetchone()
                    if row is not None:
                        rows.append(row)
            for row in rows:
                pending_retry = self._terminal_retry_tasks.get(str(row["job_id"]))
                if pending_retry is not None and not pending_retry.done():
                    continue
                updated = connection.execute(
                    """
                    UPDATE jobs
                    SET status = ?, updated_at = ?,
                        duration_ms = COALESCE(duration_ms, 0), error_code = ?
                    WHERE job_id = ? AND status IN (?, ?)
                    """,
                    (
                        JobStatus.FAILED.value,
                        now,
                        "agent_disconnected_outcome_unknown",
                        row["job_id"],
                        *active,
                    ),
                )
                if updated.rowcount != 1:
                    continue
                self.audit.append_in_transaction(
                    connection,
                    AuditEvent(
                        timestamp=now,
                        actor=row["actor"],
                        host_id=row["host_id"],
                        operation=row["operation"],
                        args_summary=json.loads(row["args_summary_json"]),
                        job_id=row["job_id"],
                        result=JobStatus.FAILED.value,
                        duration_ms=0,
                        correlation_id=row["correlation_id"],
                    ),
                )
                failed += 1
        return failed

    def fail_lifecycle_jobs_for_disconnect(
        self,
        host_id: str,
        *,
        job_ids: tuple[str, ...] | None = None,
        created_before: datetime | None = None,
    ) -> int:
        return self._fail_jobs_for_disconnect(
            host_id,
            include_idempotent=False,
            job_ids=job_ids,
            created_before=created_before,
        )

    def fail_disconnect_sensitive_jobs(
        self,
        host_id: str,
        *,
        job_ids: tuple[str, ...] | None = None,
        created_before: datetime | None = None,
    ) -> int:
        return self._fail_jobs_for_disconnect(
            host_id,
            include_idempotent=True,
            job_ids=job_ids,
            created_before=created_before,
        )

    async def submit(
        self,
        host_id: str,
        operation: str,
        args: dict,
        *,
        actor: str,
        timeout_seconds: float,
        correlation_id: str | None = None,
        idempotency_key: str | None = None,
        retry_terminal_failures: bool = False,
        retry_success_job_id: str | None = None,
        project_context: dict[str, str] | None = None,
    ) -> JobRecord:
        context = normalize_context(project_context)
        summary = safe_args_summary(operation, args)
        if context is not None:
            summary["project_context"] = context
            summary["project_payload"] = capture_project_payload(operation, args)
        if retry_success_job_id is not None and (
            operation != "lifecycle_update" or idempotency_key is None
            or args.get("verification_mode") != "local-v1"
        ):
            raise JobDispatchError("invalid_request")
        if (
            operation == "lifecycle_update"
            and args.get("verification_mode") not in {None, "local-v1"}
        ):
            raise JobDispatchError("invalid_request")
        digest_args = args
        if operation == "lifecycle_update" and isinstance(args.get("download"), dict):
            # Short-lived authorization is not part of the stable update identity.
            # The pinned origin and both archive hashes remain bound.
            digest_args = {**args, "download": {k: v for k, v in args["download"].items() if k != "ticket"}}
        if context is not None:
            digest_args = {"args": digest_args, "project_context": context}
        request_digest = hashlib.sha256(
            json.dumps(digest_args, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        if idempotency_key is not None:
            try:
                existing = self.store.lookup_idempotent(
                    host_id=host_id, operation=operation, actor=actor,
                    idempotency_key=idempotency_key, request_digest=request_digest,
                )
            except JobIdempotencyConflict as exc:
                raise JobDispatchError("idempotency_conflict") from exc
            if existing is not None and not (
                (retry_terminal_failures and existing.status in RETRYABLE_FINAL_JOB_STATUSES)
                or (existing.status is JobStatus.SUCCESS and existing.job_id == retry_success_job_id)
            ):
                return existing

        host = self.storage.get_host(host_id)
        if host is None:
            raise JobDispatchError("unknown_host")
        if host.status is HostStatus.RECONNECTING:
            raise JobDispatchError("host_reconnecting", retryable=True)
        if host.status is not HostStatus.ONLINE:
            raise JobDispatchError("host_offline")
        if not self.sessions.is_connected(host_id):
            raise JobDispatchError("host_reconnecting", retryable=True)
        if timeout_seconds <= 0:
            raise JobDispatchError("invalid_timeout")

        # A disruptive lifecycle operation must never be queued behind an
        # active job. Admission and job creation occur without an await on
        # this broker's event loop; the existing lifecycle reservation then
        # prevents further dispatch until reconnect.
        agent_restart = (operation == "service" and args.get("action") == "restart"
                         and args.get("service") in {"sentinel-agent", "sentinelbs"})
        if (operation == "lifecycle_update" or agent_restart) and self.host_has_active_jobs(host_id):
            raise JobDispatchError("host_busy", retryable=True)

        if idempotency_key is None:
            job = self.store.create(
                host_id=host_id, operation=operation,
                args_summary=summary, actor=actor,
                timeout_seconds=timeout_seconds, correlation_id=correlation_id,
            )
        else:
            try:
                job, created = self.store.create_idempotent(
                    host_id=host_id, operation=operation,
                    args_summary=summary, actor=actor,
                    timeout_seconds=timeout_seconds, correlation_id=correlation_id,
                    idempotency_key=idempotency_key, request_digest=request_digest,
                    retry_terminal_failures=retry_terminal_failures,
                    retry_success_job_id=retry_success_job_id,
                )
            except JobIdempotencyConflict as exc:
                raise JobDispatchError("idempotency_conflict") from exc
            if not created:
                return job
        if operation == "lifecycle_update":
            try:
                self._reserve_lifecycle_reconnect(host_id)
            except (sqlite3.Error, OSError) as exc:
                self._finalize_dispatch_failure(job)
                raise JobDispatchError("dispatch_failed") from exc
        dispatch_args = args
        if operation == "lifecycle_update" and "verification_mode" in args:
            # Hub-only verification metadata must not change the v1 Agent request
            # shape; old Agents keep accepting the exact established OTA args.
            dispatch_args = {
                key: value
                for key, value in args.items()
                if key != "verification_mode"
            }
        dispatch = Envelope.new(
            MessageType.JOB_DISPATCH,
            host_id=host_id,
            job_id=job.job_id,
            payload=JobDispatchPayload(
                operation=operation,
                args=dispatch_args,
                timeout_seconds=timeout_seconds,
            ).model_dump(),
        )
        try:
            with self.storage.connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                job, _changed = self.store.transition_in_transaction(
                    connection, job.job_id, JobStatus.DISPATCHED
                )
        except (sqlite3.Error, OSError) as exc:
            self._finalize_dispatch_failure(job, error_code="dispatch_not_sent")
            raise JobDispatchError("dispatch_failed") from exc
        try:
            await self.sessions.send(host_id, dispatch)
        except Exception as exc:
            if isinstance(exc, SessionUnavailable):
                if exc.invalidated_current:
                    try:
                        if self.registry is not None:
                            self.registry.mark_reconnecting(host_id)
                        else:
                            self.storage.set_host_status(host_id, HostStatus.OFFLINE)
                    except (sqlite3.Error, OSError):
                        pass
                current = self.store.get(job.job_id)
                if current is not None and current.status in FINAL_JOB_STATUSES:
                    return current
            self._finalize_dispatch_failure(job)
            raise JobDispatchError("dispatch_failed") from exc
        current = self.store.get(job.job_id)
        assert current is not None
        return current

    def handle_ack(self, message: Envelope) -> JobRecord:
        job = self._job_for_message(message, MessageType.JOB_ACK)
        try:
            JobAckPayload.model_validate(message.payload)
        except ValidationError as exc:
            raise JobProtocolError("invalid job_ack") from exc
        if job.status in FINAL_JOB_STATUSES or job.status is JobStatus.RUNNING:
            return job
        if job.status is not JobStatus.DISPATCHED:
            raise JobProtocolError("job_ack in invalid state")
        updated = self.store.transition(job.job_id, JobStatus.RUNNING)
        try:
            self.store.append_progress(
                job.job_id,
                sequence=0,
                payload={
                    "stage": "running",
                    "percent": None,
                    "eta_seconds": None,
                    "speed_bps": None,
                    "bytes_done": None,
                    "bytes_total": None,
                    "stdout_tail": "",
                    "stderr_tail": "",
                    "execution_ms": 0,
                    "suspended": False,
                },
            )
        except JobTransitionError:
            pass
        return updated

    def handle_progress(self, message: Envelope) -> JobRecord:
        job = self._job_for_message(message, MessageType.JOB_PROGRESS)
        try:
            payload = JobProgressPayload.model_validate(message.payload)
        except ValidationError as exc:
            raise JobProtocolError("invalid job_progress") from exc
        if job.status in FINAL_JOB_STATUSES:
            return job
        if job.status not in {JobStatus.DISPATCHED, JobStatus.RUNNING}:
            raise JobProtocolError("job_progress in invalid state")
        if job.status is JobStatus.DISPATCHED:
            job = self.store.transition(job.job_id, JobStatus.RUNNING)
        safe = payload.model_dump()
        safe["stdout_tail"] = redact_text(payload.stdout_tail)
        safe["stderr_tail"] = redact_text(payload.stderr_tail)
        try:
            self.store.append_progress(
                job.job_id,
                sequence=payload.sequence,
                payload=safe,
            )
        except JobTransitionError as exc:
            raise JobProtocolError("conflicting job_progress") from exc
        current = self.store.get(job.job_id)
        assert current is not None
        return current

    async def cancel(self, job_id: str) -> JobRecord:
        job = self.store.get(job_id)
        if job is None:
            raise KeyError(job_id)
        if job.status in FINAL_JOB_STATUSES:
            return job
        if job.status is JobStatus.QUEUED:
            updated = self.store.transition(
                job.job_id,
                JobStatus.CANCELLED,
                duration_ms=0,
                error_code="cancelled_before_dispatch",
            )
            self.audit.append(
                AuditEvent(
                    timestamp=datetime.now(UTC).isoformat(),
                    actor="hub:job-control",
                    host_id=job.host_id,
                    operation="job_cancel",
                    args_summary={},
                    job_id=job.job_id,
                    result="cancelled_before_dispatch",
                    duration_ms=0,
                    correlation_id=job.correlation_id,
                )
            )
            self._notify_job_waiters(job.job_id)
            return updated
        try:
            await self.sessions.send(
                job.host_id,
                Envelope.new(
                    MessageType.JOB_CANCEL,
                    host_id=job.host_id,
                    job_id=job.job_id,
                    payload=JobCancelPayload().model_dump(),
                ),
            )
        except SessionUnavailable as exc:
            raise JobDispatchError("host_unavailable", retryable=True) from exc
        self.audit.append(
            AuditEvent(
                timestamp=datetime.now(UTC).isoformat(),
                actor="hub:job-control",
                host_id=job.host_id,
                operation="job_cancel",
                args_summary={},
                job_id=job.job_id,
                result="requested",
                duration_ms=0,
                correlation_id=job.correlation_id,
            )
        )
        current = self.store.get(job.job_id)
        assert current is not None
        return current

    def progress_history(self, job_id: str, *, limit: int = 32):
        return self.store.progress_history(job_id, limit=limit)

    def latest_progress(self, job_id: str):
        return self.store.latest_progress(job_id)

    def progress_histories(
        self, job_ids: list[str] | tuple[str, ...], *, limit_per_job: int = 32
    ):
        return self.store.progress_histories(
            job_ids, limit_per_job=limit_per_job
        )

    def handle_result(self, message: Envelope) -> JobRecord:
        job = self._job_for_message(message, MessageType.JOB_RESULT)
        try:
            payload = JobResultPayload.model_validate(message.payload)
        except ValidationError as exc:
            raise JobProtocolError("invalid job_result") from exc
        if job.status in FINAL_JOB_STATUSES:
            return job
        pending_retry = self._terminal_retry_tasks.get(job.job_id)
        if pending_retry is not None and not pending_retry.done():
            return job
        if job.status not in {JobStatus.DISPATCHED, JobStatus.RUNNING}:
            raise JobProtocolError("job_result in invalid state")

        target = JobStatus(payload.status)
        stdout = redact_text(payload.stdout)
        stderr = redact_text(payload.stderr)
        try:
            self._persist_terminal_intent(
                job.job_id,
                target,
                exit_code=payload.exit_code,
                stdout=stdout,
                stderr=stderr,
                truncated=payload.truncated,
                duration_ms=payload.duration_ms,
                error_code=payload.error_code,
            )
            updated = self._apply_terminal_intent(job.job_id)
            assert updated is not None
            return updated
        except (sqlite3.Error, OSError):
            if not self._schedule_terminal_retry(
                job.job_id,
                target,
                exit_code=payload.exit_code,
                stdout=stdout,
                stderr=stderr,
                truncated=payload.truncated,
                duration_ms=payload.duration_ms,
                error_code=payload.error_code,
            ):
                raise
            return job

    def get(self, job_id: str) -> JobRecord | None:
        return self.store.get(job_id)

    def list_recent(self, *, host_id: str | None = None, limit: int = 50) -> list[JobRecord]:
        return self.store.list_recent(host_id=host_id, limit=limit)

    def host_has_active_jobs(self, host_id: str) -> bool:
        with self.storage.connect() as connection:
            return connection.execute(
                "SELECT 1 FROM jobs WHERE host_id=? AND status IN ('queued','dispatched','running') LIMIT 1",
                (host_id,),
            ).fetchone() is not None

    def latest_lifecycle_update(self, host_id: str) -> JobRecord | None:
        return self.store.latest_lifecycle_update(host_id)

    def _job_for_message(self, message: Envelope, expected: MessageType) -> JobRecord:
        if message.message_type is not expected or not message.job_id:
            raise JobProtocolError(f"expected {expected.value} with job_id")
        job = self.store.get(message.job_id)
        if job is None:
            raise JobProtocolError("unknown job_id")
        if job.host_id != message.host_id:
            raise JobProtocolError("job host mismatch")
        return job

    @staticmethod
    def _audit_event(job: JobRecord) -> AuditEvent:
        return AuditEvent(
            timestamp=datetime.now(UTC).isoformat(),
            actor=job.actor,
            host_id=job.host_id,
            operation=job.operation,
            args_summary=job.args_summary,
            job_id=job.job_id,
            result=job.status.value,
            duration_ms=job.duration_ms or 0,
            correlation_id=job.correlation_id,
        )

    def _transition_with_audit(
        self,
        job_id: str,
        status: JobStatus,
        *,
        exit_code: int | None = None,
        stdout: str | None = None,
        stderr: str | None = None,
        truncated: bool | None = None,
        duration_ms: int | None = None,
        error_code: str | None = None,
    ) -> JobRecord:
        with self.storage.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            updated, changed = self.store.transition_in_transaction(
                connection,
                job_id,
                status,
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                truncated=truncated,
                duration_ms=duration_ms,
                error_code=error_code,
            )
            if changed:
                self.audit.append_in_transaction(connection, self._audit_event(updated))
        if changed:
            self._notify_job_waiters(job_id)
        return updated
