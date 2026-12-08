from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from .storage import SQLiteStorage


class JobStatus(StrEnum):
    QUEUED = "queued"
    DISPATCHED = "dispatched"
    RUNNING = "running"
    SUCCESS = "success"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"


FINAL_JOB_STATUSES = frozenset(
    {JobStatus.SUCCESS, JobStatus.FAILED, JobStatus.TIMED_OUT, JobStatus.CANCELLED}
)
RETRYABLE_FINAL_JOB_STATUSES = frozenset(
    {JobStatus.FAILED, JobStatus.TIMED_OUT}
)


class JobTransitionError(ValueError):
    pass


class JobIdempotencyConflict(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class JobRecord:
    job_id: str
    host_id: str
    operation: str
    args_summary: dict[str, Any]
    status: JobStatus
    created_at: datetime
    updated_at: datetime
    timeout_seconds: float
    actor: str
    correlation_id: str
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    truncated: bool = False
    duration_ms: int | None = None
    error_code: str | None = None


class JobStore:
    _TRANSITIONS = {
        JobStatus.QUEUED: frozenset(
            {
                JobStatus.DISPATCHED,
                JobStatus.FAILED,
                JobStatus.CANCELLED,
                JobStatus.TIMED_OUT,
            }
        ),
        JobStatus.DISPATCHED: frozenset(
            {
                JobStatus.RUNNING,
                JobStatus.SUCCESS,
                JobStatus.FAILED,
                JobStatus.TIMED_OUT,
                JobStatus.CANCELLED,
            }
        ),
        JobStatus.RUNNING: FINAL_JOB_STATUSES,
        JobStatus.SUCCESS: frozenset(),
        JobStatus.FAILED: frozenset(),
        JobStatus.TIMED_OUT: frozenset(),
        JobStatus.CANCELLED: frozenset(),
    }

    def __init__(self, storage: SQLiteStorage) -> None:
        self.storage = storage

    def initialize(self) -> None:
        with self.storage.connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    host_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    args_summary_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    timeout_seconds REAL NOT NULL,
                    actor TEXT NOT NULL,
                    correlation_id TEXT NOT NULL,
                    exit_code INTEGER,
                    stdout TEXT NOT NULL DEFAULT '',
                    stderr TEXT NOT NULL DEFAULT '',
                    truncated INTEGER NOT NULL DEFAULT 0,
                    duration_ms INTEGER,
                    error_code TEXT
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_jobs_host_created ON jobs(host_id, created_at DESC)"
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS job_progress (
                    job_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    recorded_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (job_id, sequence),
                    FOREIGN KEY(job_id) REFERENCES jobs(job_id) ON DELETE CASCADE
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_job_progress_job_sequence "
                "ON job_progress(job_id, sequence DESC)"
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS job_terminal_intents (
                    job_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    exit_code INTEGER,
                    stdout TEXT NOT NULL DEFAULT '',
                    stderr TEXT NOT NULL DEFAULT '',
                    truncated INTEGER NOT NULL DEFAULT 0,
                    duration_ms INTEGER,
                    error_code TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(job_id) REFERENCES jobs(job_id) ON DELETE CASCADE
                )
                """
            )
            columns = {row["name"] for row in connection.execute("PRAGMA table_info(jobs)").fetchall()}
            if "idempotency_key" not in columns:
                connection.execute("ALTER TABLE jobs ADD COLUMN idempotency_key TEXT")
            if "request_digest" not in columns:
                connection.execute("ALTER TABLE jobs ADD COLUMN request_digest TEXT")
            connection.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS jobs_idempotency_unique
                ON jobs(actor, host_id, operation, idempotency_key)
                WHERE idempotency_key IS NOT NULL
                """
            )

    def create(
        self,
        *,
        host_id: str,
        operation: str,
        args_summary: dict[str, Any],
        actor: str,
        timeout_seconds: float,
        correlation_id: str | None = None,
        job_id: str | None = None,
    ) -> JobRecord:
        if not host_id.strip() or not operation.strip() or not actor.strip():
            raise ValueError("host_id, operation and actor are required")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        now = datetime.now(UTC)
        record = JobRecord(
            job_id=job_id or str(uuid4()),
            host_id=host_id,
            operation=operation,
            args_summary=args_summary,
            status=JobStatus.QUEUED,
            created_at=now,
            updated_at=now,
            timeout_seconds=float(timeout_seconds),
            actor=actor,
            correlation_id=correlation_id or str(uuid4()),
        )
        with self.storage.connect() as connection:
            connection.execute(
                """
                INSERT INTO jobs (
                    job_id, host_id, operation, args_summary_json, status,
                    created_at, updated_at, timeout_seconds, actor, correlation_id,
                    exit_code, stdout, stderr, truncated, duration_ms, error_code
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, '', '', 0, NULL, NULL)
                """,
                (
                    record.job_id,
                    record.host_id,
                    record.operation,
                    json.dumps(record.args_summary, sort_keys=True, separators=(",", ":")),
                    record.status.value,
                    record.created_at.isoformat(),
                    record.updated_at.isoformat(),
                    record.timeout_seconds,
                    record.actor,
                    record.correlation_id,
                ),
            )
        return record

    def lookup_idempotent(
        self,
        *,
        host_id: str,
        operation: str,
        actor: str,
        idempotency_key: str,
        request_digest: str,
    ) -> JobRecord | None:
        with self.storage.connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM jobs
                WHERE actor = ? AND host_id = ? AND operation = ? AND idempotency_key = ?
                """,
                (actor, host_id, operation, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        if row["request_digest"] != request_digest:
            raise JobIdempotencyConflict("idempotency_conflict")
        return self._row_to_record(row)

    def create_idempotent(
        self,
        *,
        host_id: str,
        operation: str,
        args_summary: dict[str, Any],
        actor: str,
        timeout_seconds: float,
        idempotency_key: str,
        request_digest: str,
        correlation_id: str | None = None,
        retry_terminal_failures: bool = False,
        retry_success_job_id: str | None = None,
    ) -> tuple[JobRecord, bool]:
        if not idempotency_key or not request_digest:
            raise ValueError("idempotency_key and request_digest are required")
        now = datetime.now(UTC)
        record = JobRecord(
            job_id=str(uuid4()), host_id=host_id, operation=operation,
            args_summary=args_summary, status=JobStatus.QUEUED,
            created_at=now, updated_at=now, timeout_seconds=float(timeout_seconds),
            actor=actor, correlation_id=correlation_id or str(uuid4()),
        )
        with self.storage.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """SELECT * FROM jobs WHERE actor = ? AND host_id = ? AND operation = ? AND idempotency_key = ?""",
                (actor, host_id, operation, idempotency_key),
            ).fetchone()
            if row is not None:
                if row["request_digest"] != request_digest:
                    raise JobIdempotencyConflict("idempotency_conflict")
                existing = self._row_to_record(row)
                if not (
                    (retry_terminal_failures and existing.status in RETRYABLE_FINAL_JOB_STATUSES)
                    or (operation == "lifecycle_update" and existing.status is JobStatus.SUCCESS
                        and existing.job_id == retry_success_job_id)
                ):
                    return existing, False
                # Preserve the terminal attempt as a separate historical row while
                # releasing the public idempotency key for exactly one new retry. The job UUID
                # makes the archived key collision-free, and BEGIN IMMEDIATE keeps
                # concurrent retries serialized.
                connection.execute(
                    "UPDATE jobs SET idempotency_key = ? WHERE job_id = ?",
                    (f"{idempotency_key}#terminal#{existing.job_id}", existing.job_id),
                )
            connection.execute(
                """
                INSERT INTO jobs (
                    job_id, host_id, operation, args_summary_json, status,
                    created_at, updated_at, timeout_seconds, actor, correlation_id,
                    exit_code, stdout, stderr, truncated, duration_ms, error_code,
                    idempotency_key, request_digest
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, '', '', 0, NULL, NULL, ?, ?)
                """,
                (
                    record.job_id, record.host_id, record.operation,
                    json.dumps(record.args_summary, sort_keys=True, separators=(",", ":")),
                    record.status.value, record.created_at.isoformat(), record.updated_at.isoformat(),
                    record.timeout_seconds, record.actor, record.correlation_id,
                    idempotency_key, request_digest,
                ),
            )
        return record, True

    def get(self, job_id: str) -> JobRecord | None:
        with self.storage.connect() as connection:
            row = connection.execute(
                "SELECT * FROM jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def list_recent(self, *, host_id: str | None = None, limit: int = 50) -> list[JobRecord]:
        if not 1 <= limit <= 500:
            raise ValueError("limit must be 1..500")
        with self.storage.connect() as connection:
            if host_id is None:
                rows = connection.execute(
                    "SELECT * FROM jobs ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM jobs WHERE host_id = ? ORDER BY created_at DESC LIMIT ?",
                    (host_id, limit),
                ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def append_progress(
        self,
        job_id: str,
        *,
        sequence: int,
        payload: dict[str, Any],
        recorded_at: datetime | None = None,
        history_limit: int = 128,
    ) -> dict[str, Any]:
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0:
            raise ValueError("invalid progress sequence")
        if not 1 <= history_limit <= 512:
            raise ValueError("history_limit must be 1..512")
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        timestamp = recorded_at or datetime.now(UTC)
        with self.storage.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            job = connection.execute(
                "SELECT status FROM jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
            if job is None:
                raise KeyError(job_id)
            existing = connection.execute(
                "SELECT payload_json, recorded_at FROM job_progress "
                "WHERE job_id = ? AND sequence = ?",
                (job_id, sequence),
            ).fetchone()
            if existing is not None:
                if existing["payload_json"] != encoded:
                    raise JobTransitionError("conflicting progress replay")
                return {
                    "sequence": sequence,
                    "recorded_at": existing["recorded_at"],
                    **dict(json.loads(existing["payload_json"])),
                }
            connection.execute(
                "INSERT INTO job_progress(job_id, sequence, recorded_at, payload_json) "
                "VALUES (?, ?, ?, ?)",
                (job_id, sequence, timestamp.isoformat(), encoded),
            )
            connection.execute(
                """
                DELETE FROM job_progress
                WHERE job_id = ? AND sequence NOT IN (
                    SELECT sequence FROM job_progress
                    WHERE job_id = ?
                    ORDER BY sequence DESC LIMIT ?
                )
                """,
                (job_id, job_id, history_limit),
            )
        return {"sequence": sequence, "recorded_at": timestamp.isoformat(), **payload}

    def progress_history(self, job_id: str, *, limit: int = 32) -> list[dict[str, Any]]:
        if not 1 <= limit <= 128:
            raise ValueError("progress history limit must be 1..128")
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT sequence, recorded_at, payload_json FROM job_progress "
                "WHERE job_id = ? ORDER BY sequence DESC LIMIT ?",
                (job_id, limit),
            ).fetchall()
        result = [
            {
                "sequence": int(row["sequence"]),
                "recorded_at": row["recorded_at"],
                **dict(json.loads(row["payload_json"])),
            }
            for row in reversed(rows)
        ]
        return result

    def progress_histories(
        self,
        job_ids: list[str] | tuple[str, ...],
        *,
        limit_per_job: int = 32,
    ) -> dict[str, list[dict[str, Any]]]:
        if not 1 <= limit_per_job <= 128:
            raise ValueError("progress history limit must be 1..128")
        unique = tuple(dict.fromkeys(job_ids))
        if not unique:
            return {}
        if len(unique) > 500:
            raise ValueError("too many job ids")
        placeholders = ",".join("?" for _ in unique)
        query = f"""
            SELECT job_id, sequence, recorded_at, payload_json
            FROM (
                SELECT job_id, sequence, recorded_at, payload_json,
                       ROW_NUMBER() OVER (
                           PARTITION BY job_id ORDER BY sequence DESC
                       ) AS rn
                FROM job_progress
                WHERE job_id IN ({placeholders})
            )
            WHERE rn <= ?
            ORDER BY job_id, sequence ASC
        """
        with self.storage.connect() as connection:
            rows = connection.execute(
                query, (*unique, limit_per_job)
            ).fetchall()
        result: dict[str, list[dict[str, Any]]] = {job_id: [] for job_id in unique}
        for row in rows:
            result[str(row["job_id"])].append(
                {
                    "sequence": int(row["sequence"]),
                    "recorded_at": row["recorded_at"],
                    **dict(json.loads(row["payload_json"])),
                }
            )
        return result

    def latest_progress(self, job_id: str) -> dict[str, Any] | None:
        with self.storage.connect() as connection:
            row = connection.execute(
                "SELECT sequence, recorded_at, payload_json FROM job_progress "
                "WHERE job_id = ? ORDER BY sequence DESC LIMIT 1",
                (job_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "sequence": int(row["sequence"]),
            "recorded_at": row["recorded_at"],
            **dict(json.loads(row["payload_json"])),
        }

    def latest_lifecycle_update(self, host_id: str) -> JobRecord | None:
        with self.storage.connect() as connection:
            row = connection.execute(
                "SELECT * FROM jobs WHERE host_id = ? AND operation = 'lifecycle_update' "
                "ORDER BY created_at DESC, rowid DESC LIMIT 1", (host_id,)
            ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def transition_in_transaction(
        self,
        connection,
        job_id: str,
        status: JobStatus,
        *,
        exit_code: int | None = None,
        stdout: str | None = None,
        stderr: str | None = None,
        truncated: bool | None = None,
        duration_ms: int | None = None,
        error_code: str | None = None,
    ) -> tuple[JobRecord, bool]:
        row = connection.execute(
            "SELECT * FROM jobs WHERE job_id = ?", (job_id,)
        ).fetchone()
        if row is None:
            raise KeyError(job_id)
        current = self._row_to_record(row)
        if status is current.status:
            return current, False
        if status not in self._TRANSITIONS[current.status]:
            raise JobTransitionError(f"illegal job transition {current.status} -> {status}")
        if duration_ms is not None and duration_ms < 0:
            raise ValueError("duration_ms must be non-negative")
        now = datetime.now(UTC)
        connection.execute(
            """
            UPDATE jobs SET
                status = ?, updated_at = ?, exit_code = ?, stdout = ?, stderr = ?,
                truncated = ?, duration_ms = ?, error_code = ?
            WHERE job_id = ?
            """,
            (
                status.value,
                now.isoformat(),
                exit_code if exit_code is not None else current.exit_code,
                stdout if stdout is not None else current.stdout,
                stderr if stderr is not None else current.stderr,
                int(truncated if truncated is not None else current.truncated),
                duration_ms if duration_ms is not None else current.duration_ms,
                error_code if error_code is not None else current.error_code,
                job_id,
            ),
        )
        updated_row = connection.execute(
            "SELECT * FROM jobs WHERE job_id = ?", (job_id,)
        ).fetchone()
        assert updated_row is not None
        return self._row_to_record(updated_row), True

    def transition(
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
        current = self.get(job_id)
        if current is None:
            raise KeyError(job_id)
        if status is current.status:
            return current
        if status not in self._TRANSITIONS[current.status]:
            raise JobTransitionError(f"illegal job transition {current.status} -> {status}")
        if duration_ms is not None and duration_ms < 0:
            raise ValueError("duration_ms must be non-negative")
        now = datetime.now(UTC)
        with self.storage.connect() as connection:
            connection.execute(
                """
                UPDATE jobs SET
                    status = ?, updated_at = ?, exit_code = ?, stdout = ?, stderr = ?,
                    truncated = ?, duration_ms = ?, error_code = ?
                WHERE job_id = ?
                """,
                (
                    status.value,
                    now.isoformat(),
                    exit_code if exit_code is not None else current.exit_code,
                    stdout if stdout is not None else current.stdout,
                    stderr if stderr is not None else current.stderr,
                    int(truncated if truncated is not None else current.truncated),
                    duration_ms if duration_ms is not None else current.duration_ms,
                    error_code if error_code is not None else current.error_code,
                    job_id,
                ),
            )
        updated = self.get(job_id)
        assert updated is not None
        return updated

    @staticmethod
    def _row_to_record(row) -> JobRecord:
        return JobRecord(
            job_id=row["job_id"],
            host_id=row["host_id"],
            operation=row["operation"],
            args_summary=dict(json.loads(row["args_summary_json"])),
            status=JobStatus(row["status"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
            timeout_seconds=float(row["timeout_seconds"]),
            actor=row["actor"],
            correlation_id=row["correlation_id"],
            exit_code=row["exit_code"],
            stdout=row["stdout"],
            stderr=row["stderr"],
            truncated=bool(row["truncated"]),
            duration_ms=row["duration_ms"],
            error_code=row["error_code"],
        )
