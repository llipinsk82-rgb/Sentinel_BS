"""Compact Project Memory projections over the existing jobs/audit database.

No agent protocol changes, no second event store. A job's UUID is its
operation ID. Legacy jobs retain UNKNOWN project/stage/task attribution.
"""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

_FIELDS = ("project_id", "stage_id", "task_id")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
_UNKNOWN = "UNKNOWN"
_PROJECT = "COALESCE(json_extract(args_summary_json, '$.project_context.project_id'), 'UNKNOWN')"
_STAGE = "COALESCE(json_extract(args_summary_json, '$.project_context.stage_id'), 'UNKNOWN')"
_TASK = "COALESCE(json_extract(args_summary_json, '$.project_context.task_id'), 'UNKNOWN')"
_FAILURES = ("failed", "timed_out", "cancelled")
_COLUMNS = ("rowid AS cursor, job_id, host_id, operation, status, created_at, "
            "updated_at, correlation_id, exit_code, error_code, truncated, "
            "args_summary_json")


def validate_id(value: str) -> str:
    if not isinstance(value, str) or _ID.fullmatch(value) is None:
        raise ValueError("invalid project identifier")
    return value


def normalize_context(value: dict[str, str] | None) -> dict[str, str] | None:
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) - set(_FIELDS):
        raise ValueError("invalid project context")
    context = {name: validate_id(value.get(name, _UNKNOWN)) for name in _FIELDS}
    if context["project_id"] == _UNKNOWN:
        context["stage_id"] = context["task_id"] = _UNKNOWN
    return context


def _timestamp(value: str) -> str:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include timezone")
    return parsed.astimezone(UTC).isoformat()


def _outcome(row: Any) -> str:
    # Execution outcome only; never equivalent to a project's stage result.
    if row["status"] == "success":
        return "PASS"
    if row["status"] == "failed":
        code = row["error_code"] or ""
        if any(marker in code for marker in ("unknown", "disconnect", "restart")):
            return "UNKNOWN"
        return "FAIL"
    return "UNKNOWN"


def _compact(row: Any) -> dict[str, Any]:
    summary = json.loads(row["args_summary_json"])
    context = normalize_context(summary.get("project_context")) or dict.fromkeys(_FIELDS, _UNKNOWN)
    return {
        **context,
        "operation_id": row["job_id"],
        "job_id": row["job_id"],
        "correlation_id": row["correlation_id"],
        "host_id": row["host_id"],
        "operation": row["operation"],
        "execution_status": row["status"],
        "operation_outcome": _outcome(row),
        "stage_status": "UNKNOWN",
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "exit_code": row["exit_code"],
        "error_code": row["error_code"],
        "truncated": bool(row["truncated"]),
    }


class ProjectMemory:
    def __init__(self, storage: Any) -> None:
        self.storage = storage

    def history(
        self, project_id: str, *, stage_id: str | None = None,
        task_id: str | None = None, host_id: str | None = None,
        since: str | None = None, until: str | None = None,
        execution_status: str | None = None, failures_only: bool = False,
        cursor: int | None = None, limit: int = 20,
    ) -> dict[str, Any]:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be 1..100")
        if cursor is not None and (type(cursor) is not int or cursor < 1):
            raise ValueError("invalid cursor")
        clauses = [f"{_PROJECT} = ?"]
        params: list[Any] = [validate_id(project_id)]
        for expression, value in ((_STAGE, stage_id), (_TASK, task_id)):
            if value is not None:
                clauses.append(f"{expression} = ?")
                params.append(validate_id(value))
        for column, value in (("host_id", host_id), ("created_at >=", _timestamp(since) if since else None),
                              ("created_at <", _timestamp(until) if until else None)):
            if value is not None:
                clauses.append(f"{column} ?" if column.startswith("created_at") else f"{column} = ?")
                params.append(value)
        if execution_status is not None:
            if execution_status not in ("queued", "dispatched", "running", "success", *_FAILURES):
                raise ValueError("invalid execution status")
            clauses.append("status = ?")
            params.append(execution_status)
        if failures_only:
            clauses.append("status IN (?, ?, ?)")
            params.extend(_FAILURES)
        if cursor is not None:
            clauses.append("rowid < ?")
            params.append(cursor)
        params.append(limit + 1)
        with self.storage.connect() as connection:
            rows = connection.execute(
                f"SELECT {_COLUMNS} FROM jobs WHERE {' AND '.join(clauses)} "
                "ORDER BY rowid DESC LIMIT ?", params
            ).fetchall()
        return {
            "project_id": project_id,
            "operations": [_compact(row) for row in rows[:limit]],
            "next_cursor": rows[limit - 1]["cursor"] if len(rows) > limit else None,
        }

    def operation(self, operation_id: str) -> dict[str, Any]:
        with self.storage.connect() as connection:
            row = connection.execute(
                f"SELECT {_COLUMNS} FROM jobs WHERE job_id = ?", (operation_id,)
            ).fetchone()
        if row is None:
            return {"found": False, "operation_id": operation_id}
        # Existing job_get is the explicit detailed-result endpoint. Do not
        # duplicate historical stdout/stderr or expose unclassified payloads.
        return {"found": True, **_compact(row), "detail_source": "job_get"}

    def checkpoint(self, project_id: str) -> dict[str, Any]:
        # The latest accepted operation and error history are a durable
        # projection over the same committed rows, even across Hub restarts.
        # No claim of completed stage without a verified criteria/evidence record.
        latest = self.history(project_id, limit=1)["operations"]
        failures = self.history(project_id, failures_only=True, limit=10)
        return {
            "project_id": project_id,
            "latest_operation": latest[0] if latest else None,
            "last_verified_stage": None,
            "stage_status": "UNKNOWN",
            "last_verified_deployed_revision": None,
            "recent_failed_attempts": failures["operations"],
            "failure_history_cursor": failures["next_cursor"],
            "verification_evidence": [],
            "verification_state": "NO_VERIFIED_STAGE_RECORD",
        }
