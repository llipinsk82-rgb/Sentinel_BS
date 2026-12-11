"""Compact Project Memory projections over the existing jobs/audit database.

No agent protocol changes, no second event store. A job's UUID is its
operation ID. Legacy jobs retain UNKNOWN project/stage/task attribution.
"""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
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


# Fixed vocabulary only. Never persist arbitrary operands, literals,
# comments, filenames or encoded payloads in the new memory preview.
_SAFE_ARG_TOKENS = frozenset({
    "git", "gh", "python", "python3", "python3.12", "python3.13", "pytest",
    "powershell", "powershell.exe", "pwsh", "bash", "sh", "systemctl",
    "status", "is-active", "is-enabled", "rev-parse", "diff", "log", "show",
    "fetch", "commit", "add", "push", "pull", "restart", "start", "stop",
    "test", "build", "install", "verify", "--version", "--short", "--branch",
    "--help", "--check", "--dry-run", "--no-tags", "--porcelain", "-q", "-m", "-c",
    "-B", "HEAD",
})


def capture_project_payload(operation: str, args: dict[str, Any]) -> dict[str, Any]:
    """Diagnostic projection, not a replayable script or a DLP guarantee."""
    if operation == "exec":
        argv = args.get("argv")
        if isinstance(argv, list):
            return {
                "capture_state": "STRUCTURAL_PREVIEW",
                "argv": [item if isinstance(item, str) and item in _SAFE_ARG_TOKENS
                         else "<withheld>" for item in argv[:128]],
                "omitted_arguments": max(0, len(argv) - 128),
                "unclassified_withheld": True,
            }
    if operation == "script_run" and isinstance(args.get("content"), str):
        content = args["content"]
        return {
            "capture_state": "SOURCE_WITHHELD",
            "lines": content.count("\n") + 1,
            "unclassified_withheld": True,
        }
    return {"capture_state": "METADATA_ONLY", "unclassified_withheld": True}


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
        "details_retired_at": summary.get("details_retired_at"),
    }


class ProjectMemory:
    def __init__(self, storage: Any) -> None:
        self.storage = storage

    def history(
        self, project_id: str, *, stage_id: str | None = None,
        task_id: str | None = None, host_id: str | None = None,
        since: str | None = None, until: str | None = None,
        execution_status: str | None = None, failures_only: bool = False,
        outcome: str | None = None,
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
        if outcome is not None:
            if outcome not in {"PASS", "FAIL", "UNKNOWN"}:
                raise ValueError("invalid operation outcome")
            clauses.append(
                "(CASE WHEN status = 'success' THEN 'PASS' "
                "WHEN status = 'failed' AND COALESCE(error_code, '') NOT LIKE '%unknown%' "
                "AND COALESCE(error_code, '') NOT LIKE '%disconnect%' "
                "AND COALESCE(error_code, '') NOT LIKE '%restart%' THEN 'FAIL' "
                "ELSE 'UNKNOWN' END) = ?"
            )
            params.append(outcome)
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
            with self.storage.connect() as connection:
                event = connection.execute(
                    "SELECT timestamp, host_id, job_id, args_summary_json, operation FROM audit_events "
                    "WHERE job_id=? AND operation IN ('project_request_rejected','project_stage_verification','project_runner_observation','project_runner_event','project_runner_checkpoint')",
                    (operation_id,)
                ).fetchone()
            if event is None:
                return {"found": False, "operation_id": operation_id}
            summary = json.loads(event["args_summary_json"])
            if event["operation"] in {"project_runner_observation", "project_runner_event", "project_runner_checkpoint"}:
                return {"found": True, "operation_id": operation_id, "observed_at": event["timestamp"],
                        "host_id": event["host_id"], **summary.pop("project_context"), **summary}
            if event["operation"] == "project_stage_verification":
                return {"found": True, "operation_id": operation_id, "timestamp": event["timestamp"],
                        **summary["project_context"], "verification": summary}
            return {"found": True, **summary["project_context"], "operation_id": operation_id,
                    "host_id": event["host_id"], "operation": summary["attempted_operation"],
                    "created_at": event["timestamp"], "updated_at": event["timestamp"],
                    "execution_status": "rejected", "operation_outcome": "FAIL",
                    "stage_status": "UNKNOWN", "error_code": summary["error_code"]}
        # Existing job_get is the explicit detailed-result endpoint. Do not
        # duplicate historical stdout/stderr or expose unclassified payloads.
        return {"found": True, **_compact(row), "detail_source": "job_get",
                "payload_preview": json.loads(row["args_summary_json"]).get("project_payload")}

    def record_rejection(self, *, actor: str, host_id: str, operation: str,
                         code: str, context: dict[str, str] | None) -> str:
        from uuid import uuid4
        from .audit import AuditEvent, AuditLog

        oid = str(uuid4())
        AuditLog(self.storage).append(AuditEvent(
            timestamp=datetime.now(UTC).isoformat(), actor=actor,
            host_id=host_id, operation="project_request_rejected",
            args_summary={"project_context": context or dict.fromkeys(_FIELDS, _UNKNOWN),
                          "attempted_operation": operation, "error_code": code},
            job_id=oid, result="failed", duration_ms=0, correlation_id=oid,
        ))
        return oid

    def rejections(self, project_id: str, *, stage_id: str | None = None,
                   host_id: str | None = None, cursor: int | None = None,
                   limit: int = 20) -> dict[str, Any]:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be 1..100")
        if cursor is not None and (type(cursor) is not int or cursor < 1):
            raise ValueError("invalid cursor")
        clauses = ["operation='project_request_rejected'", f"{_PROJECT} = ?"]
        params: list[Any] = [validate_id(project_id)]
        if stage_id is not None:
            clauses.append(f"{_STAGE} = ?")
            params.append(validate_id(stage_id))
        if host_id is not None:
            clauses.append("host_id = ?")
            params.append(host_id)
        if cursor is not None:
            clauses.append("id < ?")
            params.append(cursor)
        params.append(limit + 1)
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT id, timestamp, host_id, job_id, args_summary_json FROM audit_events "
                f"WHERE {' AND '.join(clauses)} ORDER BY id DESC LIMIT ?", params
            ).fetchall()
        operations = []
        for row in rows[:limit]:
            summary = json.loads(row["args_summary_json"])
            operations.append({
                **summary["project_context"], "operation_id": row["job_id"],
                "host_id": row["host_id"], "operation": summary["attempted_operation"],
                "created_at": row["timestamp"], "updated_at": row["timestamp"],
                "execution_status": "rejected", "operation_outcome": "FAIL",
                "stage_status": "UNKNOWN", "error_code": summary["error_code"],
            })
        return {"project_id": project_id, "operations": operations,
                "next_cursor": rows[limit - 1]["id"] if len(rows) > limit else None}

    def retire_details(self, days: int, *, now: datetime | None = None) -> int:
        """Expire bounded job details, preserve immutable IDs and verifier evidence."""
        if type(days) is not int or not 1 <= days <= 3650:
            raise ValueError("retention days must be 1..3650")
        current = now or datetime.now(UTC)
        if current.tzinfo is None:
            raise ValueError("timezone required")
        cutoff = (current.astimezone(UTC) - timedelta(days=days)).isoformat()
        retired_at = current.astimezone(UTC).isoformat()
        with self.storage.connect() as connection:
            connection.execute("PRAGMA secure_delete=ON")
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                "SELECT job_id, args_summary_json FROM jobs "
                "WHERE status IN ('success','failed','timed_out','cancelled') "
                "AND updated_at < ? "
                "AND json_type(args_summary_json, '$.project_context') = 'object' "
                "AND json_extract(args_summary_json, '$.details_retired_at') IS NULL "
                "AND NOT EXISTS (SELECT 1 FROM audit_events a, "
                "json_each(a.args_summary_json, '$.criteria') criterion, "
                "json_each(criterion.value, '$.operation_ids') evidence "
                "WHERE a.operation='project_stage_verification' AND evidence.value=jobs.job_id) "
                "ORDER BY rowid LIMIT 1000", (cutoff,)
            ).fetchall()
            for row in rows:
                summary = json.loads(row["args_summary_json"])
                summary.pop("project_payload", None)
                summary["details_retired_at"] = retired_at
                connection.execute(
                    "UPDATE jobs SET stdout='', stderr='', truncated=1, args_summary_json=? WHERE job_id=?",
                    (json.dumps(summary, sort_keys=True), row["job_id"])
                )
                connection.execute("DELETE FROM job_progress WHERE job_id=?", (row["job_id"],))
                connection.execute(
                    "UPDATE audit_events SET args_summary_json = "
                    "json_set(json_remove(args_summary_json, '$.project_payload'), '$.details_retired_at', ?) "
                    "WHERE job_id=? AND json_type(args_summary_json, '$.project_payload') IS NOT NULL",
                    (retired_at, row["job_id"])
                )
        return len(rows)

    def record_verification(
        self, *, project_id: str, stage_id: str, plan_revision: str,
        expected_criteria: list[str], results: list[dict[str, Any]], actor: str,
    ) -> dict[str, Any]:
        """Persist an authenticated verifier's review and independently check job evidence.

        The caller must compare expected_criteria with the approved plan at
        plan_revision. Sentinel checks evidence ownership and outcome, not
        the semantic coverage of arbitrary test scripts.
        """
        from uuid import uuid4
        from .audit import AuditEvent, AuditLog

        project_id, stage_id = validate_id(project_id), validate_id(stage_id)
        if "UNKNOWN" in (project_id, stage_id):
            raise ValueError("known project and stage required")
        if not isinstance(plan_revision, str) or not re.fullmatch(r"[0-9a-f]{40}", plan_revision):
            raise ValueError("full Git plan revision required")
        if not 1 <= len(expected_criteria) <= 64:
            raise ValueError("expected criteria must contain 1..64 IDs")
        expected = [validate_id(item) for item in expected_criteria]
        if len(set(expected)) != len(expected) or "UNKNOWN" in expected:
            raise ValueError("invalid expected criteria")
        if not isinstance(results, list) or len(results) > 64:
            raise ValueError("invalid criterion results")
        reviewed = {}
        for item in results:
            if not isinstance(item, dict) or set(item) != {"criterion_id", "outcome", "operation_ids"}:
                raise ValueError("invalid criterion result")
            cid = validate_id(item["criterion_id"])
            ids = item["operation_ids"]
            if cid not in expected or cid in reviewed or item["outcome"] not in {"PASS", "FAIL", "UNKNOWN"}:
                raise ValueError("invalid criterion or outcome")
            if not isinstance(ids, list) or not 1 <= len(ids) <= 16:
                raise ValueError("criterion requires 1..16 evidence IDs")
            for oid in ids:
                validate_id(oid)
            if len(set(ids)) != len(ids):
                raise ValueError("duplicate evidence ID")
            reviewed[cid] = item
        with self.storage.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            evidence = []
            for cid in expected:
                item = reviewed.get(cid)
                outcome, ids = "UNKNOWN", []
                if item is not None:
                    ids = item["operation_ids"]
                    rows = [
                        connection.execute(
                            f"SELECT {_COLUMNS} FROM jobs WHERE job_id = ?", (oid,)
                        ).fetchone()
                        for oid in ids
                    ]
                    if any(row is None for row in rows):
                        raise ValueError("unknown evidence operation")
                    facts = [_compact(row) for row in rows]
                    if any(
                        fact["project_id"] != project_id or fact["stage_id"] != stage_id
                        for fact in facts
                    ):
                        raise ValueError("evidence belongs to a different project or stage")
                    if item["outcome"] == "PASS" and all(
                        fact["operation_outcome"] == "PASS" and fact["exit_code"] == 0
                        and not fact["truncated"] for fact in facts
                    ):
                        outcome = "PASS"
                    elif item["outcome"] == "FAIL" and any(
                        fact["operation_outcome"] == "FAIL" for fact in facts
                    ):
                        outcome = "FAIL"
                evidence.append({"criterion_id": cid, "outcome": outcome, "operation_ids": ids})
            verdict = ("FAIL" if any(item["outcome"] == "FAIL" for item in evidence)
                       else "PASS" if all(item["outcome"] == "PASS" for item in evidence)
                       else "UNKNOWN")
            # A stage cannot be accepted while an operation on it is still pending.
            pending = connection.execute(
                f"SELECT 1 FROM jobs WHERE {_PROJECT} = ? AND {_STAGE} = ? "
                "AND status IN ('queued','dispatched','running') LIMIT 1",
                (project_id, stage_id),
            ).fetchone() is not None
            if verdict == "PASS" and pending:
                verdict = "UNKNOWN"
            oid = str(uuid4())
            timestamp = datetime.now(UTC).isoformat()
            summary = {
                "project_context": normalize_context({"project_id": project_id, "stage_id": stage_id}),
                "plan_revision": plan_revision,
                "stage_status": verdict,
                "verification_basis": "authenticated_verifier_review_and_job_evidence",
                "pending_stage_operations": pending,
                "criteria": evidence,
            }
            AuditLog(self.storage).append_in_transaction(connection, AuditEvent(
                timestamp=timestamp, actor=actor, host_id="PROJECT",
                operation="project_stage_verification", args_summary=summary,
                job_id=oid, result={"PASS": "success", "FAIL": "failed", "UNKNOWN": "unknown"}[verdict],
                duration_ms=0, correlation_id=oid,
            ))
        return {"verification_id": oid, "timestamp": timestamp, **summary}

    def verifications(self, project_id: str, *, stage_id: str | None = None,
                      cursor: int | None = None, limit: int = 20) -> dict[str, Any]:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be 1..100")
        if cursor is not None and (type(cursor) is not int or cursor < 1):
            raise ValueError("invalid cursor")
        clauses = ["operation = 'project_stage_verification'", f"{_PROJECT} = ?"]
        params: list[Any] = [validate_id(project_id)]
        if stage_id is not None:
            clauses.append(f"{_STAGE} = ?")
            params.append(validate_id(stage_id))
        if cursor is not None:
            clauses.append("id < ?")
            params.append(cursor)
        params.append(limit + 1)
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT id, timestamp, job_id, args_summary_json FROM audit_events "
                f"WHERE {' AND '.join(clauses)} ORDER BY id DESC LIMIT ?", params
            ).fetchall()
        return {
            "project_id": project_id,
            "verifications": [
                {"verification_id": row["job_id"], "timestamp": row["timestamp"],
                 **json.loads(row["args_summary_json"])}
                for row in rows[:limit]
            ],
            "next_cursor": rows[limit - 1]["id"] if len(rows) > limit else None,
        }

    def checkpoint(self, project_id: str) -> dict[str, Any]:
        # Latest accepted operation and error history survive Hub restarts in
        # committed jobs/audit rows. A new operation after verification makes
        # that stage's current status UNKNOWN until it is reviewed again.
        latest = self.history(project_id, limit=1)["operations"]
        failures = self.history(project_id, failures_only=True, limit=10)
        rejected = self.rejections(project_id, limit=10)
        last = latest[0] if latest else None
        if rejected["operations"] and (last is None or rejected["operations"][0]["created_at"] > last["created_at"]):
            last = rejected["operations"][0]
        from .runner_sync import runner_history, runner_checkpoints, runner_source_status
        runner = runner_history(self.storage, project_id, limit=10, observations_only=True)
        latest_runner = runner["runner_operations"][0] if runner["runner_operations"] else None
        # Runner observations are not Sentinel jobs and never supply acceptance evidence.
        runner_heads = runner_checkpoints(self.storage, project_id)
        active_stage = last["stage_id"] if last else None
        if runner_heads and runner_heads[0]["runner_head"]:
            active_stage = runner_heads[0]["project_context"]["stage_id"]
        verified = None
        current = None
        # Preserve the last historical PASS separately from the latest review
        # of the current stage. Never infer acceptance from a later job cursor.
        with self.storage.connect() as connection:
            connection.execute("BEGIN")
            accepted = connection.execute(
                "SELECT timestamp, job_id, args_summary_json FROM audit_events "
                f"WHERE operation='project_stage_verification' AND {_PROJECT} = ? "
                "AND json_extract(args_summary_json, '$.stage_status') = 'PASS' "
                "ORDER BY id DESC LIMIT 1", (validate_id(project_id),)
            ).fetchone()
            if accepted is not None:
                verified = {"verification_id": accepted["job_id"], "timestamp": accepted["timestamp"],
                            **json.loads(accepted["args_summary_json"])}
            status = "UNKNOWN"
            if active_stage is not None:
                reviewed = connection.execute(
                    "SELECT timestamp, job_id, args_summary_json FROM audit_events "
                    f"WHERE operation='project_stage_verification' AND {_PROJECT} = ? AND {_STAGE} = ? "
                    "ORDER BY id DESC LIMIT 1", (project_id, active_stage),
                ).fetchone()
                if reviewed is not None:
                    current = {"verification_id": reviewed["job_id"], "timestamp": reviewed["timestamp"],
                               **json.loads(reviewed["args_summary_json"])}
                    newer_or_pending = connection.execute(
                        f"SELECT 1 FROM jobs WHERE {_PROJECT} = ? AND {_STAGE} = ? "
                        "AND (updated_at > ? OR status IN ('queued','dispatched','running')) LIMIT 1",
                        (project_id, active_stage, current["timestamp"]),
                    ).fetchone()
                    newer_rejection = connection.execute(
                        "SELECT 1 FROM audit_events WHERE operation='project_request_rejected' "
                        f"AND {_PROJECT} = ? AND {_STAGE} = ? AND timestamp > ? LIMIT 1",
                        (project_id, active_stage, current["timestamp"]),
                    ).fetchone()
                    newer_runner = connection.execute(
                        "SELECT 1 FROM audit_events WHERE operation IN ('project_runner_observation','project_runner_event') "
                        f"AND {_PROJECT} = ? AND {_STAGE} = ? AND timestamp > ? LIMIT 1",
                        (project_id, active_stage, current["timestamp"]),
                    ).fetchone()
                    if newer_or_pending is None and newer_rejection is None and newer_runner is None:
                        status = current["stage_status"]
        return {
            "project_id": project_id,
            "latest_operation": last,
            "current_stage_id": active_stage,
            "runner_checkpoints": runner_heads,
            "runner_sources": runner_source_status(self.storage, project_id),
            "latest_runner_observation": latest_runner,
            "recent_runner_observations": runner["runner_operations"],
            "runner_history_cursor": runner["next_cursor"],
            "last_verified_stage": verified["project_context"]["stage_id"] if verified else None,
            "last_verified_stage_record": ({key: val for key, val in verified.items() if key != "criteria"} if verified else None),
            "stage_status": status,
            "last_verified_deployed_revision": None,
            "recent_failed_attempts": failures["operations"],
            "failure_history_cursor": failures["next_cursor"],
            "recent_rejected_attempts": rejected["operations"],
            "rejection_history_cursor": rejected["next_cursor"],
            "verification_evidence": current["criteria"][:10] if current else [],
            "verification_evidence_count": len(current["criteria"]) if current else 0,
            "verification_id": current["verification_id"] if current else None,
            "verification_state": "VERIFIER_REVIEW_AVAILABLE" if current else "NO_VERIFIED_STAGE_RECORD",
        }
