from __future__ import annotations

import base64
import binascii
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .storage import SQLiteStorage


from sentinel_bs_shared.redaction import redact_text


def _sha256_json(value: Any) -> str:
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def safe_args_summary(operation: str, args: dict[str, Any]) -> dict[str, Any]:
    if operation == "exec":
        argv = args.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(v, str) for v in argv):
            return {"kind": "invalid_exec_args"}
        return {
            "command": Path(argv[0]).name,
            "argc": len(argv),
            "sha256": _sha256_json(argv),
        }

    if operation == "script_run":
        interpreter = args.get("interpreter")
        content = args.get("content")
        if not isinstance(interpreter, str) or not isinstance(content, str):
            return {"kind": "invalid_script_args"}
        return {
            "interpreter": Path(interpreter).name,
            "bytes": len(content.encode("utf-8")),
            "sha256": _sha256_text(content),
        }

    if operation == "edit":
        path = args.get("path")
        mode = args.get("mode")
        if not isinstance(path, str) or not isinstance(mode, str):
            return {"kind": "invalid_edit_args"}
        if mode == "upload":
            encoded = args.get("content_base64")
            overwrite = args.get("overwrite", False)
            if not isinstance(encoded, str) or type(overwrite) is not bool:
                return {"kind": "invalid_edit_args"}
            try:
                data = base64.b64decode(encoded, validate=True)
            except (binascii.Error, ValueError):
                return {"kind": "invalid_edit_args"}
            if base64.b64encode(data).decode("ascii") != encoded:
                return {"kind": "invalid_edit_args"}
            return {
                "path": path,
                "mode": mode,
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "overwrite": overwrite,
            }
        if mode == "chmod":
            file_mode = args.get("file_mode")
            if not isinstance(file_mode, str):
                return {"kind": "invalid_edit_args"}
            return {
                "path": path,
                "mode": mode,
                "file_mode": file_mode,
            }
        if mode == "chown":
            uid = args.get("uid")
            gid = args.get("gid")
            if uid is None and gid is None:
                return {"kind": "invalid_edit_args"}
            if uid is not None and type(uid) is not int:
                return {"kind": "invalid_edit_args"}
            if gid is not None and type(gid) is not int:
                return {"kind": "invalid_edit_args"}
            result: dict[str, Any] = {"path": path, "mode": mode}
            if uid is not None:
                result["uid"] = uid
            if gid is not None:
                result["gid"] = gid
            return result
        if mode == "delete":
            backup_path = args.get("backup_path")
            if not isinstance(backup_path, str):
                return {"kind": "invalid_edit_args"}
            return {
                "path": path,
                "mode": mode,
                "backup_path": backup_path,
            }
        if mode in {"copy", "move"}:
            destination = args.get("destination")
            overwrite = args.get("overwrite", False)
            if not isinstance(destination, str) or type(overwrite) is not bool:
                return {"kind": "invalid_edit_args"}
            return {
                "path": path,
                "mode": mode,
                "destination": destination,
                "overwrite": overwrite,
            }
        content = args.get("content")
        if not isinstance(content, str):
            return {"kind": "invalid_edit_args"}
        return {
            "path": path,
            "mode": mode,
            "bytes": len(content.encode("utf-8")),
            "sha256": _sha256_text(content),
        }

    if operation == "read":
        return {
            "path": args.get("path") if isinstance(args.get("path"), str) else None,
            "max_bytes": args.get("max_bytes") if isinstance(args.get("max_bytes"), int) else None,
            **({"mode": "search"} if args.get("mode") == "search" else {}),
        }

    if operation == "service":
        return {
            "service": args.get("service") if isinstance(args.get("service"), str) else None,
            "action": args.get("action") if isinstance(args.get("action"), str) else None,
        }

    if operation == "git":
        repo_path = args.get("repo_path")
        action = args.get("action")
        extras = {k: v for k, v in args.items() if k not in {"repo_path", "action"}}
        return {
            "repo_path": repo_path if isinstance(repo_path, str) else None,
            "action": action if isinstance(action, str) else None,
            "extra_keys": sorted(extras),
            "extra_sha256": _sha256_json(extras) if extras else None,
        }

    if operation == "lifecycle_update":
        release_id = args.get("release_id")
        archive_sha256 = args.get("archive_sha256")
        verification_mode = args.get("verification_mode")
        summary = {
            "release_id": release_id if isinstance(release_id, str) else None,
            "archive_sha256": archive_sha256 if isinstance(archive_sha256, str) else None,
        }
        if verification_mode is not None:
            summary["verification_mode"] = (
                verification_mode if verification_mode == "local-v1" else "invalid"
            )
        return summary

    if operation in {
        "trust_rotate_attestation_stage",
        "trust_rotate_attestation_activate",
        "trust_rotate_authority_stage",
        "trust_rotate_authority_activate",
        "trust_rotate_authority_promote",
        "trust_rotate_abort",
    }:
        return {
            "rotation_id": args.get("rotation_id") if isinstance(args.get("rotation_id"), str) else None,
            "expected_generation": (
                args.get("expected_generation")
                if type(args.get("expected_generation")) is int
                else None
            ),
            "target_generation": (
                args.get("target_generation")
                if type(args.get("target_generation")) is int
                else None
            ),
            "old_key_id": args.get("old_key_id") if isinstance(args.get("old_key_id"), str) else None,
            "new_key_id": args.get("new_key_id") if isinstance(args.get("new_key_id"), str) else None,
        }

    return {"keys": sorted(str(key) for key in args)}


@dataclass(frozen=True, slots=True)
class AuditEvent:
    timestamp: str
    actor: str
    host_id: str
    operation: str
    args_summary: dict[str, Any]
    job_id: str
    result: str
    duration_ms: int
    correlation_id: str


class AuditLog:
    def __init__(self, storage: SQLiteStorage) -> None:
        self.storage = storage

    def initialize(self) -> None:
        with self.storage.connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    host_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    args_summary_json TEXT NOT NULL,
                    job_id TEXT NOT NULL,
                    result TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    correlation_id TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_host_time ON audit_events(host_id, timestamp DESC)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_operation_time ON audit_events(operation, timestamp DESC)"
            )

    def append_in_transaction(self, connection: Any, event: AuditEvent) -> None:
        if event.duration_ms < 0:
            raise ValueError("duration_ms must be non-negative")
        connection.execute(
            """
            INSERT INTO audit_events (
                timestamp, actor, host_id, operation, args_summary_json,
                job_id, result, duration_ms, correlation_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.timestamp,
                event.actor,
                event.host_id,
                event.operation,
                json.dumps(event.args_summary, sort_keys=True, separators=(",", ":")),
                event.job_id,
                event.result,
                event.duration_ms,
                event.correlation_id,
            ),
        )

    def append(self, event: AuditEvent) -> None:
        with self.storage.connect() as connection:
            self.append_in_transaction(connection, event)

    def fleet_update_states(self, release_id: str) -> dict[str, AuditEvent]:
        """Last unattended update decision per host for an exact release."""
        with self.storage.connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM audit_events WHERE id IN (
                    SELECT MAX(id) FROM audit_events
                    WHERE operation = 'fleet_auto_update'
                      AND json_extract(args_summary_json, '$.release_id') = ?
                    GROUP BY host_id
                )
                """,
                (release_id,),
            ).fetchall()
        return {
            row["host_id"]: AuditEvent(
                row["timestamp"], row["actor"], row["host_id"], row["operation"],
                json.loads(row["args_summary_json"]), row["job_id"], row["result"],
                row["duration_ms"], row["correlation_id"],
            )
            for row in rows
        }

    def recent(
        self,
        *,
        host_id: str | None = None,
        operation: str | None = None,
        limit: int = 100,
    ) -> list[AuditEvent]:
        if not 1 <= limit <= 500:
            raise ValueError("limit must be 1..500")
        clauses: list[str] = []
        params: list[Any] = []
        if host_id is not None:
            clauses.append("host_id = ?")
            params.append(host_id)
        if operation is not None:
            clauses.append("operation = ?")
            params.append(operation)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        query = (
            "SELECT timestamp, actor, host_id, operation, args_summary_json, job_id, "
            "result, duration_ms, correlation_id FROM audit_events"
            f"{where} ORDER BY id DESC LIMIT ?"
        )
        params.append(limit)
        with self.storage.connect() as connection:
            rows = connection.execute(query, params).fetchall()
        return [
            AuditEvent(
                timestamp=row["timestamp"],
                actor=row["actor"],
                host_id=row["host_id"],
                operation=row["operation"],
                args_summary=dict(json.loads(row["args_summary_json"])),
                job_id=row["job_id"],
                result=row["result"],
                duration_ms=int(row["duration_ms"]),
                correlation_id=row["correlation_id"],
            )
            for row in rows
        ]
