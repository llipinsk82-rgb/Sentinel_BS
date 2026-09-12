from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path

from .models import HostRecord, HostStatus


class SQLiteStorage:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA journal_mode=WAL")
        return connection

    def connect(self) -> sqlite3.Connection:
        return self._connect()

    def initialize(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS enrollment_tokens (
                    token_hash TEXT PRIMARY KEY,
                    expires_at TEXT NOT NULL,
                    consumed_at TEXT
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS hosts (
                    host_id TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL,
                    label TEXT,
                    agent_version TEXT NOT NULL,
                    credential_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    last_seen_at TEXT,
                    capabilities_json TEXT NOT NULL,
                    capabilities_hash TEXT NOT NULL,
                    config_revision INTEGER NOT NULL CHECK(config_revision >= 1)
                )
                """
            )


    def create_enrollment_token(self, token_hash: str, expires_at: datetime) -> None:
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO enrollment_tokens (token_hash, expires_at, consumed_at) VALUES (?, ?, NULL)",
                (token_hash, expires_at.isoformat()),
            )

    def consume_enrollment_token(self, token_hash: str, now: datetime) -> bool:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT expires_at, consumed_at FROM enrollment_tokens WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            if row is None or row["consumed_at"] is not None:
                connection.rollback()
                return False
            expires_at = datetime.fromisoformat(row["expires_at"])
            if expires_at < now:
                connection.rollback()
                return False
            connection.execute(
                "UPDATE enrollment_tokens SET consumed_at = ? WHERE token_hash = ?",
                (now.isoformat(), token_hash),
            )
            connection.commit()
            return True
        finally:
            connection.close()

    def journal_mode(self) -> str:
        with self._connect() as connection:
            row = connection.execute("PRAGMA journal_mode").fetchone()
        assert row is not None
        return str(row[0]).lower()

    def create_host(self, host: HostRecord) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO hosts (
                    host_id, hostname, label, agent_version, credential_hash,
                    status, last_seen_at, capabilities_json, capabilities_hash,
                    config_revision
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    host.host_id,
                    host.hostname,
                    host.label,
                    host.agent_version,
                    host.credential_hash,
                    host.status.value,
                    host.last_seen_at.isoformat() if host.last_seen_at else None,
                    json.dumps(host.capabilities, separators=(",", ":")),
                    host.capabilities_hash,
                    host.config_revision,
                ),
            )

    def get_host(self, host_id: str) -> HostRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM hosts WHERE host_id = ?", (host_id,)
            ).fetchone()
        return self._row_to_host(row) if row is not None else None

    def list_hosts(self) -> list[HostRecord]:
        with self._connect() as connection:
            rows = connection.execute("SELECT * FROM hosts ORDER BY host_id").fetchall()
        return [self._row_to_host(row) for row in rows]

    def update_host_runtime(
        self,
        host_id: str,
        *,
        hostname: str,
        label: str | None,
        agent_version: str,
        last_seen_at: datetime,
        capabilities: list[str],
        capabilities_hash: str,
        config_revision: int,
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE hosts
                SET hostname = ?, label = ?, agent_version = ?, last_seen_at = ?,
                    capabilities_json = ?, capabilities_hash = ?, config_revision = ?
                WHERE host_id = ?
                """,
                (
                    hostname,
                    label,
                    agent_version,
                    last_seen_at.isoformat(),
                    json.dumps(capabilities, separators=(",", ":")),
                    capabilities_hash,
                    config_revision,
                    host_id,
                ),
            )

    def set_host_status(self, host_id: str, status: HostStatus) -> None:
        with self._connect() as connection:
            connection.execute(
                "UPDATE hosts SET status = ? WHERE host_id = ?",
                (status.value, host_id),
            )

    def touch_host(self, host_id: str, last_seen_at: datetime) -> None:
        with self._connect() as connection:
            connection.execute(
                "UPDATE hosts SET last_seen_at = ? WHERE host_id = ?",
                (last_seen_at.isoformat(), host_id),
            )

    def update_host_capabilities(
        self,
        host_id: str,
        *,
        label: str | None,
        capabilities: list[str],
        capabilities_hash: str,
        config_revision: int,
        last_seen_at: datetime,
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE hosts
                SET label = ?, capabilities_json = ?, capabilities_hash = ?,
                    config_revision = ?, last_seen_at = ?
                WHERE host_id = ?
                """,
                (
                    label,
                    json.dumps(capabilities, separators=(",", ":")),
                    capabilities_hash,
                    config_revision,
                    last_seen_at.isoformat(),
                    host_id,
                ),
            )

    @staticmethod
    def _row_to_host(row: sqlite3.Row) -> HostRecord:
        return HostRecord(
            host_id=row["host_id"],
            hostname=row["hostname"],
            label=row["label"],
            agent_version=row["agent_version"],
            credential_hash=row["credential_hash"],
            status=HostStatus(row["status"]),
            last_seen_at=(
                datetime.fromisoformat(row["last_seen_at"])
                if row["last_seen_at"] is not None
                else None
            ),
            capabilities=list(json.loads(row["capabilities_json"])),
            capabilities_hash=row["capabilities_hash"],
            config_revision=int(row["config_revision"]),
        )
