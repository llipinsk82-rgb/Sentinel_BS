from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .models import HostRecord, HostStatus


_POLICY_APPLY_CLOCK_SKEW_SECONDS = 30
POLICY_APPLY_STATE_UNKNOWN_REASON = "policy_apply_state_unknown"
POLICY_APPLY_AUTHORIZATION_QUARANTINE_REASON = "policy_apply_authorization_quarantine"
POLICY_APPLY_QUARANTINE_REASONS = frozenset(
    {POLICY_APPLY_STATE_UNKNOWN_REASON, POLICY_APPLY_AUTHORIZATION_QUARANTINE_REASON}
)


@dataclass(frozen=True, slots=True)
class PolicyReviewRecord:
    review_id: str
    host_id: str
    base_attestation_digest: str
    base_config_digest: str
    desired_policy_json: str
    desired_policy_digest: str
    desired_config_digest: str
    diff_json: str
    risk: str
    actor_subject: str
    confirmation_digest: str | None
    confirmation_expires_at: datetime | None
    created_at: datetime
    base_config_json: str | None = None
    desired_config_json: str | None = None


@dataclass(frozen=True, slots=True)
class PolicyApplyRecord:
    apply_id: str
    review_id: str
    host_id: str
    expected_config_digest: str
    desired_config_digest: str
    actor_subject: str
    status: str
    created_at: datetime
    uncertainty_reason: str | None = None
    authorization_expires_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class PolicyApplyTransitionRecord:
    apply_id: str
    from_status: str
    to_status: str
    observed_config_digest: str | None
    created_at: datetime


@dataclass(frozen=True, slots=True)
class HostTrustBinding:
    host_id: str
    attestation_public_key: bytes
    attestation_key_id: str
    authority_key_id: str
    attestation_generation: int = 1
    authority_generation: int = 1


@dataclass(frozen=True, slots=True)
class AttestationRotationRecord:
    rotation_id: str
    host_id: str
    expected_generation: int
    target_generation: int
    expected_key_id: str
    target_key_id: str | None
    target_public_key: bytes | None
    activation_nonce: bytes | None
    expires_at: datetime
    state: str
    staged_at: datetime | None
    activated_at: datetime | None
    invalidated_at: datetime | None


TrustRotationRecord = AttestationRotationRecord


@dataclass(frozen=True, slots=True)
class AuthorityCampaignState:
    canonical_key_id: str
    canonical_generation: int
    campaign_id: str | None
    target_key_id: str | None
    target_public_key: bytes | None
    target_generation: int | None
    staged_at: datetime | None


class ActivePolicyApplyConflict(RuntimeError):
    pass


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
                    consumed_at TEXT,
                    recovery_hostname TEXT,
                    recovery_agent_version TEXT,
                    recovery_attestation_public_key BLOB,
                    recovery_attestation_key_id TEXT,
                    recovery_blob BLOB
                )
                """
            )
            token_columns = {
                str(row["name"])
                for row in connection.execute("PRAGMA table_info(enrollment_tokens)").fetchall()
            }
            for name, definition in (
                ("recovery_hostname", "TEXT"),
                ("recovery_agent_version", "TEXT"),
                ("recovery_attestation_public_key", "BLOB"),
                ("recovery_attestation_key_id", "TEXT"),
                ("recovery_blob", "BLOB"),
            ):
                if name not in token_columns:
                    connection.execute(f"ALTER TABLE enrollment_tokens ADD COLUMN {name} {definition}")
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
                    config_revision INTEGER NOT NULL CHECK(config_revision >= 1),
                    telemetry_json TEXT NOT NULL DEFAULT '{}',
                    telemetry_updated_at TEXT,
                    attestation_public_key BLOB,
                    attestation_key_id TEXT,
                    authority_key_id TEXT,
                    attestation_generation INTEGER NOT NULL DEFAULT 0,
                    authority_generation INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            existing_columns = {
                str(row["name"])
                for row in connection.execute("PRAGMA table_info(hosts)").fetchall()
            }
            for name, definition in (
                ("telemetry_json", "TEXT NOT NULL DEFAULT '{}'"),
                ("telemetry_updated_at", "TEXT"),
                ("attestation_public_key", "BLOB"),
                ("attestation_key_id", "TEXT"),
                ("authority_key_id", "TEXT"),
                ("attestation_generation", "INTEGER NOT NULL DEFAULT 0"),
                ("authority_generation", "INTEGER NOT NULL DEFAULT 0"),
            ):
                if name not in existing_columns:
                    connection.execute(f"ALTER TABLE hosts ADD COLUMN {name} {definition}")
            connection.execute(
                """
                UPDATE hosts
                SET attestation_generation = 1, authority_generation = 1
                WHERE attestation_public_key IS NOT NULL
                  AND attestation_key_id IS NOT NULL
                  AND authority_key_id IS NOT NULL
                  AND attestation_generation = 0
                  AND authority_generation = 0
                """
            )
            connection.execute("""
                CREATE TABLE IF NOT EXISTS fleet_config (
                    host_id TEXT PRIMARY KEY REFERENCES hosts(host_id) ON DELETE CASCADE,
                    profile TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    overrides_json TEXT NOT NULL,
                    desired_revision INTEGER NOT NULL CHECK(desired_revision > 0),
                    desired_config_json TEXT NOT NULL,
                    desired_digest TEXT NOT NULL,
                    effective_revision INTEGER,
                    effective_digest TEXT,
                    observed_digest TEXT,
                    attestation_digest TEXT,
                    status TEXT NOT NULL
                )
            """)
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS policy_reviews (
                    review_id TEXT PRIMARY KEY,
                    host_id TEXT NOT NULL,
                    base_attestation_digest TEXT NOT NULL DEFAULT '',
                    base_config_digest TEXT NOT NULL,
                    desired_policy_json TEXT NOT NULL,
                    desired_policy_digest TEXT NOT NULL,
                    base_config_json TEXT,
                    desired_config_json TEXT,
                    desired_config_digest TEXT NOT NULL,
                    diff_json TEXT NOT NULL,
                    risk TEXT NOT NULL,
                    actor_subject TEXT NOT NULL,
                    confirmation_digest TEXT,
                    confirmation_expires_at TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS policy_reviews_no_update BEFORE UPDATE ON policy_reviews
                BEGIN SELECT RAISE(ABORT, 'immutable policy review'); END;
                CREATE TRIGGER IF NOT EXISTS policy_reviews_no_delete BEFORE DELETE ON policy_reviews
                BEGIN SELECT RAISE(ABORT, 'immutable policy review'); END;
                CREATE TABLE IF NOT EXISTS policy_applies (
                    apply_id TEXT PRIMARY KEY, review_id TEXT NOT NULL, host_id TEXT NOT NULL,
                    expected_config_digest TEXT NOT NULL, desired_config_digest TEXT NOT NULL,
                    actor_subject TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL,
                    uncertainty_reason TEXT, authorization_expires_at TEXT
                );
                DROP INDEX IF EXISTS policy_applies_one_active_host;
                CREATE UNIQUE INDEX policy_applies_one_active_host
                ON policy_applies(host_id)
                WHERE status IN (
                    'applying',
                    'unknown',
                    'applied_after_unknown_awaiting_owner_ack',
                    'conflict_after_unknown_awaiting_owner_resolution'
                );
                CREATE TABLE IF NOT EXISTS policy_apply_transitions (
                    transition_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    apply_id TEXT NOT NULL,
                    from_status TEXT NOT NULL,
                    to_status TEXT NOT NULL,
                    observed_config_digest TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS policy_apply_transitions_no_update
                BEFORE UPDATE ON policy_apply_transitions
                BEGIN SELECT RAISE(ABORT, 'immutable policy apply transition'); END;
                CREATE TRIGGER IF NOT EXISTS policy_apply_transitions_no_delete
                BEFORE DELETE ON policy_apply_transitions
                BEGIN SELECT RAISE(ABORT, 'immutable policy apply transition'); END;
                """
            )
            apply_columns = {
                str(row["name"])
                for row in connection.execute("PRAGMA table_info(policy_applies)").fetchall()
            }
            for name, definition in (
                ("uncertainty_reason", "TEXT"),
                ("authorization_expires_at", "TEXT"),
            ):
                if name not in apply_columns:
                    connection.execute(
                        f"ALTER TABLE policy_applies ADD COLUMN {name} {definition}"
                    )
            review_columns = {
                str(row["name"])
                for row in connection.execute("PRAGMA table_info(policy_reviews)").fetchall()
            }
            for name, definition in (
                ("base_attestation_digest", "TEXT NOT NULL DEFAULT ''"),
                ("base_config_json", "TEXT"),
                ("desired_config_json", "TEXT"),
                ("confirmation_digest", "TEXT"),
                ("confirmation_expires_at", "TEXT"),
            ):
                if name not in review_columns:
                    connection.execute(
                        f"ALTER TABLE policy_reviews ADD COLUMN {name} {definition}"
                    )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS trust_migration_tokens (
                    token_hash TEXT PRIMARY KEY,
                    host_id TEXT NOT NULL REFERENCES hosts(host_id) ON DELETE CASCADE,
                    expires_at TEXT NOT NULL,
                    consumed_at TEXT
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS credential_recovery_tokens (
                    token_hash TEXT PRIMARY KEY,
                    host_id TEXT NOT NULL REFERENCES hosts(host_id) ON DELETE CASCADE,
                    expires_at TEXT NOT NULL,
                    consumed_at TEXT,
                    recovery_blob BLOB,
                    result_credential_hash TEXT
                )
                """
            )
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS trust_rotation_tokens (
                    rotation_id TEXT PRIMARY KEY,
                    token_hash TEXT UNIQUE NOT NULL,
                    host_id TEXT NOT NULL REFERENCES hosts(host_id) ON DELETE CASCADE,
                    kind TEXT NOT NULL CHECK(kind IN ('attestation','authority')),
                    expected_generation INTEGER NOT NULL,
                    target_generation INTEGER NOT NULL,
                    expected_key_id TEXT NOT NULL,
                    target_key_id TEXT,
                    target_public_key BLOB,
                    activation_nonce BLOB,
                    expires_at TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('issued','staged','activated','aborted')),
                    staged_at TEXT,
                    activated_at TEXT,
                    invalidated_at TEXT
                );
                CREATE UNIQUE INDEX IF NOT EXISTS trust_rotation_one_active_host_kind
                ON trust_rotation_tokens(host_id, kind)
                WHERE state IN ('issued','staged') AND invalidated_at IS NULL;
                CREATE TABLE IF NOT EXISTS authority_campaign_state (
                    singleton_id INTEGER PRIMARY KEY CHECK(singleton_id = 1),
                    canonical_key_id TEXT NOT NULL,
                    canonical_generation INTEGER NOT NULL CHECK(canonical_generation >= 1),
                    campaign_id TEXT,
                    target_key_id TEXT,
                    target_public_key BLOB,
                    target_generation INTEGER,
                    staged_at TEXT,
                    CHECK (
                        (campaign_id IS NULL AND target_key_id IS NULL
                         AND target_public_key IS NULL AND target_generation IS NULL
                         AND staged_at IS NULL)
                        OR
                        (campaign_id IS NOT NULL AND target_key_id IS NOT NULL
                         AND target_public_key IS NOT NULL AND target_generation IS NOT NULL
                         AND staged_at IS NOT NULL)
                    )
                );
                """
            )


    def get_fleet_config(self, host_id: str) -> dict | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM fleet_config WHERE host_id=?", (host_id,)
            ).fetchone()
        return dict(row) if row is not None else None

    def assign_fleet_config(
        self, host_id: str, profile: str, platform: str, overrides_json: str,
        desired_config_json: str, desired_digest: str,
    ) -> None:
        # A single SQL upsert serializes concurrent writers and preserves revision
        # stability when a different assignment compiles to the same config.
        with self._connect() as connection:
            connection.execute("""
                INSERT INTO fleet_config
                    (host_id, profile, platform, overrides_json, desired_revision,
                     desired_config_json, desired_digest, status)
                VALUES (?, ?, ?, ?, 1, ?, ?, 'pending')
                ON CONFLICT(host_id) DO UPDATE SET
                    profile=excluded.profile, platform=excluded.platform,
                    overrides_json=excluded.overrides_json,
                    effective_revision=CASE WHEN fleet_config.platform != excluded.platform
                        THEN NULL ELSE fleet_config.effective_revision END,
                    effective_digest=CASE WHEN fleet_config.platform != excluded.platform
                        THEN NULL ELSE fleet_config.effective_digest END,
                    observed_digest=CASE WHEN fleet_config.platform != excluded.platform
                        THEN NULL ELSE fleet_config.observed_digest END,
                    attestation_digest=CASE WHEN fleet_config.platform != excluded.platform
                        THEN NULL ELSE fleet_config.attestation_digest END,
                    desired_config_json=excluded.desired_config_json,
                    desired_digest=excluded.desired_digest,
                    desired_revision=fleet_config.desired_revision +
                        (fleet_config.desired_digest != excluded.desired_digest),
                    status=CASE WHEN fleet_config.desired_digest != excluded.desired_digest
                        THEN 'pending' ELSE fleet_config.status END
            """, (host_id, profile, platform, overrides_json,
                  desired_config_json, desired_digest))

    def reconcile_fleet_config(
        self, host_id: str, revision: int, observed_digest: str | None,
        attestation_digest: str | None,
    ) -> None:
        with self._connect() as connection:
            connection.execute("""
                UPDATE fleet_config SET
                    status=CASE WHEN ? IS NULL THEN 'apply_unknown'
                        WHEN desired_digest=? THEN 'in_sync' ELSE 'drifted' END,
                    effective_revision=CASE WHEN desired_digest=?
                        THEN desired_revision ELSE effective_revision END,
                    effective_digest=CASE WHEN desired_digest=?
                        THEN desired_digest ELSE effective_digest END,
                    observed_digest=?, attestation_digest=?
                WHERE host_id=? AND desired_revision=? AND platform='linux'
            """, (observed_digest, observed_digest, observed_digest, observed_digest,
                  observed_digest, attestation_digest, host_id, revision))

    def create_policy_review(
        self,
        *,
        host_id: str,
        review_id: str,
        base_config_digest: str,
        desired_policy_json: str,
        desired_policy_digest: str,
        desired_config_digest: str,
        diff_json: str,
        risk: str,
        actor_subject: str,
        created_at: datetime,
        base_attestation_digest: str = "",
        confirmation_digest: str | None = None,
        confirmation_expires_at: datetime | None = None,
        base_config_json: str | None = None,
        desired_config_json: str | None = None,
    ) -> PolicyReviewRecord:
        record = PolicyReviewRecord(
            review_id=review_id,
            host_id=host_id,
            base_attestation_digest=base_attestation_digest,
            base_config_digest=base_config_digest,
            desired_policy_json=desired_policy_json,
            desired_policy_digest=desired_policy_digest,
            desired_config_digest=desired_config_digest,
            diff_json=diff_json,
            risk=risk,
            actor_subject=actor_subject,
            confirmation_digest=confirmation_digest,
            confirmation_expires_at=confirmation_expires_at,
            created_at=created_at,
            base_config_json=base_config_json,
            desired_config_json=desired_config_json,
        )
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO policy_reviews (
                    review_id, host_id, base_attestation_digest, base_config_digest,
                    desired_policy_json, desired_policy_digest, base_config_json,
                    desired_config_json, desired_config_digest, diff_json, risk, actor_subject,
                    confirmation_digest, confirmation_expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    review_id,
                    host_id,
                    base_attestation_digest,
                    base_config_digest,
                    desired_policy_json,
                    desired_policy_digest,
                    base_config_json,
                    desired_config_json,
                    desired_config_digest,
                    diff_json,
                    risk,
                    actor_subject,
                    confirmation_digest,
                    confirmation_expires_at.isoformat()
                    if confirmation_expires_at is not None
                    else None,
                    created_at.isoformat(),
                ),
            )
        return record

    def get_policy_review(self, review_id: str) -> PolicyReviewRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM policy_reviews WHERE review_id = ?", (review_id,)
            ).fetchone()
        if row is None:
            return None
        return PolicyReviewRecord(
            review_id=str(row["review_id"]),
            host_id=str(row["host_id"]),
            base_attestation_digest=str(row["base_attestation_digest"]),
            base_config_digest=str(row["base_config_digest"]),
            desired_policy_json=str(row["desired_policy_json"]),
            desired_policy_digest=str(row["desired_policy_digest"]),
            desired_config_digest=str(row["desired_config_digest"]),
            diff_json=str(row["diff_json"]),
            risk=str(row["risk"]),
            actor_subject=str(row["actor_subject"]),
            confirmation_digest=(
                str(row["confirmation_digest"])
                if row["confirmation_digest"] is not None
                else None
            ),
            confirmation_expires_at=(
                datetime.fromisoformat(str(row["confirmation_expires_at"]))
                if row["confirmation_expires_at"] is not None
                else None
            ),
            created_at=datetime.fromisoformat(str(row["created_at"])),
            base_config_json=(
                str(row["base_config_json"])
                if row["base_config_json"] is not None
                else None
            ),
            desired_config_json=(
                str(row["desired_config_json"])
                if row["desired_config_json"] is not None
                else None
            ),
        )

    def get_latest_applied_v2_review_for_host(self, host_id: str) -> PolicyReviewRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT reviews.review_id
                FROM policy_applies AS applies
                JOIN policy_reviews AS reviews ON reviews.review_id = applies.review_id
                WHERE applies.host_id = ?
                  AND applies.status = 'applied'
                  AND reviews.base_config_json IS NOT NULL
                  AND reviews.desired_config_json IS NOT NULL
                ORDER BY applies.created_at DESC, applies.apply_id DESC
                LIMIT 1
                """,
                (host_id,),
            ).fetchone()
        if row is None:
            return None
        return self.get_policy_review(str(row["review_id"]))

    def review_matches_verified_base(self, review_id: str, verified_digest: str) -> bool:
        review=self.get_policy_review(review_id)
        return review is not None and review.base_config_digest == verified_digest

    def create_policy_apply(
        self,
        *,
        apply_id: str,
        review_id: str,
        host_id: str,
        expected_config_digest: str,
        desired_config_digest: str,
        actor_subject: str,
        status: str,
        created_at: datetime,
        uncertainty_reason: str | None = None,
        authorization_expires_at: datetime | None = None,
        expected_authority_key_id: str | None = None,
    ) -> PolicyApplyRecord:
        record = PolicyApplyRecord(
            apply_id,
            review_id,
            host_id,
            expected_config_digest,
            desired_config_digest,
            actor_subject,
            status,
            created_at,
            uncertainty_reason,
            authorization_expires_at,
        )
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            if expected_authority_key_id is not None:
                host = connection.execute(
                    "SELECT authority_key_id FROM hosts WHERE host_id = ?",
                    (host_id,),
                ).fetchone()
                outstanding = connection.execute(
                    """
                    SELECT 1 FROM trust_rotation_tokens
                    WHERE host_id = ? AND kind = 'authority'
                      AND state IN ('issued','staged')
                      AND invalidated_at IS NULL
                      AND expires_at > ?
                    LIMIT 1
                    """,
                    (host_id, created_at.isoformat()),
                ).fetchone()
                if (
                    host is None
                    or host["authority_key_id"] != expected_authority_key_id
                    or outstanding is not None
                ):
                    raise ActivePolicyApplyConflict(host_id)
            connection.execute(
                """
                INSERT INTO policy_applies
                    (apply_id, review_id, host_id, expected_config_digest, desired_config_digest,
                     actor_subject, status, created_at, uncertainty_reason, authorization_expires_at)
                VALUES (?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    apply_id,
                    review_id,
                    host_id,
                    expected_config_digest,
                    desired_config_digest,
                    actor_subject,
                    status,
                    created_at.isoformat(),
                    uncertainty_reason,
                    authorization_expires_at.isoformat()
                    if authorization_expires_at is not None
                    else None,
                ),
            )
            connection.commit()
        except ActivePolicyApplyConflict:
            connection.rollback()
            raise
        except sqlite3.IntegrityError as exc:
            connection.rollback()
            if "UNIQUE constraint failed: policy_applies.host_id" in str(exc):
                raise ActivePolicyApplyConflict(host_id) from exc
            raise
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
        return record

    def get_policy_apply(self, apply_id: str) -> PolicyApplyRecord | None:
        with self._connect() as connection:
            row=connection.execute("SELECT * FROM policy_applies WHERE apply_id=?",(apply_id,)).fetchone()
        if row is None: return None
        return PolicyApplyRecord(
            row['apply_id'], row['review_id'], row['host_id'], row['expected_config_digest'],
            row['desired_config_digest'], row['actor_subject'], row['status'],
            datetime.fromisoformat(row['created_at']), row['uncertainty_reason'],
            datetime.fromisoformat(row['authorization_expires_at'])
            if row['authorization_expires_at'] is not None else None,
        )

    def get_latest_policy_apply_for_review(self, review_id: str) -> PolicyApplyRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM policy_applies
                WHERE review_id=?
                ORDER BY created_at DESC, apply_id DESC
                LIMIT 1
                """,
                (review_id,),
            ).fetchone()
        if row is None:
            return None
        return PolicyApplyRecord(
            row['apply_id'], row['review_id'], row['host_id'],
            row['expected_config_digest'], row['desired_config_digest'],
            row['actor_subject'], row['status'], datetime.fromisoformat(row['created_at']),
            row['uncertainty_reason'],
            datetime.fromisoformat(row['authorization_expires_at'])
            if row['authorization_expires_at'] is not None else None,
        )

    def get_active_policy_apply_for_host(self, host_id: str) -> PolicyApplyRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM policy_applies
                WHERE host_id=?
                  AND status IN (
                      'applying',
                      'unknown',
                      'applied_after_unknown_awaiting_owner_ack',
                      'conflict_after_unknown_awaiting_owner_resolution'
                  )
                ORDER BY created_at DESC, apply_id DESC
                LIMIT 1
                """,
                (host_id,),
            ).fetchone()
        if row is None:
            return None
        return PolicyApplyRecord(
            row['apply_id'], row['review_id'], row['host_id'],
            row['expected_config_digest'], row['desired_config_digest'],
            row['actor_subject'], row['status'], datetime.fromisoformat(row['created_at']),
            row['uncertainty_reason'],
            datetime.fromisoformat(row['authorization_expires_at'])
            if row['authorization_expires_at'] is not None else None,
        )

    def list_unknown_policy_applies(self, host_id: str) -> list[PolicyApplyRecord]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM policy_applies WHERE host_id=? AND status='unknown' ORDER BY created_at, apply_id",
                (host_id,),
            ).fetchall()
        return [
            PolicyApplyRecord(
                row['apply_id'], row['review_id'], row['host_id'],
                row['expected_config_digest'], row['desired_config_digest'],
                row['actor_subject'], row['status'], datetime.fromisoformat(row['created_at']),
                row['uncertainty_reason'],
                datetime.fromisoformat(row['authorization_expires_at'])
                if row['authorization_expires_at'] is not None else None,
            )
            for row in rows
        ]

    def set_policy_apply_status_in_transaction(
        self,
        connection: sqlite3.Connection,
        apply_id: str,
        status: str,
        *,
        expected_status: str | None = None,
        uncertainty_reason: str | None = None,
    ) -> bool:
        allowed = {
            "reviewed",
            "applying",
            "applied",
            "conflict",
            "failed",
            "unknown",
            "not_applied",
            "applied_after_unknown_awaiting_owner_ack",
            "conflict_after_unknown_awaiting_owner_resolution",
        }
        if status not in allowed:
            raise ValueError("invalid policy apply status")
        if uncertainty_reason is not None and uncertainty_reason not in POLICY_APPLY_QUARANTINE_REASONS:
            raise ValueError("invalid policy apply uncertainty reason")
        if uncertainty_reason is not None and status != "unknown":
            raise ValueError("uncertainty reason requires unknown status")
        if expected_status is None:
            cursor = connection.execute(
                "UPDATE policy_applies SET status = ?, uncertainty_reason = ? WHERE apply_id = ?",
                (status, uncertainty_reason, apply_id),
            )
        else:
            cursor = connection.execute(
                "UPDATE policy_applies SET status = ?, uncertainty_reason = ? WHERE apply_id = ? AND status = ?",
                (status, uncertainty_reason, apply_id, expected_status),
            )
        return cursor.rowcount == 1

    def set_policy_apply_status(
        self,
        apply_id: str,
        status: str,
        *,
        expected_status: str | None = None,
        uncertainty_reason: str | None = None,
    ) -> bool:
        with self._connect() as connection:
            return self.set_policy_apply_status_in_transaction(
                connection,
                apply_id,
                status,
                expected_status=expected_status,
                uncertainty_reason=uncertainty_reason,
            )

    def acknowledge_policy_apply(
        self,
        apply_id: str,
        host_id: str,
        *,
        acknowledged_at: datetime | None = None,
    ) -> bool:
        transitioned_at = acknowledged_at or datetime.now(UTC)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT desired_config_digest, status FROM policy_applies WHERE apply_id=? AND host_id=?",
                (apply_id, host_id),
            ).fetchone()
            if row is None or row["status"] != "applied_after_unknown_awaiting_owner_ack":
                connection.rollback()
                return False
            cursor = connection.execute(
                """
                UPDATE policy_applies SET status='applied'
                WHERE apply_id=? AND host_id=? AND status='applied_after_unknown_awaiting_owner_ack'
                """,
                (apply_id, host_id),
            )
            if cursor.rowcount != 1:
                connection.rollback()
                return False
            connection.execute(
                """
                INSERT INTO policy_apply_transitions
                    (apply_id, from_status, to_status, observed_config_digest, created_at)
                VALUES (?, 'applied_after_unknown_awaiting_owner_ack', 'applied', ?, ?)
                """,
                (apply_id, row["desired_config_digest"], transitioned_at.isoformat()),
            )
            connection.commit()
            return True
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def list_policy_apply_transitions(self, apply_id: str) -> list[PolicyApplyTransitionRecord]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT apply_id, from_status, to_status, observed_config_digest, created_at
                FROM policy_apply_transitions
                WHERE apply_id=?
                ORDER BY transition_id
                """,
                (apply_id,),
            ).fetchall()
        return [
            PolicyApplyTransitionRecord(
                apply_id=row["apply_id"],
                from_status=row["from_status"],
                to_status=row["to_status"],
                observed_config_digest=row["observed_config_digest"],
                created_at=datetime.fromisoformat(row["created_at"]),
            )
            for row in rows
        ]

    def recover_policy_apply_after_audit_failure(
        self,
        apply_id: str,
        *,
        uncertainty_reason: str | None = None,
        terminal_error: str = "audit_persistence_failure",
        recovered_at: datetime | None = None,
    ) -> bool:
        if uncertainty_reason is not None and uncertainty_reason not in POLICY_APPLY_QUARANTINE_REASONS:
            raise ValueError("invalid policy apply uncertainty reason")
        transitioned_at = recovered_at or datetime.now(UTC)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT a.review_id, a.host_id, a.actor_subject,
                       a.expected_config_digest, a.desired_config_digest,
                       r.diff_json, r.risk
                FROM policy_applies AS a
                LEFT JOIN policy_reviews AS r ON r.review_id = a.review_id
                WHERE a.apply_id=? AND a.status='applying'
                """,
                (apply_id,),
            ).fetchone()
            if row is None:
                connection.rollback()
                return False
            cursor = connection.execute(
                """
                UPDATE policy_applies
                SET status='unknown', uncertainty_reason=?
                WHERE apply_id=? AND status='applying'
                """,
                (uncertainty_reason, apply_id),
            )
            if cursor.rowcount != 1:
                connection.rollback()
                return False
            connection.execute(
                """
                INSERT INTO policy_apply_transitions
                    (apply_id, from_status, to_status, observed_config_digest, created_at)
                VALUES (?, 'applying', 'unknown', NULL, ?)
                """,
                (apply_id, transitioned_at.isoformat()),
            )
            diff = json.loads(row["diff_json"]) if row["diff_json"] else []
            audit_summary = json.dumps(
                {
                    "changed_domains": sorted({item["domain"] for item in diff}),
                    "risk": row["risk"] or "unknown",
                    "base_config_digest": row["expected_config_digest"],
                    "desired_config_digest": row["desired_config_digest"],
                    "terminal_error": terminal_error,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            connection.execute(
                """
                INSERT INTO audit_events
                    (timestamp, actor, host_id, operation, args_summary_json,
                     job_id, result, duration_ms, correlation_id)
                VALUES (?, ?, ?, 'policy_apply', ?, ?, 'unknown', 0, ?)
                """,
                (
                    transitioned_at.isoformat(),
                    row["actor_subject"],
                    row["host_id"],
                    audit_summary,
                    apply_id,
                    row["review_id"],
                ),
            )
            connection.commit()
            return True
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def recover_inflight_policy_applies(self, *, now: datetime | None = None) -> int:
        transitioned_at = now or datetime.now(UTC)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                """
                SELECT a.apply_id, a.review_id, a.host_id, a.actor_subject,
                       a.expected_config_digest, a.desired_config_digest,
                       r.diff_json, r.risk
                FROM policy_applies AS a
                LEFT JOIN policy_reviews AS r ON r.review_id = a.review_id
                WHERE a.status='applying'
                ORDER BY a.apply_id
                """
            ).fetchall()
            if not rows:
                connection.commit()
                return 0
            connection.execute(
                """
                UPDATE policy_applies
                SET status='unknown',
                    uncertainty_reason=CASE
                        WHEN authorization_expires_at IS NOT NULL
                        THEN ?
                        ELSE uncertainty_reason
                    END
                WHERE status='applying'
                """,
                (POLICY_APPLY_AUTHORIZATION_QUARANTINE_REASON,),
            )
            connection.executemany(
                """
                INSERT INTO policy_apply_transitions
                    (apply_id, from_status, to_status, observed_config_digest, created_at)
                VALUES (?, 'applying', 'unknown', NULL, ?)
                """,
                [(row["apply_id"], transitioned_at.isoformat()) for row in rows],
            )
            connection.executemany(
                """
                INSERT INTO audit_events
                    (timestamp, actor, host_id, operation, args_summary_json,
                     job_id, result, duration_ms, correlation_id)
                VALUES (?, ?, ?, 'policy_apply', ?, ?, 'unknown', 0, ?)
                """,
                [
                    (
                        transitioned_at.isoformat(),
                        row["actor_subject"],
                        row["host_id"],
                        json.dumps(
                            {
                                "changed_domains": sorted(
                                    {
                                        item["domain"]
                                        for item in json.loads(row["diff_json"] or "[]")
                                    }
                                ),
                                "risk": row["risk"] or "unknown",
                                "base_config_digest": row["expected_config_digest"],
                                "desired_config_digest": row["desired_config_digest"],
                                "terminal_error": "hub_restart_recovery",
                            },
                            sort_keys=True,
                            separators=(",", ":"),
                        ),
                        row["apply_id"],
                        row["review_id"],
                    )
                    for row in rows
                ],
            )
            connection.commit()
            return len(rows)
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def reconcile_unknown_policy_apply_in_transaction(
        self,
        connection: sqlite3.Connection,
        apply_id: str,
        observed_digest: str,
        *,
        reconciled_at: datetime | None = None,
    ) -> tuple[str, bool]:
        transitioned_at = reconciled_at or datetime.now(UTC)
        row = connection.execute(
            """
            SELECT expected_config_digest, desired_config_digest, status,
                   uncertainty_reason, authorization_expires_at
            FROM policy_applies WHERE apply_id=?
            """,
            (apply_id,),
        ).fetchone()
        if row is None or row["status"] != "unknown":
            raise ValueError("policy apply is not unknown")
        if row["uncertainty_reason"] in POLICY_APPLY_QUARANTINE_REASONS:
            raw_expires_at = row["authorization_expires_at"]
            if raw_expires_at is None:
                return "unknown", False
            try:
                authorization_expires_at = datetime.fromisoformat(str(raw_expires_at))
            except ValueError:
                return "unknown", False
            safe_after = authorization_expires_at + timedelta(
                seconds=_POLICY_APPLY_CLOCK_SKEW_SECONDS
            )
            if transitioned_at <= safe_after:
                return "unknown", False
        if observed_digest == row["desired_config_digest"]:
            status = "applied_after_unknown_awaiting_owner_ack"
        elif observed_digest == row["expected_config_digest"]:
            status = "not_applied"
        else:
            status = "conflict_after_unknown_awaiting_owner_resolution"
        connection.execute(
            "UPDATE policy_applies SET status=? WHERE apply_id=?",
            (status, apply_id),
        )
        connection.execute(
            """
            INSERT INTO policy_apply_transitions
                (apply_id, from_status, to_status, observed_config_digest, created_at)
            VALUES (?, 'unknown', ?, ?, ?)
            """,
            (apply_id, status, observed_digest, transitioned_at.isoformat()),
        )
        return status, True

    def reconcile_unknown_policy_apply(
        self,
        apply_id: str,
        observed_digest: str,
        *,
        reconciled_at: datetime | None = None,
    ) -> str:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            status, _ = self.reconcile_unknown_policy_apply_in_transaction(
                connection,
                apply_id,
                observed_digest,
                reconciled_at=reconciled_at,
            )
            connection.commit()
            return status
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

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

    def consume_enrollment_token_and_create_host(
        self,
        token_hash: str,
        now: datetime,
        host: HostRecord,
        *,
        attestation_public_key: bytes | None = None,
        attestation_key_id: str | None = None,
        authority_key_id: str | None = None,
        recovery_blob: bytes | None = None,
    ) -> bytes | None:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM enrollment_tokens WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            if row is None:
                connection.rollback()
                return None
            expires_at = datetime.fromisoformat(row["expires_at"])
            if expires_at < now:
                connection.rollback()
                return None
            if row["consumed_at"] is not None:
                recoverable = (
                    recovery_blob is not None
                    and attestation_public_key is not None
                    and attestation_key_id is not None
                    and row["recovery_hostname"] == host.hostname
                    and row["recovery_agent_version"] == host.agent_version
                    and row["recovery_attestation_public_key"] == attestation_public_key
                    and row["recovery_attestation_key_id"] == attestation_key_id
                    and row["recovery_blob"] is not None
                )
                stored = bytes(row["recovery_blob"]) if recoverable else None
                connection.rollback()
                return stored
            if datetime.fromisoformat(row["expires_at"]) < now:
                connection.rollback()
                return None
            authority_generation = (
                self._canonical_authority_generation_in_transaction(
                    connection, authority_key_id
                )
                if authority_key_id is not None
                else 0
            )
            connection.execute(
                """
                INSERT INTO hosts (
                    host_id, hostname, label, agent_version, credential_hash,
                    status, last_seen_at, capabilities_json, capabilities_hash,
                    config_revision, attestation_public_key, attestation_key_id,
                    authority_key_id, attestation_generation, authority_generation
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    host.host_id, host.hostname, host.label, host.agent_version,
                    host.credential_hash, host.status.value,
                    host.last_seen_at.isoformat() if host.last_seen_at else None,
                    json.dumps(host.capabilities, separators=(",", ":")),
                    host.capabilities_hash, host.config_revision,
                    attestation_public_key, attestation_key_id, authority_key_id,
                    1 if attestation_public_key is not None else 0,
                    authority_generation,
                ),
            )
            connection.execute(
                """
                UPDATE enrollment_tokens
                SET consumed_at = ?, recovery_hostname = ?, recovery_agent_version = ?,
                    recovery_attestation_public_key = ?, recovery_attestation_key_id = ?,
                    recovery_blob = ?
                WHERE token_hash = ?
                """,
                (
                    now.isoformat(),
                    host.hostname if recovery_blob is not None else None,
                    host.agent_version if recovery_blob is not None else None,
                    attestation_public_key if recovery_blob is not None else None,
                    attestation_key_id if recovery_blob is not None else None,
                    recovery_blob, token_hash,
                ),
            )
            connection.commit()
            return recovery_blob if recovery_blob is not None else b""
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def create_credential_recovery_token(
        self,
        token_hash: str,
        host_id: str,
        expires_at: datetime,
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO credential_recovery_tokens (
                    token_hash, host_id, expires_at, consumed_at,
                    recovery_blob, result_credential_hash
                ) VALUES (?, ?, ?, NULL, NULL, NULL)
                """,
                (token_hash, host_id, expires_at.isoformat()),
            )

    def consume_credential_recovery_token_and_rotate(
        self,
        token_hash: str,
        host_id: str,
        now: datetime,
        *,
        attestation_public_key: bytes,
        attestation_key_id: str,
        credential_hash: str,
        recovery_blob: bytes,
        audit_callback=None,
    ) -> bytes | None:
        if len(credential_hash) != 64 or any(ch not in "0123456789abcdef" for ch in credential_hash):
            raise ValueError("invalid credential hash")
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            token = connection.execute(
                """
                SELECT host_id, expires_at, consumed_at, recovery_blob,
                       result_credential_hash
                FROM credential_recovery_tokens WHERE token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
            host = connection.execute(
                """
                SELECT status, credential_hash, attestation_public_key,
                       attestation_key_id
                FROM hosts WHERE host_id = ?
                """,
                (host_id,),
            ).fetchone()
            if token is None or token["host_id"] != host_id or host is None:
                connection.rollback()
                return None
            if host["status"] in {HostStatus.DISABLED.value, HostStatus.REVOKED.value}:
                connection.rollback()
                return None
            if (
                host["attestation_public_key"] != attestation_public_key
                or host["attestation_key_id"] != attestation_key_id
            ):
                connection.rollback()
                return None
            if datetime.fromisoformat(token["expires_at"]) < now:
                connection.rollback()
                return None
            if token["consumed_at"] is not None:
                committed = token["recovery_blob"]
                committed_hash = token["result_credential_hash"]
                valid_retry = (
                    committed is not None
                    and committed_hash is not None
                    and host["credential_hash"] == committed_hash
                )
                connection.rollback()
                return bytes(committed) if valid_retry else None
            connection.execute(
                "UPDATE hosts SET credential_hash = ? WHERE host_id = ?",
                (credential_hash, host_id),
            )
            connection.execute(
                """
                UPDATE credential_recovery_tokens
                SET consumed_at = ?, recovery_blob = ?, result_credential_hash = ?
                WHERE token_hash = ?
                """,
                (now.isoformat(), recovery_blob, credential_hash, token_hash),
            )
            if audit_callback is not None:
                audit_callback(connection)
            connection.commit()
            return recovery_blob
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def create_trust_migration_token(
        self,
        token_hash: str,
        host_id: str,
        expires_at: datetime,
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO trust_migration_tokens (
                    token_hash, host_id, expires_at, consumed_at
                ) VALUES (?, ?, ?, NULL)
                """,
                (token_hash, host_id, expires_at.isoformat()),
            )

    def consume_trust_migration_token_and_bind(
        self,
        token_hash: str,
        host_id: str,
        now: datetime,
        *,
        attestation_public_key: bytes,
        attestation_key_id: str,
        authority_key_id: str,
        audit_callback=None,
    ) -> bool:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            token = connection.execute(
                """
                SELECT host_id, expires_at, consumed_at
                FROM trust_migration_tokens
                WHERE token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
            if token is None or token["host_id"] != host_id:
                connection.rollback()
                return False
            host = connection.execute(
                """
                SELECT attestation_public_key, attestation_key_id, authority_key_id
                FROM hosts WHERE host_id = ?
                """,
                (host_id,),
            ).fetchone()
            if host is None:
                connection.rollback()
                return False
            if token["consumed_at"] is not None:
                identical_binding = (
                    host["attestation_public_key"] == attestation_public_key
                    and host["attestation_key_id"] == attestation_key_id
                    and host["authority_key_id"] == authority_key_id
                )
                connection.rollback()
                return identical_binding
            if datetime.fromisoformat(token["expires_at"]) < now:
                connection.rollback()
                return False
            if any(
                host[name] is not None
                for name in (
                    "attestation_public_key",
                    "attestation_key_id",
                    "authority_key_id",
                )
            ):
                connection.rollback()
                return False
            authority_generation = self._canonical_authority_generation_in_transaction(
                connection, authority_key_id
            )
            connection.execute(
                """
                UPDATE hosts
                SET attestation_public_key = ?, attestation_key_id = ?, authority_key_id = ?,
                    attestation_generation = 1, authority_generation = ?
                WHERE host_id = ?
                """,
                (
                    attestation_public_key,
                    attestation_key_id,
                    authority_key_id,
                    authority_generation,
                    host_id,
                ),
            )
            connection.execute(
                "UPDATE trust_migration_tokens SET consumed_at = ? WHERE token_hash = ?",
                (now.isoformat(), token_hash),
            )
            if audit_callback is not None:
                audit_callback(connection)
            connection.commit()
            return True
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def _attestation_rotation_from_row(row: sqlite3.Row) -> AttestationRotationRecord:
        return AttestationRotationRecord(
            rotation_id=str(row["rotation_id"]),
            host_id=str(row["host_id"]),
            expected_generation=int(row["expected_generation"]),
            target_generation=int(row["target_generation"]),
            expected_key_id=str(row["expected_key_id"]),
            target_key_id=str(row["target_key_id"]) if row["target_key_id"] is not None else None,
            target_public_key=bytes(row["target_public_key"]) if row["target_public_key"] is not None else None,
            activation_nonce=bytes(row["activation_nonce"]) if row["activation_nonce"] is not None else None,
            expires_at=datetime.fromisoformat(str(row["expires_at"])),
            state=str(row["state"]),
            staged_at=datetime.fromisoformat(str(row["staged_at"])) if row["staged_at"] is not None else None,
            activated_at=datetime.fromisoformat(str(row["activated_at"])) if row["activated_at"] is not None else None,
            invalidated_at=datetime.fromisoformat(str(row["invalidated_at"])) if row["invalidated_at"] is not None else None,
        )

    def create_attestation_rotation(
        self,
        rotation_id: str,
        token_hash: str,
        host_id: str,
        expires_at: datetime,
        *,
        now: datetime | None = None,
    ) -> HostTrustBinding:
        current_time = now or datetime.now(UTC)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            self._expire_trust_rotations_in_transaction(connection, current_time)
            host = connection.execute(
                """
                SELECT status, attestation_public_key, attestation_key_id, authority_key_id,
                       attestation_generation, authority_generation
                FROM hosts WHERE host_id = ?
                """,
                (host_id,),
            ).fetchone()
            if host is None:
                raise ValueError("unknown host")
            if host["status"] in {HostStatus.DISABLED.value, HostStatus.REVOKED.value}:
                raise ValueError("terminal host")
            trust_values = (
                host["attestation_public_key"], host["attestation_key_id"], host["authority_key_id"]
            )
            if any(value is None for value in trust_values):
                raise ValueError("host trust unavailable")
            attestation_generation = int(host["attestation_generation"])
            authority_generation = int(host["authority_generation"])
            if attestation_generation < 1 or authority_generation < 1:
                raise ValueError("host trust generation invalid")
            connection.execute(
                """
                INSERT INTO trust_rotation_tokens (
                    rotation_id, token_hash, host_id, kind, expected_generation,
                    target_generation, expected_key_id, target_key_id, target_public_key,
                    activation_nonce, expires_at, state, staged_at, activated_at, invalidated_at
                ) VALUES (?, ?, ?, 'attestation', ?, ?, ?, NULL, NULL, NULL, ?, 'issued', NULL, NULL, NULL)
                """,
                (
                    rotation_id, token_hash, host_id, attestation_generation,
                    attestation_generation + 1, str(host["attestation_key_id"]),
                    expires_at.isoformat(),
                ),
            )
            connection.commit()
            return HostTrustBinding(
                host_id=host_id,
                attestation_public_key=bytes(host["attestation_public_key"]),
                attestation_key_id=str(host["attestation_key_id"]),
                authority_key_id=str(host["authority_key_id"]),
                attestation_generation=attestation_generation,
                authority_generation=authority_generation,
            )
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def get_attestation_rotation(self, rotation_id: str) -> AttestationRotationRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM trust_rotation_tokens WHERE rotation_id = ? AND kind = 'attestation'",
                (rotation_id,),
            ).fetchone()
        return self._attestation_rotation_from_row(row) if row is not None else None

    def stage_attestation_rotation(
        self,
        rotation_id: str,
        token_hash: str,
        host_id: str,
        now: datetime,
        *,
        expected_generation: int,
        target_generation: int,
        expected_key_id: str,
        target_key_id: str,
        target_public_key: bytes,
        activation_nonce: bytes,
        audit_callback=None,
    ) -> AttestationRotationRecord | None:
        if len(target_public_key) != 32 or len(activation_nonce) != 32:
            return None
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM trust_rotation_tokens WHERE rotation_id = ? AND kind = 'attestation'",
                (rotation_id,),
            ).fetchone()
            host = connection.execute("SELECT * FROM hosts WHERE host_id = ?", (host_id,)).fetchone()
            if row is None or host is None:
                connection.rollback()
                return None
            if (
                row["token_hash"] != token_hash
                or row["host_id"] != host_id
                or row["invalidated_at"] is not None
                or row["state"] == "aborted"
                or host["status"] in {HostStatus.DISABLED.value, HostStatus.REVOKED.value}
                or datetime.fromisoformat(str(row["expires_at"])) <= now
                or int(row["expected_generation"]) != expected_generation
                or int(row["target_generation"]) != target_generation
                or row["expected_key_id"] != expected_key_id
            ):
                connection.rollback()
                return None
            committed_matches = (
                row["target_key_id"] == target_key_id
                and row["target_public_key"] == target_public_key
                and row["activation_nonce"] == activation_nonce
            )
            if row["state"] in {"staged", "activated"}:
                if not committed_matches:
                    connection.rollback()
                    return None
                if row["state"] == "activated" and (
                    host["attestation_key_id"] != target_key_id
                    or host["attestation_public_key"] != target_public_key
                    or int(host["attestation_generation"]) != target_generation
                ):
                    connection.rollback()
                    return None
                record = self._attestation_rotation_from_row(row)
                connection.rollback()
                return record
            if row["state"] != "issued" or (
                host["attestation_key_id"] != expected_key_id
                or int(host["attestation_generation"]) != expected_generation
            ):
                connection.rollback()
                return None
            connection.execute(
                """
                UPDATE trust_rotation_tokens
                SET target_key_id = ?, target_public_key = ?, activation_nonce = ?,
                    state = 'staged', staged_at = ?
                WHERE rotation_id = ?
                """,
                (target_key_id, target_public_key, activation_nonce, now.isoformat(), rotation_id),
            )
            row = connection.execute(
                "SELECT * FROM trust_rotation_tokens WHERE rotation_id = ?", (rotation_id,)
            ).fetchone()
            assert row is not None
            record = self._attestation_rotation_from_row(row)
            if audit_callback is not None:
                audit_callback(connection, record)
            connection.commit()
            return record
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def activate_attestation_rotation(
        self,
        rotation_id: str,
        token_hash: str,
        host_id: str,
        now: datetime,
        *,
        target_generation: int,
        target_key_id: str,
        activation_nonce: bytes,
        audit_callback=None,
    ) -> AttestationRotationRecord | None:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM trust_rotation_tokens WHERE rotation_id = ? AND kind = 'attestation'",
                (rotation_id,),
            ).fetchone()
            host = connection.execute("SELECT * FROM hosts WHERE host_id = ?", (host_id,)).fetchone()
            if row is None or host is None:
                connection.rollback()
                return None
            if (
                row["token_hash"] != token_hash
                or row["host_id"] != host_id
                or row["invalidated_at"] is not None
                or host["status"] in {HostStatus.DISABLED.value, HostStatus.REVOKED.value}
                or datetime.fromisoformat(str(row["expires_at"])) <= now
                or int(row["target_generation"]) != target_generation
                or row["target_key_id"] != target_key_id
                or row["activation_nonce"] != activation_nonce
                or row["target_public_key"] is None
            ):
                connection.rollback()
                return None
            if row["state"] == "activated":
                if (
                    host["attestation_key_id"] != target_key_id
                    or host["attestation_public_key"] != row["target_public_key"]
                    or int(host["attestation_generation"]) != target_generation
                ):
                    connection.rollback()
                    return None
                record = self._attestation_rotation_from_row(row)
                connection.rollback()
                return record
            if row["state"] != "staged" or (
                host["attestation_key_id"] != row["expected_key_id"]
                or int(host["attestation_generation"]) != int(row["expected_generation"])
            ):
                connection.rollback()
                return None
            connection.execute(
                """
                UPDATE hosts
                SET attestation_public_key = ?, attestation_key_id = ?, attestation_generation = ?
                WHERE host_id = ?
                """,
                (row["target_public_key"], target_key_id, target_generation, host_id),
            )
            connection.execute(
                """
                UPDATE trust_rotation_tokens
                SET state = 'activated', activated_at = ?
                WHERE rotation_id = ?
                """,
                (now.isoformat(), rotation_id),
            )
            row = connection.execute(
                "SELECT * FROM trust_rotation_tokens WHERE rotation_id = ?", (rotation_id,)
            ).fetchone()
            assert row is not None
            record = self._attestation_rotation_from_row(row)
            if audit_callback is not None:
                audit_callback(connection, record)
            connection.commit()
            return record
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def abort_attestation_rotation(
        self,
        rotation_id: str,
        token_hash: str,
        host_id: str,
        now: datetime,
        *,
        expected_generation: int,
        target_generation: int,
        expected_key_id: str,
        audit_callback=None,
    ) -> AttestationRotationRecord | None:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM trust_rotation_tokens WHERE rotation_id = ? AND kind = 'attestation'",
                (rotation_id,),
            ).fetchone()
            host = connection.execute("SELECT * FROM hosts WHERE host_id = ?", (host_id,)).fetchone()
            if row is None or host is None:
                connection.rollback()
                return None
            if (
                row["token_hash"] != token_hash
                or row["host_id"] != host_id
                or host["status"] in {HostStatus.DISABLED.value, HostStatus.REVOKED.value}
                or datetime.fromisoformat(str(row["expires_at"])) <= now
                or int(row["expected_generation"]) != expected_generation
                or int(row["target_generation"]) != target_generation
                or row["expected_key_id"] != expected_key_id
                or row["state"] == "activated"
            ):
                connection.rollback()
                return None
            if row["state"] == "aborted":
                record = self._attestation_rotation_from_row(row)
                connection.rollback()
                return record
            if row["state"] not in {"issued", "staged"} or (
                host["attestation_key_id"] != expected_key_id
                or int(host["attestation_generation"]) != expected_generation
            ):
                connection.rollback()
                return None
            connection.execute(
                """
                UPDATE trust_rotation_tokens
                SET state = 'aborted', invalidated_at = ?
                WHERE rotation_id = ?
                """,
                (now.isoformat(), rotation_id),
            )
            row = connection.execute(
                "SELECT * FROM trust_rotation_tokens WHERE rotation_id = ?", (rotation_id,)
            ).fetchone()
            assert row is not None
            record = self._attestation_rotation_from_row(row)
            if audit_callback is not None:
                audit_callback(connection, record)
            connection.commit()
            return record
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def invalidate_host_trust_rotations(self, host_id: str, at: datetime) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE trust_rotation_tokens
                SET state = 'aborted', invalidated_at = ?
                WHERE host_id = ? AND state IN ('issued', 'staged') AND invalidated_at IS NULL
                """,
                (at.isoformat(), host_id),
            )

    def get_host_trust(self, host_id: str) -> HostTrustBinding | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT host_id, attestation_public_key, attestation_key_id, authority_key_id,
                       attestation_generation, authority_generation
                FROM hosts WHERE host_id = ?
                """,
                (host_id,),
            ).fetchone()
        if row is None:
            return None
        values = (
            row["attestation_public_key"],
            row["attestation_key_id"],
            row["authority_key_id"],
        )
        if values == (None, None, None):
            return None
        if any(value is None for value in values):
            raise RuntimeError("partial host trust binding")
        attestation_generation = int(row["attestation_generation"])
        authority_generation = int(row["authority_generation"])
        if attestation_generation < 1 or authority_generation < 1:
            raise RuntimeError("host trust generation invalid")
        return HostTrustBinding(
            host_id=str(row["host_id"]),
            attestation_public_key=bytes(row["attestation_public_key"]),
            attestation_key_id=str(row["attestation_key_id"]),
            authority_key_id=str(row["authority_key_id"]),
            attestation_generation=attestation_generation,
            authority_generation=authority_generation,
        )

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
                    config_revision, telemetry_json, telemetry_updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    json.dumps(host.telemetry, sort_keys=True, separators=(",", ":")),
                    host.telemetry_updated_at.isoformat()
                    if host.telemetry_updated_at is not None
                    else None,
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

    def revoke_host(
        self,
        host_id: str,
        *,
        revoked_credential_hash: str,
        revoked_at: datetime,
        audit_callback=None,
    ) -> bool:
        if (
            len(revoked_credential_hash) != 64
            or any(char not in "0123456789abcdef" for char in revoked_credential_hash)
        ):
            raise ValueError("invalid revoked credential hash")
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT status FROM hosts WHERE host_id = ?",
                (host_id,),
            ).fetchone()
            if row is None or row["status"] == HostStatus.REVOKED.value:
                connection.commit()
                return False
            connection.execute(
                "UPDATE hosts SET status = ?, credential_hash = ? WHERE host_id = ?",
                (HostStatus.REVOKED.value, revoked_credential_hash, host_id),
            )
            connection.execute(
                """
                UPDATE trust_migration_tokens
                SET consumed_at = ?
                WHERE host_id = ? AND consumed_at IS NULL
                """,
                (revoked_at.isoformat(), host_id),
            )
            connection.execute(
                """
                UPDATE credential_recovery_tokens
                SET consumed_at = COALESCE(consumed_at, ?),
                    recovery_blob = NULL,
                    result_credential_hash = NULL
                WHERE host_id = ?
                """,
                (revoked_at.isoformat(), host_id),
            )
            connection.execute(
                """
                UPDATE trust_rotation_tokens
                SET state = 'aborted', invalidated_at = ?
                WHERE host_id = ? AND state IN ('issued', 'staged') AND invalidated_at IS NULL
                """,
                (revoked_at.isoformat(), host_id),
            )
            if audit_callback is not None:
                audit_callback(connection)
            connection.commit()
            return True
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def set_host_status(self, host_id: str, status: HostStatus) -> None:
        with self._connect() as connection:
            connection.execute(
                "UPDATE hosts SET status = ? WHERE host_id = ?",
                (status.value, host_id),
            )

    def restore_host_online_after_lifecycle_failure(
        self, host_id: str, completed_job_id: str
    ) -> bool:
        """Restore ONLINE only if no newer/nonfinal lifecycle reservation exists."""
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE hosts
                SET status = ?
                WHERE host_id = ? AND status = ?
                  AND NOT EXISTS (
                      SELECT 1
                      FROM jobs
                      WHERE host_id = ?
                        AND operation = 'lifecycle_update'
                        AND job_id != ?
                        AND status IN (?, ?, ?)
                  )
                """,
                (
                    HostStatus.ONLINE.value,
                    host_id,
                    HostStatus.RECONNECTING.value,
                    host_id,
                    completed_job_id,
                    "queued",
                    "dispatched",
                    "running",
                ),
            )
            return cursor.rowcount == 1

    def touch_host(self, host_id: str, last_seen_at: datetime) -> None:
        with self._connect() as connection:
            connection.execute(
                "UPDATE hosts SET last_seen_at = ? WHERE host_id = ?",
                (last_seen_at.isoformat(), host_id),
            )

    def update_host_telemetry(
        self,
        host_id: str,
        *,
        telemetry: dict[str, object],
        updated_at: datetime,
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                "UPDATE hosts SET telemetry_json = ?, telemetry_updated_at = ? WHERE host_id = ?",
                (
                    json.dumps(telemetry, sort_keys=True, separators=(",", ":")),
                    updated_at.isoformat(),
                    host_id,
                ),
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
            telemetry=dict(json.loads(row["telemetry_json"] or "{}")),
            telemetry_updated_at=(
                datetime.fromisoformat(row["telemetry_updated_at"])
                if row["telemetry_updated_at"] is not None
                else None
            ),
        )


    @staticmethod
    def _authority_campaign_from_row(row: sqlite3.Row) -> AuthorityCampaignState:
        return AuthorityCampaignState(
            canonical_key_id=str(row["canonical_key_id"]),
            canonical_generation=int(row["canonical_generation"]),
            campaign_id=str(row["campaign_id"]) if row["campaign_id"] is not None else None,
            target_key_id=str(row["target_key_id"]) if row["target_key_id"] is not None else None,
            target_public_key=(
                bytes(row["target_public_key"])
                if row["target_public_key"] is not None
                else None
            ),
            target_generation=(
                int(row["target_generation"])
                if row["target_generation"] is not None
                else None
            ),
            staged_at=(
                datetime.fromisoformat(str(row["staged_at"]))
                if row["staged_at"] is not None
                else None
            ),
        )

    @staticmethod
    def _expire_trust_rotations_in_transaction(
        connection: sqlite3.Connection, now: datetime
    ) -> None:
        connection.execute(
            """
            UPDATE trust_rotation_tokens
            SET state = 'aborted', invalidated_at = ?
            WHERE state IN ('issued','staged')
              AND invalidated_at IS NULL
              AND expires_at <= ?
            """,
            (now.isoformat(), now.isoformat()),
        )

    @staticmethod
    def _canonical_authority_generation_in_transaction(
        connection: sqlite3.Connection, authority_key_id: str
    ) -> int:
        row = connection.execute(
            "SELECT canonical_key_id, canonical_generation FROM authority_campaign_state WHERE singleton_id = 1"
        ).fetchone()
        if row is None:
            return 1
        generation = int(row["canonical_generation"])
        if row["canonical_key_id"] != authority_key_id or generation < 1:
            raise ValueError("authority binding is not canonical")
        return generation

    @staticmethod
    def _active_policy_apply_exists_in_transaction(
        connection: sqlite3.Connection, host_id: str | None = None
    ) -> bool:
        active = (
            "applying",
            "unknown",
            "applied_after_unknown_awaiting_owner_ack",
            "conflict_after_unknown_awaiting_owner_resolution",
        )
        if host_id is None:
            row = connection.execute(
                """
                SELECT 1 FROM policy_applies
                WHERE status IN (?,?,?,?)
                LIMIT 1
                """,
                active,
            ).fetchone()
        else:
            row = connection.execute(
                """
                SELECT 1 FROM policy_applies
                WHERE host_id = ? AND status IN (?,?,?,?)
                LIMIT 1
                """,
                (host_id, *active),
            ).fetchone()
        return row is not None

    def ensure_authority_state(self, canonical_key_id: str) -> AuthorityCampaignState:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            current = connection.execute(
                "SELECT * FROM authority_campaign_state WHERE singleton_id = 1"
            ).fetchone()
            if current is not None:
                state = self._authority_campaign_from_row(current)
                if state.canonical_key_id != canonical_key_id:
                    raise ValueError("authority state mismatch")
                connection.rollback()
                return state

            rows = connection.execute(
                """
                SELECT attestation_public_key, attestation_key_id, authority_key_id,
                       authority_generation
                FROM hosts
                WHERE status NOT IN (?, ?)
                  AND (
                    attestation_public_key IS NOT NULL
                    OR attestation_key_id IS NOT NULL
                    OR authority_key_id IS NOT NULL
                  )
                """,
                (HostStatus.DISABLED.value, HostStatus.REVOKED.value),
            ).fetchall()
            generations: set[int] = set()
            for row in rows:
                trust_values = (
                    row["attestation_public_key"],
                    row["attestation_key_id"],
                    row["authority_key_id"],
                )
                generation = int(row["authority_generation"])
                if (
                    any(value is None for value in trust_values)
                    or row["authority_key_id"] != canonical_key_id
                    or generation < 1
                ):
                    raise ValueError("authority state mismatch")
                generations.add(generation)
            if len(generations) > 1:
                raise ValueError("authority state mismatch")
            canonical_generation = next(iter(generations), 1)
            connection.execute(
                """
                INSERT INTO authority_campaign_state (
                    singleton_id, canonical_key_id, canonical_generation,
                    campaign_id, target_key_id, target_public_key,
                    target_generation, staged_at
                ) VALUES (1, ?, ?, NULL, NULL, NULL, NULL, NULL)
                """,
                (canonical_key_id, canonical_generation),
            )
            row = connection.execute(
                "SELECT * FROM authority_campaign_state WHERE singleton_id = 1"
            ).fetchone()
            assert row is not None
            state = self._authority_campaign_from_row(row)
            connection.commit()
            return state
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def get_authority_campaign_state(self) -> AuthorityCampaignState | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM authority_campaign_state WHERE singleton_id = 1"
            ).fetchone()
        return self._authority_campaign_from_row(row) if row is not None else None

    def stage_authority_campaign(
        self,
        campaign_id: str,
        target_key_id: str,
        target_public_key: bytes,
        target_generation: int,
        staged_at: datetime,
    ) -> AuthorityCampaignState:
        if len(target_public_key) != 32:
            raise ValueError("authority campaign target invalid")
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM authority_campaign_state WHERE singleton_id = 1"
            ).fetchone()
            if row is None:
                raise ValueError("authority state unavailable")
            current = self._authority_campaign_from_row(row)
            if current.campaign_id is not None:
                if (
                    current.campaign_id == campaign_id
                    and current.target_key_id == target_key_id
                    and current.target_public_key == target_public_key
                    and current.target_generation == target_generation
                ):
                    connection.rollback()
                    return current
                raise ValueError("authority campaign already staged")
            if (
                target_key_id == current.canonical_key_id
                or target_generation != current.canonical_generation + 1
            ):
                raise ValueError("authority campaign target invalid")
            connection.execute(
                """
                UPDATE authority_campaign_state
                SET campaign_id = ?, target_key_id = ?, target_public_key = ?,
                    target_generation = ?, staged_at = ?
                WHERE singleton_id = 1
                """,
                (
                    campaign_id,
                    target_key_id,
                    target_public_key,
                    target_generation,
                    staged_at.isoformat(),
                ),
            )
            row = connection.execute(
                "SELECT * FROM authority_campaign_state WHERE singleton_id = 1"
            ).fetchone()
            assert row is not None
            state = self._authority_campaign_from_row(row)
            connection.commit()
            return state
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def create_authority_rotation(
        self,
        rotation_id: str,
        token_hash: str,
        host_id: str,
        expires_at: datetime,
        *,
        now: datetime | None = None,
    ) -> TrustRotationRecord:
        current_time = now or datetime.now(UTC)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            self._expire_trust_rotations_in_transaction(connection, current_time)
            campaign_row = connection.execute(
                "SELECT * FROM authority_campaign_state WHERE singleton_id = 1"
            ).fetchone()
            host = connection.execute(
                "SELECT * FROM hosts WHERE host_id = ?", (host_id,)
            ).fetchone()
            if campaign_row is None or host is None:
                raise ValueError("authority rotation unavailable")
            campaign = self._authority_campaign_from_row(campaign_row)
            if (
                campaign.campaign_id is None
                or campaign.target_key_id is None
                or campaign.target_public_key is None
                or campaign.target_generation is None
            ):
                raise ValueError("authority campaign unavailable")
            trust_values = (
                host["attestation_public_key"],
                host["attestation_key_id"],
                host["authority_key_id"],
            )
            if (
                any(value is None for value in trust_values)
                or host["status"] in {HostStatus.DISABLED.value, HostStatus.REVOKED.value}
                or host["authority_key_id"] != campaign.canonical_key_id
                or int(host["authority_generation"]) != campaign.canonical_generation
                or self._active_policy_apply_exists_in_transaction(connection, host_id)
            ):
                raise ValueError("authority rotation unavailable")
            connection.execute(
                """
                INSERT INTO trust_rotation_tokens (
                    rotation_id, token_hash, host_id, kind,
                    expected_generation, target_generation, expected_key_id,
                    target_key_id, target_public_key, activation_nonce,
                    expires_at, state, staged_at, activated_at, invalidated_at
                ) VALUES (?, ?, ?, 'authority', ?, ?, ?, ?, ?, NULL, ?, 'issued', NULL, NULL, NULL)
                """,
                (
                    rotation_id,
                    token_hash,
                    host_id,
                    campaign.canonical_generation,
                    campaign.target_generation,
                    campaign.canonical_key_id,
                    campaign.target_key_id,
                    campaign.target_public_key,
                    expires_at.isoformat(),
                ),
            )
            row = connection.execute(
                "SELECT * FROM trust_rotation_tokens WHERE rotation_id = ?",
                (rotation_id,),
            ).fetchone()
            assert row is not None
            record = self._attestation_rotation_from_row(row)
            connection.commit()
            return record
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def get_authority_rotation(self, rotation_id: str) -> TrustRotationRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM trust_rotation_tokens WHERE rotation_id = ? AND kind = 'authority'",
                (rotation_id,),
            ).fetchone()
        return self._attestation_rotation_from_row(row) if row is not None else None

    def stage_authority_rotation(
        self,
        rotation_id: str,
        token_hash: str,
        host_id: str,
        now: datetime,
        *,
        expected_generation: int,
        target_generation: int,
        expected_key_id: str,
        target_key_id: str,
        activation_nonce: bytes,
        audit_callback=None,
    ) -> TrustRotationRecord | None:
        if len(activation_nonce) != 32:
            return None
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM trust_rotation_tokens WHERE rotation_id = ? AND kind = 'authority'",
                (rotation_id,),
            ).fetchone()
            host = connection.execute(
                "SELECT * FROM hosts WHERE host_id = ?", (host_id,)
            ).fetchone()
            campaign_row = connection.execute(
                "SELECT * FROM authority_campaign_state WHERE singleton_id = 1"
            ).fetchone()
            if row is None or host is None or campaign_row is None:
                connection.rollback()
                return None
            campaign = self._authority_campaign_from_row(campaign_row)
            if (
                row["token_hash"] != token_hash
                or row["host_id"] != host_id
                or row["invalidated_at"] is not None
                or row["state"] == "aborted"
                or host["status"] in {HostStatus.DISABLED.value, HostStatus.REVOKED.value}
                or datetime.fromisoformat(str(row["expires_at"])) <= now
                or int(row["expected_generation"]) != expected_generation
                or int(row["target_generation"]) != target_generation
                or row["expected_key_id"] != expected_key_id
                or row["target_key_id"] != target_key_id
                or row["target_public_key"] is None
                or campaign.campaign_id is None
                or campaign.target_key_id != target_key_id
                or campaign.target_public_key != bytes(row["target_public_key"])
                or campaign.target_generation != target_generation
            ):
                connection.rollback()
                return None
            if row["state"] in {"staged", "activated"}:
                if row["activation_nonce"] != activation_nonce:
                    connection.rollback()
                    return None
                if row["state"] == "activated" and (
                    host["authority_key_id"] != target_key_id
                    or int(host["authority_generation"]) != target_generation
                ):
                    connection.rollback()
                    return None
                record = self._attestation_rotation_from_row(row)
                connection.rollback()
                return record
            if row["state"] != "issued" or (
                host["authority_key_id"] != expected_key_id
                or int(host["authority_generation"]) != expected_generation
            ):
                connection.rollback()
                return None
            connection.execute(
                """
                UPDATE trust_rotation_tokens
                SET activation_nonce = ?, state = 'staged', staged_at = ?
                WHERE rotation_id = ?
                """,
                (activation_nonce, now.isoformat(), rotation_id),
            )
            row = connection.execute(
                "SELECT * FROM trust_rotation_tokens WHERE rotation_id = ?",
                (rotation_id,),
            ).fetchone()
            assert row is not None
            record = self._attestation_rotation_from_row(row)
            if audit_callback is not None:
                audit_callback(connection, record)
            connection.commit()
            return record
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def activate_authority_rotation(
        self,
        rotation_id: str,
        token_hash: str,
        host_id: str,
        now: datetime,
        *,
        target_generation: int,
        target_key_id: str,
        activation_nonce: bytes,
        audit_callback=None,
    ) -> TrustRotationRecord | None:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM trust_rotation_tokens WHERE rotation_id = ? AND kind = 'authority'",
                (rotation_id,),
            ).fetchone()
            host = connection.execute(
                "SELECT * FROM hosts WHERE host_id = ?", (host_id,)
            ).fetchone()
            if row is None or host is None:
                connection.rollback()
                return None
            if (
                row["token_hash"] != token_hash
                or row["host_id"] != host_id
                or row["invalidated_at"] is not None
                or host["status"] in {HostStatus.DISABLED.value, HostStatus.REVOKED.value}
                or datetime.fromisoformat(str(row["expires_at"])) <= now
                or int(row["target_generation"]) != target_generation
                or row["target_key_id"] != target_key_id
                or row["activation_nonce"] != activation_nonce
                or row["target_public_key"] is None
            ):
                connection.rollback()
                return None
            if row["state"] == "activated":
                if (
                    host["authority_key_id"] != target_key_id
                    or int(host["authority_generation"]) != target_generation
                ):
                    connection.rollback()
                    return None
                record = self._attestation_rotation_from_row(row)
                connection.rollback()
                return record
            if (
                row["state"] != "staged"
                or host["authority_key_id"] != row["expected_key_id"]
                or int(host["authority_generation"]) != int(row["expected_generation"])
                or self._active_policy_apply_exists_in_transaction(connection, host_id)
            ):
                connection.rollback()
                return None
            campaign_row = connection.execute(
                "SELECT * FROM authority_campaign_state WHERE singleton_id = 1"
            ).fetchone()
            if campaign_row is None:
                connection.rollback()
                return None
            campaign = self._authority_campaign_from_row(campaign_row)
            if (
                campaign.campaign_id is None
                or campaign.target_key_id != target_key_id
                or campaign.target_generation != target_generation
                or campaign.target_public_key != bytes(row["target_public_key"])
            ):
                connection.rollback()
                return None
            connection.execute(
                """
                UPDATE hosts
                SET authority_key_id = ?, authority_generation = ?
                WHERE host_id = ?
                """,
                (target_key_id, target_generation, host_id),
            )
            connection.execute(
                """
                UPDATE trust_rotation_tokens
                SET state = 'activated', activated_at = ?
                WHERE rotation_id = ?
                """,
                (now.isoformat(), rotation_id),
            )
            row = connection.execute(
                "SELECT * FROM trust_rotation_tokens WHERE rotation_id = ?",
                (rotation_id,),
            ).fetchone()
            assert row is not None
            record = self._attestation_rotation_from_row(row)
            if audit_callback is not None:
                audit_callback(connection, record)
            connection.commit()
            return record
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def abort_authority_rotation(
        self,
        rotation_id: str,
        token_hash: str,
        host_id: str,
        now: datetime,
        *,
        expected_generation: int,
        target_generation: int,
        expected_key_id: str,
        audit_callback=None,
    ) -> TrustRotationRecord | None:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM trust_rotation_tokens WHERE rotation_id = ? AND kind = 'authority'",
                (rotation_id,),
            ).fetchone()
            host = connection.execute(
                "SELECT * FROM hosts WHERE host_id = ?", (host_id,)
            ).fetchone()
            if row is None or host is None:
                connection.rollback()
                return None
            if (
                row["token_hash"] != token_hash
                or row["host_id"] != host_id
                or host["status"] in {HostStatus.DISABLED.value, HostStatus.REVOKED.value}
                or datetime.fromisoformat(str(row["expires_at"])) <= now
                or int(row["expected_generation"]) != expected_generation
                or int(row["target_generation"]) != target_generation
                or row["expected_key_id"] != expected_key_id
                or row["state"] == "activated"
            ):
                connection.rollback()
                return None
            if row["state"] == "aborted":
                record = self._attestation_rotation_from_row(row)
                connection.rollback()
                return record
            if row["state"] not in {"issued", "staged"} or (
                host["authority_key_id"] != expected_key_id
                or int(host["authority_generation"]) != expected_generation
            ):
                connection.rollback()
                return None
            connection.execute(
                """
                UPDATE trust_rotation_tokens
                SET state = 'aborted', invalidated_at = ?
                WHERE rotation_id = ?
                """,
                (now.isoformat(), rotation_id),
            )
            row = connection.execute(
                "SELECT * FROM trust_rotation_tokens WHERE rotation_id = ?",
                (rotation_id,),
            ).fetchone()
            assert row is not None
            record = self._attestation_rotation_from_row(row)
            if audit_callback is not None:
                audit_callback(connection, record)
            connection.commit()
            return record
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def has_any_active_policy_apply(self) -> bool:
        with self._connect() as connection:
            return self._active_policy_apply_exists_in_transaction(connection)

    def promote_authority_campaign(
        self, campaign_id: str, now: datetime, *, audit_callback=None
    ) -> AuthorityCampaignState | None:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            self._expire_trust_rotations_in_transaction(connection, now)
            row = connection.execute(
                "SELECT * FROM authority_campaign_state WHERE singleton_id = 1"
            ).fetchone()
            if row is None:
                connection.rollback()
                return None
            campaign = self._authority_campaign_from_row(row)
            if (
                campaign.campaign_id != campaign_id
                or campaign.target_key_id is None
                or campaign.target_public_key is None
                or campaign.target_generation is None
            ):
                connection.rollback()
                return None
            outstanding = connection.execute(
                """
                SELECT 1 FROM trust_rotation_tokens
                WHERE kind = 'authority'
                  AND state IN ('issued','staged')
                  AND invalidated_at IS NULL
                LIMIT 1
                """
            ).fetchone()
            if outstanding is not None or self._active_policy_apply_exists_in_transaction(connection):
                connection.rollback()
                return None
            hosts = connection.execute(
                """
                SELECT attestation_public_key, attestation_key_id, authority_key_id,
                       authority_generation
                FROM hosts
                WHERE status NOT IN (?, ?)
                  AND (
                    attestation_public_key IS NOT NULL
                    OR attestation_key_id IS NOT NULL
                    OR authority_key_id IS NOT NULL
                  )
                """,
                (HostStatus.DISABLED.value, HostStatus.REVOKED.value),
            ).fetchall()
            for host in hosts:
                trust_values = (
                    host["attestation_public_key"],
                    host["attestation_key_id"],
                    host["authority_key_id"],
                )
                if (
                    any(value is None for value in trust_values)
                    or host["authority_key_id"] != campaign.target_key_id
                    or int(host["authority_generation"]) != campaign.target_generation
                ):
                    connection.rollback()
                    return None
            connection.execute(
                """
                UPDATE authority_campaign_state
                SET canonical_key_id = ?, canonical_generation = ?,
                    campaign_id = NULL, target_key_id = NULL,
                    target_public_key = NULL, target_generation = NULL,
                    staged_at = NULL
                WHERE singleton_id = 1
                """,
                (campaign.target_key_id, campaign.target_generation),
            )
            row = connection.execute(
                "SELECT * FROM authority_campaign_state WHERE singleton_id = 1"
            ).fetchone()
            assert row is not None
            promoted = self._authority_campaign_from_row(row)
            if audit_callback is not None:
                audit_callback(connection, promoted)
            connection.commit()
            return promoted
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
