from datetime import UTC, datetime, timedelta

import pytest

from sentinel_bs_hub.models import HostRecord, HostStatus
from sentinel_bs_hub.storage import ActivePolicyApplyConflict, SQLiteStorage


def test_storage_persists_and_reads_host(tmp_path) -> None:
    db = tmp_path / "hub.db"
    storage = SQLiteStorage(db)
    storage.initialize()
    now = datetime.now(UTC)
    host = HostRecord(
        host_id="host-1",
        hostname="os1.blackserv.eu",
        label="os1",
        agent_version="0.1.0",
        credential_hash="hash-only",
        status=HostStatus.OFFLINE,
        last_seen_at=now,
        capabilities=["ping"],
        capabilities_hash="caps-hash",
        config_revision=1,
    )

    storage.create_host(host)

    loaded = storage.get_host("host-1")
    assert loaded == host
    assert storage.list_hosts() == [host]


def test_storage_enables_wal_mode(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()

    assert storage.journal_mode() == "wal"


def test_storage_updates_runtime_and_status(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    first_seen = datetime(2026, 9, 12, 20, 0, tzinfo=UTC)
    storage.create_host(
        HostRecord(
            host_id="host-1",
            hostname="old.example",
            label=None,
            agent_version="0.1.0",
            credential_hash="hash-only",
            status=HostStatus.OFFLINE,
            last_seen_at=first_seen,
            capabilities=["ping"],
            capabilities_hash="old-hash",
            config_revision=1,
        )
    )
    seen = datetime(2026, 9, 12, 20, 5, tzinfo=UTC)

    storage.update_host_runtime(
        "host-1",
        hostname="os1.blackserv.eu",
        label="os1",
        agent_version="0.1.1",
        last_seen_at=seen,
        capabilities=["ping", "heartbeat"],
        capabilities_hash="new-hash",
        config_revision=2,
    )
    storage.set_host_status("host-1", HostStatus.ONLINE)

    loaded = storage.get_host("host-1")
    assert loaded is not None
    assert loaded.hostname == "os1.blackserv.eu"
    assert loaded.label == "os1"
    assert loaded.agent_version == "0.1.1"
    assert loaded.last_seen_at == seen
    assert loaded.capabilities == ["ping", "heartbeat"]
    assert loaded.capabilities_hash == "new-hash"
    assert loaded.config_revision == 2
    assert loaded.status is HostStatus.ONLINE


def test_policy_review_ledger_is_immutable_and_conflicts_on_stale_base(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    first = storage.create_policy_review(
        host_id="host-1", review_id="review-1", base_config_digest="a" * 64,
        desired_policy_json='{"version":1}', desired_policy_digest="b" * 64,
        desired_config_digest="c" * 64, diff_json='[{"op":"remove"}]',
        risk="no_expansion", actor_subject="owner-sub",
        created_at=datetime(2026, 9, 16, 1, 0, tzinfo=UTC),
    )
    assert first.review_id == "review-1"
    assert storage.get_policy_review("review-1") == first
    assert storage.review_matches_verified_base("review-1", "a" * 64)
    assert not storage.review_matches_verified_base("review-1", "d" * 64)
    import sqlite3
    with storage.connect() as connection:
        try:
            connection.execute("UPDATE policy_reviews SET risk='high_risk' WHERE review_id='review-1'")
        except sqlite3.IntegrityError:
            pass
        else:
            raise AssertionError("policy review ledger must be immutable")


def test_policy_apply_restart_recovery_and_explicit_unknown_reconciliation(tmp_path) -> None:
    from sentinel_bs_hub.audit import AuditLog

    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    AuditLog(storage).initialize()
    now = datetime(2026, 9, 16, 1, 0, tzinfo=UTC)
    def add(apply_id: str, status: str) -> None:
        storage.create_policy_apply(
            apply_id=apply_id, review_id="review-" + apply_id, host_id="host-1",
            expected_config_digest="a" * 64, desired_config_digest="b" * 64,
            actor_subject="owner-sub", status=status, created_at=now,
        )
    add("apply-1", "applying")
    assert storage.recover_inflight_policy_applies() == 1
    assert storage.get_policy_apply("apply-1").status == "unknown"
    assert storage.reconcile_unknown_policy_apply("apply-1", "b" * 64) == "applied_after_unknown_awaiting_owner_ack"
    assert storage.acknowledge_policy_apply("apply-1", "host-1", acknowledged_at=now)
    add("apply-2", "unknown")
    assert storage.reconcile_unknown_policy_apply("apply-2", "a" * 64) == "not_applied"
    add("apply-3", "unknown")
    assert storage.reconcile_unknown_policy_apply("apply-3", "c" * 64) == "conflict_after_unknown_awaiting_owner_resolution"
    active_conflict = storage.get_active_policy_apply_for_host("host-1")
    assert active_conflict is not None
    assert active_conflict.apply_id == "apply-3"
    assert active_conflict.status == "conflict_after_unknown_awaiting_owner_resolution"


def test_policy_apply_allows_only_one_active_mutation_per_host(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    now = datetime(2026, 9, 16, 1, 0, tzinfo=UTC)
    storage.create_policy_apply(
        apply_id="apply-a",
        review_id="review-a",
        host_id="host-1",
        expected_config_digest="a" * 64,
        desired_config_digest="b" * 64,
        actor_subject="owner-sub",
        status="applying",
        created_at=now,
    )

    try:
        storage.create_policy_apply(
            apply_id="apply-b",
            review_id="review-b",
            host_id="host-1",
            expected_config_digest="a" * 64,
            desired_config_digest="c" * 64,
            actor_subject="owner-sub",
            status="applying",
            created_at=now,
        )
    except ActivePolicyApplyConflict:
        pass
    else:
        raise AssertionError("second active policy mutation for one host must be rejected")

    storage.create_policy_apply(
        apply_id="apply-c",
        review_id="review-c",
        host_id="host-2",
        expected_config_digest="a" * 64,
        desired_config_digest="d" * 64,
        actor_subject="owner-sub",
        status="applying",
        created_at=now,
    )


def test_active_policy_apply_lookup_includes_unknown_and_owner_ack_incidents(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    now = datetime(2026, 9, 16, 2, 0, tzinfo=UTC)

    storage.create_policy_apply(
        apply_id="apply-unknown",
        review_id="review-unknown",
        host_id="host-unknown",
        expected_config_digest="a" * 64,
        desired_config_digest="b" * 64,
        actor_subject="owner-sub",
        status="unknown",
        created_at=now,
    )
    unknown = storage.get_active_policy_apply_for_host("host-unknown")
    assert unknown is not None
    assert unknown.status == "unknown"

    storage.create_policy_apply(
        apply_id="apply-awaiting-ack",
        review_id="review-awaiting-ack",
        host_id="host-awaiting-ack",
        expected_config_digest="a" * 64,
        desired_config_digest="b" * 64,
        actor_subject="owner-sub",
        status="applied_after_unknown_awaiting_owner_ack",
        created_at=now,
    )
    awaiting = storage.get_active_policy_apply_for_host("host-awaiting-ack")
    assert awaiting is not None
    assert awaiting.status == "applied_after_unknown_awaiting_owner_ack"

    storage.create_policy_apply(
        apply_id="apply-terminal",
        review_id="review-terminal",
        host_id="host-terminal",
        expected_config_digest="a" * 64,
        desired_config_digest="b" * 64,
        actor_subject="owner-sub",
        status="applied",
        created_at=now,
    )
    assert storage.get_active_policy_apply_for_host("host-terminal") is None


def test_unknown_reconciliation_preserves_append_only_transition_evidence(tmp_path) -> None:
    from sentinel_bs_hub.audit import AuditLog

    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    AuditLog(storage).initialize()
    now = datetime(2026, 9, 16, 3, 0, tzinfo=UTC)
    storage.create_policy_apply(
        apply_id="apply-history",
        review_id="review-history",
        host_id="host-history",
        expected_config_digest="a" * 64,
        desired_config_digest="b" * 64,
        actor_subject="owner-sub",
        status="applying",
        created_at=now,
    )

    assert storage.recover_inflight_policy_applies(now=now) == 1
    assert (
        storage.reconcile_unknown_policy_apply(
            "apply-history",
            "b" * 64,
            reconciled_at=now,
        )
        == "applied_after_unknown_awaiting_owner_ack"
    )

    events = storage.list_policy_apply_transitions("apply-history")
    assert [(event.from_status, event.to_status) for event in events] == [
        ("applying", "unknown"),
        ("unknown", "applied_after_unknown_awaiting_owner_ack"),
    ]
    assert events[0].observed_config_digest is None
    assert events[1].observed_config_digest == "b" * 64
    assert events[0].created_at == now
    assert events[1].created_at == now

    with storage.connect() as connection:
        try:
            connection.execute(
                "UPDATE policy_apply_transitions SET to_status='applied' WHERE apply_id='apply-history'"
            )
        except Exception:
            pass
        else:
            raise AssertionError("policy apply transition evidence must be immutable")


def test_owner_ack_incident_remains_unique_active_until_acknowledged(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    now = datetime(2026, 9, 16, 4, 0, tzinfo=UTC)
    storage.create_policy_apply(
        apply_id="apply-awaiting-ack",
        review_id="review-awaiting-ack",
        host_id="host-ack",
        expected_config_digest="a" * 64,
        desired_config_digest="b" * 64,
        actor_subject="owner-a",
        status="applied_after_unknown_awaiting_owner_ack",
        created_at=now,
    )

    try:
        storage.create_policy_apply(
            apply_id="apply-second",
            review_id="review-second",
            host_id="host-ack",
            expected_config_digest="b" * 64,
            desired_config_digest="c" * 64,
            actor_subject="owner-a",
            status="applying",
            created_at=now,
        )
    except Exception:
        pass
    else:
        raise AssertionError("awaiting owner ACK must block a second active policy apply")

    assert storage.acknowledge_policy_apply(
        "apply-awaiting-ack",
        "host-ack",
        acknowledged_at=now,
    ) is True
    assert storage.get_active_policy_apply_for_host("host-ack") is None
    assert storage.get_policy_apply("apply-awaiting-ack").status == "applied"
    events = storage.list_policy_apply_transitions("apply-awaiting-ack")
    assert events[-1].from_status == "applied_after_unknown_awaiting_owner_ack"
    assert events[-1].to_status == "applied"
    assert events[-1].observed_config_digest == "b" * 64
    assert events[-1].created_at == now


def test_owner_ack_rejects_wrong_host_or_non_ack_state(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    now = datetime(2026, 9, 16, 4, 5, tzinfo=UTC)
    storage.create_policy_apply(
        apply_id="apply-terminal",
        review_id="review-terminal",
        host_id="host-ack",
        expected_config_digest="a" * 64,
        desired_config_digest="b" * 64,
        actor_subject="owner-a",
        status="applied",
        created_at=now,
    )
    assert storage.acknowledge_policy_apply("apply-terminal", "other-host", acknowledged_at=now) is False
    assert storage.acknowledge_policy_apply("apply-terminal", "host-ack", acknowledged_at=now) is False


def test_policy_apply_state_unknown_reason_is_durable_and_not_auto_reconciled(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    now = datetime(2026, 9, 16, 5, 0, tzinfo=UTC)
    storage.create_policy_apply(
        apply_id="apply-ledger-unknown",
        review_id="review-ledger-unknown",
        host_id="host-ledger-unknown",
        expected_config_digest="a" * 64,
        desired_config_digest="b" * 64,
        actor_subject="owner-sub",
        status="applying",
        created_at=now,
    )

    assert storage.set_policy_apply_status(
        "apply-ledger-unknown",
        "unknown",
        expected_status="applying",
        uncertainty_reason="policy_apply_state_unknown",
    )
    persisted = storage.get_policy_apply("apply-ledger-unknown")
    assert persisted is not None
    assert persisted.status == "unknown"
    assert persisted.uncertainty_reason == "policy_apply_state_unknown"

    assert (
        storage.reconcile_unknown_policy_apply(
            "apply-ledger-unknown",
            "b" * 64,
            reconciled_at=now,
        )
        == "unknown"
    )
    still_unknown = storage.get_policy_apply("apply-ledger-unknown")
    assert still_unknown is not None
    assert still_unknown.status == "unknown"
    assert still_unknown.uncertainty_reason == "policy_apply_state_unknown"


def test_inflight_recovery_writes_initiating_policy_audit_atomically(tmp_path) -> None:
    from sentinel_bs_hub.audit import AuditLog

    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    now = datetime(2026, 9, 18, 0, 40, tzinfo=UTC)
    storage.create_policy_review(
        host_id="host-recovery-audit",
        review_id="review-recovery-audit",
        base_config_digest="a" * 64,
        desired_policy_json='{"version":1}',
        desired_policy_digest="c" * 64,
        desired_config_digest="b" * 64,
        diff_json='[{"domain":"capabilities","op":"change"}]',
        risk="high_risk",
        actor_subject="owner-sub",
        created_at=now,
    )
    storage.create_policy_apply(
        apply_id="apply-recovery-audit",
        review_id="review-recovery-audit",
        host_id="host-recovery-audit",
        expected_config_digest="a" * 64,
        desired_config_digest="b" * 64,
        actor_subject="owner-sub",
        status="applying",
        created_at=now,
    )

    assert storage.recover_inflight_policy_applies(now=now) == 1
    events = audit.recent(host_id="host-recovery-audit", operation="policy_apply", limit=10)
    assert len(events) == 1
    assert events[0].actor == "owner-sub"
    assert events[0].job_id == "apply-recovery-audit"
    assert events[0].correlation_id == "review-recovery-audit"
    assert events[0].result == "unknown"
    assert events[0].args_summary == {
        "changed_domains": ["capabilities"],
        "risk": "high_risk",
        "base_config_digest": "a" * 64,
        "desired_config_digest": "b" * 64,
        "terminal_error": "hub_restart_recovery",
    }


def test_inflight_recovery_rolls_back_if_recovery_audit_cannot_persist(tmp_path) -> None:
    from sentinel_bs_hub.audit import AuditLog

    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    AuditLog(storage).initialize()
    now = datetime(2026, 9, 18, 0, 41, tzinfo=UTC)
    storage.create_policy_apply(
        apply_id="apply-recovery-atomic",
        review_id="review-recovery-atomic",
        host_id="host-recovery-atomic",
        expected_config_digest="a" * 64,
        desired_config_digest="b" * 64,
        actor_subject="owner-sub",
        status="applying",
        created_at=now,
    )
    with storage.connect() as connection:
        connection.execute("DROP TABLE audit_events")

    with pytest.raises(Exception):
        storage.recover_inflight_policy_applies(now=now)
    assert storage.get_policy_apply("apply-recovery-atomic").status == "applying"
    assert storage.list_policy_apply_transitions("apply-recovery-atomic") == []


def test_live_audit_recovery_preserves_uncertainty_and_audits_review_scope(tmp_path) -> None:
    from sentinel_bs_hub.audit import AuditLog

    storage = SQLiteStorage(tmp_path / "live-recovery.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    now = datetime(2026, 9, 18, 1, 0, tzinfo=UTC)
    storage.create_policy_review(
        host_id="host-live-recovery", review_id="review-live-recovery",
        base_config_digest="a" * 64, desired_policy_json='{"version":1}',
        desired_policy_digest="c" * 64, desired_config_digest="b" * 64,
        diff_json='[{"domain":"commands","op":"change"}]',
        risk="high_risk", actor_subject="owner-sub", created_at=now,
    )
    storage.create_policy_apply(
        apply_id="apply-live-recovery", review_id="review-live-recovery",
        host_id="host-live-recovery", expected_config_digest="a" * 64,
        desired_config_digest="b" * 64, actor_subject="owner-sub",
        status="applying", created_at=now,
    )

    assert storage.recover_policy_apply_after_audit_failure(
        "apply-live-recovery",
        uncertainty_reason="policy_apply_state_unknown",
        recovered_at=now,
    )
    record = storage.get_policy_apply("apply-live-recovery")
    assert record is not None
    assert record.status == "unknown"
    assert record.uncertainty_reason == "policy_apply_state_unknown"
    events = audit.recent(host_id="host-live-recovery", operation="policy_apply", limit=10)
    assert len(events) == 1
    assert events[0].args_summary == {
        "changed_domains": ["commands"],
        "risk": "high_risk",
        "base_config_digest": "a" * 64,
        "desired_config_digest": "b" * 64,
        "terminal_error": "audit_persistence_failure",
    }


def test_divergent_reconciliation_blocks_second_apply_until_owner_resolution(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    now = datetime(2026, 9, 18, 12, 30, tzinfo=UTC)
    storage.create_policy_apply(
        apply_id="apply-divergent",
        review_id="review-divergent",
        host_id="host-divergent",
        expected_config_digest="a" * 64,
        desired_config_digest="b" * 64,
        actor_subject="owner-a",
        status="unknown",
        created_at=now,
    )
    assert storage.reconcile_unknown_policy_apply(
        "apply-divergent", "c" * 64, reconciled_at=now
    ) == "conflict_after_unknown_awaiting_owner_resolution"
    active = storage.get_active_policy_apply_for_host("host-divergent")
    assert active is not None
    assert active.status == "conflict_after_unknown_awaiting_owner_resolution"

    with pytest.raises(ActivePolicyApplyConflict):
        storage.create_policy_apply(
            apply_id="apply-second",
            review_id="review-second",
            host_id="host-divergent",
            expected_config_digest="c" * 64,
            desired_config_digest="d" * 64,
            actor_subject="owner-a",
            status="applying",
            created_at=now,
        )


def test_policy_review_persists_optional_full_config_document(tmp_path) -> None:
    from datetime import UTC, datetime
    from sentinel_bs_hub.storage import SQLiteStorage

    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    desired_config_json = '{"agent":{"label":"os2"},"allowed_commands":[],"features":{}}'

    storage.create_policy_review(
        host_id="00000000-0000-0000-0000-0000000007b0",
        review_id="00000000-0000-0000-0000-0000000007b1",
        base_attestation_digest="a" * 64,
        base_config_digest="b" * 64,
        desired_policy_json="{}",
        desired_policy_digest="c" * 64,
        desired_config_json=desired_config_json,
        desired_config_digest="d" * 64,
        diff_json="[]",
        risk="no_expansion",
        actor_subject="cf-access:owner",
        created_at=datetime.now(UTC),
    )

    record = storage.get_policy_review("00000000-0000-0000-0000-0000000007b1")
    assert record is not None
    assert record.desired_config_json == desired_config_json


def test_restart_recovered_apply_with_authorization_expiry_stays_quarantined(tmp_path) -> None:
    from sentinel_bs_hub.audit import AuditLog

    storage = SQLiteStorage(tmp_path / "restart-quarantine.db")
    storage.initialize()
    AuditLog(storage).initialize()
    now = datetime(2026, 9, 20, 16, 45, tzinfo=UTC)
    expires = now + timedelta(seconds=60)
    storage.create_policy_apply(
        apply_id="apply-restart-quarantine",
        review_id="review-restart-quarantine",
        host_id="host-restart-quarantine",
        expected_config_digest="a" * 64,
        desired_config_digest="b" * 64,
        actor_subject="owner-sub",
        status="applying",
        created_at=now,
        authorization_expires_at=expires,
    )

    assert storage.recover_inflight_policy_applies(now=now) == 1
    recovered = storage.get_policy_apply("apply-restart-quarantine")
    assert recovered is not None
    assert recovered.status == "unknown"
    assert recovered.uncertainty_reason == "policy_apply_authorization_quarantine"

    assert storage.reconcile_unknown_policy_apply(
        recovered.apply_id, "a" * 64, reconciled_at=now + timedelta(seconds=10)
    ) == "unknown"
    assert storage.get_active_policy_apply_for_host("host-restart-quarantine") is not None

    assert storage.reconcile_unknown_policy_apply(
        recovered.apply_id, "a" * 64, reconciled_at=now + timedelta(seconds=100)
    ) == "not_applied"
    assert storage.get_active_policy_apply_for_host("host-restart-quarantine") is None


def test_storage_persists_bounded_host_telemetry(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    now = datetime(2026, 9, 21, 0, 45, tzinfo=UTC)
    host = HostRecord(
        host_id="host-telemetry",
        hostname="os1.blackserv.eu",
        label="os1",
        agent_version="0.1.0",
        credential_hash="hash-only",
        telemetry={
            "os_name": "Debian GNU/Linux",
            "os_version": "12",
            "kernel_release": "6.8.12-amd64",
            "architecture": "x86_64",
            "cpu_count": 8,
            "memory_total_bytes": 8 * 1024**3,
            "memory_available_bytes": 3 * 1024**3,
            "storage_total_bytes": 100 * 1024**3,
            "storage_free_bytes": 40 * 1024**3,
            "uptime_seconds": 12345,
        },
        telemetry_updated_at=now,
    )
    storage.create_host(host)
    loaded = storage.get_host("host-telemetry")
    assert loaded is not None
    assert loaded.telemetry == host.telemetry
    assert loaded.telemetry_updated_at == now

    later = now + timedelta(seconds=30)
    storage.update_host_telemetry(
        "host-telemetry",
        telemetry={**host.telemetry, "uptime_seconds": 12375},
        updated_at=later,
    )
    refreshed = storage.get_host("host-telemetry")
    assert refreshed is not None
    assert refreshed.telemetry["uptime_seconds"] == 12375
    assert refreshed.telemetry_updated_at == later


def test_revoke_host_is_atomic_idempotent_and_consumes_trust_migration_tokens(tmp_path) -> None:
    from datetime import UTC, datetime, timedelta

    from sentinel_bs_hub.enrollment import EnrollmentService, secret_hash
    from sentinel_bs_hub.models import HostStatus

    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    enrollment = EnrollmentService(storage, authority_public_key=b"\x11" * 32)
    identity = enrollment.enroll(enrollment.create_token(), "os1", "0.1.0")
    migration = enrollment.create_trust_migration_token(identity.host_id)
    revoked_at = datetime(2026, 9, 21, 2, 0, tzinfo=UTC)
    tombstone_hash = secret_hash("revoked-host-credential-tombstone")

    assert storage.revoke_host(
        identity.host_id,
        revoked_credential_hash=tombstone_hash,
        revoked_at=revoked_at,
    ) is True
    host = storage.get_host(identity.host_id)
    assert host is not None
    assert host.status is HostStatus.REVOKED
    assert host.credential_hash == tombstone_hash

    with storage.connect() as connection:
        row = connection.execute(
            "SELECT consumed_at FROM trust_migration_tokens WHERE token_hash = ?",
            (secret_hash(migration),),
        ).fetchone()
    assert row is not None
    assert row["consumed_at"] == revoked_at.isoformat()

    assert storage.revoke_host(
        identity.host_id,
        revoked_credential_hash=secret_hash("must-not-replace-tombstone"),
        revoked_at=revoked_at + timedelta(seconds=1),
    ) is False
    assert storage.get_host(identity.host_id).credential_hash == tombstone_hash

    assert storage.revoke_host(
        "missing-host",
        revoked_credential_hash=tombstone_hash,
        revoked_at=revoked_at,
    ) is False



def _insert_bound_rotation_host(
    storage: SQLiteStorage,
    host_id: str,
    *,
    status: HostStatus = HostStatus.OFFLINE,
) -> tuple[bytes, str, str]:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    current = Ed25519PrivateKey.from_private_bytes(b"\x31" * 32)
    public = current.public_key().public_bytes_raw()
    key_id = key_id_for_public_key(current.public_key())
    authority_id = "ed25519-sha256:" + "42" * 32
    storage.create_host(
        HostRecord(
            host_id=host_id,
            hostname="rotation.example",
            label=None,
            agent_version="0.1.0",
            credential_hash="55" * 32,
            status=status,
            capabilities=[],
            capabilities_hash="caps",
            config_revision=1,
        )
    )
    with storage.connect() as connection:
        connection.execute(
            """
            UPDATE hosts
            SET attestation_public_key = ?, attestation_key_id = ?, authority_key_id = ?,
                attestation_generation = 1, authority_generation = 1
            WHERE host_id = ?
            """,
            (public, key_id, authority_id, host_id),
        )
    return public, key_id, authority_id


def test_trust_generation_migration_backfills_only_complete_existing_bindings(tmp_path) -> None:
    import json
    import sqlite3

    db = tmp_path / "legacy-trust.db"
    connection = sqlite3.connect(db)
    connection.execute(
        """
        CREATE TABLE hosts (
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
            authority_key_id TEXT
        )
        """
    )
    common = (
        "legacy.example",
        None,
        "0.1.0",
        "11" * 32,
        HostStatus.OFFLINE.value,
        None,
        json.dumps([]),
        "caps",
        1,
        "{}",
        None,
    )
    connection.execute(
        "INSERT INTO hosts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "bound-host",
            *common,
            b"\x21" * 32,
            "ed25519-sha256:" + "22" * 32,
            "ed25519-sha256:" + "23" * 32,
        ),
    )
    connection.execute(
        "INSERT INTO hosts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("unbound-host", *common, None, None, None),
    )
    connection.execute(
        "INSERT INTO hosts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "partial-host",
            *common,
            b"\x24" * 32,
            None,
            "ed25519-sha256:" + "25" * 32,
        ),
    )
    connection.commit()
    connection.close()

    storage = SQLiteStorage(db)
    storage.initialize()

    bound = storage.get_host_trust("bound-host")
    assert bound is not None
    assert bound.attestation_generation == 1
    assert bound.authority_generation == 1
    assert storage.get_host_trust("unbound-host") is None
    with storage.connect() as connection:
        unbound = connection.execute(
            "SELECT attestation_generation, authority_generation FROM hosts WHERE host_id='unbound-host'"
        ).fetchone()
        partial = connection.execute(
            "SELECT attestation_generation, authority_generation FROM hosts WHERE host_id='partial-host'"
        ).fetchone()
    assert tuple(unbound) == (0, 0)
    assert tuple(partial) == (0, 0)
    with pytest.raises(RuntimeError, match="partial host trust binding"):
        storage.get_host_trust("partial-host")


def test_attestation_rotation_storage_stages_activates_and_retries_exactly(tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    storage = SQLiteStorage(tmp_path / "rotation.db")
    storage.initialize()
    host_id = "00000000-0000-4000-8000-000000000201"
    _, current_key_id, _ = _insert_bound_rotation_host(storage, host_id)
    now = datetime(2026, 9, 21, 19, 0, tzinfo=UTC)
    expires = now + timedelta(seconds=600)
    rotation_id = "00000000-0000-4000-8000-000000000202"
    token_hash = "61" * 32

    trust = storage.create_attestation_rotation(rotation_id, token_hash, host_id, expires)
    assert trust.attestation_generation == 1
    assert trust.authority_generation == 1
    issued = storage.get_attestation_rotation(rotation_id)
    assert issued is not None
    assert issued.state == "issued"
    assert issued.expected_generation == 1
    assert issued.target_generation == 2
    assert issued.expected_key_id == current_key_id

    target = Ed25519PrivateKey.from_private_bytes(b"\x32" * 32)
    target_public = target.public_key().public_bytes_raw()
    target_key_id = key_id_for_public_key(target.public_key())
    activation_nonce = b"\x77" * 32

    staged = storage.stage_attestation_rotation(
        rotation_id,
        token_hash,
        host_id,
        now,
        expected_generation=1,
        target_generation=2,
        expected_key_id=current_key_id,
        target_key_id=target_key_id,
        target_public_key=target_public,
        activation_nonce=activation_nonce,
    )
    assert staged is not None
    assert staged.state == "staged"
    assert staged.target_key_id == target_key_id
    assert staged.target_public_key == target_public
    assert staged.activation_nonce == activation_nonce
    assert storage.stage_attestation_rotation(
        rotation_id,
        token_hash,
        host_id,
        now + timedelta(seconds=1),
        expected_generation=1,
        target_generation=2,
        expected_key_id=current_key_id,
        target_key_id=target_key_id,
        target_public_key=target_public,
        activation_nonce=activation_nonce,
    ) == staged

    activated = storage.activate_attestation_rotation(
        rotation_id,
        token_hash,
        host_id,
        now + timedelta(seconds=2),
        target_generation=2,
        target_key_id=target_key_id,
        activation_nonce=activation_nonce,
    )
    assert activated is not None
    assert activated.state == "activated"
    trust_after = storage.get_host_trust(host_id)
    assert trust_after is not None
    assert trust_after.attestation_public_key == target_public
    assert trust_after.attestation_key_id == target_key_id
    assert trust_after.attestation_generation == 2
    assert trust_after.authority_generation == 1
    assert storage.activate_attestation_rotation(
        rotation_id,
        token_hash,
        host_id,
        now + timedelta(seconds=3),
        target_generation=2,
        target_key_id=target_key_id,
        activation_nonce=activation_nonce,
    ) == activated


def test_attestation_rotation_storage_rejects_mismatch_replay_and_expired_retry(tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    storage = SQLiteStorage(tmp_path / "rotation-reject.db")
    storage.initialize()
    host_id = "00000000-0000-4000-8000-000000000211"
    _, current_key_id, _ = _insert_bound_rotation_host(storage, host_id)
    now = datetime(2026, 9, 21, 19, 10, tzinfo=UTC)
    expires = now + timedelta(seconds=10)
    rotation_id = "00000000-0000-4000-8000-000000000212"
    token_hash = "71" * 32
    storage.create_attestation_rotation(rotation_id, token_hash, host_id, expires)
    target = Ed25519PrivateKey.from_private_bytes(b"\x33" * 32)
    target_public = target.public_key().public_bytes_raw()
    target_key_id = key_id_for_public_key(target.public_key())
    nonce = b"\x78" * 32

    assert storage.stage_attestation_rotation(
        rotation_id,
        token_hash,
        host_id,
        now,
        expected_generation=2,
        target_generation=3,
        expected_key_id=current_key_id,
        target_key_id=target_key_id,
        target_public_key=target_public,
        activation_nonce=nonce,
    ) is None
    assert storage.stage_attestation_rotation(
        rotation_id,
        token_hash,
        host_id,
        now,
        expected_generation=1,
        target_generation=2,
        expected_key_id=current_key_id,
        target_key_id=target_key_id,
        target_public_key=target_public,
        activation_nonce=nonce,
    ) is not None
    assert storage.activate_attestation_rotation(
        rotation_id,
        token_hash,
        host_id,
        now + timedelta(seconds=1),
        target_generation=2,
        target_key_id=target_key_id,
        activation_nonce=b"\x79" * 32,
    ) is None
    assert storage.activate_attestation_rotation(
        rotation_id,
        token_hash,
        host_id,
        now + timedelta(seconds=1),
        target_generation=2,
        target_key_id=target_key_id,
        activation_nonce=nonce,
    ) is not None
    assert storage.activate_attestation_rotation(
        rotation_id,
        token_hash,
        host_id,
        expires + timedelta(seconds=1),
        target_generation=2,
        target_key_id=target_key_id,
        activation_nonce=nonce,
    ) is None
    assert storage.stage_attestation_rotation(
        rotation_id,
        token_hash,
        host_id,
        expires + timedelta(seconds=1),
        expected_generation=1,
        target_generation=2,
        expected_key_id=current_key_id,
        target_key_id=target_key_id,
        target_public_key=target_public,
        activation_nonce=nonce,
    ) is None


def test_attestation_rotation_revoke_invalidates_pending_state(tmp_path) -> None:
    from sentinel_bs_hub.enrollment import secret_hash

    storage = SQLiteStorage(tmp_path / "rotation-revoke.db")
    storage.initialize()
    host_id = "00000000-0000-4000-8000-000000000221"
    _insert_bound_rotation_host(storage, host_id)
    now = datetime(2026, 9, 21, 19, 20, tzinfo=UTC)
    rotation_id = "00000000-0000-4000-8000-000000000222"
    storage.create_attestation_rotation(rotation_id, "81" * 32, host_id, now + timedelta(seconds=60))

    assert storage.revoke_host(
        host_id,
        revoked_credential_hash=secret_hash("rotation-revoked"),
        revoked_at=now,
    ) is True
    record = storage.get_attestation_rotation(rotation_id)
    assert record is not None
    assert record.state == "aborted"
    assert record.invalidated_at == now



def test_authority_campaign_storage_stages_per_host_and_activates_generation(tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    storage = SQLiteStorage(tmp_path / "authority-campaign.db")
    storage.initialize()
    host_a = "00000000-0000-4000-8000-000000000301"
    host_b = "00000000-0000-4000-8000-000000000302"
    _, _, old_authority_id = _insert_bound_rotation_host(storage, host_a)
    _insert_bound_rotation_host(storage, host_b)

    state = storage.ensure_authority_state(old_authority_id)
    assert state.canonical_key_id == old_authority_id
    assert state.canonical_generation == 1
    assert state.campaign_id is None

    target = Ed25519PrivateKey.from_private_bytes(b"\x44" * 32)
    target_public = target.public_key().public_bytes_raw()
    target_id = key_id_for_public_key(target.public_key())
    staged_at = datetime(2026, 9, 21, 20, 0, tzinfo=UTC)
    campaign_id = "00000000-0000-4000-8000-000000000303"
    state = storage.stage_authority_campaign(
        campaign_id,
        target_id,
        target_public,
        2,
        staged_at,
    )
    assert state.campaign_id == campaign_id
    assert state.target_key_id == target_id
    assert state.target_public_key == target_public
    assert state.target_generation == 2

    rotation_id = "00000000-0000-4000-8000-000000000304"
    now = staged_at + timedelta(seconds=1)
    record = storage.create_authority_rotation(
        rotation_id,
        "91" * 32,
        host_a,
        now + timedelta(seconds=60),
        now=now,
    )
    assert record.state == "issued"
    assert record.expected_key_id == old_authority_id
    assert record.expected_generation == 1
    assert record.target_key_id == target_id
    assert record.target_public_key == target_public
    assert record.target_generation == 2

    nonce = b"\x55" * 32
    staged = storage.stage_authority_rotation(
        rotation_id,
        "91" * 32,
        host_a,
        now + timedelta(seconds=1),
        expected_generation=1,
        target_generation=2,
        expected_key_id=old_authority_id,
        target_key_id=target_id,
        activation_nonce=nonce,
    )
    assert staged is not None
    assert staged.state == "staged"
    assert staged.activation_nonce == nonce
    assert storage.stage_authority_rotation(
        rotation_id,
        "91" * 32,
        host_a,
        now + timedelta(seconds=2),
        expected_generation=1,
        target_generation=2,
        expected_key_id=old_authority_id,
        target_key_id=target_id,
        activation_nonce=nonce,
    ) == staged

    activated = storage.activate_authority_rotation(
        rotation_id,
        "91" * 32,
        host_a,
        now + timedelta(seconds=3),
        target_generation=2,
        target_key_id=target_id,
        activation_nonce=nonce,
    )
    assert activated is not None
    assert activated.state == "activated"
    trust_a = storage.get_host_trust(host_a)
    trust_b = storage.get_host_trust(host_b)
    assert trust_a is not None and trust_b is not None
    assert trust_a.authority_key_id == target_id
    assert trust_a.authority_generation == 2
    assert trust_b.authority_key_id == old_authority_id
    assert trust_b.authority_generation == 1
    assert trust_a.attestation_key_id != ""


def test_authority_rotation_expiry_cleanup_and_promotion_gates(tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    storage = SQLiteStorage(tmp_path / "authority-promotion.db")
    storage.initialize()
    host_a = "00000000-0000-4000-8000-000000000311"
    host_b = "00000000-0000-4000-8000-000000000312"
    _, _, old_id = _insert_bound_rotation_host(storage, host_a)
    _insert_bound_rotation_host(storage, host_b)
    storage.ensure_authority_state(old_id)
    target = Ed25519PrivateKey.from_private_bytes(b"\x45" * 32)
    target_public = target.public_key().public_bytes_raw()
    target_id = key_id_for_public_key(target.public_key())
    now = datetime(2026, 9, 21, 20, 10, tzinfo=UTC)
    campaign_id = "00000000-0000-4000-8000-000000000313"
    storage.stage_authority_campaign(campaign_id, target_id, target_public, 2, now)

    expired_id = "00000000-0000-4000-8000-000000000314"
    storage.create_authority_rotation(
        expired_id, "92" * 32, host_a, now + timedelta(seconds=1), now=now
    )
    fresh_id = "00000000-0000-4000-8000-000000000315"
    fresh = storage.create_authority_rotation(
        fresh_id,
        "93" * 32,
        host_a,
        now + timedelta(seconds=120),
        now=now + timedelta(seconds=2),
    )
    assert fresh.state == "issued"
    expired = storage.get_authority_rotation(expired_id)
    assert expired is not None
    assert expired.state == "aborted"
    assert expired.invalidated_at == now + timedelta(seconds=2)

    assert storage.promote_authority_campaign(campaign_id, now + timedelta(seconds=3)) is None

    with storage.connect() as connection:
        connection.execute(
            "UPDATE trust_rotation_tokens SET state='aborted', invalidated_at=? WHERE rotation_id=?",
            ((now + timedelta(seconds=4)).isoformat(), fresh_id),
        )
        connection.execute(
            "UPDATE hosts SET authority_key_id=?, authority_generation=2 WHERE host_id IN (?,?)",
            (target_id, host_a, host_b),
        )

    storage.create_policy_apply(
        apply_id="00000000-0000-4000-8000-000000000316",
        review_id="00000000-0000-4000-8000-000000000317",
        host_id=host_a,
        expected_config_digest="11" * 32,
        desired_config_digest="22" * 32,
        actor_subject="owner",
        status="unknown",
        created_at=now + timedelta(seconds=5),
    )
    assert storage.has_any_active_policy_apply() is True
    assert storage.promote_authority_campaign(campaign_id, now + timedelta(seconds=6)) is None
    storage.set_policy_apply_status(
        "00000000-0000-4000-8000-000000000316", "failed", expected_status="unknown"
    )
    assert storage.has_any_active_policy_apply() is False

    promoted = storage.promote_authority_campaign(campaign_id, now + timedelta(seconds=7))
    assert promoted is not None
    assert promoted.canonical_key_id == target_id
    assert promoted.canonical_generation == 2
    assert promoted.campaign_id is None


def test_authority_rotation_and_policy_apply_are_transactionally_fenced(tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    def prepared_storage(name: str):
        storage = SQLiteStorage(tmp_path / name)
        storage.initialize()
        host_id = "00000000-0000-4000-8000-000000000321"
        _, _, old_id = _insert_bound_rotation_host(storage, host_id)
        storage.ensure_authority_state(old_id)
        target = Ed25519PrivateKey.from_private_bytes(b"\x46" * 32)
        target_public = target.public_key().public_bytes_raw()
        target_id = key_id_for_public_key(target.public_key())
        now = datetime(2026, 9, 21, 20, 20, tzinfo=UTC)
        storage.stage_authority_campaign(
            "00000000-0000-4000-8000-000000000322",
            target_id,
            target_public,
            2,
            now,
        )
        rotation_id = "00000000-0000-4000-8000-000000000323"
        storage.create_authority_rotation(
            rotation_id, "94" * 32, host_id, now + timedelta(seconds=120), now=now
        )
        nonce = b"\x56" * 32
        assert storage.stage_authority_rotation(
            rotation_id,
            "94" * 32,
            host_id,
            now + timedelta(seconds=1),
            expected_generation=1,
            target_generation=2,
            expected_key_id=old_id,
            target_key_id=target_id,
            activation_nonce=nonce,
        ) is not None
        return storage, host_id, old_id, target_id, rotation_id, nonce, now

    storage, host_id, old_id, target_id, rotation_id, nonce, now = prepared_storage(
        "authority-race-apply-first.db"
    )
    # An outstanding authority rotation fences new ordinary apply before dispatch.
    with pytest.raises(ActivePolicyApplyConflict):
        storage.create_policy_apply(
            apply_id="00000000-0000-4000-8000-000000000324",
            review_id="00000000-0000-4000-8000-000000000325",
            host_id=host_id,
            expected_config_digest="11" * 32,
            desired_config_digest="22" * 32,
            actor_subject="owner",
            status="applying",
            created_at=now + timedelta(seconds=2),
            expected_authority_key_id=old_id,
        )

    # Legacy/direct storage caller can still create an active apply; activation then refuses.
    storage.create_policy_apply(
        apply_id="00000000-0000-4000-8000-000000000326",
        review_id="00000000-0000-4000-8000-000000000327",
        host_id=host_id,
        expected_config_digest="11" * 32,
        desired_config_digest="22" * 32,
        actor_subject="owner",
        status="applying",
        created_at=now + timedelta(seconds=3),
    )
    assert storage.activate_authority_rotation(
        rotation_id,
        "94" * 32,
        host_id,
        now + timedelta(seconds=4),
        target_generation=2,
        target_key_id=target_id,
        activation_nonce=nonce,
    ) is None

    storage2, host_id2, old_id2, target_id2, rotation_id2, nonce2, now2 = prepared_storage(
        "authority-race-rotation-first.db"
    )
    assert storage2.activate_authority_rotation(
        rotation_id2,
        "94" * 32,
        host_id2,
        now2 + timedelta(seconds=2),
        target_generation=2,
        target_key_id=target_id2,
        activation_nonce=nonce2,
    ) is not None
    with pytest.raises(ActivePolicyApplyConflict):
        storage2.create_policy_apply(
            apply_id="00000000-0000-4000-8000-000000000328",
            review_id="00000000-0000-4000-8000-000000000329",
            host_id=host_id2,
            expected_config_digest="11" * 32,
            desired_config_digest="22" * 32,
            actor_subject="owner",
            status="applying",
            created_at=now2 + timedelta(seconds=3),
            expected_authority_key_id=old_id2,
        )


def test_authority_campaign_bootstrap_rejects_mixed_nonterminal_trust(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "authority-bootstrap-mixed.db")
    storage.initialize()
    host_a = "00000000-0000-4000-8000-000000000331"
    host_b = "00000000-0000-4000-8000-000000000332"
    _, _, old_id = _insert_bound_rotation_host(storage, host_a)
    _insert_bound_rotation_host(storage, host_b)
    with storage.connect() as connection:
        connection.execute(
            "UPDATE hosts SET authority_key_id=?, authority_generation=2 WHERE host_id=?",
            ("ed25519-sha256:" + "99" * 32, host_b),
        )
    with pytest.raises(ValueError, match="authority state"):
        storage.ensure_authority_state(old_id)



def test_attestation_rotation_create_aborts_expired_row_before_new_insert(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "attestation-expiry-cleanup.db")
    storage.initialize()
    host_id = "00000000-0000-4000-8000-000000000341"
    _insert_bound_rotation_host(storage, host_id)
    now = datetime(2026, 9, 21, 21, 10, tzinfo=UTC)
    first_id = "00000000-0000-4000-8000-000000000342"
    second_id = "00000000-0000-4000-8000-000000000343"

    storage.create_attestation_rotation(
        first_id,
        "95" * 32,
        host_id,
        now + timedelta(seconds=1),
        now=now,
    )
    storage.create_attestation_rotation(
        second_id,
        "96" * 32,
        host_id,
        now + timedelta(seconds=120),
        now=now + timedelta(seconds=2),
    )

    expired = storage.get_attestation_rotation(first_id)
    fresh = storage.get_attestation_rotation(second_id)
    assert expired is not None and fresh is not None
    assert expired.state == "aborted"
    assert expired.invalidated_at == now + timedelta(seconds=2)
    assert fresh.state == "issued"
