from sentinel_bs_shared.policy_control import PolicyDocumentV1
from sentinel_bs_hub.policy_control import classify_policy_risk

def p(**kw): return PolicyDocumentV1(**kw)

def test_risk_no_expansion_for_equal_or_restrictive_changes():
    base=p(allowed_commands=['hostname','uptime'])
    assert classify_policy_risk(base,base)=='no_expansion'
    assert classify_policy_risk(base,p(allowed_commands=['hostname']))=='no_expansion'

def test_risk_expands_for_command_feature_and_limit_increase():
    base=p(allowed_commands=['hostname'])
    assert classify_policy_risk(base,p(allowed_commands=['hostname','uptime']))=='expands_access'
    assert classify_policy_risk(p(),p(features={'exec':True}))=='expands_access'
    assert classify_policy_risk(p(),p(limits={'max_parallel_jobs':3}))=='expands_access'

def test_risk_high_for_privileged_or_broad_rw_root():
    base=p()
    assert classify_policy_risk(base,p(allowed_commands=[{'command':'systemctl','privileged':True}]))=='high_risk'
    assert classify_policy_risk(base,p(file_ops={'paths':[{'path':'/','access':'rw'}]}))=='high_risk'



import pytest


@pytest.mark.asyncio
async def test_unknown_apply_reconciles_from_fresh_root_attestation_without_replay(tmp_path) -> None:
    from datetime import UTC, datetime
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.enrollment import EnrollmentService
    from sentinel_bs_hub.policy_control import PolicyControlService
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, PolicyDocumentV1, sha256_digest
    from sentinel_bs_shared.policy_crypto import (
        PolicyStateAttestationSignedV1,
        key_id_for_public_key,
        sign_model,
    )
    from sentinel_bs_shared.protocol import PolicyStateAttestationPayloadV1

    now = 2_000_000_000
    authority = Ed25519PrivateKey.generate()
    attestation = Ed25519PrivateKey.generate()
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    authority_public = authority.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    attestation_public = attestation.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    enrollment = EnrollmentService(storage, authority_public_key=authority_public)
    token = enrollment.create_token()
    enrolled = enrollment.enroll(
        token,
        "pilot.blackserv.local",
        "0.2.0",
        attestation_public_key=attestation_public,
        attestation_key_id=key_id_for_public_key(attestation.public_key()),
    )
    current = AgentConfigV1.model_validate(
        {
            "agent": {"label": "pilot"},
            "allowed_commands": [],
            "features": {"heartbeat": True},
        }
    )
    current_policy = PolicyDocumentV1.model_validate(
        current.model_dump(mode="json", exclude={"agent"})
    )
    storage.create_policy_apply(
        apply_id="00000000-0000-0000-0000-000000000901",
        review_id="00000000-0000-0000-0000-000000000902",
        host_id=enrolled.host_id,
        expected_config_digest="a" * 64,
        desired_config_digest=sha256_digest(current),
        actor_subject="cf-access:owner-sub",
        status="unknown",
        created_at=datetime.fromtimestamp(now - 5, tz=UTC),
    )

    class Sessions:
        def supports(self, host_id: str, feature: str) -> bool:
            return host_id == enrolled.host_id and feature == "policy_manager_v1"

        async def request_policy_state(self, host_id, challenge, timeout=10.0):
            assert host_id == enrolled.host_id
            signed = PolicyStateAttestationSignedV1(
                host_id=host_id,
                challenge_id=challenge.challenge_id,
                nonce_b64u=challenge.nonce_b64u,
                attestation_key_id=key_id_for_public_key(attestation.public_key()),
                config_digest=sha256_digest(current),
                policy_digest=sha256_digest(current_policy),
                config_document=current,
                issued_at=now,
            )
            return PolicyStateAttestationPayloadV1(
                challenge_id=challenge.challenge_id,
                attestation=sign_model(
                    attestation,
                    signed,
                    key_id=key_id_for_public_key(attestation.public_key()),
                ),
            )

        async def request_policy_apply(self, *args, **kwargs):
            raise AssertionError("unknown apply must never be replayed")

    service = PolicyControlService(storage, Sessions(), authority)
    reconciled = await service.reconcile_unknown_for_host(enrolled.host_id, now=now)

    assert reconciled == [
        (
            "00000000-0000-0000-0000-000000000901",
            "applied_after_unknown_awaiting_owner_ack",
        )
    ]
    assert storage.get_policy_apply(
        "00000000-0000-0000-0000-000000000901"
    ).status == "applied_after_unknown_awaiting_owner_ack"


@pytest.mark.asyncio
async def test_review_rejects_privileged_unrestricted_command_while_legacy_rollback_is_supported(monkeypatch) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.policy_control import (
        PolicyControlService,
        PolicyControlUnavailable,
        VerifiedPolicyState,
    )
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest

    class Storage:
        def create_policy_review(self, **kwargs):
            return None

    current = AgentConfigV1()
    current_policy = PolicyDocumentV1.model_validate(
        current.model_dump(mode="json", exclude={"agent"})
    )
    state = VerifiedPolicyState(
        host_id="00000000-0000-0000-0000-000000000abc",
        config_digest=sha256_digest(current),
        policy_digest=sha256_digest(current_policy),
        config_document=current,
        policy_document=current_policy,
        attestation_digest="a" * 64,
        attested_at=2_000_000_000,
    )
    service = PolicyControlService(Storage(), object(), Ed25519PrivateKey.generate())

    async def fake_attest(host_id: str, *, now: int | None = None):
        return state

    monkeypatch.setattr(service, "attest", fake_attest)
    desired = PolicyDocumentV1.model_validate(
        {
            "allowed_commands": [
                {
                    "command": "systemctl",
                    "allowed_subcommands": None,
                    "privileged": True,
                }
            ]
        }
    )

    with pytest.raises(PolicyControlUnavailable, match="rollback"):
        await service.review(
            state.host_id,
            desired,
            "cf-access:owner",
            now=2_000_000_000,
        )


@pytest.mark.asyncio
async def test_apply_rejects_stored_privileged_unrestricted_policy_for_legacy_rollback(monkeypatch) -> None:
    from datetime import UTC, datetime
    from types import SimpleNamespace

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.policy_control import (
        PolicyControlService,
        PolicyControlUnavailable,
        VerifiedPolicyState,
        _diff_json,
        classify_policy_risk,
        semantic_policy_diff,
    )
    from sentinel_bs_shared.policy_control import AgentConfigV1, canonical_bytes, sha256_digest

    host_id = "00000000-0000-0000-0000-000000000abd"
    actor = "cf-access:owner"
    review_id = "00000000-0000-0000-0000-000000000abe"
    current = AgentConfigV1()
    current_policy = PolicyDocumentV1.model_validate(
        current.model_dump(mode="json", exclude={"agent"})
    )
    desired = PolicyDocumentV1.model_validate(
        {
            "allowed_commands": [
                {
                    "command": "systemctl",
                    "allowed_subcommands": None,
                    "privileged": True,
                }
            ]
        }
    )
    desired_config = AgentConfigV1.model_validate(
        {**desired.model_dump(mode="json"), "agent": current.agent.model_dump(mode="json")}
    )
    state = VerifiedPolicyState(
        host_id=host_id,
        config_digest=sha256_digest(current),
        policy_digest=sha256_digest(current_policy),
        config_document=current,
        policy_document=current_policy,
        attestation_digest="a" * 64,
        attested_at=2_000_000_000,
    )
    record = SimpleNamespace(
        review_id=review_id,
        host_id=host_id,
        actor_subject=actor,
        base_attestation_digest=state.attestation_digest,
        base_config_digest=state.config_digest,
        desired_policy_json=canonical_bytes(desired).decode("utf-8"),
        desired_policy_digest=sha256_digest(desired),
        desired_config_digest=sha256_digest(desired_config),
        diff_json=_diff_json(semantic_policy_diff(current_policy, desired)),
        risk=classify_policy_risk(current_policy, desired),
        confirmation_digest=None,
        confirmation_expires_at=None,
        created_at=datetime.fromtimestamp(2_000_000_000, tz=UTC),
    )

    class Storage:
        def get_policy_review(self, candidate_review_id: str):
            return record if candidate_review_id == review_id else None

        def create_policy_apply(self, **kwargs):
            raise AssertionError("rollback-incompatible stale review must not be applied")

    service = PolicyControlService(Storage(), object(), Ed25519PrivateKey.generate())

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        assert candidate_host_id == host_id
        return state

    monkeypatch.setattr(service, "attest", fake_attest)

    with pytest.raises(PolicyControlUnavailable, match="rollback"):
        await service.apply(host_id, review_id, actor, now=2_000_000_000)


def test_risk_high_when_privileged_service_unit_changes() -> None:
    base = p(
        services={
            "app": {
                "unit": "app.service",
                "actions": ["restart", "status"],
                "privileged": True,
            }
        }
    )
    desired = p(
        services={
            "app": {
                "unit": "other.service",
                "actions": ["restart", "status"],
                "privileged": True,
            }
        }
    )

    assert classify_policy_risk(base, desired) == "high_risk"


def test_risk_high_for_any_read_to_write_expansion_and_boot_root() -> None:
    base = p(file_ops={"paths": [{"path": "/tmp/data", "access": "r"}]})
    upgraded = p(file_ops={"paths": [{"path": "/tmp/data", "access": "rw"}]})
    assert classify_policy_risk(base, upgraded) == "high_risk"

    assert classify_policy_risk(
        p(),
        p(file_ops={"paths": [{"path": "/boot", "access": "rw"}]}),
    ) == "high_risk"


@pytest.mark.asyncio
async def test_hub_attestation_accepts_agent_30_seconds_behind() -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.policy_control import PolicyControlService
    from sentinel_bs_hub.storage import HostTrustBinding
    from sentinel_bs_shared.policy_control import AgentConfigV1, PolicyDocumentV1, sha256_digest
    from sentinel_bs_shared.policy_crypto import (
        PolicyStateAttestationSignedV1,
        key_id_for_public_key,
        sign_model,
    )
    from sentinel_bs_shared.protocol import PolicyStateAttestationPayloadV1

    host_id = "00000000-0000-0000-0000-000000000711"
    now = 2_000_000_000
    authority = Ed25519PrivateKey.generate()
    attestation = Ed25519PrivateKey.generate()
    current = AgentConfigV1()
    policy = PolicyDocumentV1.model_validate(
        current.model_dump(mode="json", exclude={"agent"})
    )
    trust = HostTrustBinding(
        host_id,
        attestation.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        ),
        key_id_for_public_key(attestation.public_key()),
        key_id_for_public_key(authority.public_key()),
    )

    class Storage:
        def get_host_trust(self, candidate_host_id):
            return trust if candidate_host_id == host_id else None

    class Sessions:
        def supports(self, candidate_host_id, feature):
            return candidate_host_id == host_id and feature == "policy_manager_v1"

        async def request_policy_state(self, candidate_host_id, challenge, timeout=10.0):
            signed = PolicyStateAttestationSignedV1(
                host_id=host_id,
                challenge_id=challenge.challenge_id,
                nonce_b64u=challenge.nonce_b64u,
                attestation_key_id=trust.attestation_key_id,
                config_digest=sha256_digest(current),
                policy_digest=sha256_digest(policy),
                config_document=current,
                issued_at=now - 30,
            )
            return PolicyStateAttestationPayloadV1(
                challenge_id=challenge.challenge_id,
                attestation=sign_model(
                    attestation,
                    signed,
                    key_id=trust.attestation_key_id,
                ),
            )

    service = PolicyControlService(Storage(), Sessions(), authority)
    state = await service.attest(host_id, now=now)
    assert state.attested_at == now - 30


@pytest.mark.asyncio
async def test_concurrent_apply_insert_race_returns_bounded_conflict(tmp_path, monkeypatch) -> None:
    import asyncio
    from datetime import UTC, datetime
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.policy_control import (
        PolicyApplyOutcome,
        PolicyControlService,
        VerifiedPolicyState,
    )
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, PolicyDocumentV1, sha256_digest

    now = 2_000_000_000
    host_id = "00000000-0000-0000-0000-000000000111"
    actor = "cf-access:owner-sub"
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    current = AgentConfigV1.model_validate(
        {
            "agent": {"label": "pilot"},
            "features": {"heartbeat": True},
        }
    )
    current_policy = PolicyDocumentV1.model_validate(
        current.model_dump(mode="json", exclude={"agent"})
    )
    state = VerifiedPolicyState(
        host_id=host_id,
        config_digest=sha256_digest(current),
        policy_digest=sha256_digest(current_policy),
        config_document=current,
        policy_document=current_policy,
        attestation_digest="a" * 64,
        attested_at=now,
    )
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate())

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        assert candidate_host_id == host_id
        return state

    monkeypatch.setattr(service, "attest", fake_attest)
    review = await service.review(host_id, current_policy, actor, now=now)

    entered = asyncio.Event()
    release = asyncio.Event()

    async def blocked_apply(*args, **kwargs):
        entered.set()
        await release.wait()
        return PolicyApplyOutcome("applied", state.config_digest)

    monkeypatch.setattr(service.coordinator, "apply", blocked_apply)
    first_task = asyncio.create_task(
        service.apply(host_id, review.review_id, actor, now=now)
    )
    await entered.wait()

    second = await service.apply(host_id, review.review_id, actor, now=now)
    assert second.status == "conflict"
    assert second.observed_config_digest == state.config_digest

    release.set()
    first = await first_task
    assert first.status == "applied"


@pytest.mark.asyncio
async def test_service_persists_same_session_expected_digest_as_not_applied(tmp_path, monkeypatch) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.policy_control import PolicyApplyOutcome, PolicyControlService, VerifiedPolicyState
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest

    now = 2_000_000_000
    host_id = "00000000-0000-0000-0000-000000000211"
    actor = "cf-access:owner-sub"
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    current = AgentConfigV1.model_validate({"agent": {"label": "pilot"}})
    policy = PolicyDocumentV1.model_validate(
        current.model_dump(mode="json", exclude={"agent"})
    )
    state = VerifiedPolicyState(
        host_id=host_id,
        config_digest=sha256_digest(current),
        policy_digest=sha256_digest(policy),
        config_document=current,
        policy_document=policy,
        attestation_digest="a" * 64,
        attested_at=now,
    )
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate())

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        assert candidate_host_id == host_id
        return state

    monkeypatch.setattr(service, "attest", fake_attest)
    review = await service.review(host_id, policy, actor, now=now)

    async def fake_apply(*args, **kwargs):
        return PolicyApplyOutcome("not_applied", state.config_digest)

    monkeypatch.setattr(service.coordinator, "apply", fake_apply)
    outcome = await service.apply(
        host_id,
        review.review_id,
        actor,
        confirmation_token=review.confirmation_token,
        now=now,
    )

    assert outcome.status == "not_applied"
    active = storage.get_active_policy_apply_for_host(host_id)
    assert active is None


def test_capability_activation_escalates_dormant_privileged_or_write_rules() -> None:
    privileged_command = p(
        allowed_commands=[{"command": "systemctl", "privileged": True}]
    )
    assert classify_policy_risk(
        privileged_command,
        p(
            allowed_commands=[{"command": "systemctl", "privileged": True}],
            features={"exec": True},
        ),
    ) == "high_risk"

    privileged_service = p(
        services={
            "app": {
                "unit": "app.service",
                "actions": ["restart"],
                "privileged": True,
            }
        }
    )
    assert classify_policy_risk(
        privileged_service,
        p(
            services={
                "app": {
                    "unit": "app.service",
                    "actions": ["restart"],
                    "privileged": True,
                }
            },
            features={"services": True},
        ),
    ) == "high_risk"

    write_path = p(file_ops={"paths": [{"path": "/srv/app", "access": "rw"}]})
    assert classify_policy_risk(
        write_path,
        p(
            file_ops={"paths": [{"path": "/srv/app", "access": "rw"}]},
            features={"files": True},
        ),
    ) == "high_risk"
    assert classify_policy_risk(
        write_path,
        p(
            file_ops={"paths": [{"path": "/srv/app", "access": "rw"}]},
            features={"git": True},
        ),
    ) == "high_risk"

    interpreter = p(allowed_commands=[{"command": "python3"}])
    assert classify_policy_risk(
        interpreter,
        p(
            allowed_commands=[{"command": "python3"}],
            features={"script_run": True},
        ),
    ) == "high_risk"


@pytest.mark.asyncio
async def test_policy_apply_emits_redacted_terminal_audit_event(tmp_path, monkeypatch) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.audit import AuditLog
    from sentinel_bs_hub.policy_control import PolicyApplyOutcome, PolicyControlService, VerifiedPolicyState
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest

    now = 2_000_000_000
    host_id = "00000000-0000-0000-0000-000000000311"
    actor = "cf-access:owner-sub"
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    current = AgentConfigV1.model_validate({"agent": {"label": "pilot"}})
    base = PolicyDocumentV1.model_validate(current.model_dump(mode="json", exclude={"agent"}))
    desired = PolicyDocumentV1.model_validate(
        {**base.model_dump(mode="json"), "features": {"exec": True}}
    )
    state = VerifiedPolicyState(
        host_id=host_id,
        config_digest=sha256_digest(current),
        policy_digest=sha256_digest(base),
        config_document=current,
        policy_document=base,
        attestation_digest="a" * 64,
        attested_at=now,
    )
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate(), audit=audit)

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        assert candidate_host_id == host_id
        return state

    monkeypatch.setattr(service, "attest", fake_attest)
    review = await service.review(host_id, desired, actor, now=now)

    async def fake_apply(*args, **kwargs):
        return PolicyApplyOutcome("unknown", state.config_digest, "policy_apply_state_unknown")

    monkeypatch.setattr(service.coordinator, "apply", fake_apply)
    outcome = await service.apply(
        host_id,
        review.review_id,
        actor,
        confirmation_token=review.confirmation_token,
        now=now,
    )
    assert outcome.status == "unknown"

    events = audit.recent(host_id=host_id, operation="policy_apply", limit=10)
    assert len(events) == 1
    event = events[0]
    assert event.actor == actor
    assert event.result == "unknown"
    assert event.duration_ms >= 0
    assert event.args_summary == {
        "changed_domains": ["capabilities"],
        "risk": "expands_access",
        "base_config_digest": review.base_config_digest,
        "desired_config_digest": review.desired_config_digest,
        "terminal_error": "policy_apply_state_unknown",
    }
    serialized = str(event.args_summary)
    assert "desired_policy_document" not in serialized
    assert "authorization" not in serialized
    assert "signature" not in serialized


@pytest.mark.asyncio
async def test_unknown_reconciliation_writes_redacted_durable_audit_for_all_outcomes(tmp_path, monkeypatch) -> None:
    from datetime import UTC, datetime
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.audit import AuditLog
    from sentinel_bs_hub.policy_control import PolicyControlService, VerifiedPolicyState
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, PolicyDocumentV1

    storage = SQLiteStorage(tmp_path / "audit-reconcile.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    observed = "b" * 64
    now = datetime.now(UTC)
    cases = [
        ("00000000-0000-0000-0000-0000000000a1", "00000000-0000-0000-0000-000000000911", "a" * 64, observed, "applied_after_unknown_awaiting_owner_ack"),
        ("00000000-0000-0000-0000-0000000000a2", "00000000-0000-0000-0000-000000000912", observed, "c" * 64, "not_applied"),
        ("00000000-0000-0000-0000-0000000000a3", "00000000-0000-0000-0000-000000000913", "d" * 64, "e" * 64, "conflict_after_unknown_awaiting_owner_resolution"),
    ]
    for i, (host_id, apply_id, expected, desired, _) in enumerate(cases):
        storage.create_policy_apply(
            apply_id=apply_id, review_id=f"00000000-0000-0000-0000-00000000092{i}",
            host_id=host_id, expected_config_digest=expected, desired_config_digest=desired,
            actor_subject="cf-access:owner-secret-subject", status="unknown", created_at=now,
        )

    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate(), audit=audit)
    config = AgentConfigV1()
    policy = PolicyDocumentV1.model_validate(config.model_dump(mode="json", exclude={"agent"}))
    async def fake_attest(host_id, **kwargs):
        return VerifiedPolicyState(host_id, observed, "f" * 64, config, policy, "1" * 64, 2_000_000_000)
    monkeypatch.setattr(service, "attest", fake_attest)

    reconciled = []
    for host_id, *_ in cases:
        reconciled.extend(await service.reconcile_unknown_for_host(host_id))
    assert set(reconciled) == {(apply_id, status) for _, apply_id, _, _, status in cases}
    events = audit.recent(operation="policy_reconcile_unknown", limit=10)
    assert {event.result for event in events} == {case[4] for case in cases}
    assert {event.job_id for event in events} == {case[1] for case in cases}
    assert all(event.actor == "cf-access:owner-secret-subject" for event in events)
    serialized = "\n".join(str(event.args_summary) for event in events)
    assert "owner-secret-subject" not in serialized
    assert all(set(event.args_summary) == {"observed_config_digest"} for event in events)


@pytest.mark.asyncio
async def test_unknown_reconciliation_audit_failure_rolls_back_terminal_transition(tmp_path, monkeypatch) -> None:
    import sqlite3
    from datetime import UTC, datetime
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.audit import AuditLog
    from sentinel_bs_hub.policy_control import PolicyControlService, VerifiedPolicyState
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, PolicyDocumentV1

    storage = SQLiteStorage(tmp_path / "audit-atomic.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    host_id = "00000000-0000-0000-0000-0000000000b1"
    apply_id = "00000000-0000-0000-0000-0000000009b1"
    observed = "b" * 64
    storage.create_policy_apply(
        apply_id=apply_id,
        review_id="00000000-0000-0000-0000-0000000009b2",
        host_id=host_id,
        expected_config_digest="a" * 64,
        desired_config_digest=observed,
        actor_subject="cf-access:owner-sub",
        status="unknown",
        created_at=datetime.now(UTC),
    )
    with storage.connect() as connection:
        connection.execute("DROP TABLE audit_events")

    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate(), audit=audit)
    config = AgentConfigV1()
    policy = PolicyDocumentV1.model_validate(config.model_dump(mode="json", exclude={"agent"}))

    async def fake_attest(attested_host_id, **kwargs):
        return VerifiedPolicyState(attested_host_id, observed, "f" * 64, config, policy, "1" * 64, 2_000_000_000)

    monkeypatch.setattr(service, "attest", fake_attest)

    with pytest.raises(sqlite3.OperationalError):
        await service.reconcile_unknown_for_host(host_id)

    assert storage.get_policy_apply(apply_id).status == "unknown"
    assert storage.list_policy_apply_transitions(apply_id) == []


@pytest.mark.asyncio
async def test_unresolved_policy_apply_state_unknown_reconnect_does_not_emit_audit(tmp_path, monkeypatch) -> None:
    from datetime import UTC, datetime
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.audit import AuditLog
    from sentinel_bs_hub.policy_control import PolicyControlService, VerifiedPolicyState
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, PolicyDocumentV1

    storage = SQLiteStorage(tmp_path / "audit-noop.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    host_id = "00000000-0000-0000-0000-0000000000c1"
    apply_id = "00000000-0000-0000-0000-0000000009c1"
    observed = "b" * 64
    storage.create_policy_apply(
        apply_id=apply_id,
        review_id="00000000-0000-0000-0000-0000000009c2",
        host_id=host_id,
        expected_config_digest="a" * 64,
        desired_config_digest=observed,
        actor_subject="cf-access:owner-sub",
        status="unknown",
        created_at=datetime.now(UTC),
        uncertainty_reason="policy_apply_state_unknown",
    )

    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate(), audit=audit)
    config = AgentConfigV1()
    policy = PolicyDocumentV1.model_validate(config.model_dump(mode="json", exclude={"agent"}))

    async def fake_attest(attested_host_id, **kwargs):
        return VerifiedPolicyState(attested_host_id, observed, "f" * 64, config, policy, "1" * 64, 2_000_000_000)

    monkeypatch.setattr(service, "attest", fake_attest)

    assert await service.reconcile_unknown_for_host(host_id) == [(apply_id, "unknown")]
    assert await service.reconcile_unknown_for_host(host_id) == [(apply_id, "unknown")]
    assert audit.recent(operation="policy_reconcile_unknown", limit=10) == []
    assert storage.get_policy_apply(apply_id).status == "unknown"
    assert storage.list_policy_apply_transitions(apply_id) == []


@pytest.mark.asyncio
async def test_policy_apply_audit_failure_retries_live_reconciliation_after_recovery(tmp_path, monkeypatch) -> None:
    import sqlite3
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.audit import AuditLog
    from sentinel_bs_hub.policy_control import PolicyApplyOutcome, PolicyControlService, VerifiedPolicyState
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest

    now = 2_000_000_000
    host_id = "00000000-0000-0000-0000-0000000003d1"
    actor = "cf-access:owner-sub"
    storage = SQLiteStorage(tmp_path / "apply-audit-atomic.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    current = AgentConfigV1.model_validate({"agent": {"label": "pilot"}})
    base = PolicyDocumentV1.model_validate(current.model_dump(mode="json", exclude={"agent"}))
    desired = PolicyDocumentV1.model_validate(
        {**base.model_dump(mode="json"), "features": {"exec": True}}
    )
    state = VerifiedPolicyState(
        host_id=host_id,
        config_digest=sha256_digest(current),
        policy_digest=sha256_digest(base),
        config_document=current,
        policy_document=base,
        attestation_digest="a" * 64,
        attested_at=now,
    )
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate(), audit=audit)

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        assert candidate_host_id == host_id
        return state

    monkeypatch.setattr(service, "attest", fake_attest)
    review = await service.review(host_id, desired, actor, now=now)

    async def fake_apply(*args, **kwargs):
        return PolicyApplyOutcome("applied", review.desired_config_digest)

    monkeypatch.setattr(service.coordinator, "apply", fake_apply)
    original_append = audit.append_in_transaction
    failures = {"remaining": 1}

    def fail_once(connection, event):
        if failures["remaining"]:
            failures["remaining"] -= 1
            raise sqlite3.OperationalError("transient audit failure")
        return original_append(connection, event)

    monkeypatch.setattr(audit, "append_in_transaction", fail_once)
    retry_calls: list[str] = []

    async def fake_retry(candidate_host_id: str):
        retry_calls.append(candidate_host_id)
        return []

    monkeypatch.setattr(service, "_retry_generic_unknown_reconciliation", fake_retry)

    with pytest.raises(sqlite3.OperationalError):
        await service.apply(
            host_id,
            review.review_id,
            actor,
            confirmation_token=review.confirmation_token,
            now=now,
        )

    assert retry_calls == [host_id]
    active = storage.get_active_policy_apply_for_host(host_id)
    assert active is not None
    assert active.status == "unknown"
    transitions = storage.list_policy_apply_transitions(active.apply_id)
    assert [(row.from_status, row.to_status) for row in transitions] == [
        ("applying", "unknown")
    ]
    events = audit.recent(host_id=host_id, operation="policy_apply", limit=10)
    assert len(events) == 1
    assert events[0].result == "unknown"
    assert events[0].args_summary["changed_domains"] == ["capabilities"]
    assert events[0].args_summary["risk"] == "expands_access"


@pytest.mark.asyncio
async def test_policy_apply_audit_failure_preserves_bounded_uncertainty_without_live_reconcile(tmp_path, monkeypatch) -> None:
    import sqlite3
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.audit import AuditLog
    from sentinel_bs_hub.policy_control import PolicyApplyOutcome, PolicyControlService, VerifiedPolicyState
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest

    now = 2_000_000_000
    host_id = "00000000-0000-0000-0000-0000000003d2"
    actor = "cf-access:owner-bounded-unknown"
    storage = SQLiteStorage(tmp_path / "apply-audit-bounded-unknown.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    current = AgentConfigV1.model_validate({"agent": {"label": "pilot"}})
    base = PolicyDocumentV1.model_validate(current.model_dump(mode="json", exclude={"agent"}))
    desired = PolicyDocumentV1.model_validate(
        {**base.model_dump(mode="json"), "features": {"exec": True}}
    )
    state = VerifiedPolicyState(
        host_id=host_id,
        config_digest=sha256_digest(current),
        policy_digest=sha256_digest(base),
        config_document=current,
        policy_document=base,
        attestation_digest="b" * 64,
        attested_at=now,
    )
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate(), audit=audit)

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        assert candidate_host_id == host_id
        return state

    monkeypatch.setattr(service, "attest", fake_attest)
    review = await service.review(host_id, desired, actor, now=now)

    async def fake_apply(*args, **kwargs):
        return PolicyApplyOutcome(
            "unknown",
            review.desired_config_digest,
            "policy_apply_state_unknown",
        )

    monkeypatch.setattr(service.coordinator, "apply", fake_apply)
    original_append = audit.append_in_transaction
    failures = {"remaining": 1}

    def fail_once(connection, event):
        if failures["remaining"]:
            failures["remaining"] -= 1
            raise sqlite3.OperationalError("transient audit failure")
        return original_append(connection, event)

    monkeypatch.setattr(audit, "append_in_transaction", fail_once)
    retry_calls: list[str] = []

    async def fake_retry(candidate_host_id: str):
        retry_calls.append(candidate_host_id)
        return []

    monkeypatch.setattr(service, "_retry_generic_unknown_reconciliation", fake_retry)

    with pytest.raises(sqlite3.OperationalError):
        await service.apply(
            host_id,
            review.review_id,
            actor,
            confirmation_token=review.confirmation_token,
            now=now,
        )

    assert retry_calls == []
    active = storage.get_active_policy_apply_for_host(host_id)
    assert active is not None
    assert active.status == "unknown"
    assert active.uncertainty_reason == "policy_apply_state_unknown"


@pytest.mark.asyncio
async def test_generic_unknown_apply_retries_live_reconciliation_without_reconnect(tmp_path, monkeypatch) -> None:
    import sentinel_bs_hub.policy_control as policy_module
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.policy_control import (
        PolicyApplyOutcome,
        PolicyControlService,
        PolicyControlUnavailable,
        VerifiedPolicyState,
    )
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest

    now = 2_000_000_000
    host_id = "00000000-0000-0000-0000-000000000451"
    actor = "cf-access:owner-r23"
    storage = SQLiteStorage(tmp_path / "live-reconcile.db")
    storage.initialize()
    current = AgentConfigV1.model_validate({"agent": {"label": "pilot"}})
    base = PolicyDocumentV1.model_validate(current.model_dump(mode="json", exclude={"agent"}))
    desired = PolicyDocumentV1.model_validate(
        {**base.model_dump(mode="json"), "features": {"heartbeat": True}}
    )
    state = VerifiedPolicyState(
        host_id=host_id,
        config_digest=sha256_digest(current),
        policy_digest=sha256_digest(base),
        config_document=current,
        policy_document=base,
        attestation_digest="a" * 64,
        attested_at=now,
    )
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate())

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        assert candidate_host_id == host_id
        return state

    monkeypatch.setattr(service, "attest", fake_attest)
    review = await service.review(host_id, desired, actor, now=now)

    async def fake_apply(*args, **kwargs):
        # Models the exact R23 finding: the helper/Agent outcome is no longer
        # authoritative because the coordinator's post-apply attestation failed.
        return PolicyApplyOutcome("unknown", None, retry_reconciliation=True)

    monkeypatch.setattr(service.coordinator, "apply", fake_apply)
    monkeypatch.setattr(policy_module, "_POLICY_LIVE_RECONCILE_RETRY_DELAYS", (0.0,), raising=False)
    calls = 0
    resolved_apply_id: str | None = None

    async def flaky_live_reconcile(candidate_host_id: str, *, now: int | None = None):
        nonlocal calls, resolved_apply_id
        calls += 1
        assert candidate_host_id == host_id
        if calls == 1:
            raise PolicyControlUnavailable("transient attestation failure")
        pending = storage.list_unknown_policy_applies(host_id)
        assert len(pending) == 1
        resolved_apply_id = pending[0].apply_id
        status = storage.reconcile_unknown_policy_apply(
            resolved_apply_id,
            review.desired_config_digest,
        )
        return [(resolved_apply_id, status)]

    monkeypatch.setattr(service, "reconcile_unknown_for_host", flaky_live_reconcile)
    outcome = await service.apply(
        host_id,
        review.review_id,
        actor,
        confirmation_token=review.confirmation_token,
        now=now,
    )

    assert outcome.status == "unknown"
    assert calls == 2
    assert resolved_apply_id is not None
    assert storage.get_policy_apply(resolved_apply_id).status == "applied_after_unknown_awaiting_owner_ack"



@pytest.mark.asyncio
async def test_generic_unknown_live_reconciliation_retries_sqlite_persistence_failure(monkeypatch) -> None:
    import sqlite3
    import sentinel_bs_hub.policy_control as policy_module
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.policy_control import PolicyControlService

    service = PolicyControlService(object(), object(), Ed25519PrivateKey.generate())
    monkeypatch.setattr(
        policy_module, "_POLICY_LIVE_RECONCILE_RETRY_DELAYS", (0.0,), raising=False
    )
    calls = 0

    async def flaky_reconcile(host_id: str, *, now: int | None = None):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise sqlite3.OperationalError("transient audit persistence failure")
        return [("apply-r26", "not_applied")]

    monkeypatch.setattr(service, "reconcile_unknown_for_host", flaky_reconcile)

    assert await service._retry_generic_unknown_reconciliation("host-r26") == [
        ("apply-r26", "not_applied")
    ]
    assert calls == 2


def test_owner_ack_persists_actor_audit_atomically(tmp_path, monkeypatch) -> None:
    from datetime import UTC, datetime
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.audit import AuditLog
    from sentinel_bs_hub.policy_control import PolicyControlService
    from sentinel_bs_hub.storage import SQLiteStorage

    storage = SQLiteStorage(tmp_path / "owner-ack.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate(), audit=audit)
    host_id = "00000000-0000-0000-0000-000000000551"
    apply_id = "00000000-0000-0000-0000-000000000552"
    actor = "cf-access:owner-ack-r23"
    storage.create_policy_apply(
        apply_id=apply_id,
        review_id="00000000-0000-0000-0000-000000000553",
        host_id=host_id,
        expected_config_digest="a" * 64,
        desired_config_digest="b" * 64,
        actor_subject="cf-access:original-actor",
        status="applied_after_unknown_awaiting_owner_ack",
        created_at=datetime.now(UTC),
    )

    assert service.acknowledge_reconciled_apply(host_id, apply_id, actor)
    assert storage.get_policy_apply(apply_id).status == "applied"
    events = audit.recent(host_id=host_id, operation="policy_acknowledge_reconciled", limit=10)
    assert len(events) == 1
    assert events[0].actor == actor
    assert events[0].job_id == apply_id
    assert events[0].result == "applied"
    assert events[0].args_summary == {"observed_config_digest": "b" * 64}


def test_owner_ack_audit_failure_rolls_back_status_and_transition(tmp_path, monkeypatch) -> None:
    from datetime import UTC, datetime
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.audit import AuditLog
    from sentinel_bs_hub.policy_control import PolicyControlService
    from sentinel_bs_hub.storage import SQLiteStorage

    storage = SQLiteStorage(tmp_path / "owner-ack-fail.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate(), audit=audit)
    host_id = "00000000-0000-0000-0000-000000000561"
    apply_id = "00000000-0000-0000-0000-000000000562"
    storage.create_policy_apply(
        apply_id=apply_id,
        review_id="00000000-0000-0000-0000-000000000563",
        host_id=host_id,
        expected_config_digest="a" * 64,
        desired_config_digest="b" * 64,
        actor_subject="cf-access:original-actor",
        status="applied_after_unknown_awaiting_owner_ack",
        created_at=datetime.now(UTC),
    )

    def fail_append(*args, **kwargs):
        raise RuntimeError("audit write failed")

    monkeypatch.setattr(audit, "append_in_transaction", fail_append)
    with pytest.raises(RuntimeError, match="audit write failed"):
        service.acknowledge_reconciled_apply(host_id, apply_id, "cf-access:owner")
    assert storage.get_policy_apply(apply_id).status == "applied_after_unknown_awaiting_owner_ack"
    assert storage.list_policy_apply_transitions(apply_id) == []

def test_divergent_reconciliation_owner_resolution_is_audited_and_unlocks(tmp_path) -> None:
    from datetime import UTC, datetime
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.audit import AuditLog
    from sentinel_bs_hub.policy_control import PolicyControlService
    from sentinel_bs_hub.storage import SQLiteStorage

    storage = SQLiteStorage(tmp_path / "conflict-resolution.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate(), audit=audit)
    host_id = "00000000-0000-0000-0000-000000000651"
    apply_id = "00000000-0000-0000-0000-000000000652"
    actor = "cf-access:owner-resolver-r24"
    now = datetime.now(UTC)
    storage.create_policy_apply(
        apply_id=apply_id,
        review_id="00000000-0000-0000-0000-000000000653",
        host_id=host_id,
        expected_config_digest="a" * 64,
        desired_config_digest="b" * 64,
        actor_subject="cf-access:original-owner",
        status="unknown",
        created_at=now,
    )
    assert storage.reconcile_unknown_policy_apply(apply_id, "c" * 64) == (
        "conflict_after_unknown_awaiting_owner_resolution"
    )

    assert service.acknowledge_reconciled_apply(host_id, apply_id, actor)
    assert storage.get_policy_apply(apply_id).status == "conflict"
    assert storage.get_active_policy_apply_for_host(host_id) is None
    transitions = storage.list_policy_apply_transitions(apply_id)
    assert transitions[-1].from_status == "conflict_after_unknown_awaiting_owner_resolution"
    assert transitions[-1].to_status == "conflict"
    assert transitions[-1].observed_config_digest == "c" * 64
    events = audit.recent(
        host_id=host_id, operation="policy_resolve_reconciled_conflict", limit=10
    )
    assert len(events) == 1
    assert events[0].actor == actor
    assert events[0].job_id == apply_id
    assert events[0].result == "conflict"
    assert events[0].args_summary == {"observed_config_digest": "c" * 64}


def test_divergent_conflict_resolution_audit_failure_preserves_safety_hold(tmp_path, monkeypatch) -> None:
    from datetime import UTC, datetime
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.audit import AuditLog
    from sentinel_bs_hub.policy_control import PolicyControlService
    from sentinel_bs_hub.storage import SQLiteStorage

    storage = SQLiteStorage(tmp_path / "conflict-resolution-fail.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate(), audit=audit)
    host_id = "00000000-0000-0000-0000-000000000661"
    apply_id = "00000000-0000-0000-0000-000000000662"
    now = datetime.now(UTC)
    storage.create_policy_apply(
        apply_id=apply_id,
        review_id="00000000-0000-0000-0000-000000000663",
        host_id=host_id,
        expected_config_digest="a" * 64,
        desired_config_digest="b" * 64,
        actor_subject="cf-access:original-owner",
        status="unknown",
        created_at=now,
    )
    assert storage.reconcile_unknown_policy_apply(apply_id, "c" * 64) == (
        "conflict_after_unknown_awaiting_owner_resolution"
    )
    baseline = storage.list_policy_apply_transitions(apply_id)

    def fail_append(*args, **kwargs):
        raise RuntimeError("audit write failed")

    monkeypatch.setattr(audit, "append_in_transaction", fail_append)
    with pytest.raises(RuntimeError, match="audit write failed"):
        service.acknowledge_reconciled_apply(
            host_id, apply_id, "cf-access:owner-resolver-r24"
        )

    assert storage.get_policy_apply(apply_id).status == (
        "conflict_after_unknown_awaiting_owner_resolution"
    )
    assert storage.get_active_policy_apply_for_host(host_id) is not None
    assert storage.list_policy_apply_transitions(apply_id) == baseline


def test_divergent_conflict_owner_resolution_audits_actor_and_unlocks(tmp_path) -> None:
    from datetime import UTC, datetime
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.audit import AuditLog
    from sentinel_bs_hub.policy_control import PolicyControlService
    from sentinel_bs_hub.storage import SQLiteStorage

    storage = SQLiteStorage(tmp_path / "conflict-resolution.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate(), audit=audit)
    host_id = "00000000-0000-0000-0000-000000000651"
    apply_id = "00000000-0000-0000-0000-000000000652"
    actor = "cf-access:owner-resolver-r24"
    observed = "c" * 64
    storage.create_policy_apply(
        apply_id=apply_id,
        review_id="00000000-0000-0000-0000-000000000653",
        host_id=host_id,
        expected_config_digest="a" * 64,
        desired_config_digest="b" * 64,
        actor_subject="cf-access:original-owner",
        status="unknown",
        created_at=datetime.now(UTC),
    )
    assert storage.reconcile_unknown_policy_apply(apply_id, observed) == (
        "conflict_after_unknown_awaiting_owner_resolution"
    )

    assert service.acknowledge_reconciled_apply(host_id, apply_id, actor)
    assert storage.get_policy_apply(apply_id).status == "conflict"
    assert storage.get_active_policy_apply_for_host(host_id) is None
    transitions = storage.list_policy_apply_transitions(apply_id)
    assert transitions[-1].from_status == "conflict_after_unknown_awaiting_owner_resolution"
    assert transitions[-1].to_status == "conflict"
    assert transitions[-1].observed_config_digest == observed
    events = audit.recent(
        host_id=host_id, operation="policy_resolve_reconciled_conflict", limit=10
    )
    assert len(events) == 1
    assert events[0].actor == actor
    assert events[0].job_id == apply_id
    assert events[0].result == "conflict"
    assert events[0].args_summary == {"observed_config_digest": observed}
