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
    assert classify_policy_risk(base,p(features={'lifecycle_update':True}))=='high_risk'


def test_command_prefix_risk_uses_permission_coverage() -> None:
    assert classify_policy_risk(
        p(allowed_commands=["sudo cp"]),
        p(allowed_commands=["sudo"]),
    ) == "high_risk"
    assert classify_policy_risk(
        p(allowed_commands=["sudo"]),
        p(allowed_commands=["sudo cp"]),
    ) == "no_expansion"
    assert classify_policy_risk(
        p(),
        p(allowed_commands=["sudo systemctl restart nginx"]),
    ) == "high_risk"
    assert classify_policy_risk(
        p(),
        p(allowed_commands=["git status"]),
    ) == "expands_access"


def test_command_prefix_diff_uses_human_argv_keys() -> None:
    from sentinel_bs_hub.policy_control import semantic_policy_diff

    changed = semantic_policy_diff(
        p(allowed_commands=["sudo cp"]),
        p(allowed_commands=["sudo systemctl restart nginx"]),
    )
    assert [(row.action, row.key) for row in changed if row.domain == "commands"] == [
        ("remove", "sudo cp"),
        ("add", "sudo systemctl restart nginx"),
    ]

    legacy_to_simple = semantic_policy_diff(
        p(
            allowed_commands=[
                {
                    "command": "pct",
                    "allowed_subcommands": ["status"],
                    "privileged": True,
                }
            ]
        ),
        p(allowed_commands=["sudo pct status"]),
    )
    assert {row.key for row in legacy_to_simple if row.domain == "commands"} == {
        "pct status",
        "sudo pct status",
    }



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
        current.policy_document().model_dump(mode="json")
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
        current.policy_document().model_dump(mode="json")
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
        current.policy_document().model_dump(mode="json")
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
        current.policy_document().model_dump(mode="json")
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
        current.policy_document().model_dump(mode="json")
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
        current.policy_document().model_dump(mode="json")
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
        allowed_commands=[{"command": "systemctl", "privileged": True}],
        features={"exec": False},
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
        },
        features={"services": False},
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

    write_path = p(
        file_ops={"paths": [{"path": "/srv/app", "access": "rw"}]},
        features={"files": False},
    )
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
            features={"files": False, "git": True},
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
    base = current.policy_document()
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
    policy = config.policy_document()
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
    policy = config.policy_document()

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
    policy = config.policy_document()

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
    base = current.policy_document()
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
    base = current.policy_document()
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
    scheduled = []
    monkeypatch.setattr(
        service,
        "_schedule_quarantined_unknown_reconciliation",
        lambda candidate_host_id, candidate_expires_at, **kwargs: scheduled.append(
            (candidate_host_id, candidate_expires_at, kwargs.get("now"))
        ),
    )

    with pytest.raises(sqlite3.OperationalError):
        await service.apply(
            host_id,
            review.review_id,
            actor,
            confirmation_token=review.confirmation_token,
            now=now,
        )

    assert retry_calls == []
    assert len(scheduled) == 1
    assert scheduled[0][0] == host_id
    assert int(scheduled[0][1].timestamp()) == now + 60
    assert scheduled[0][2] == now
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
    base = current.policy_document()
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


@pytest.mark.asyncio
async def test_review_config_persists_full_document_and_new_domain_diff(monkeypatch) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.policy_control import PolicyControlService, VerifiedPolicyState
    from sentinel_bs_shared.policy_control import AgentConfigV1, canonical_bytes, sha256_digest

    host_id = "00000000-0000-0000-0000-0000000007a2"
    actor = "cf-access:owner"
    current = AgentConfigV1.model_validate(
        {
            "agent": {"label": "os2"},
            "allowed_commands": ["hostname"],
            "features": {"exec": True, "heartbeat": True},
        }
    )
    desired = AgentConfigV1.model_validate(
        {
            **current.model_dump(mode="json"),
            "playbooks": {
                "health": {
                    "description": "Inspect host health.",
                    "when": "Health is requested.",
                    "steps": ["Run hostname."],
                }
            },
            "security": {
                "trusted_fetch_hosts": ["github.com"],
                "file_url_timeout_seconds": 15,
            },
        }
    )
    current_policy = current.policy_document()
    state = VerifiedPolicyState(
        host_id=host_id,
        config_digest=sha256_digest(current),
        policy_digest=sha256_digest(current_policy),
        config_document=current,
        policy_document=current_policy,
        attestation_digest="a" * 64,
        attested_at=2_000_000_000,
    )
    captured: dict[str, object] = {}

    class Storage:
        def create_policy_review(self, **kwargs):
            captured.update(kwargs)
            return None

    service = PolicyControlService(Storage(), object(), Ed25519PrivateKey.generate())

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        assert candidate_host_id == host_id
        return state

    monkeypatch.setattr(service, "attest", fake_attest)

    review = await service.review_config(host_id, desired, actor, now=2_000_000_000)

    assert captured["base_config_json"] == canonical_bytes(current).decode("utf-8")
    assert captured["desired_config_json"] == canonical_bytes(desired).decode("utf-8")
    assert captured["desired_policy_json"] == canonical_bytes(desired.policy_document()).decode("utf-8")
    assert captured["desired_config_digest"] == sha256_digest(desired)
    assert {row.domain for row in review.diff} >= {"playbooks", "security"}
    assert review.risk == "expands_access"
    assert review.confirmation_token is not None


@pytest.mark.asyncio
async def test_apply_full_config_review_signs_v2_authorization(monkeypatch, tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.policy_control import (
        PolicyApplyOutcome,
        PolicyControlService,
        VerifiedPolicyState,
    )
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest
    from sentinel_bs_shared.policy_crypto import PolicyApplyAuthorizationV2

    host_id = "00000000-0000-0000-0000-0000000007c0"
    actor = "cf-access:owner"
    current = AgentConfigV1.model_validate(
        {
            "agent": {"label": "os2"},
            "allowed_commands": ["hostname"],
            "features": {"exec": True, "heartbeat": True},
        }
    )
    desired = AgentConfigV1.model_validate(
        {
            **current.model_dump(mode="json"),
            "playbooks": {
                "health": {
                    "description": "Inspect host health.",
                    "when": "Health is requested.",
                    "steps": ["Run hostname."],
                }
            },
        }
    )
    state = VerifiedPolicyState(
        host_id=host_id,
        config_digest=sha256_digest(current),
        policy_digest=sha256_digest(current.policy_document()),
        config_document=current,
        policy_document=current.policy_document(),
        attestation_digest="a" * 64,
        attested_at=2_000_000_000,
    )
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    authority = Ed25519PrivateKey.generate()
    service = PolicyControlService(storage, object(), authority)

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        assert candidate_host_id == host_id
        return state

    monkeypatch.setattr(service, "attest", fake_attest)
    review = await service.review_config(host_id, desired, actor, now=2_000_000_000)
    captured: dict[str, object] = {}

    async def fake_apply(candidate_host_id, envelope, signed, *, timeout=15.0, now=None):
        captured["signed"] = signed
        captured["envelope"] = envelope
        return PolicyApplyOutcome("applied", sha256_digest(desired))

    monkeypatch.setattr(service.coordinator, "apply", fake_apply)

    outcome = await service.apply(
        host_id,
        review.review_id,
        actor,
        now=2_000_000_000,
    )

    assert outcome.status == "applied"
    signed = captured["signed"]
    assert isinstance(signed, PolicyApplyAuthorizationV2)
    assert signed.desired_config_document == desired
    assert signed.desired_config_digest == sha256_digest(desired)


@pytest.mark.asyncio
async def test_review_rollback_uses_immutable_base_config_and_fresh_risk(monkeypatch, tmp_path) -> None:
    from datetime import UTC, datetime
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.policy_control import PolicyControlService, VerifiedPolicyState
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest

    host_id = "00000000-0000-0000-0000-0000000007d0"
    actor = "cf-access:owner"
    original = AgentConfigV1.model_validate(
        {
            "agent": {"label": "os2"},
            "allowed_commands": ["hostname", "uptime"],
            "features": {"exec": True, "heartbeat": True},
        }
    )
    restricted = AgentConfigV1.model_validate(
        {
            **original.model_dump(mode="json"),
            "allowed_commands": ["hostname"],
        }
    )
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate())
    current = {"config": original}

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        config = current["config"]
        return VerifiedPolicyState(
            host_id=candidate_host_id,
            config_digest=sha256_digest(config),
            policy_digest=sha256_digest(config.policy_document()),
            config_document=config,
            policy_document=config.policy_document(),
            attestation_digest="a" * 64,
            attested_at=2_000_000_000,
        )

    monkeypatch.setattr(service, "attest", fake_attest)
    source = await service.review_config(host_id, restricted, actor, now=2_000_000_000)
    storage.create_policy_apply(
        apply_id="00000000-0000-0000-0000-0000000007d1",
        review_id=source.review_id,
        host_id=host_id,
        expected_config_digest=sha256_digest(original),
        desired_config_digest=sha256_digest(restricted),
        actor_subject=actor,
        status="applied",
        created_at=datetime.fromtimestamp(2_000_000_001, tz=UTC),
    )
    current["config"] = restricted

    rollback = await service.review_rollback(
        host_id,
        source.review_id,
        actor,
        now=2_000_000_010,
    )

    rollback_record = storage.get_policy_review(rollback.review_id)
    assert rollback_record is not None
    assert rollback.desired_config_digest == sha256_digest(original)
    assert rollback.risk == "expands_access"
    assert rollback.confirmation_token is not None
    assert rollback_record.desired_config_json is not None
    assert AgentConfigV1.model_validate_json(rollback_record.desired_config_json) == original


@pytest.mark.asyncio
async def test_full_config_stale_review_conflicts_before_v2_dispatch(monkeypatch, tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.policy_control import PolicyControlService, VerifiedPolicyState
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest

    host_id = "00000000-0000-0000-0000-0000000007e0"
    actor = "cf-access:owner"
    base = AgentConfigV1.model_validate({"agent": {"label": "os2"}, "features": {"heartbeat": True}})
    desired = AgentConfigV1.model_validate(
        {
            **base.model_dump(mode="json"),
            "playbooks": {
                "health": {
                    "description": "Inspect host health.",
                    "when": "Health is requested.",
                    "steps": ["Run hostname."],
                }
            },
        }
    )
    changed = AgentConfigV1.model_validate(
        {**base.model_dump(mode="json"), "security": {"trusted_fetch_hosts": ["github.com"]}}
    )
    current = {"config": base}
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate())

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        config = current["config"]
        return VerifiedPolicyState(
            host_id=candidate_host_id,
            config_digest=sha256_digest(config),
            policy_digest=sha256_digest(config.policy_document()),
            config_document=config,
            policy_document=config.policy_document(),
            attestation_digest="a" * 64,
            attested_at=2_000_000_000,
        )

    monkeypatch.setattr(service, "attest", fake_attest)
    review = await service.review_config(host_id, desired, actor, now=2_000_000_000)
    current["config"] = changed

    async def forbidden_dispatch(*args, **kwargs):
        raise AssertionError("stale V2 review must conflict before coordinator dispatch")

    monkeypatch.setattr(service.coordinator, "apply", forbidden_dispatch)
    outcome = await service.apply(host_id, review.review_id, actor, now=2_000_000_010)

    assert outcome.status == "conflict"
    assert outcome.observed_config_digest == sha256_digest(changed)


@pytest.mark.asyncio
async def test_full_config_unknown_reconciles_from_fresh_attestation_without_replay(monkeypatch, tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.policy_control import PolicyApplyOutcome, PolicyControlService, VerifiedPolicyState
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest

    host_id = "00000000-0000-0000-0000-0000000007f0"
    actor = "cf-access:owner"
    base = AgentConfigV1.model_validate({"agent": {"label": "os2"}, "features": {"heartbeat": True}})
    desired = AgentConfigV1.model_validate(
        {
            **base.model_dump(mode="json"),
            "playbooks": {
                "health": {
                    "description": "Inspect host health.",
                    "when": "Health is requested.",
                    "steps": ["Run hostname."],
                }
            },
        }
    )
    current = {"config": base}
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate())

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        config = current["config"]
        return VerifiedPolicyState(
            host_id=candidate_host_id,
            config_digest=sha256_digest(config),
            policy_digest=sha256_digest(config.policy_document()),
            config_document=config,
            policy_document=config.policy_document(),
            attestation_digest="a" * 64,
            attested_at=2_000_000_000,
        )

    monkeypatch.setattr(service, "attest", fake_attest)
    review = await service.review_config(host_id, desired, actor, now=2_000_000_000)
    dispatches = 0

    async def unknown_once(*args, **kwargs):
        nonlocal dispatches
        dispatches += 1
        return PolicyApplyOutcome("unknown", None, "policy_apply_state_unknown")

    monkeypatch.setattr(service.coordinator, "apply", unknown_once)
    outcome = await service.apply(host_id, review.review_id, actor, now=2_000_000_001)
    assert outcome.status == "unknown"
    assert dispatches == 1

    active = storage.get_active_policy_apply_for_host(host_id)
    assert active is not None
    assert active.status == "unknown"
    current["config"] = desired

    quarantined = await service.reconcile_unknown_for_host(host_id, now=2_000_000_010)
    assert quarantined == [(active.apply_id, "unknown")]
    assert dispatches == 1

    reconciled = await service.reconcile_unknown_for_host(host_id, now=2_000_000_100)
    assert reconciled == [(active.apply_id, "applied_after_unknown_awaiting_owner_ack")]
    assert dispatches == 1


@pytest.mark.asyncio
async def test_full_config_v2_accepts_privileged_unrestricted_command_while_legacy_v1_stays_restricted(monkeypatch, tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.policy_control import PolicyApplyOutcome, PolicyControlService, VerifiedPolicyState
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest
    from sentinel_bs_shared.policy_crypto import PolicyApplyAuthorizationV2

    host_id = "00000000-0000-0000-0000-0000000008a0"
    actor = "cf-access:owner"
    current = AgentConfigV1.model_validate({"agent": {"label": "os2"}})
    desired = AgentConfigV1.model_validate(
        {
            **current.model_dump(mode="json"),
            "allowed_commands": [
                {
                    "command": "systemctl",
                    "allowed_subcommands": None,
                    "privileged": True,
                }
            ],
            "features": {"exec": True},
        }
    )
    state = VerifiedPolicyState(
        host_id=host_id,
        config_digest=sha256_digest(current),
        policy_digest=sha256_digest(current.policy_document()),
        config_document=current,
        policy_document=current.policy_document(),
        attestation_digest="a" * 64,
        attested_at=2_000_000_000,
    )
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate())

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        assert candidate_host_id == host_id
        return state

    monkeypatch.setattr(service, "attest", fake_attest)
    review = await service.review_config(host_id, desired, actor, now=2_000_000_000)
    assert review.risk == "high_risk"
    assert review.confirmation_token is not None

    captured = {}

    async def fake_apply(candidate_host_id, envelope, signed, *, timeout=15.0, now=None):
        captured["signed"] = signed
        return PolicyApplyOutcome("applied", sha256_digest(desired))

    monkeypatch.setattr(service.coordinator, "apply", fake_apply)
    outcome = await service.apply(
        host_id,
        review.review_id,
        actor,
        confirmation_token=review.confirmation_token,
        now=2_000_000_001,
    )

    assert outcome.status == "applied"
    assert isinstance(captured["signed"], PolicyApplyAuthorizationV2)
    assert captured["signed"].desired_config_document == desired


@pytest.mark.asyncio
async def test_quarantined_unknown_schedules_reconciliation_after_authorization_window(monkeypatch, tmp_path) -> None:
    from datetime import UTC, datetime
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.policy_control import PolicyControlService, VerifiedPolicyState
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest

    host_id = "00000000-0000-0000-0000-0000000008b0"
    config = AgentConfigV1.model_validate({"agent": {"label": "os2"}})
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    expires_at = datetime.fromtimestamp(2_000_000_060, tz=UTC)
    storage.create_policy_apply(
        apply_id="00000000-0000-0000-0000-0000000008b1",
        review_id="00000000-0000-0000-0000-0000000008b2",
        host_id=host_id,
        expected_config_digest="a" * 64,
        desired_config_digest=sha256_digest(config),
        actor_subject="cf-access:owner",
        status="unknown",
        created_at=datetime.fromtimestamp(2_000_000_001, tz=UTC),
        uncertainty_reason="policy_apply_state_unknown",
        authorization_expires_at=expires_at,
    )
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate())

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        return VerifiedPolicyState(
            host_id=candidate_host_id,
            config_digest=sha256_digest(config),
            policy_digest=sha256_digest(config.policy_document()),
            config_document=config,
            policy_document=config.policy_document(),
            attestation_digest="b" * 64,
            attested_at=2_000_000_010,
        )

    scheduled = []
    monkeypatch.setattr(service, "attest", fake_attest)
    monkeypatch.setattr(
        service,
        "_schedule_quarantined_unknown_reconciliation",
        lambda candidate_host_id, candidate_expires_at, **_kwargs: scheduled.append(
            (candidate_host_id, candidate_expires_at)
        ),
        raising=False,
    )

    result = await service.reconcile_unknown_for_host(host_id, now=2_000_000_010)

    assert result == [("00000000-0000-0000-0000-0000000008b1", "unknown")]
    assert scheduled == [(host_id, expires_at)]


@pytest.mark.asyncio
async def test_coordinator_exception_quarantines_until_authorization_expiry(monkeypatch, tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.policy_control import PolicyControlService, VerifiedPolicyState
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest

    now = 2_000_000_000
    host_id = "00000000-0000-0000-0000-0000000008b5"
    actor = "cf-access:owner-review-exception"
    storage = SQLiteStorage(tmp_path / "coordinator-exception-quarantine.db")
    storage.initialize()
    current = AgentConfigV1.model_validate({"agent": {"label": "pilot"}})
    desired = AgentConfigV1.model_validate(
        {"agent": {"label": "pilot"}, "limits": {"max_timeout_seconds": 119}}
    )
    state = VerifiedPolicyState(
        host_id=host_id,
        config_digest=sha256_digest(current),
        policy_digest=sha256_digest(current.policy_document()),
        config_document=current,
        policy_document=current.policy_document(),
        attestation_digest="e" * 64,
        attested_at=now,
    )
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate())

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        assert candidate_host_id == host_id
        return state

    async def fail_after_dispatch(*args, **kwargs):
        raise RuntimeError("post-dispatch coordinator failure")

    monkeypatch.setattr(service, "attest", fake_attest)
    review = await service.review_config(host_id, desired, actor, now=now)
    monkeypatch.setattr(service.coordinator, "apply", fail_after_dispatch)
    scheduled: list[tuple[str, object, int | None]] = []
    monkeypatch.setattr(
        service,
        "_schedule_quarantined_unknown_reconciliation",
        lambda candidate_host_id, expires_at, **kwargs: scheduled.append(
            (candidate_host_id, expires_at, kwargs.get("now"))
        ),
    )

    with pytest.raises(RuntimeError, match="post-dispatch coordinator failure"):
        await service.apply(
            host_id,
            review.review_id,
            actor,
            confirmation_token=review.confirmation_token,
            now=now,
        )

    active = storage.get_active_policy_apply_for_host(host_id)
    assert active is not None
    assert active.status == "unknown"
    assert active.uncertainty_reason == "policy_apply_authorization_quarantine"
    assert len(scheduled) == 1
    assert scheduled[0][0] == host_id
    assert int(scheduled[0][1].timestamp()) == now + 60
    assert scheduled[0][2] == now


@pytest.mark.asyncio
async def test_coordinator_exception_audit_recovery_preserves_quarantine(monkeypatch, tmp_path) -> None:
    import sqlite3

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.audit import AuditLog
    from sentinel_bs_hub.policy_control import PolicyControlService, VerifiedPolicyState
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest

    now = 2_000_000_000
    host_id = "00000000-0000-0000-0000-0000000008b6"
    actor = "cf-access:owner-review-exception-audit"
    storage = SQLiteStorage(tmp_path / "coordinator-exception-audit-quarantine.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    current = AgentConfigV1.model_validate({"agent": {"label": "pilot"}})
    desired = AgentConfigV1.model_validate(
        {"agent": {"label": "pilot"}, "limits": {"max_timeout_seconds": 119}}
    )
    state = VerifiedPolicyState(
        host_id=host_id,
        config_digest=sha256_digest(current),
        policy_digest=sha256_digest(current.policy_document()),
        config_document=current,
        policy_document=current.policy_document(),
        attestation_digest="f" * 64,
        attested_at=now,
    )
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate(), audit=audit)

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        assert candidate_host_id == host_id
        return state

    async def fail_after_dispatch(*args, **kwargs):
        raise RuntimeError("post-dispatch coordinator failure")

    monkeypatch.setattr(service, "attest", fake_attest)
    review = await service.review_config(host_id, desired, actor, now=now)
    monkeypatch.setattr(service.coordinator, "apply", fail_after_dispatch)
    original_append = audit.append_in_transaction
    failures = {"remaining": 1}

    def fail_once(connection, event):
        if failures["remaining"]:
            failures["remaining"] -= 1
            raise sqlite3.OperationalError("transient audit failure")
        return original_append(connection, event)

    monkeypatch.setattr(audit, "append_in_transaction", fail_once)
    scheduled: list[tuple[str, object, int | None]] = []
    monkeypatch.setattr(
        service,
        "_schedule_quarantined_unknown_reconciliation",
        lambda candidate_host_id, expires_at, **kwargs: scheduled.append(
            (candidate_host_id, expires_at, kwargs.get("now"))
        ),
    )

    with pytest.raises(sqlite3.OperationalError, match="transient audit failure"):
        await service.apply(
            host_id,
            review.review_id,
            actor,
            confirmation_token=review.confirmation_token,
            now=now,
        )

    active = storage.get_active_policy_apply_for_host(host_id)
    assert active is not None
    assert active.status == "unknown"
    assert active.uncertainty_reason == "policy_apply_authorization_quarantine"
    assert len(scheduled) == 1
    assert scheduled[0][0] == host_id
    assert int(scheduled[0][1].timestamp()) == now + 60
    assert scheduled[0][2] == now


@pytest.mark.asyncio
async def test_helper_success_base_digest_quarantines_until_authorization_expiry(monkeypatch, tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.policy_control import PolicyApplyOutcome, PolicyControlService, VerifiedPolicyState
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest

    now = 2_000_000_000
    host_id = "00000000-0000-0000-0000-0000000008c0"
    actor = "cf-access:owner-review7"
    storage = SQLiteStorage(tmp_path / "base-digest-quarantine.db")
    storage.initialize()
    current = AgentConfigV1.model_validate({"agent": {"label": "pilot"}})
    desired = AgentConfigV1.model_validate(
        {"agent": {"label": "pilot"}, "limits": {"max_timeout_seconds": 119}}
    )
    state = VerifiedPolicyState(
        host_id=host_id,
        config_digest=sha256_digest(current),
        policy_digest=sha256_digest(current.policy_document()),
        config_document=current,
        policy_document=current.policy_document(),
        attestation_digest="a" * 64,
        attested_at=now,
    )
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate())

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        assert candidate_host_id == host_id
        return state

    monkeypatch.setattr(service, "attest", fake_attest)
    review = await service.review_config(host_id, desired, actor, now=now)

    async def fake_apply(*args, **kwargs):
        return PolicyApplyOutcome(
            "unknown",
            state.config_digest,
            uncertainty_reason="policy_apply_authorization_quarantine",
            defer_reconciliation=True,
        )

    monkeypatch.setattr(service.coordinator, "apply", fake_apply)
    scheduled: list[tuple[str, object, int | None]] = []
    monkeypatch.setattr(
        service,
        "_schedule_quarantined_unknown_reconciliation",
        lambda candidate_host_id, expires_at, **kwargs: scheduled.append(
            (candidate_host_id, expires_at, kwargs.get("now"))
        ),
    )

    outcome = await service.apply(
        host_id,
        review.review_id,
        actor,
        confirmation_token=review.confirmation_token,
        now=now,
    )

    assert outcome.status == "unknown"
    assert len(scheduled) == 1
    assert scheduled[0][0] == host_id
    assert int(scheduled[0][1].timestamp()) == now + 60
    assert scheduled[0][2] == now
    active = storage.get_active_policy_apply_for_host(host_id)
    assert active is not None
    assert active.status == "unknown"
    assert active.uncertainty_reason == "policy_apply_authorization_quarantine"

    # A reconnect before the signed authorization can no longer be replayed must
    # preserve the quarantine and the active mutation lock.
    reconciled = await service.reconcile_unknown_for_host(host_id, now=now + 10)
    assert reconciled == [(active.apply_id, "unknown")]
    still_active = storage.get_active_policy_apply_for_host(host_id)
    assert still_active is not None
    assert still_active.status == "unknown"
    assert still_active.uncertainty_reason == "policy_apply_authorization_quarantine"

    reconciled = await service.reconcile_unknown_for_host(host_id, now=now + 100)
    assert reconciled == [(active.apply_id, "not_applied")]
    assert storage.get_active_policy_apply_for_host(host_id) is None


@pytest.mark.asyncio
async def test_base_digest_quarantine_survives_terminal_audit_recovery(monkeypatch, tmp_path) -> None:
    import sqlite3
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.audit import AuditLog
    from sentinel_bs_hub.policy_control import PolicyApplyOutcome, PolicyControlService, VerifiedPolicyState
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest

    now = 2_000_000_000
    host_id = "00000000-0000-0000-0000-0000000008d0"
    actor = "cf-access:owner-review8"
    storage = SQLiteStorage(tmp_path / "base-digest-audit-recovery.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    current = AgentConfigV1.model_validate({"agent": {"label": "pilot"}})
    desired = AgentConfigV1.model_validate(
        {"agent": {"label": "pilot"}, "limits": {"max_timeout_seconds": 119}}
    )
    state = VerifiedPolicyState(
        host_id=host_id,
        config_digest=sha256_digest(current),
        policy_digest=sha256_digest(current.policy_document()),
        config_document=current,
        policy_document=current.policy_document(),
        attestation_digest="c" * 64,
        attested_at=now,
    )
    service = PolicyControlService(storage, object(), Ed25519PrivateKey.generate(), audit=audit)

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        assert candidate_host_id == host_id
        return state

    monkeypatch.setattr(service, "attest", fake_attest)
    review = await service.review_config(host_id, desired, actor, now=now)

    async def fake_apply(*args, **kwargs):
        return PolicyApplyOutcome(
            "unknown",
            state.config_digest,
            uncertainty_reason="policy_apply_authorization_quarantine",
            defer_reconciliation=True,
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
    scheduled = []
    retry_calls = []
    monkeypatch.setattr(
        service,
        "_schedule_quarantined_unknown_reconciliation",
        lambda candidate_host_id, expires_at, **kwargs: scheduled.append(
            (candidate_host_id, expires_at, kwargs.get("now"))
        ),
    )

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
    assert len(scheduled) == 1
    assert scheduled[0][0] == host_id
    assert int(scheduled[0][1].timestamp()) == now + 60
    active = storage.get_active_policy_apply_for_host(host_id)
    assert active is not None
    assert active.status == "unknown"
    assert active.uncertainty_reason == "policy_apply_authorization_quarantine"



@pytest.mark.asyncio
async def test_policy_control_provider_signs_each_host_with_persisted_authority(monkeypatch) -> None:
    from types import MappingProxyType

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.authority_keys import PolicyAuthorityKeyring
    from sentinel_bs_hub.policy_control import PolicyControlService, VerifiedPolicyState
    from sentinel_bs_hub.storage import HostTrustBinding
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest
    from sentinel_bs_shared.policy_crypto import (
        PolicyConfirmationBindingV1,
        SignatureValidationError,
        key_id_for_public_key,
        verify_signed_model,
    )

    host_old = "00000000-0000-4000-8000-000000000501"
    host_new = "00000000-0000-4000-8000-000000000502"
    old = Ed25519PrivateKey.from_private_bytes(b"\x51" * 32)
    new = Ed25519PrivateKey.from_private_bytes(b"\x52" * 32)
    old_id = key_id_for_public_key(old.public_key())
    new_id = key_id_for_public_key(new.public_key())
    trust = {
        host_old: HostTrustBinding(host_old, b"\x01" * 32, "ed25519-sha256:" + "01" * 32, old_id, 1, 1),
        host_new: HostTrustBinding(host_new, b"\x02" * 32, "ed25519-sha256:" + "02" * 32, new_id, 1, 2),
    }
    captured: dict[str, dict[str, object]] = {}

    class Storage:
        def get_host_trust(self, host_id: str):
            return trust.get(host_id)

        def create_policy_review(self, **kwargs):
            captured[kwargs["host_id"]] = kwargs

    ring = PolicyAuthorityKeyring(
        canonical_key_id=old_id,
        canonical_generation=1,
        staged_key_id=new_id,
        staged_generation=2,
        signers=MappingProxyType({old_id: old, new_id: new}),
    )
    service = PolicyControlService(
        Storage(),
        object(),
        None,
        authority_keyring_provider=lambda: ring,
    )
    current = AgentConfigV1()
    desired = AgentConfigV1.model_validate(
        {**current.model_dump(mode="json"), "allowed_commands": ["hostname"]}
    )

    async def fake_attest(host_id: str, *, now: int | None = None):
        return VerifiedPolicyState(
            host_id=host_id,
            config_digest=sha256_digest(current),
            policy_digest=sha256_digest(current.policy_document()),
            config_document=current,
            policy_document=current.policy_document(),
            attestation_digest="a" * 64,
            attested_at=2_000_000_000,
        )

    monkeypatch.setattr(service, "attest", fake_attest)
    old_review = await service.review_config(host_old, desired, "owner", now=2_000_000_000)
    new_review = await service.review_config(host_new, desired, "owner", now=2_000_000_000)
    assert old_review.confirmation_token is not None
    assert new_review.confirmation_token is not None

    from sentinel_bs_shared.policy_crypto import SignatureEnvelopeV1

    old_envelope = SignatureEnvelopeV1.model_validate_json(old_review.confirmation_token)
    new_envelope = SignatureEnvelopeV1.model_validate_json(new_review.confirmation_token)
    assert old_envelope.key_id == old_id
    assert new_envelope.key_id == new_id
    verify_signed_model(old.public_key(), old_envelope, PolicyConfirmationBindingV1)
    verify_signed_model(new.public_key(), new_envelope, PolicyConfirmationBindingV1)
    with pytest.raises(SignatureValidationError):
        verify_signed_model(new.public_key(), old_envelope, PolicyConfirmationBindingV1)


@pytest.mark.asyncio
async def test_old_confirmation_is_rejected_after_host_authority_cutover(tmp_path, monkeypatch) -> None:
    from types import MappingProxyType

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.authority_keys import PolicyAuthorityKeyring
    from sentinel_bs_hub.models import HostRecord, HostStatus
    from sentinel_bs_hub.policy_control import PolicyControlService, PolicyControlUnavailable, VerifiedPolicyState
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    host_id = "00000000-0000-4000-8000-000000000511"
    old = Ed25519PrivateKey.from_private_bytes(b"\x53" * 32)
    new = Ed25519PrivateKey.from_private_bytes(b"\x54" * 32)
    attestation = Ed25519PrivateKey.from_private_bytes(b"\x55" * 32)
    old_id = key_id_for_public_key(old.public_key())
    new_id = key_id_for_public_key(new.public_key())
    storage = SQLiteStorage(tmp_path / "stale-confirmation.db")
    storage.initialize()
    storage.create_host(
        HostRecord(
            host_id=host_id,
            hostname="stale-confirmation.example",
            label=None,
            agent_version="0.1.0",
            credential_hash="55" * 32,
            status=HostStatus.OFFLINE,
            capabilities=[],
            capabilities_hash="caps",
            config_revision=1,
        )
    )
    with storage.connect() as connection:
        connection.execute(
            """
            UPDATE hosts SET attestation_public_key=?, attestation_key_id=?, authority_key_id=?,
                attestation_generation=1, authority_generation=1 WHERE host_id=?
            """,
            (
                attestation.public_key().public_bytes_raw(),
                key_id_for_public_key(attestation.public_key()),
                old_id,
                host_id,
            ),
        )

    ring = PolicyAuthorityKeyring(
        canonical_key_id=old_id,
        canonical_generation=1,
        staged_key_id=new_id,
        staged_generation=2,
        signers=MappingProxyType({old_id: old, new_id: new}),
    )
    service = PolicyControlService(
        storage,
        object(),
        None,
        authority_keyring_provider=lambda: ring,
    )
    current = AgentConfigV1()
    desired = AgentConfigV1.model_validate(
        {**current.model_dump(mode="json"), "allowed_commands": ["hostname"]}
    )
    state = VerifiedPolicyState(
        host_id=host_id,
        config_digest=sha256_digest(current),
        policy_digest=sha256_digest(current.policy_document()),
        config_document=current,
        policy_document=current.policy_document(),
        attestation_digest="b" * 64,
        attested_at=2_000_000_000,
    )

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        assert candidate_host_id == host_id
        return state

    monkeypatch.setattr(service, "attest", fake_attest)
    review = await service.review_config(host_id, desired, "owner", now=2_000_000_000)
    assert review.confirmation_token is not None

    with storage.connect() as connection:
        connection.execute(
            "UPDATE hosts SET authority_key_id=?, authority_generation=2 WHERE host_id=?",
            (new_id, host_id),
        )

    with pytest.raises(PolicyControlUnavailable, match="confirmation invalid"):
        await service.apply(
            host_id,
            review.review_id,
            "owner",
            confirmation_token=review.confirmation_token,
            now=2_000_000_000,
        )


@pytest.mark.asyncio
async def test_provider_apply_signs_with_current_host_key_and_passes_storage_cas(tmp_path, monkeypatch) -> None:
    from types import MappingProxyType

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.authority_keys import PolicyAuthorityKeyring
    from sentinel_bs_hub.models import HostRecord, HostStatus
    from sentinel_bs_hub.policy_control import PolicyApplyOutcome, PolicyControlService, VerifiedPolicyState
    from sentinel_bs_hub.storage import SQLiteStorage
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest
    from sentinel_bs_shared.policy_crypto import (
        PolicyApplyAuthorizationV2,
        key_id_for_public_key,
        verify_signed_model,
    )

    host_id = "00000000-0000-4000-8000-000000000521"
    old = Ed25519PrivateKey.from_private_bytes(b"\x56" * 32)
    new = Ed25519PrivateKey.from_private_bytes(b"\x57" * 32)
    attestation = Ed25519PrivateKey.from_private_bytes(b"\x58" * 32)
    old_id = key_id_for_public_key(old.public_key())
    new_id = key_id_for_public_key(new.public_key())
    storage = SQLiteStorage(tmp_path / "provider-apply.db")
    storage.initialize()
    storage.create_host(
        HostRecord(
            host_id=host_id,
            hostname="provider-apply.example",
            label=None,
            agent_version="0.1.0",
            credential_hash="55" * 32,
            status=HostStatus.OFFLINE,
            capabilities=[],
            capabilities_hash="caps",
            config_revision=1,
        )
    )
    with storage.connect() as connection:
        connection.execute(
            """
            UPDATE hosts SET attestation_public_key=?, attestation_key_id=?, authority_key_id=?,
                attestation_generation=1, authority_generation=2 WHERE host_id=?
            """,
            (
                attestation.public_key().public_bytes_raw(),
                key_id_for_public_key(attestation.public_key()),
                new_id,
                host_id,
            ),
        )

    ring = PolicyAuthorityKeyring(
        canonical_key_id=old_id,
        canonical_generation=1,
        staged_key_id=new_id,
        staged_generation=2,
        signers=MappingProxyType({old_id: old, new_id: new}),
    )
    service = PolicyControlService(
        storage,
        object(),
        None,
        authority_keyring_provider=lambda: ring,
    )
    current = AgentConfigV1()
    state = VerifiedPolicyState(
        host_id=host_id,
        config_digest=sha256_digest(current),
        policy_digest=sha256_digest(current.policy_document()),
        config_document=current,
        policy_document=current.policy_document(),
        attestation_digest="c" * 64,
        attested_at=2_000_000_000,
    )

    async def fake_attest(candidate_host_id: str, *, now: int | None = None):
        assert candidate_host_id == host_id
        return state

    monkeypatch.setattr(service, "attest", fake_attest)
    review = await service.review_config(host_id, current, "owner", now=2_000_000_000)
    captured: dict[str, object] = {}
    real_create = storage.create_policy_apply

    def capture_create(**kwargs):
        captured["expected_authority_key_id"] = kwargs.get("expected_authority_key_id")
        return real_create(**kwargs)

    monkeypatch.setattr(storage, "create_policy_apply", capture_create)

    async def fake_apply(candidate_host_id, envelope, signed, *, timeout=15.0, now=None):
        captured["envelope"] = envelope
        captured["signed"] = signed
        return PolicyApplyOutcome("applied", sha256_digest(current))

    monkeypatch.setattr(service.coordinator, "apply", fake_apply)
    outcome = await service.apply(host_id, review.review_id, "owner", now=2_000_000_000)
    assert outcome.status == "applied"
    assert captured["expected_authority_key_id"] == new_id
    signed = captured["signed"]
    envelope = captured["envelope"]
    assert isinstance(signed, PolicyApplyAuthorizationV2)
    assert signed.authority_key_id == new_id
    assert envelope.key_id == new_id
    assert verify_signed_model(new.public_key(), envelope, PolicyApplyAuthorizationV2) == signed



@pytest.mark.asyncio
async def test_policy_control_provider_attest_accepts_mixed_fleet_and_unknown_key_fails_closed() -> None:
    from types import MappingProxyType

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.authority_keys import PolicyAuthorityKeyring
    from sentinel_bs_hub.policy_control import PolicyControlService, PolicyControlUnavailable
    from sentinel_bs_hub.storage import HostTrustBinding
    from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest
    from sentinel_bs_shared.policy_crypto import (
        PolicyStateAttestationSignedV1,
        key_id_for_public_key,
        sign_model,
    )
    from sentinel_bs_shared.protocol import PolicyStateAttestationPayloadV1

    now = 2_000_000_000
    host_old = "00000000-0000-4000-8000-000000000531"
    host_new = "00000000-0000-4000-8000-000000000532"
    host_unknown = "00000000-0000-4000-8000-000000000533"
    old = Ed25519PrivateKey.from_private_bytes(b"\x59" * 32)
    new = Ed25519PrivateKey.from_private_bytes(b"\x5a" * 32)
    old_id = key_id_for_public_key(old.public_key())
    new_id = key_id_for_public_key(new.public_key())
    attestations = {
        host_id: Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
        for host_id, seed in ((host_old, 60), (host_new, 61), (host_unknown, 62))
    }
    trust = {
        host_old: HostTrustBinding(
            host_old,
            attestations[host_old].public_key().public_bytes_raw(),
            key_id_for_public_key(attestations[host_old].public_key()),
            old_id,
            1,
            1,
        ),
        host_new: HostTrustBinding(
            host_new,
            attestations[host_new].public_key().public_bytes_raw(),
            key_id_for_public_key(attestations[host_new].public_key()),
            new_id,
            1,
            2,
        ),
        host_unknown: HostTrustBinding(
            host_unknown,
            attestations[host_unknown].public_key().public_bytes_raw(),
            key_id_for_public_key(attestations[host_unknown].public_key()),
            "ed25519-sha256:" + "ff" * 32,
            1,
            3,
        ),
    }
    current = AgentConfigV1()

    class Storage:
        def get_host_trust(self, host_id: str):
            return trust.get(host_id)

    class Sessions:
        def supports(self, host_id: str, feature: str) -> bool:
            return host_id in trust and feature == "policy_manager_v1"

        async def request_policy_state(self, host_id, challenge, timeout=10.0):
            key = attestations[host_id]
            signed = PolicyStateAttestationSignedV1(
                host_id=host_id,
                challenge_id=challenge.challenge_id,
                nonce_b64u=challenge.nonce_b64u,
                attestation_key_id=key_id_for_public_key(key.public_key()),
                config_digest=sha256_digest(current),
                policy_digest=sha256_digest(current.policy_document()),
                config_document=current,
                issued_at=now,
            )
            return PolicyStateAttestationPayloadV1(
                challenge_id=challenge.challenge_id,
                attestation=sign_model(
                    key,
                    signed,
                    key_id=key_id_for_public_key(key.public_key()),
                ),
            )

    ring = PolicyAuthorityKeyring(
        canonical_key_id=old_id,
        canonical_generation=1,
        staged_key_id=new_id,
        staged_generation=2,
        signers=MappingProxyType({old_id: old, new_id: new}),
    )
    service = PolicyControlService(
        Storage(),
        Sessions(),
        None,
        authority_keyring_provider=lambda: ring,
    )
    assert (await service.attest(host_old, now=now)).host_id == host_old
    assert (await service.attest(host_new, now=now)).host_id == host_new
    with pytest.raises(PolicyControlUnavailable, match="policy trust unavailable"):
        await service.attest(host_unknown, now=now)
