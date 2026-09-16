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
