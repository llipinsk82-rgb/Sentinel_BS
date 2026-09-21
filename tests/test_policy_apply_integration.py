from __future__ import annotations
import os
from dataclasses import dataclass
from uuid import uuid4
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sentinel_bs_hub.policy_control import PolicyApplyCoordinator
from sentinel_bs_hub.storage import HostTrustBinding
from sentinel_bs_shared.policy_control import AgentConfigV1, PolicyDocumentV1, sha256_digest
from sentinel_bs_shared.policy_crypto import PolicyApplyAuthorizationV1, PolicyStateAttestationSignedV1, key_id_for_public_key, sign_model
from sentinel_bs_shared.protocol import PolicyApplyResultPayloadV1, PolicyStateAttestationPayloadV1

HOST=str(uuid4()); NOW=2_000_000_000

def raw_pub(k): return k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)

def fixture():
    authority=Ed25519PrivateKey.generate(); attest=Ed25519PrivateKey.generate()
    current=AgentConfigV1(); policy=PolicyDocumentV1(allowed_commands=['hostname']); desired=AgentConfigV1.model_validate(policy.model_dump())
    signed=PolicyApplyAuthorizationV1(request_id=str(uuid4()),review_id=str(uuid4()),host_id=HOST,
      authority_key_id=key_id_for_public_key(authority.public_key()),expected_config_digest=sha256_digest(current),desired_config_digest=sha256_digest(desired),
      desired_policy_document=policy,base_attestation_digest='a'*64,issued_at=NOW-1,expires_at=NOW+30,operator_subject='owner',risk_class='no_expansion')
    env=sign_model(authority,signed,key_id=key_id_for_public_key(authority.public_key()))
    trust=HostTrustBinding(HOST,raw_pub(attest),key_id_for_public_key(attest.public_key()),key_id_for_public_key(authority.public_key()))
    return attest,signed,env,trust,desired

class Storage:
    def __init__(self,trust): self.trust=trust
    def get_host_trust(self,host): return self.trust if host==HOST else None

class Sessions:
    def __init__(self,attest,signed,forge=False): self.attest=attest; self.signed=signed; self.forge=forge
    async def request_policy_apply(self,host,rid,payload,timeout=15):
        return PolicyApplyResultPayloadV1(request_id=rid,status='helper_success',observed_config_digest=self.signed.desired_config_digest,runtime_config_revision=2)
    async def request_policy_state(self,host,challenge,timeout=15):
        digest=('b'*64 if self.forge else self.signed.desired_config_digest)
        state=PolicyStateAttestationSignedV1(host_id=HOST,challenge_id=challenge.challenge_id,nonce_b64u=challenge.nonce_b64u,
          attestation_key_id=key_id_for_public_key(self.attest.public_key()),config_digest=digest,policy_digest='c'*64,
          config_document=AgentConfigV1(),issued_at=NOW)
        env=sign_model(self.attest,state,key_id=key_id_for_public_key(self.attest.public_key()))
        return PolicyStateAttestationPayloadV1(challenge_id=challenge.challenge_id,attestation=env)

@pytest.mark.asyncio
async def test_helper_success_is_not_applied_until_fresh_root_attestation_matches():
    attest,signed,env,trust,_=fixture(); coord=PolicyApplyCoordinator(Storage(trust),Sessions(attest,signed))
    out=await coord.apply(HOST,env,signed,now=NOW)
    assert out.status=='applied' and out.observed_config_digest==signed.desired_config_digest

@pytest.mark.asyncio
async def test_helper_success_with_base_digest_is_unknown_and_retried_live():
    attest, signed, env, trust, _ = fixture()

    class BaseDigestSessions(Sessions):
        async def request_policy_state(self, host, challenge, timeout=15):
            state = PolicyStateAttestationSignedV1(
                host_id=HOST,
                challenge_id=challenge.challenge_id,
                nonce_b64u=challenge.nonce_b64u,
                attestation_key_id=key_id_for_public_key(self.attest.public_key()),
                config_digest=self.signed.expected_config_digest,
                policy_digest='c' * 64,
                config_document=AgentConfigV1(),
                issued_at=NOW,
            )
            signed_state = sign_model(
                self.attest, state,
                key_id=key_id_for_public_key(self.attest.public_key()),
            )
            return PolicyStateAttestationPayloadV1(
                challenge_id=challenge.challenge_id, attestation=signed_state
            )

    coord = PolicyApplyCoordinator(Storage(trust), BaseDigestSessions(attest, signed))
    out = await coord.apply(HOST, env, signed, now=NOW)

    assert out.status == 'unknown'
    assert out.observed_config_digest == signed.expected_config_digest
    assert out.uncertainty_reason == 'policy_apply_authorization_quarantine'
    assert out.retry_reconciliation is False
    assert out.defer_reconciliation is True


@pytest.mark.asyncio
async def test_compromised_agent_helper_success_with_mismatched_root_state_is_unknown():
    attest,signed,env,trust,_=fixture(); coord=PolicyApplyCoordinator(Storage(trust),Sessions(attest,signed,forge=True))
    out=await coord.apply(HOST,env,signed,now=NOW)
    assert out.status=='unknown'
    assert out.retry_reconciliation is True


@pytest.mark.asyncio
async def test_unknown_helper_reason_is_preserved_by_coordinator():
    attest, signed, env, trust, _ = fixture()

    class UnknownSessions(Sessions):
        async def request_policy_apply(self, host, rid, payload, timeout=15):
            return PolicyApplyResultPayloadV1(
                request_id=rid,
                status="unknown",
                observed_config_digest=None,
                runtime_config_revision=None,
                safe_error_code="policy_apply_state_unknown",
            )

    coord = PolicyApplyCoordinator(Storage(trust), UnknownSessions(attest, signed))
    out = await coord.apply(HOST, env, signed, now=NOW)

    assert out.status == "unknown"
    assert out.uncertainty_reason == "policy_apply_state_unknown"


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["timeout", "session_unavailable"])
async def test_apply_transport_uncertainty_is_tagged_for_live_reconciliation(failure):
    from sentinel_bs_hub.sessions import SessionUnavailable

    attest, signed, env, trust, _ = fixture()

    class ApplyTransportUnavailableSessions(Sessions):
        async def request_policy_apply(self, host, rid, payload, timeout=15):
            if failure == "timeout":
                raise TimeoutError("apply waiter expired")
            raise SessionUnavailable(host)

    coord = PolicyApplyCoordinator(
        Storage(trust), ApplyTransportUnavailableSessions(attest, signed)
    )
    out = await coord.apply(HOST, env, signed, now=NOW)

    assert out.status == "unknown"
    assert out.retry_reconciliation is False
    assert out.defer_reconciliation is True
    assert out.uncertainty_reason == "policy_apply_authorization_quarantine"


@pytest.mark.asyncio
async def test_post_apply_attestation_failure_is_tagged_for_live_reconciliation():
    attest, signed, env, trust, _ = fixture()

    class PostAttestationUnavailableSessions(Sessions):
        async def request_policy_state(self, host, challenge, timeout=15):
            raise TimeoutError("transient root attestation outage")

    coord = PolicyApplyCoordinator(
        Storage(trust), PostAttestationUnavailableSessions(attest, signed)
    )
    out = await coord.apply(HOST, env, signed, now=NOW)

    assert out.status == "unknown"
    assert out.retry_reconciliation is False
    assert out.defer_reconciliation is True
    assert out.uncertainty_reason == "policy_apply_authorization_quarantine"


@pytest.mark.asyncio
async def test_post_apply_attestation_accepts_agent_30_seconds_behind():
    attest, signed, env, trust, _ = fixture()

    class SkewedSessions(Sessions):
        async def request_policy_state(self, host, challenge, timeout=15):
            state = PolicyStateAttestationSignedV1(
                host_id=HOST,
                challenge_id=challenge.challenge_id,
                nonce_b64u=challenge.nonce_b64u,
                attestation_key_id=key_id_for_public_key(self.attest.public_key()),
                config_digest=self.signed.desired_config_digest,
                policy_digest="c" * 64,
                config_document=AgentConfigV1(),
                issued_at=NOW - 30,
            )
            env = sign_model(
                self.attest,
                state,
                key_id=key_id_for_public_key(self.attest.public_key()),
            )
            return PolicyStateAttestationPayloadV1(
                challenge_id=challenge.challenge_id,
                attestation=env,
            )

    coord = PolicyApplyCoordinator(Storage(trust), SkewedSessions(attest, signed))
    out = await coord.apply(HOST, env, signed, now=NOW)
    assert out.status == "applied"


@pytest.mark.asyncio
async def test_generic_unknown_helper_result_reconciles_on_same_live_session():
    attest, signed, env, trust, _ = fixture()

    class UnknownThenAttestedSessions(Sessions):
        async def request_policy_apply(self, host, rid, payload, timeout=15):
            return PolicyApplyResultPayloadV1(
                request_id=rid,
                status="unknown",
                observed_config_digest=None,
                runtime_config_revision=None,
                safe_error_code="invalid_helper_response",
            )

    coord = PolicyApplyCoordinator(
        Storage(trust), UnknownThenAttestedSessions(attest, signed)
    )
    out = await coord.apply(HOST, env, signed, now=NOW)

    assert out.status == "applied"
    assert out.observed_config_digest == signed.desired_config_digest
    assert out.uncertainty_reason is None


@pytest.mark.asyncio
async def test_generic_unknown_helper_result_attesting_expected_digest_is_not_applied():
    attest, signed, env, trust, _ = fixture()

    class UnknownThenExpectedSessions(Sessions):
        async def request_policy_apply(self, host, rid, payload, timeout=15):
            return PolicyApplyResultPayloadV1(
                request_id=rid,
                status="unknown",
                observed_config_digest=None,
                runtime_config_revision=None,
                safe_error_code="invalid_helper_response",
            )

        async def request_policy_state(self, host, challenge, timeout=15):
            state = PolicyStateAttestationSignedV1(
                host_id=HOST,
                challenge_id=challenge.challenge_id,
                nonce_b64u=challenge.nonce_b64u,
                attestation_key_id=key_id_for_public_key(self.attest.public_key()),
                config_digest=self.signed.expected_config_digest,
                policy_digest="c" * 64,
                config_document=AgentConfigV1(),
                issued_at=NOW,
            )
            state_env = sign_model(
                self.attest,
                state,
                key_id=key_id_for_public_key(self.attest.public_key()),
            )
            return PolicyStateAttestationPayloadV1(
                challenge_id=challenge.challenge_id,
                attestation=state_env,
            )

    coord = PolicyApplyCoordinator(
        Storage(trust), UnknownThenExpectedSessions(attest, signed)
    )
    out = await coord.apply(HOST, env, signed, now=NOW)

    assert out.status == "unknown"
    assert out.observed_config_digest == signed.expected_config_digest
    assert out.uncertainty_reason == "policy_apply_authorization_quarantine"
    assert out.retry_reconciliation is False
    assert out.defer_reconciliation is True


@pytest.mark.asyncio
@pytest.mark.parametrize("hint", ["failed", "conflict"])
async def test_untrusted_terminal_hint_with_base_digest_is_quarantined(hint):
    attest, signed, env, trust, _ = fixture()

    class HintThenExpectedSessions(Sessions):
        async def request_policy_apply(self, host, rid, payload, timeout=15):
            return PolicyApplyResultPayloadV1(
                request_id=rid,
                status=hint,
                observed_config_digest=signed.expected_config_digest,
                runtime_config_revision=None,
            )

        async def request_policy_state(self, host, challenge, timeout=15):
            state = PolicyStateAttestationSignedV1(
                host_id=HOST,
                challenge_id=challenge.challenge_id,
                nonce_b64u=challenge.nonce_b64u,
                attestation_key_id=key_id_for_public_key(self.attest.public_key()),
                config_digest=self.signed.expected_config_digest,
                policy_digest="c" * 64,
                config_document=AgentConfigV1(),
                issued_at=NOW,
            )
            return PolicyStateAttestationPayloadV1(
                challenge_id=challenge.challenge_id,
                attestation=sign_model(
                    self.attest, state,
                    key_id=key_id_for_public_key(self.attest.public_key()),
                ),
            )

    out = await PolicyApplyCoordinator(
        Storage(trust), HintThenExpectedSessions(attest, signed)
    ).apply(HOST, env, signed, now=NOW)

    assert out.status == "unknown"
    assert out.observed_config_digest == signed.expected_config_digest
    assert out.uncertainty_reason == "policy_apply_authorization_quarantine"
    assert out.retry_reconciliation is False
    assert out.defer_reconciliation is True


@pytest.mark.asyncio
async def test_generation_two_trust_rejects_retired_generation_one_attestation_key():
    old_attestation, signed, envelope, trust, _ = fixture()
    new_attestation = Ed25519PrivateKey.generate()
    rotated_trust = HostTrustBinding(
        HOST,
        raw_pub(new_attestation),
        key_id_for_public_key(new_attestation.public_key()),
        trust.authority_key_id,
        attestation_generation=2,
        authority_generation=trust.authority_generation,
    )
    coordinator = PolicyApplyCoordinator(
        Storage(rotated_trust), Sessions(old_attestation, signed)
    )

    outcome = await coordinator.apply(HOST, envelope, signed, now=NOW)

    assert outcome.status == "unknown"
    assert outcome.uncertainty_reason == "policy_apply_authorization_quarantine"
