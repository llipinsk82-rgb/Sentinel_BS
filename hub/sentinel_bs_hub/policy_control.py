from __future__ import annotations
import base64
import secrets
import time
from dataclasses import dataclass
from uuid import uuid4
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sentinel_bs_shared.policy_crypto import (
    PolicyApplyAuthorizationV1, PolicyStateAttestationSignedV1, SignatureEnvelopeV1,
    SignatureValidationError, verify_signed_model,
)
from sentinel_bs_shared.protocol import PolicyApplyPayloadV1, PolicyStateChallengePayloadV1
from .sessions import AgentSessionRegistry, SessionUnavailable
from .storage import SQLiteStorage

@dataclass(frozen=True, slots=True)
class PolicyApplyOutcome:
    status: str
    observed_config_digest: str | None

class PolicyApplyCoordinator:
    """Transport orchestration only; durable review/audit state belongs to Task 10."""
    def __init__(self, storage: SQLiteStorage, sessions: AgentSessionRegistry) -> None:
        self.storage=storage; self.sessions=sessions

    async def apply(self, host_id: str, authorization: SignatureEnvelopeV1,
                    signed: PolicyApplyAuthorizationV1, *, timeout: float=15.0,
                    now: int | None=None) -> PolicyApplyOutcome:
        if signed.host_id != host_id:
            return PolicyApplyOutcome("failed", None)
        try:
            result=await self.sessions.request_policy_apply(
                host_id, signed.request_id, PolicyApplyPayloadV1(authorization=authorization), timeout=timeout
            )
        except (SessionUnavailable, TimeoutError):
            return PolicyApplyOutcome("unknown", None)
        if result.status != "helper_success":
            return PolicyApplyOutcome(result.status, result.observed_config_digest)

        trust=self.storage.get_host_trust(host_id)
        if trust is None:
            return PolicyApplyOutcome("unknown", result.observed_config_digest)
        current=int(time.time()) if now is None else now
        challenge=PolicyStateChallengePayloadV1(
            challenge_id=str(uuid4()),
            nonce_b64u=base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii"),
            expires_at=current+30,
        )
        try:
            response=await self.sessions.request_policy_state(host_id, challenge, timeout=timeout)
            attested=verify_signed_model(
                Ed25519PublicKey.from_public_bytes(trust.attestation_public_key),
                response.attestation, PolicyStateAttestationSignedV1,
            )
        except (SessionUnavailable, TimeoutError, SignatureValidationError, ValueError):
            return PolicyApplyOutcome("unknown", result.observed_config_digest)
        if (
            response.challenge_id != challenge.challenge_id
            or attested.host_id != host_id
            or attested.challenge_id != challenge.challenge_id
            or attested.nonce_b64u != challenge.nonce_b64u
            or attested.attestation_key_id != trust.attestation_key_id
            or attested.config_digest != signed.desired_config_digest
            or attested.issued_at < current-5 or attested.issued_at > current+30
        ):
            return PolicyApplyOutcome("unknown", attested.config_digest)
        return PolicyApplyOutcome("applied", attested.config_digest)
