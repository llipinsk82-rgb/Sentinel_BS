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
from sentinel_bs_shared.policy_control import PolicyDocumentV1
from .sessions import AgentSessionRegistry, SessionUnavailable
from .storage import SQLiteStorage



_HIGH_RISK_RW_ROOTS = frozenset({"/", "/etc", "/usr", "/var", "/root", "/home"})

def classify_policy_risk(base: PolicyDocumentV1, desired: PolicyDocumentV1) -> str:
    """Return the highest deterministic risk introduced by desired vs base."""
    risk = "no_expansion"
    def expand(high: bool=False) -> None:
        nonlocal risk
        if high: risk = "high_risk"
        elif risk == "no_expansion": risk = "expands_access"

    old_cmd={x.command:x for x in base.allowed_commands}
    for rule in desired.allowed_commands:
        prior=old_cmd.get(rule.command)
        if prior is None: expand(rule.privileged)
        elif rule.privileged and not prior.privileged: expand(True)
        elif prior.allowed_subcommands is not None and (rule.allowed_subcommands is None or not set(rule.allowed_subcommands) <= set(prior.allowed_subcommands)): expand(rule.privileged)

    old_paths={x.path:x for x in base.file_ops.paths}
    for rule in desired.file_ops.paths:
        prior=old_paths.get(rule.path)
        if prior is None:
            expand(rule.access == "rw" and rule.path in _HIGH_RISK_RW_ROOTS)
        elif prior.access == "r" and rule.access == "rw":
            expand(rule.path in _HIGH_RISK_RW_ROOTS)

    for name, rule in desired.services.items():
        prior=base.services.get(name)
        if prior is None: expand(rule.privileged)
        else:
            if rule.privileged and not prior.privileged: expand(True)
            elif not set(rule.actions) <= set(prior.actions): expand(rule.privileged)

    for field in type(desired.features).model_fields:
        if getattr(desired.features,field) and not getattr(base.features,field): expand()
    for field in type(desired.limits).model_fields:
        if getattr(desired.limits,field) > getattr(base.limits,field): expand()
    return risk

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
