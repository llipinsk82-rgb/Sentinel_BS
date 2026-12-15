from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import secrets
import shlex
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import ValidationError

from sentinel_bs_shared.policy_crypto import (
    PolicyApplyAuthorizationV1,
    PolicyApplyAuthorizationV2,
    PolicyConfirmationBindingV1,
    PolicyStateAttestationSignedV1,
    SignatureEnvelopeV1,
    SignatureValidationError,
    key_id_for_public_key,
    sign_model,
    verify_signed_model,
)
from sentinel_bs_shared.protocol import PolicyApplyPayloadV1, PolicyStateChallengePayloadV1
from sentinel_bs_shared.policy_control import (
    AgentConfigV1,
    PolicyDocumentV1,
    canonical_bytes,
    sha256_digest,
)
from .audit import AuditEvent, AuditLog
from .authority_keys import AuthorityKeyUnavailable, PolicyAuthorityKeyring
from .sessions import AgentSessionRegistry, SessionUnavailable
from .storage import (
    ActivePolicyApplyConflict,
    POLICY_APPLY_AUTHORIZATION_QUARANTINE_REASON,
    POLICY_APPLY_QUARANTINE_REASONS,
    POLICY_APPLY_STATE_UNKNOWN_REASON,
    SQLiteStorage,
)



_HIGH_RISK_RW_ROOTS = frozenset({"/", "/boot", "/etc", "/usr", "/var", "/root", "/home"})
_POLICY_CLOCK_SKEW_SECONDS = 30
_POLICY_LIVE_RECONCILE_RETRY_DELAYS = (0.5, 2.0, 5.0)


def _command_permissions(policy: PolicyDocumentV1) -> dict[tuple[str, ...], bool]:
    return {
        prefix: bool(rule.privileged)
        for rule in policy.allowed_commands
        for prefix in rule.argv_prefixes()
    }


def _command_prefix_covers(
    base_prefix: tuple[str, ...],
    desired_prefix: tuple[str, ...],
) -> bool:
    return (
        len(base_prefix) <= len(desired_prefix)
        and desired_prefix[: len(base_prefix)] == base_prefix
    )


def _command_diff_map(policy: PolicyDocumentV1) -> dict[str, dict[str, bool]]:
    return {
        shlex.join(prefix): {"privileged": privileged}
        for prefix, privileged in _command_permissions(policy).items()
    }


def classify_policy_risk(base: PolicyDocumentV1, desired: PolicyDocumentV1) -> str:
    """Return the highest deterministic risk introduced by desired vs base."""
    risk = "no_expansion"
    def expand(high: bool=False) -> None:
        nonlocal risk
        if high: risk = "high_risk"
        elif risk == "no_expansion": risk = "expands_access"

    base_commands = _command_permissions(base)
    for desired_prefix, privileged in _command_permissions(desired).items():
        covered = any(
            base_privileged == privileged
            and _command_prefix_covers(base_prefix, desired_prefix)
            for base_prefix, base_privileged in base_commands.items()
        )
        if not covered:
            expand(privileged)

    old_paths={x.path:x for x in base.file_ops.paths}
    for rule in desired.file_ops.paths:
        prior=old_paths.get(rule.path)
        if prior is None:
            expand(rule.access == "rw" and rule.path in _HIGH_RISK_RW_ROOTS)
        elif prior.access == "r" and rule.access == "rw":
            expand(True)

    for name, rule in desired.services.items():
        prior=base.services.get(name)
        if prior is None: expand(rule.privileged)
        else:
            if rule.unit != prior.unit: expand(rule.privileged)
            elif rule.privileged and not prior.privileged: expand(True)
            elif not set(rule.actions) <= set(prior.actions): expand(rule.privileged)

    high_risk_feature_activation = {
        "exec": any(rule.privileged for rule in desired.allowed_commands),
        # script_run executes arbitrary caller-supplied source through any allowed
        # interpreter, so activating it is itself a broad mutation surface.
        "script_run": bool(desired.allowed_commands),
        "services": any(rule.privileged for rule in desired.services.values()),
        "files": any(rule.access == "rw" for rule in desired.file_ops.paths),
        "git": any(rule.access == "rw" for rule in desired.file_ops.paths),
        "lifecycle_update": True,
        "host_admin_v1": True,
    }
    for field in type(desired.features).model_fields:
        if getattr(desired.features,field) and not getattr(base.features,field):
            expand(high_risk_feature_activation.get(field, False))
    for field in type(desired.limits).model_fields:
        if getattr(desired.limits,field) > getattr(base.limits,field): expand()
    return risk

@dataclass(frozen=True, slots=True)
class PolicyApplyOutcome:
    status: str
    observed_config_digest: str | None
    uncertainty_reason: str | None = None
    retry_reconciliation: bool = False
    defer_reconciliation: bool = False

class PolicyApplyCoordinator:
    """Transport orchestration only; durable review/audit state belongs to Task 10."""
    def __init__(self, storage: SQLiteStorage, sessions: AgentSessionRegistry) -> None:
        self.storage=storage; self.sessions=sessions

    async def apply(self, host_id: str, authorization: SignatureEnvelopeV1,
                    signed: PolicyApplyAuthorizationV1 | PolicyApplyAuthorizationV2, *, timeout: float=15.0,
                    now: int | None=None) -> PolicyApplyOutcome:
        if signed.host_id != host_id:
            return PolicyApplyOutcome("failed", None)
        try:
            result=await self.sessions.request_policy_apply(
                host_id,
                signed.request_id,
                PolicyApplyPayloadV1(
                    request_id=signed.request_id,
                    authorization=authorization,
                ),
                timeout=timeout,
            )
        except (SessionUnavailable, TimeoutError):
            return PolicyApplyOutcome(
                "unknown",
                None,
                POLICY_APPLY_AUTHORIZATION_QUARANTINE_REASON,
                defer_reconciliation=True,
            )
        if (
            result.status == "unknown"
            and result.safe_error_code == "policy_apply_state_unknown"
        ):
            return PolicyApplyOutcome(
                "unknown",
                result.observed_config_digest,
                POLICY_APPLY_STATE_UNKNOWN_REASON,
            )

        trust=self.storage.get_host_trust(host_id)
        if trust is None:
            return PolicyApplyOutcome("unknown", result.observed_config_digest)
        current=int(time.time()) if now is None else max(now, int(time.time()))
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
            return PolicyApplyOutcome(
                "unknown",
                result.observed_config_digest,
                POLICY_APPLY_AUTHORIZATION_QUARANTINE_REASON,
                defer_reconciliation=True,
            )
        if (
            response.challenge_id != challenge.challenge_id
            or attested.host_id != host_id
            or attested.challenge_id != challenge.challenge_id
            or attested.nonce_b64u != challenge.nonce_b64u
            or attested.attestation_key_id != trust.attestation_key_id
            or attested.issued_at < current - _POLICY_CLOCK_SKEW_SECONDS
            or attested.issued_at > current + _POLICY_CLOCK_SKEW_SECONDS
        ):
            return PolicyApplyOutcome(
                "unknown",
                attested.config_digest,
                POLICY_APPLY_AUTHORIZATION_QUARANTINE_REASON,
                defer_reconciliation=True,
            )
        if attested.config_digest == signed.desired_config_digest:
            return PolicyApplyOutcome("applied", attested.config_digest)
        if attested.config_digest == signed.expected_config_digest:
            # The unchanged root state does not prove that the signed authorization
            # was consumed. Treat every Agent hint alike until the replay window is
            # closed, otherwise a retained envelope could be forwarded after the Hub
            # releases the mutation lock.
            return PolicyApplyOutcome(
                "unknown",
                attested.config_digest,
                POLICY_APPLY_AUTHORIZATION_QUARANTINE_REASON,
                defer_reconciliation=True,
            )
        # A third, authoritative root digest is a genuine divergent state. Persist
        # unknown first, then reconcile it live into the owner-resolution conflict.
        return PolicyApplyOutcome(
            "unknown", attested.config_digest, retry_reconciliation=True
        )


class PolicyControlUnavailable(RuntimeError):
    pass


class PolicyRollbackCompatibilityError(PolicyControlUnavailable):
    pass


@dataclass(frozen=True, slots=True)
class VerifiedPolicyState:
    host_id: str
    config_digest: str
    policy_digest: str
    config_document: AgentConfigV1
    policy_document: PolicyDocumentV1
    attestation_digest: str
    attested_at: int


@dataclass(frozen=True, slots=True)
class PolicyDiffItem:
    domain: str
    action: str
    key: str
    before: str
    after: str


@dataclass(frozen=True, slots=True)
class PolicyReviewResult:
    review_id: str
    host_id: str
    base_config_digest: str
    desired_config_digest: str
    risk: str
    diff: tuple[PolicyDiffItem, ...]
    confirmation_token: str | None = None


def _policy_from_config(config: AgentConfigV1) -> PolicyDocumentV1:
    return config.policy_document()


def _require_legacy_rollback_compatible_policy(policy: PolicyDocumentV1) -> None:
    if any(
        rule.privileged and rule.allowed_subcommands is None
        for rule in policy.allowed_commands
    ):
        raise PolicyRollbackCompatibilityError(
            "policy is not compatible with supported rollback target"
        )


def _render_value(value: object) -> str:
    if value is None:
        return "Not configured"
    if isinstance(value, bool):
        return "Enabled" if value else "Disabled"
    if isinstance(value, (str, int)):
        return str(value)
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="json", exclude_none=False)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def semantic_policy_diff(
    base: PolicyDocumentV1,
    desired: PolicyDocumentV1,
) -> tuple[PolicyDiffItem, ...]:
    rows: list[PolicyDiffItem] = []

    def compare_maps(domain: str, old: dict[str, object], new: dict[str, object]) -> None:
        for key in sorted(set(old) | set(new)):
            before = old.get(key)
            after = new.get(key)
            if before == after:
                continue
            if before is None:
                action = "add"
            elif after is None:
                action = "remove"
            else:
                action = "change"
            rows.append(
                PolicyDiffItem(
                    domain=domain,
                    action=action,
                    key=key,
                    before=_render_value(before),
                    after=_render_value(after),
                )
            )

    compare_maps(
        "commands",
        _command_diff_map(base),
        _command_diff_map(desired),
    )
    compare_maps(
        "paths",
        {rule.path: rule for rule in base.file_ops.paths},
        {rule.path: rule for rule in desired.file_ops.paths},
    )
    compare_maps("services", dict(base.services), dict(desired.services))

    old_features = base.features.model_dump(mode="json")
    new_features = desired.features.model_dump(mode="json")
    compare_maps("capabilities", old_features, new_features)

    old_limits = base.limits.model_dump(mode="json")
    new_limits = desired.limits.model_dump(mode="json")
    compare_maps("limits", old_limits, new_limits)
    return tuple(rows)


def semantic_config_diff(
    base: AgentConfigV1,
    desired: AgentConfigV1,
) -> tuple[PolicyDiffItem, ...]:
    rows = list(semantic_policy_diff(base.policy_document(), desired.policy_document()))

    def compare_maps(domain: str, old: dict[str, object], new: dict[str, object]) -> None:
        for key in sorted(set(old) | set(new)):
            before = old.get(key)
            after = new.get(key)
            if before == after:
                continue
            if before is None:
                action = "add"
            elif after is None:
                action = "remove"
            else:
                action = "change"
            rows.append(
                PolicyDiffItem(
                    domain=domain,
                    action=action,
                    key=key,
                    before=_render_value(before),
                    after=_render_value(after),
                )
            )

    compare_maps("playbooks", dict(base.playbooks), dict(desired.playbooks))
    compare_maps(
        "security",
        base.security.model_dump(mode="json"),
        desired.security.model_dump(mode="json"),
    )
    if base.agent != desired.agent:
        rows.append(
            PolicyDiffItem(
                domain="advanced",
                action="change",
                key="agent",
                before=_render_value(base.agent),
                after=_render_value(desired.agent),
            )
        )
    return tuple(rows)


def classify_config_risk(base: AgentConfigV1, desired: AgentConfigV1) -> str:
    risk = classify_policy_risk(base.policy_document(), desired.policy_document())
    expands_security = (
        not set(desired.security.trusted_fetch_hosts)
        <= set(base.security.trusted_fetch_hosts)
        or desired.security.file_url_timeout_seconds
        > base.security.file_url_timeout_seconds
    )
    if risk == "no_expansion" and expands_security:
        return "expands_access"
    return risk


def _diff_json(diff: tuple[PolicyDiffItem, ...]) -> str:
    return json.dumps(
        [
            {
                "domain": row.domain,
                "action": row.action,
                "key": row.key,
                "before": row.before,
                "after": row.after,
            }
            for row in diff
        ],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _diff_from_json(value: str) -> tuple[PolicyDiffItem, ...]:
    decoded = json.loads(value)
    if not isinstance(decoded, list):
        raise ValueError("invalid persisted policy diff")
    return tuple(PolicyDiffItem(**item) for item in decoded)


class PolicyControlService:
    """Owner-only policy review/apply orchestration over root-attested state."""

    def __init__(
        self,
        storage: SQLiteStorage,
        sessions: AgentSessionRegistry,
        authority_private_key: Ed25519PrivateKey | None,
        *,
        authority_keyring_provider: Callable[[], PolicyAuthorityKeyring] | None = None,
        audit: AuditLog | None = None,
    ) -> None:
        if (authority_private_key is None) == (authority_keyring_provider is None):
            raise ValueError("exactly one policy authority source is required")
        self.storage = storage
        self.sessions = sessions
        self.authority_private_key = authority_private_key
        self.authority_key_id = (
            key_id_for_public_key(authority_private_key.public_key())
            if authority_private_key is not None
            else None
        )
        self.authority_keyring_provider = authority_keyring_provider
        self.coordinator = PolicyApplyCoordinator(storage, sessions)
        self.audit = audit
        self._quarantine_reconciliation_handles: dict[str, asyncio.TimerHandle] = {}

    def _authority_for_host(self, host_id: str) -> tuple[Ed25519PrivateKey, str]:
        if self.authority_keyring_provider is None:
            if self.authority_private_key is None or self.authority_key_id is None:
                raise PolicyControlUnavailable("policy trust unavailable")
            return self.authority_private_key, self.authority_key_id
        trust = self.storage.get_host_trust(host_id)
        if trust is None:
            raise PolicyControlUnavailable("policy trust unavailable")
        ring = self.authority_keyring_provider()
        try:
            signer = ring.signer_for(trust.authority_key_id)
        except AuthorityKeyUnavailable as exc:
            raise PolicyControlUnavailable("policy trust unavailable") from exc
        return signer, trust.authority_key_id

    def _schedule_quarantined_unknown_reconciliation(
        self,
        host_id: str,
        authorization_expires_at: datetime,
        *,
        now: int | None = None,
    ) -> None:
        existing = self._quarantine_reconciliation_handles.get(host_id)
        if existing is not None and not existing.cancelled():
            return
        current = time.time() if now is None else float(now)
        safe_after = (
            authorization_expires_at.timestamp()
            + _POLICY_CLOCK_SKEW_SECONDS
            + 1.0
        )
        delay = max(0.0, safe_after - current)
        loop = asyncio.get_running_loop()

        def launch() -> None:
            self._quarantine_reconciliation_handles.pop(host_id, None)
            task = loop.create_task(self._retry_generic_unknown_reconciliation(host_id))
            task.add_done_callback(lambda completed: completed.exception() if not completed.cancelled() else None)

        self._quarantine_reconciliation_handles[host_id] = loop.call_later(delay, launch)

    async def attest(self, host_id: str, *, now: int | None = None) -> VerifiedPolicyState:
        current = int(time.time()) if now is None else int(now)
        trust = self.storage.get_host_trust(host_id)
        if trust is None:
            raise PolicyControlUnavailable("policy trust unavailable")
        _, authority_key_id = self._authority_for_host(host_id)
        if trust.authority_key_id != authority_key_id:
            raise PolicyControlUnavailable("policy trust unavailable")
        if not self.sessions.supports(host_id, "policy_manager_v1"):
            raise PolicyControlUnavailable("policy control unavailable")

        challenge = PolicyStateChallengePayloadV1(
            challenge_id=str(uuid4()),
            nonce_b64u=base64.urlsafe_b64encode(secrets.token_bytes(32))
            .rstrip(b"=")
            .decode("ascii"),
            expires_at=current + 30,
        )
        try:
            response = await self.sessions.request_policy_state(host_id, challenge, timeout=10.0)
            attested = verify_signed_model(
                Ed25519PublicKey.from_public_bytes(trust.attestation_public_key),
                response.attestation,
                PolicyStateAttestationSignedV1,
            )
        except (SessionUnavailable, TimeoutError, SignatureValidationError, ValueError) as exc:
            raise PolicyControlUnavailable("policy attestation unavailable") from exc

        policy = _policy_from_config(attested.config_document)
        if (
            response.challenge_id != challenge.challenge_id
            or attested.host_id != host_id
            or attested.challenge_id != challenge.challenge_id
            or attested.nonce_b64u != challenge.nonce_b64u
            or attested.attestation_key_id != trust.attestation_key_id
            or attested.config_digest != sha256_digest(attested.config_document)
            or attested.policy_digest != sha256_digest(policy)
            or attested.issued_at < current - _POLICY_CLOCK_SKEW_SECONDS
            or attested.issued_at > current + _POLICY_CLOCK_SKEW_SECONDS
        ):
            raise PolicyControlUnavailable("policy attestation invalid")

        return VerifiedPolicyState(
            host_id=host_id,
            config_digest=attested.config_digest,
            policy_digest=attested.policy_digest,
            config_document=attested.config_document,
            policy_document=policy,
            attestation_digest=hashlib.sha256(canonical_bytes(attested)).hexdigest(),
            attested_at=attested.issued_at,
        )

    async def _retry_generic_unknown_reconciliation(
        self, host_id: str
    ) -> list[tuple[str, str]]:
        for attempt in range(len(_POLICY_LIVE_RECONCILE_RETRY_DELAYS) + 1):
            try:
                return await self.reconcile_unknown_for_host(host_id)
            except (PolicyControlUnavailable, SessionUnavailable, TimeoutError, sqlite3.Error):
                if attempt >= len(_POLICY_LIVE_RECONCILE_RETRY_DELAYS):
                    return []
                await asyncio.sleep(_POLICY_LIVE_RECONCILE_RETRY_DELAYS[attempt])
        return []

    def acknowledge_reconciled_apply(
        self, host_id: str, apply_id: str, actor_subject: str
    ) -> bool:
        connection = self.storage.connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT desired_config_digest, status FROM policy_applies WHERE apply_id=? AND host_id=?",
                (apply_id, host_id),
            ).fetchone()
            if row is None:
                connection.rollback()
                return False
            from_status = str(row["status"])
            if from_status == "applied_after_unknown_awaiting_owner_ack":
                terminal_status = "applied"
                audit_operation = "policy_acknowledge_reconciled"
                observed_digest = str(row["desired_config_digest"])
            elif from_status == "conflict_after_unknown_awaiting_owner_resolution":
                reconciliation = connection.execute(
                    """
                    SELECT observed_config_digest
                    FROM policy_apply_transitions
                    WHERE apply_id=? AND to_status='conflict_after_unknown_awaiting_owner_resolution'
                    ORDER BY transition_id DESC
                    LIMIT 1
                    """,
                    (apply_id,),
                ).fetchone()
                if reconciliation is None or reconciliation["observed_config_digest"] is None:
                    connection.rollback()
                    return False
                terminal_status = "conflict"
                audit_operation = "policy_resolve_reconciled_conflict"
                observed_digest = str(reconciliation["observed_config_digest"])
            else:
                connection.rollback()
                return False
            cursor = connection.execute(
                """
                UPDATE policy_applies SET status=?
                WHERE apply_id=? AND host_id=? AND status=?
                """,
                (terminal_status, apply_id, host_id, from_status),
            )
            if cursor.rowcount != 1:
                connection.rollback()
                return False
            transitioned_at = datetime.now(UTC)
            connection.execute(
                """
                INSERT INTO policy_apply_transitions
                    (apply_id, from_status, to_status, observed_config_digest, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    apply_id,
                    from_status,
                    terminal_status,
                    observed_digest,
                    transitioned_at.isoformat(),
                ),
            )
            if self.audit is not None:
                self.audit.append_in_transaction(
                    connection,
                    AuditEvent(
                        timestamp=transitioned_at.isoformat(),
                        actor=actor_subject,
                        host_id=host_id,
                        operation=audit_operation,
                        args_summary={"observed_config_digest": observed_digest},
                        job_id=apply_id,
                        result=terminal_status,
                        duration_ms=0,
                        correlation_id=apply_id,
                    ),
                )
            connection.commit()
            return True
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    async def reconcile_unknown_for_host(
        self, host_id: str, *, now: int | None = None
    ) -> list[tuple[str, str]]:
        pending = self.storage.list_unknown_policy_applies(host_id)
        if not pending:
            return []
        state = await self.attest(host_id, now=now)
        reconciled_at = datetime.fromtimestamp(
            int(time.time()) if now is None else int(now),
            tz=UTC,
        )
        reconciled: list[tuple[str, str]] = []
        for record in pending:
            connection = self.storage.connect()
            try:
                connection.execute("BEGIN IMMEDIATE")
                status, transitioned = self.storage.reconcile_unknown_policy_apply_in_transaction(
                    connection,
                    record.apply_id,
                    state.config_digest,
                    reconciled_at=reconciled_at,
                )
                if (
                    not transitioned
                    and record.uncertainty_reason in POLICY_APPLY_QUARANTINE_REASONS
                    and record.authorization_expires_at is not None
                ):
                    self._schedule_quarantined_unknown_reconciliation(
                        host_id,
                        record.authorization_expires_at,
                        now=int(reconciled_at.timestamp()),
                    )
                if transitioned and self.audit is not None:
                    self.audit.append_in_transaction(
                        connection,
                        AuditEvent(
                            timestamp=datetime.now(UTC).isoformat(),
                            actor=record.actor_subject,
                            host_id=host_id,
                            operation="policy_reconcile_unknown",
                            args_summary={"observed_config_digest": state.config_digest},
                            job_id=record.apply_id,
                            result=status,
                            duration_ms=0,
                            correlation_id=record.review_id,
                        ),
                    )
                connection.commit()
            except ValueError:
                connection.rollback()
                continue
            except Exception:
                connection.rollback()
                raise
            finally:
                connection.close()
            reconciled.append((record.apply_id, status))
        return reconciled

    async def review(
        self,
        host_id: str,
        desired: PolicyDocumentV1,
        actor_subject: str,
        *,
        now: int | None = None,
    ) -> PolicyReviewResult:
        _require_legacy_rollback_compatible_policy(desired)
        current = int(time.time()) if now is None else int(now)
        state = await self.attest(host_id, now=current)
        desired_config = AgentConfigV1.model_validate(
            {
                **desired.model_dump(mode="json"),
                "agent": state.config_document.agent.model_dump(mode="json"),
            }
        )
        diff = semantic_policy_diff(state.policy_document, desired)
        risk = classify_policy_risk(state.policy_document, desired)
        review_id = str(uuid4())

        confirmation_token: str | None = None
        confirmation_digest: str | None = None
        confirmation_expires_at: datetime | None = None
        if risk != "no_expansion":
            binding = PolicyConfirmationBindingV1(
                review_id=review_id,
                host_id=host_id,
                operator_subject=actor_subject,
                expected_config_digest=state.config_digest,
                desired_config_digest=sha256_digest(desired_config),
                risk_class=risk,
                expires_at=current + 300,
            )
            authority_private_key, authority_key_id = self._authority_for_host(host_id)
            envelope = sign_model(
                authority_private_key,
                binding,
                key_id=authority_key_id,
            )
            confirmation_token = envelope.model_dump_json()
            confirmation_digest = hashlib.sha256(canonical_bytes(binding)).hexdigest()
            confirmation_expires_at = datetime.fromtimestamp(binding.expires_at, tz=UTC)

        self.storage.create_policy_review(
            host_id=host_id,
            review_id=review_id,
            base_attestation_digest=state.attestation_digest,
            base_config_digest=state.config_digest,
            desired_policy_json=canonical_bytes(desired).decode("utf-8"),
            desired_policy_digest=sha256_digest(desired),
            desired_config_digest=sha256_digest(desired_config),
            diff_json=_diff_json(diff),
            risk=risk,
            actor_subject=actor_subject,
            confirmation_digest=confirmation_digest,
            confirmation_expires_at=confirmation_expires_at,
            created_at=datetime.fromtimestamp(current, tz=UTC),
        )
        return PolicyReviewResult(
            review_id=review_id,
            host_id=host_id,
            base_config_digest=state.config_digest,
            desired_config_digest=sha256_digest(desired_config),
            risk=risk,
            diff=diff,
            confirmation_token=confirmation_token,
        )

    async def review_config(
        self,
        host_id: str,
        desired: AgentConfigV1,
        actor_subject: str,
        *,
        now: int | None = None,
    ) -> PolicyReviewResult:
        desired_policy = desired.policy_document()
        current = int(time.time()) if now is None else int(now)
        state = await self.attest(host_id, now=current)
        diff = semantic_config_diff(state.config_document, desired)
        risk = classify_config_risk(state.config_document, desired)
        review_id = str(uuid4())
        desired_config_digest = sha256_digest(desired)

        confirmation_token: str | None = None
        confirmation_digest: str | None = None
        confirmation_expires_at: datetime | None = None
        if risk != "no_expansion":
            binding = PolicyConfirmationBindingV1(
                review_id=review_id,
                host_id=host_id,
                operator_subject=actor_subject,
                expected_config_digest=state.config_digest,
                desired_config_digest=desired_config_digest,
                risk_class=risk,
                expires_at=current + 300,
            )
            authority_private_key, authority_key_id = self._authority_for_host(host_id)
            envelope = sign_model(
                authority_private_key,
                binding,
                key_id=authority_key_id,
            )
            confirmation_token = envelope.model_dump_json()
            confirmation_digest = hashlib.sha256(canonical_bytes(binding)).hexdigest()
            confirmation_expires_at = datetime.fromtimestamp(binding.expires_at, tz=UTC)

        self.storage.create_policy_review(
            host_id=host_id,
            review_id=review_id,
            base_attestation_digest=state.attestation_digest,
            base_config_digest=state.config_digest,
            desired_policy_json=canonical_bytes(desired_policy).decode("utf-8"),
            desired_policy_digest=sha256_digest(desired_policy),
            base_config_json=canonical_bytes(state.config_document).decode("utf-8"),
            desired_config_json=canonical_bytes(desired).decode("utf-8"),
            desired_config_digest=desired_config_digest,
            diff_json=_diff_json(diff),
            risk=risk,
            actor_subject=actor_subject,
            confirmation_digest=confirmation_digest,
            confirmation_expires_at=confirmation_expires_at,
            created_at=datetime.fromtimestamp(current, tz=UTC),
        )
        return PolicyReviewResult(
            review_id=review_id,
            host_id=host_id,
            base_config_digest=state.config_digest,
            desired_config_digest=desired_config_digest,
            risk=risk,
            diff=diff,
            confirmation_token=confirmation_token,
        )

    async def review_rollback(
        self,
        host_id: str,
        source_review_id: str,
        actor_subject: str,
        *,
        now: int | None = None,
    ) -> PolicyReviewResult:
        source = self.storage.get_policy_review(source_review_id)
        if source is None or source.host_id != host_id or source.base_config_json is None:
            raise PolicyControlUnavailable("policy rollback backup unavailable")
        applied = self.storage.get_latest_policy_apply_for_review(source_review_id)
        if applied is None or applied.host_id != host_id or applied.status != "applied":
            raise PolicyControlUnavailable("policy rollback source is not applied")
        try:
            rollback_config = AgentConfigV1.model_validate_json(source.base_config_json)
        except (ValidationError, ValueError) as exc:
            raise PolicyControlUnavailable("policy rollback backup invalid") from exc
        return await self.review_config(
            host_id,
            rollback_config,
            actor_subject,
            now=now,
        )

    def get_review(self, review_id: str) -> PolicyReviewResult | None:
        record = self.storage.get_policy_review(review_id)
        if record is None:
            return None
        confirmation_token = None
        return PolicyReviewResult(
            review_id=record.review_id,
            host_id=record.host_id,
            base_config_digest=record.base_config_digest,
            desired_config_digest=record.desired_config_digest,
            risk=record.risk,
            diff=_diff_from_json(record.diff_json),
            confirmation_token=confirmation_token,
        )

    def _verify_confirmation(
        self,
        record,
        token: str | None,
        *,
        actor_subject: str,
        now: int,
    ) -> str | None:
        if record.risk == "no_expansion":
            if token not in {None, ""}:
                raise PolicyControlUnavailable("unexpected confirmation")
            return None
        if not token or record.confirmation_digest is None or record.confirmation_expires_at is None:
            raise PolicyControlUnavailable("confirmation required")
        try:
            authority_private_key, authority_key_id = self._authority_for_host(record.host_id)
            envelope = SignatureEnvelopeV1.model_validate_json(token)
            if envelope.key_id != authority_key_id:
                raise SignatureValidationError("confirmation authority key mismatch")
            binding = verify_signed_model(
                authority_private_key.public_key(),
                envelope,
                PolicyConfirmationBindingV1,
            )
        except (ValueError, SignatureValidationError, PolicyControlUnavailable) as exc:
            raise PolicyControlUnavailable("confirmation invalid") from exc
        expected = (
            binding.review_id == record.review_id
            and binding.host_id == record.host_id
            and binding.operator_subject == actor_subject
            and binding.expected_config_digest == record.base_config_digest
            and binding.desired_config_digest == record.desired_config_digest
            and binding.risk_class == record.risk
            and binding.expires_at >= now
            and hashlib.sha256(canonical_bytes(binding)).hexdigest()
            == record.confirmation_digest
        )
        if not expected:
            raise PolicyControlUnavailable("confirmation invalid")
        return record.confirmation_digest

    async def apply(
        self,
        host_id: str,
        review_id: str,
        actor_subject: str,
        *,
        confirmation_token: str | None = None,
        now: int | None = None,
    ) -> PolicyApplyOutcome:
        started_at = time.monotonic()
        current = int(time.time()) if now is None else int(now)
        record = None
        audit_diff: tuple[PolicyDiffItem, ...] = ()
        request_id: str | None = None
        audit_result = "failed"
        audit_error: str | None = "invalid_review"
        terminal_audit_managed = False

        def build_audit_event() -> AuditEvent:
            return AuditEvent(
                timestamp=datetime.now(UTC).isoformat(),
                actor=actor_subject,
                host_id=host_id,
                operation="policy_apply",
                args_summary={
                    "changed_domains": sorted({row.domain for row in audit_diff}),
                    "risk": record.risk if record is not None else "unknown",
                    "base_config_digest": record.base_config_digest if record is not None else None,
                    "desired_config_digest": record.desired_config_digest if record is not None else None,
                    "terminal_error": audit_error,
                },
                job_id=request_id or review_id,
                result=audit_result,
                duration_ms=max(0, int((time.monotonic() - started_at) * 1000)),
                correlation_id=review_id,
            )

        def persist_terminal_status_with_audit(
            status: str,
            *,
            uncertainty_reason: str | None = None,
        ) -> None:
            nonlocal terminal_audit_managed
            if request_id is None:
                raise RuntimeError("policy apply request id missing")
            if self.audit is None:
                updated = self.storage.set_policy_apply_status(
                    request_id,
                    status,
                    expected_status="applying",
                    uncertainty_reason=uncertainty_reason,
                )
                if not updated:
                    raise RuntimeError("policy apply terminal transition failed")
                return
            terminal_audit_managed = True
            connection = self.storage.connect()
            try:
                connection.execute("BEGIN IMMEDIATE")
                updated = self.storage.set_policy_apply_status_in_transaction(
                    connection,
                    request_id,
                    status,
                    expected_status="applying",
                    uncertainty_reason=uncertainty_reason,
                )
                if not updated:
                    raise RuntimeError("policy apply terminal transition failed")
                self.audit.append_in_transaction(connection, build_audit_event())
                connection.commit()
            except Exception:
                connection.rollback()
                raise
            finally:
                connection.close()

        async def recover_terminal_audit_failure(
            *,
            uncertainty_reason: str | None = None,
        ) -> None:
            if request_id is None:
                return
            recovered = self.storage.recover_policy_apply_after_audit_failure(
                request_id,
                uncertainty_reason=uncertainty_reason,
            )
            if not recovered:
                return
            if uncertainty_reason in POLICY_APPLY_QUARANTINE_REASONS:
                recovered_record = self.storage.get_policy_apply(request_id)
                if (
                    recovered_record is not None
                    and recovered_record.authorization_expires_at is not None
                ):
                    self._schedule_quarantined_unknown_reconciliation(
                        host_id,
                        recovered_record.authorization_expires_at,
                        now=current,
                    )
            elif uncertainty_reason is None:
                await self._retry_generic_unknown_reconciliation(host_id)

        try:
            record = self.storage.get_policy_review(review_id)
            if record is None or record.host_id != host_id or record.actor_subject != actor_subject:
                return PolicyApplyOutcome("failed", None)
            audit_diff = _diff_from_json(record.diff_json)

            audit_error = "attestation_unavailable"
            state = await self.attest(host_id, now=current)
            if state.config_digest != record.base_config_digest:
                audit_result = "conflict"
                audit_error = "base_config_changed"
                return PolicyApplyOutcome("conflict", state.config_digest)

            audit_error = "review_invalid"
            desired_config_json = getattr(record, "desired_config_json", None)
            if desired_config_json is not None:
                desired_config = AgentConfigV1.model_validate_json(desired_config_json)
                desired = desired_config.policy_document()
                diff = semantic_config_diff(state.config_document, desired_config)
                risk = classify_config_risk(state.config_document, desired_config)
            else:
                desired = PolicyDocumentV1.model_validate_json(record.desired_policy_json)
                _require_legacy_rollback_compatible_policy(desired)
                desired_config = AgentConfigV1.model_validate(
                    {
                        **desired.model_dump(mode="json"),
                        "agent": state.config_document.agent.model_dump(mode="json"),
                    }
                )
                diff = semantic_policy_diff(state.policy_document, desired)
                risk = classify_policy_risk(state.policy_document, desired)
            if desired.features.host_admin_v1 and not self.sessions.supports(host_id, "host_admin_v1"):
                audit_error = "agent_upgrade_required"
                return PolicyApplyOutcome("failed", None)
            audit_diff = diff
            if (
                sha256_digest(desired) != record.desired_policy_digest
                or sha256_digest(desired_config) != record.desired_config_digest
                or _diff_json(diff) != record.diff_json
                or risk != record.risk
            ):
                audit_result = "failed"
                audit_error = "review_integrity_mismatch"
                return PolicyApplyOutcome("failed", state.config_digest)

            audit_error = "confirmation_invalid"
            authorization_now = current if now is not None else int(time.time())
            confirmation_digest = self._verify_confirmation(
                record,
                confirmation_token,
                actor_subject=actor_subject,
                now=authorization_now,
            )
            authority_private_key, authority_key_id = self._authority_for_host(host_id)
            request_id = str(uuid4())
            authorization_common = {
                "request_id": request_id,
                "review_id": record.review_id,
                "host_id": host_id,
                "authority_key_id": authority_key_id,
                "expected_config_digest": record.base_config_digest,
                "desired_config_digest": record.desired_config_digest,
                "base_attestation_digest": record.base_attestation_digest,
                "issued_at": authorization_now,
                "expires_at": authorization_now + 60,
                "operator_subject": actor_subject,
                "risk_class": record.risk,
                "confirmation_digest": confirmation_digest,
            }
            if desired_config_json is not None:
                signed = PolicyApplyAuthorizationV2(
                    **authorization_common,
                    desired_config_document=desired_config,
                )
            else:
                signed = PolicyApplyAuthorizationV1(
                    **authorization_common,
                    desired_policy_document=desired,
                )
            envelope = sign_model(
                authority_private_key,
                signed,
                key_id=authority_key_id,
            )
            try:
                self.storage.create_policy_apply(
                    apply_id=request_id,
                    review_id=review_id,
                    host_id=host_id,
                    expected_config_digest=record.base_config_digest,
                    desired_config_digest=record.desired_config_digest,
                    actor_subject=actor_subject,
                    status="applying",
                    created_at=datetime.fromtimestamp(current, tz=UTC),
                    authorization_expires_at=datetime.fromtimestamp(signed.expires_at, tz=UTC),
                    expected_authority_key_id=(
                        authority_key_id if self.authority_keyring_provider is not None else None
                    ),
                )
            except ActivePolicyApplyConflict:
                audit_result = "conflict"
                audit_error = "active_apply_conflict"
                return PolicyApplyOutcome("conflict", state.config_digest)
            try:
                audit_error = "coordinator_exception"
                outcome = await self.coordinator.apply(
                    host_id,
                    envelope,
                    signed,
                    now=current,
                )
            except Exception:
                audit_result = "unknown"
                audit_error = "coordinator_exception"
                quarantine_reason = POLICY_APPLY_AUTHORIZATION_QUARANTINE_REASON
                try:
                    persist_terminal_status_with_audit(
                        "unknown",
                        uncertainty_reason=quarantine_reason,
                    )
                except Exception:
                    await recover_terminal_audit_failure(
                        uncertainty_reason=quarantine_reason,
                    )
                    raise
                self._schedule_quarantined_unknown_reconciliation(
                    host_id,
                    datetime.fromtimestamp(signed.expires_at, tz=UTC),
                    now=current,
                )
                raise
            final_status = outcome.status if outcome.status in {"applied", "conflict", "failed", "unknown", "not_applied"} else "unknown"
            audit_result = final_status
            audit_error = (
                outcome.uncertainty_reason or "unknown"
                if final_status == "unknown"
                else None
            )
            try:
                persist_terminal_status_with_audit(
                    final_status,
                    uncertainty_reason=(
                        outcome.uncertainty_reason if final_status == "unknown" else None
                    ),
                )
            except Exception:
                await recover_terminal_audit_failure(
                    uncertainty_reason=(
                        outcome.uncertainty_reason if final_status == "unknown" else None
                    ),
                )
                raise
            if final_status == "unknown":
                if outcome.uncertainty_reason in POLICY_APPLY_QUARANTINE_REASONS:
                    self._schedule_quarantined_unknown_reconciliation(
                        host_id,
                        datetime.fromtimestamp(signed.expires_at, tz=UTC),
                        now=current,
                    )
                elif outcome.defer_reconciliation:
                    self._schedule_quarantined_unknown_reconciliation(
                        host_id,
                        datetime.fromtimestamp(signed.expires_at, tz=UTC),
                        now=current,
                    )
                elif outcome.retry_reconciliation:
                    await self._retry_generic_unknown_reconciliation(host_id)
            return PolicyApplyOutcome(
                final_status,
                outcome.observed_config_digest,
                outcome.uncertainty_reason if final_status == "unknown" else None,
            )
        finally:
            if self.audit is not None and not terminal_audit_managed:
                self.audit.append(build_audit_event())
