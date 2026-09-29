from __future__ import annotations

import argparse
import asyncio
import base64
import os
import secrets
import socket
import stat
import subprocess
import sys
import time
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import __version__
from .config import ConfigManager
from .identity import AgentIdentityFile, load_identity, save_identity
from sentinel_bs_shared.credential_recovery import credential_recovery_message
from sentinel_bs_shared.policy_crypto import SignatureValidationError, sign_model, verify_signed_model
from sentinel_bs_shared.trust_rotation import (
    AttestationRotationAbortV1,
    AttestationRotationActivationV1,
    AttestationRotationStageV1,
    AttestationRotationStatusProofV1,
    AuthorityRotationAbortV1,
    AuthorityRotationAcceptanceV1,
    AuthorityRotationActivationV1,
    AuthorityRotationRequestV1,
    AuthorityRotationStatusProofV1,
    authority_rotation_token_digest,
    parse_authority_rotation_token,
    parse_rotation_token,
    rotation_token_digest,
)

from .policy_trust import (
    attestation_rotation_local_phase,
    authority_rotation_local_phase,
    clear_completed_attestation_rotation,
    clear_completed_authority_rotation,
    clear_pending_attestation_rotation,
    clear_pending_trusted_enrollment,
    confirm_activated_authority_rotation,
    finalize_root_trust,
    load_pending_attestation_rotation,
    load_pending_authority_rotation,
    load_pending_trusted_enrollment,
    load_root_trust,
    load_trust_generations,
    prepare_host_attestation_key,
    prepare_pending_attestation_rotation,
    prepare_pending_authority_rotation,
    promote_pending_attestation_rotation,
    promote_pending_authority_rotation,
    revert_uncommitted_authority_rotation,
    save_pending_trusted_enrollment,
)
from .runtime import (
    AgentRuntime,
    AttestationRotationStageResult,
    AttestationRotationStateResult,
    AuthorityRotationStateResult,
    CredentialRecoveryResult,
    TrustedEnrollmentResult,
    TrustMigrationResult,
    _complete_pending_lifecycle_handoff,
    abort_attestation_rotation_once,
    abort_authority_rotation_once,
    activate_attestation_rotation_once,
    activate_authority_rotation_once,
    attestation_rotation_status_once,
    authority_rotation_accept_once,
    authority_rotation_status_once,
    enroll_once,
    enroll_root_trusted_once,
    migrate_root_trust_once,
    recover_root_credential_once,
    stage_attestation_rotation_once,
    stage_authority_rotation_once,
)

EnrollCallable = Callable[..., Awaitable[AgentIdentityFile]]
TrustedEnrollCallable = Callable[..., Awaitable[TrustedEnrollmentResult]]
TrustMigrationCallable = Callable[..., Awaitable[TrustMigrationResult]]
CredentialRecoveryCallable = Callable[..., Awaitable[CredentialRecoveryResult]]
AttestationStageCallable = Callable[..., Awaitable[AttestationRotationStageResult]]
AttestationStateCallable = Callable[..., Awaitable[AttestationRotationStateResult]]
AuthorityStageCallable = Callable[..., Awaitable[object]]
AuthorityStateCallable = Callable[..., Awaitable[AuthorityRotationStateResult]]
AuthorityAcceptCallable = Callable[..., Awaitable[object]]
RestartCallable = Callable[[], object]


def resolve_run_identity(identity_path: str | Path) -> AgentIdentityFile:
    identity = load_identity(identity_path)
    if identity is None:
        raise RuntimeError("agent identity missing; enroll before run")
    return identity


async def enroll_identity(
    *,
    identity_path: str | Path,
    hub_http_url: str,
    token: str,
    hostname: str,
    enroll_func: EnrollCallable = enroll_once,
    policy_trust_dir: str | Path | None = None,
    trusted_enroll_func: TrustedEnrollCallable = enroll_root_trusted_once,
) -> AgentIdentityFile:
    path = Path(identity_path)
    if load_identity(path) is not None:
        raise RuntimeError("identity already exists; rebind is a separate operation")
    if not token.strip():
        raise RuntimeError("enrollment value must not be blank")

    if policy_trust_dir is None:
        identity = await enroll_func(
            hub_http_url,
            token,
            hostname,
            __version__,
        )
        save_identity(path, identity)
        return identity

    if os.geteuid() != 0:
        raise RuntimeError("policy trust bootstrap requires root")
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("policy trust bootstrap requires verified HTTPS")
    trust_dir = Path(policy_trust_dir)
    attestation_public_key, attestation_key_id = prepare_host_attestation_key(
        trust_dir,
        expected_uid=0,
        expected_gid=0,
    )
    pending = load_pending_trusted_enrollment(
        trust_dir,
        expected_uid=0,
        expected_gid=0,
    )
    if pending is not None:
        identity = AgentIdentityFile(pending.host_id, pending.credential)
        finalize_root_trust(
            trust_dir,
            host_id=pending.host_id,
            authority_public_key=pending.authority_public_key,
            expected_uid=0,
            expected_gid=0,
        )
        save_identity(path, identity)
        clear_pending_trusted_enrollment(trust_dir, expected_uid=0)
        return identity

    trusted = await trusted_enroll_func(
        hub_http_url,
        token,
        hostname,
        __version__,
        attestation_public_key=attestation_public_key,
        attestation_key_id=attestation_key_id,
    )
    save_pending_trusted_enrollment(
        trust_dir,
        host_id=trusted.identity.host_id,
        credential=trusted.identity.credential,
        authority_public_key=trusted.authority_public_key,
        attestation_key_id=attestation_key_id,
        expected_uid=0,
        expected_gid=0,
    )
    finalize_root_trust(
        trust_dir,
        host_id=trusted.identity.host_id,
        authority_public_key=trusted.authority_public_key,
        expected_uid=0,
        expected_gid=0,
    )
    save_identity(path, trusted.identity)
    clear_pending_trusted_enrollment(trust_dir, expected_uid=0)
    return trusted.identity


async def migrate_root_trust(
    *,
    hub_http_url: str,
    token: str,
    host_id: str,
    policy_trust_dir: str | Path,
    migrate_func: TrustMigrationCallable = migrate_root_trust_once,
) -> None:
    if os.geteuid() != 0:
        raise RuntimeError("policy trust migration requires root")
    if not token.strip():
        raise RuntimeError("migration token must not be blank")
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("policy trust migration requires verified HTTPS")
    trust_dir = Path(policy_trust_dir)
    attestation_public_key, attestation_key_id = prepare_host_attestation_key(
        trust_dir,
        expected_uid=0,
        expected_gid=0,
    )
    migrated = await migrate_func(
        hub_http_url,
        token,
        host_id,
        attestation_public_key=attestation_public_key,
        attestation_key_id=attestation_key_id,
    )
    finalize_root_trust(
        trust_dir,
        host_id=host_id,
        authority_public_key=migrated.authority_public_key,
        expected_uid=0,
        expected_gid=0,
    )


def _restart_agent_service() -> None:
    subprocess.run(
        ["systemctl", "restart", "sentinel-bs-agent.service"],
        check=True,
        timeout=30,
    )


async def recover_root_credential(
    *,
    identity_path: str | Path,
    hub_http_url: str,
    token: str,
    policy_trust_dir: str | Path,
    recover_func: CredentialRecoveryCallable = recover_root_credential_once,
    restart_func: RestartCallable = _restart_agent_service,
) -> AgentIdentityFile:
    if os.geteuid() != 0:
        raise RuntimeError("credential recovery requires root")
    if not token.strip():
        raise RuntimeError("credential recovery token must not be blank")
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("credential recovery requires verified HTTPS")
    identity_path = Path(identity_path)
    try:
        identity_stat = os.stat(identity_path, follow_symlinks=False)
    except OSError as exc:
        raise RuntimeError("agent identity missing") from exc
    if not stat.S_ISREG(identity_stat.st_mode):
        raise RuntimeError("identity file must be a regular file")
    identity = load_identity(identity_path)
    if identity is None:
        raise RuntimeError("agent identity missing")
    trust = load_root_trust(
        policy_trust_dir,
        expected_uid=0,
        expected_gid=0,
    )
    if trust.host_id != identity.host_id:
        raise RuntimeError("identity/trust host mismatch")
    signature = trust.attestation_private_key.sign(
        credential_recovery_message(identity.host_id, token)
    )
    result = await recover_func(
        hub_http_url,
        token,
        identity.host_id,
        attestation_key_id=trust.attestation_key_id,
        signature=signature,
    )
    if result.host_id != identity.host_id or not result.credential:
        raise RuntimeError("invalid credential recovery response")
    recovered = AgentIdentityFile(identity.host_id, result.credential)
    save_identity(
        identity_path,
        recovered,
        owner_uid=identity_stat.st_uid,
        owner_gid=identity_stat.st_gid,
    )
    restart_func()
    return recovered


def _rotation_b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _require_rotation_state(
    result: AttestationRotationStateResult | AttestationRotationStageResult,
    *,
    rotation_id: str,
    host_old_key_id: str,
    new_key_id: str,
    expected_generation: int,
    target_generation: int,
    allowed_states: set[str],
) -> None:
    if (
        result.rotation_id != rotation_id
        or result.state not in allowed_states
        or result.expected_generation != expected_generation
        or result.target_generation != target_generation
        or result.old_key_id != host_old_key_id
        or result.new_key_id != new_key_id
    ):
        raise RuntimeError("attestation rotation response mismatch")


def _rotation_status_envelope(
    *,
    private_key: Ed25519PrivateKey,
    key_id: str,
    rotation_id: str,
    host_id: str,
    target_generation: int,
):
    now = int(time.time())
    proof = AttestationRotationStatusProofV1(
        rotation_id=rotation_id,
        host_id=host_id,
        attestation_key_id=key_id,
        target_generation=target_generation,
        client_nonce_b64u=_rotation_b64u(secrets.token_bytes(32)),
        issued_at=now,
        expires_at=now + 60,
    )
    return sign_model(private_key, proof, key_id=key_id)


async def rotate_root_attestation(
    *,
    hub_http_url: str,
    token: str,
    policy_trust_dir: str | Path,
    stage_func: AttestationStageCallable = stage_attestation_rotation_once,
    activate_func: AttestationStateCallable = activate_attestation_rotation_once,
    status_func: AttestationStateCallable = attestation_rotation_status_once,
):
    if os.geteuid() != 0:
        raise RuntimeError("attestation rotation requires root")
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("attestation rotation requires verified HTTPS")
    if not token.strip():
        raise RuntimeError("attestation rotation token must not be blank")
    try:
        rotation_id, _ = parse_rotation_token(token)
        token_digest = rotation_token_digest(token)
    except ValueError as exc:
        raise RuntimeError("invalid attestation rotation token") from exc

    trust_dir = Path(policy_trust_dir)
    pending, pending_seed = prepare_pending_attestation_rotation(
        trust_dir,
        rotation_id=rotation_id,
        token_digest=token_digest,
        expected_uid=0,
        expected_gid=0,
    )
    new_private = Ed25519PrivateKey.from_private_bytes(pending_seed)
    new_public_raw = new_private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    current = load_root_trust(trust_dir, expected_uid=0, expected_gid=0)
    if current.host_id != pending.host_id:
        raise RuntimeError("attestation rotation host mismatch")
    local_phase = attestation_rotation_local_phase(
        trust_dir,
        expected_uid=0,
        expected_gid=0,
    )

    if local_phase == "promotion_started":
        activation_result = await status_func(
            hub_http_url,
            pending.rotation_id,
            _rotation_status_envelope(
                private_key=new_private,
                key_id=pending.new_key_id,
                rotation_id=pending.rotation_id,
                host_id=pending.host_id,
                target_generation=pending.target_generation,
            ),
        )
        _require_rotation_state(
            activation_result,
            rotation_id=pending.rotation_id,
            host_old_key_id=pending.old_key_id,
            new_key_id=pending.new_key_id,
            expected_generation=pending.expected_generation,
            target_generation=pending.target_generation,
            allowed_states={"activated"},
        )
        promoted = promote_pending_attestation_rotation(
            trust_dir,
            rotation_id=pending.rotation_id,
            expected_new_key_id=pending.new_key_id,
            target_generation=pending.target_generation,
            expected_uid=0,
            expected_gid=0,
        )
    elif local_phase == "prepared" and current.attestation_key_id == pending.old_key_id:
        now = int(time.time())
        stage = AttestationRotationStageV1(
            rotation_id=pending.rotation_id,
            host_id=pending.host_id,
            token_digest=pending.token_digest,
            current_attestation_key_id=pending.old_key_id,
            new_attestation_key_id=pending.new_key_id,
            new_attestation_public_key_b64u=_rotation_b64u(new_public_raw),
            expected_generation=pending.expected_generation,
            target_generation=pending.target_generation,
            issued_at=now,
            expires_at=now + 60,
        )
        stage_result = await stage_func(
            hub_http_url,
            token,
            sign_model(
                current.attestation_private_key,
                stage,
                key_id=current.attestation_key_id,
            ),
        )
        _require_rotation_state(
            stage_result,
            rotation_id=pending.rotation_id,
            host_old_key_id=pending.old_key_id,
            new_key_id=pending.new_key_id,
            expected_generation=pending.expected_generation,
            target_generation=pending.target_generation,
            allowed_states={"staged"},
        )
        if len(stage_result.activation_nonce) != 32:
            raise RuntimeError("attestation rotation response mismatch")
        now = int(time.time())
        activation = AttestationRotationActivationV1(
            rotation_id=pending.rotation_id,
            host_id=pending.host_id,
            new_attestation_key_id=pending.new_key_id,
            target_generation=pending.target_generation,
            activation_nonce_b64u=_rotation_b64u(stage_result.activation_nonce),
            issued_at=now,
            expires_at=now + 60,
        )
        activation_envelope = sign_model(
            new_private,
            activation,
            key_id=pending.new_key_id,
        )
        try:
            activation_result = await activate_func(
                hub_http_url,
                token,
                activation_envelope,
            )
        except Exception as activation_exc:
            try:
                activation_result = await status_func(
                    hub_http_url,
                    pending.rotation_id,
                    _rotation_status_envelope(
                        private_key=new_private,
                        key_id=pending.new_key_id,
                        rotation_id=pending.rotation_id,
                        host_id=pending.host_id,
                        target_generation=pending.target_generation,
                    ),
                )
            except Exception as status_exc:
                raise RuntimeError(
                    "attestation rotation activation outcome unknown"
                ) from status_exc
        _require_rotation_state(
            activation_result,
            rotation_id=pending.rotation_id,
            host_old_key_id=pending.old_key_id,
            new_key_id=pending.new_key_id,
            expected_generation=pending.expected_generation,
            target_generation=pending.target_generation,
            allowed_states={"activated"},
        )
        promoted = promote_pending_attestation_rotation(
            trust_dir,
            rotation_id=pending.rotation_id,
            expected_new_key_id=pending.new_key_id,
            target_generation=pending.target_generation,
            expected_uid=0,
            expected_gid=0,
        )
    elif local_phase == "promoted" and current.attestation_key_id == pending.new_key_id:
        promoted = current
    else:
        raise RuntimeError("attestation rotation local trust mismatch")

    accepted = await status_func(
        hub_http_url,
        pending.rotation_id,
        _rotation_status_envelope(
            private_key=promoted.attestation_private_key,
            key_id=promoted.attestation_key_id,
            rotation_id=pending.rotation_id,
            host_id=pending.host_id,
            target_generation=pending.target_generation,
        ),
    )
    _require_rotation_state(
        accepted,
        rotation_id=pending.rotation_id,
        host_old_key_id=pending.old_key_id,
        new_key_id=pending.new_key_id,
        expected_generation=pending.expected_generation,
        target_generation=pending.target_generation,
        allowed_states={"activated"},
    )
    clear_completed_attestation_rotation(
        trust_dir,
        rotation_id=pending.rotation_id,
        expected_uid=0,
        expected_gid=0,
    )
    return load_root_trust(trust_dir, expected_uid=0, expected_gid=0)


async def abort_root_attestation(
    *,
    hub_http_url: str,
    token: str,
    policy_trust_dir: str | Path,
    abort_func: AttestationStateCallable = abort_attestation_rotation_once,
    status_func: AttestationStateCallable = attestation_rotation_status_once,
) -> AttestationRotationStateResult:
    if os.geteuid() != 0:
        raise RuntimeError("attestation rotation abort requires root")
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("attestation rotation abort requires verified HTTPS")
    if not token.strip():
        raise RuntimeError("attestation rotation token must not be blank")
    try:
        rotation_id, _ = parse_rotation_token(token)
        token_digest = rotation_token_digest(token)
    except ValueError as exc:
        raise RuntimeError("invalid attestation rotation token") from exc
    trust_dir = Path(policy_trust_dir)
    pending = load_pending_attestation_rotation(
        trust_dir,
        expected_uid=0,
        expected_gid=0,
    )
    if (
        pending is None
        or pending.rotation_id != rotation_id
        or pending.token_digest != token_digest
    ):
        raise RuntimeError("pending attestation rotation mismatch")
    current = load_root_trust(trust_dir, expected_uid=0, expected_gid=0)
    if current.attestation_key_id == pending.new_key_id:
        raise RuntimeError("attestation rotation already activated; resume rotation")
    if current.attestation_key_id != pending.old_key_id:
        raise RuntimeError("attestation rotation local trust mismatch")
    now = int(time.time())
    abort = AttestationRotationAbortV1(
        rotation_id=pending.rotation_id,
        host_id=pending.host_id,
        token_digest=pending.token_digest,
        current_attestation_key_id=pending.old_key_id,
        expected_generation=pending.expected_generation,
        target_generation=pending.target_generation,
        issued_at=now,
        expires_at=now + 60,
    )
    try:
        result = await abort_func(
            hub_http_url,
            token,
            sign_model(
                current.attestation_private_key,
                abort,
                key_id=current.attestation_key_id,
            ),
        )
    except Exception as abort_exc:
        revalidated_pending, pending_seed = prepare_pending_attestation_rotation(
            trust_dir,
            rotation_id=pending.rotation_id,
            token_digest=pending.token_digest,
            expected_uid=0,
            expected_gid=0,
        )
        if revalidated_pending != pending:
            raise RuntimeError("pending attestation rotation mismatch") from abort_exc
        pending_private = Ed25519PrivateKey.from_private_bytes(pending_seed)
        try:
            status = await status_func(
                hub_http_url,
                pending.rotation_id,
                _rotation_status_envelope(
                    private_key=pending_private,
                    key_id=pending.new_key_id,
                    rotation_id=pending.rotation_id,
                    host_id=pending.host_id,
                    target_generation=pending.target_generation,
                ),
            )
        except Exception:
            raise RuntimeError("attestation rotation abort outcome unknown") from abort_exc
        if status.state == "activated":
            raise RuntimeError("attestation rotation already activated; resume rotation") from abort_exc
        if status.state == "aborted":
            _require_rotation_state(
                status,
                rotation_id=pending.rotation_id,
                host_old_key_id=pending.old_key_id,
                new_key_id=pending.new_key_id,
                expected_generation=pending.expected_generation,
                target_generation=pending.target_generation,
                allowed_states={"aborted"},
            )
            clear_pending_attestation_rotation(
                trust_dir,
                rotation_id=pending.rotation_id,
                expected_uid=0,
                expected_gid=0,
            )
            return status
        raise RuntimeError("attestation rotation abort not confirmed") from abort_exc
    _require_rotation_state(
        result,
        rotation_id=pending.rotation_id,
        host_old_key_id=pending.old_key_id,
        new_key_id=pending.new_key_id,
        expected_generation=pending.expected_generation,
        target_generation=pending.target_generation,
        allowed_states={"aborted"},
    )
    clear_pending_attestation_rotation(
        trust_dir,
        rotation_id=pending.rotation_id,
        expected_uid=0,
        expected_gid=0,
    )
    return result


def _authority_status_envelope(
    *,
    private_key: Ed25519PrivateKey,
    key_id: str,
    rotation_id: str,
    host_id: str,
    target_generation: int,
):
    now = int(time.time())
    proof = AuthorityRotationStatusProofV1(
        rotation_id=rotation_id,
        host_id=host_id,
        attestation_key_id=key_id,
        target_generation=target_generation,
        client_nonce_b64u=_rotation_b64u(secrets.token_bytes(32)),
        issued_at=now,
        expires_at=now + 60,
    )
    return proof, sign_model(private_key, proof, key_id=key_id)


def _require_authority_state(
    result: AuthorityRotationStateResult,
    *,
    pending,
    allowed_states: set[str],
) -> None:
    if (
        result.rotation_id != pending.rotation_id
        or result.state not in allowed_states
        or result.expected_generation != pending.expected_generation
        or result.target_generation != pending.target_generation
        or result.old_key_id != pending.old_key_id
        or result.new_key_id != pending.new_key_id
    ):
        raise RuntimeError("authority rotation response mismatch")


async def rotate_root_authority(
    *,
    hub_http_url: str,
    token: str,
    policy_trust_dir: str | Path,
    stage_func: AuthorityStageCallable = stage_authority_rotation_once,
    activate_func: AuthorityStateCallable = activate_authority_rotation_once,
    status_func: AuthorityStateCallable = authority_rotation_status_once,
    accept_func: AuthorityAcceptCallable = authority_rotation_accept_once,
):
    if os.geteuid() != 0:
        raise RuntimeError("authority rotation requires root")
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("authority rotation requires verified HTTPS")
    if not token.strip():
        raise RuntimeError("authority rotation token must not be blank")
    try:
        rotation_id, _ = parse_authority_rotation_token(token)
        token_digest = authority_rotation_token_digest(token)
    except ValueError as exc:
        raise RuntimeError("invalid authority rotation token") from exc

    trust_dir = Path(policy_trust_dir)
    current = load_root_trust(trust_dir, expected_uid=0, expected_gid=0)
    _, authority_generation = load_trust_generations(
        trust_dir,
        expected_uid=0,
        expected_gid=0,
        materialize_legacy=True,
    )
    pending = load_pending_authority_rotation(
        trust_dir,
        expected_uid=0,
        expected_gid=0,
    )

    if pending is None:
        now = int(time.time())
        request = AuthorityRotationRequestV1(
            rotation_id=rotation_id,
            host_id=current.host_id,
            token_digest=token_digest,
            current_authority_key_id=current.authority_key_id,
            expected_generation=authority_generation,
            target_generation=authority_generation + 1,
            issued_at=now,
            expires_at=now + 60,
        )
        authorization = await stage_func(
            hub_http_url,
            token,
            sign_model(
                current.attestation_private_key,
                request,
                key_id=current.attestation_key_id,
            ),
        )
        pending = prepare_pending_authority_rotation(
            trust_dir,
            request=request,
            authorization=authorization,
            expected_uid=0,
            expected_gid=0,
        )
    elif pending.rotation_id != rotation_id or pending.token_digest != token_digest:
        raise RuntimeError("pending authority rotation mismatch")

    current = load_root_trust(trust_dir, expected_uid=0, expected_gid=0)
    if current.host_id != pending.host_id:
        raise RuntimeError("authority rotation host mismatch")
    phase = authority_rotation_local_phase(
        trust_dir,
        expected_uid=0,
        expected_gid=0,
    )

    async def read_status() -> AuthorityRotationStateResult:
        trust = load_root_trust(trust_dir, expected_uid=0, expected_gid=0)
        _proof, envelope = _authority_status_envelope(
            private_key=trust.attestation_private_key,
            key_id=trust.attestation_key_id,
            rotation_id=pending.rotation_id,
            host_id=pending.host_id,
            target_generation=pending.target_generation,
        )
        return await status_func(hub_http_url, pending.rotation_id, envelope)

    status: AuthorityRotationStateResult | None = None
    if phase == "prepared":
        now = int(time.time())
        activation = AuthorityRotationActivationV1(
            rotation_id=pending.rotation_id,
            host_id=pending.host_id,
            new_authority_key_id=pending.new_key_id,
            target_generation=pending.target_generation,
            authorization_nonce_b64u=pending.authorization_nonce_b64u,
            issued_at=now,
            expires_at=now + 60,
        )
        try:
            status = await activate_func(
                hub_http_url,
                token,
                sign_model(
                    current.attestation_private_key,
                    activation,
                    key_id=current.attestation_key_id,
                ),
            )
        except Exception as activation_exc:
            try:
                status = await read_status()
            except Exception as status_exc:
                raise RuntimeError("authority rotation activation outcome unknown") from status_exc
    elif phase in {"promotion_started", "local_new", "activated_local"}:
        status = await read_status()
    else:
        raise RuntimeError("authority rotation local trust mismatch")

    assert status is not None
    _require_authority_state(
        status,
        pending=pending,
        allowed_states={"issued", "staged", "activated"},
    )
    if status.state != "activated":
        if status.expires_at <= __import__("datetime").datetime.now(__import__("datetime").UTC):
            revert_uncommitted_authority_rotation(
                trust_dir,
                rotation_id=pending.rotation_id,
                hub_state=status.state,
                expected_uid=0,
                expected_gid=0,
            )
            raise RuntimeError("authority rotation reverted after expired pre-activation state")
        raise RuntimeError("authority rotation not activated")

    promoted = promote_pending_authority_rotation(
        trust_dir,
        rotation_id=pending.rotation_id,
        expected_new_key_id=pending.new_key_id,
        expected_uid=0,
        expected_gid=0,
    )
    proof, proof_envelope = _authority_status_envelope(
        private_key=promoted.attestation_private_key,
        key_id=promoted.attestation_key_id,
        rotation_id=pending.rotation_id,
        host_id=pending.host_id,
        target_generation=pending.target_generation,
    )
    acceptance_envelope = await accept_func(
        hub_http_url,
        pending.rotation_id,
        proof_envelope,
    )
    try:
        acceptance = verify_signed_model(
            promoted.authority_public_key,
            acceptance_envelope,
            AuthorityRotationAcceptanceV1,
        )
    except (SignatureValidationError, ValueError) as exc:
        raise RuntimeError("authority rotation acceptance invalid") from exc
    if (
        acceptance.rotation_id != pending.rotation_id
        or acceptance.host_id != pending.host_id
        or acceptance.authority_key_id != pending.new_key_id
        or acceptance.authority_generation != pending.target_generation
        or acceptance.client_nonce_b64u != proof.client_nonce_b64u
    ):
        raise RuntimeError("authority rotation acceptance invalid")

    confirmed = confirm_activated_authority_rotation(
        trust_dir,
        rotation_id=pending.rotation_id,
        expected_new_key_id=pending.new_key_id,
        target_generation=pending.target_generation,
        expected_uid=0,
        expected_gid=0,
    )
    clear_completed_authority_rotation(
        trust_dir,
        rotation_id=pending.rotation_id,
        expected_uid=0,
        expected_gid=0,
    )
    return confirmed


async def abort_root_authority(
    *,
    hub_http_url: str,
    token: str,
    policy_trust_dir: str | Path,
    abort_func: AuthorityStateCallable = abort_authority_rotation_once,
    status_func: AuthorityStateCallable = authority_rotation_status_once,
) -> AuthorityRotationStateResult:
    if os.geteuid() != 0:
        raise RuntimeError("authority rotation abort requires root")
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("authority rotation abort requires verified HTTPS")
    try:
        rotation_id, _ = parse_authority_rotation_token(token)
        token_digest = authority_rotation_token_digest(token)
    except ValueError as exc:
        raise RuntimeError("invalid authority rotation token") from exc
    trust_dir = Path(policy_trust_dir)
    pending = load_pending_authority_rotation(
        trust_dir,
        expected_uid=0,
        expected_gid=0,
    )
    if pending is None or pending.rotation_id != rotation_id or pending.token_digest != token_digest:
        raise RuntimeError("pending authority rotation mismatch")
    trust = load_root_trust(trust_dir, expected_uid=0, expected_gid=0)
    now = int(time.time())
    abort = AuthorityRotationAbortV1(
        rotation_id=pending.rotation_id,
        host_id=pending.host_id,
        token_digest=pending.token_digest,
        current_authority_key_id=pending.old_key_id,
        expected_generation=pending.expected_generation,
        target_generation=pending.target_generation,
        issued_at=now,
        expires_at=now + 60,
    )
    try:
        result = await abort_func(
            hub_http_url,
            token,
            sign_model(
                trust.attestation_private_key,
                abort,
                key_id=trust.attestation_key_id,
            ),
        )
    except Exception as abort_exc:
        _proof, envelope = _authority_status_envelope(
            private_key=trust.attestation_private_key,
            key_id=trust.attestation_key_id,
            rotation_id=pending.rotation_id,
            host_id=pending.host_id,
            target_generation=pending.target_generation,
        )
        try:
            result = await status_func(hub_http_url, pending.rotation_id, envelope)
        except Exception as status_exc:
            raise RuntimeError("authority rotation abort outcome unknown") from status_exc
        if result.state == "activated":
            raise RuntimeError("authority rotation already activated; resume rotation") from abort_exc
        if result.state == "aborted":
            _require_authority_state(result, pending=pending, allowed_states={"aborted"})
            revert_uncommitted_authority_rotation(
                trust_dir,
                rotation_id=pending.rotation_id,
                hub_state="aborted",
                expected_uid=0,
                expected_gid=0,
            )
            return result
        raise RuntimeError("authority rotation abort not confirmed") from abort_exc
    _require_authority_state(result, pending=pending, allowed_states={"aborted"})
    revert_uncommitted_authority_rotation(
        trust_dir,
        rotation_id=pending.rotation_id,
        hub_state="staged",
        expected_uid=0,
        expected_gid=0,
    )
    return result


def _default_identity_path() -> str:
    return os.environ.get("SENTINEL_BS_IDENTITY_PATH", "/etc/sentinel-bs/identity.json")


def _default_config_path() -> str:
    return os.environ.get("SENTINEL_BS_CONFIG_PATH", "/etc/sentinel-bs/config.yaml")


def _default_hub_ws_url() -> str:
    return os.environ.get("SENTINEL_BS_HUB_WS_URL", "ws://127.0.0.1:8780/agent/ws")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel-bs-agent")
    subparsers = parser.add_subparsers(dest="command")

    run = subparsers.add_parser("run", help="uruchom enrolled agent")
    run.add_argument("--identity-path", type=Path, default=Path(_default_identity_path()))
    run.add_argument("--config-path", type=Path, default=Path(_default_config_path()))
    run.add_argument("--hub-ws-url", default=_default_hub_ws_url())

    enroll = subparsers.add_parser("enroll", help="wykonaj jednorazowy enrollment hosta")
    enroll.add_argument("--identity-path", type=Path, default=Path(_default_identity_path()))
    enroll.add_argument("--hub-http-url", required=True)
    enroll.add_argument("--hostname", default=None)
    enroll.add_argument(
        "--policy-trust-dir",
        type=Path,
        default=None,
        help="root-only explicit Policy Manager trust bootstrap directory",
    )
    token_group = enroll.add_mutually_exclusive_group(required=True)
    token_group.add_argument("--token", default=None)
    token_group.add_argument(
        "--token-stdin",
        action="store_true",
        help="odczytaj enrollment value z jednej linii stdin",
    )

    trust_migrate = subparsers.add_parser(
        "trust-migrate",
        help="root-only bootstrap Policy Manager trust for an existing host",
    )
    trust_migrate.add_argument("--hub-http-url", required=True)
    trust_migrate.add_argument("--host-id", required=True)
    trust_migrate.add_argument(
        "--policy-trust-dir",
        type=Path,
        default=Path("/etc/sentinel-bs"),
    )
    migration_token = trust_migrate.add_mutually_exclusive_group(required=True)
    migration_token.add_argument("--token", default=None)
    migration_token.add_argument("--token-stdin", action="store_true")

    credential_recover = subparsers.add_parser(
        "credential-recover",
        help="root-only rotate/recover Agent credential using host attestation proof",
    )
    credential_recover.add_argument(
        "--identity-path", type=Path, default=Path(_default_identity_path())
    )
    credential_recover.add_argument("--hub-http-url", required=True)
    credential_recover.add_argument(
        "--policy-trust-dir",
        type=Path,
        default=Path("/etc/sentinel-bs"),
    )
    recovery_token = credential_recover.add_mutually_exclusive_group(required=True)
    recovery_token.add_argument("--token", default=None)
    recovery_token.add_argument("--token-stdin", action="store_true")
    credential_recover.add_argument(
        "--no-systemctl",
        action="store_true",
        help="persist recovered credential without restarting the Agent service",
    )

    trust_rotate = subparsers.add_parser(
        "trust-rotate-attestation",
        help="root-only staged rotation of the host attestation key",
    )
    trust_rotate.add_argument("--hub-http-url", required=True)
    trust_rotate.add_argument(
        "--policy-trust-dir",
        type=Path,
        default=Path("/etc/sentinel-bs"),
    )
    rotate_token = trust_rotate.add_mutually_exclusive_group(required=True)
    rotate_token.add_argument("--token", default=None)
    rotate_token.add_argument("--token-stdin", action="store_true")

    trust_rotate_abort = subparsers.add_parser(
        "trust-rotate-attestation-abort",
        help="root-only abort of a pre-activation attestation rotation",
    )
    trust_rotate_abort.add_argument("--hub-http-url", required=True)
    trust_rotate_abort.add_argument(
        "--policy-trust-dir",
        type=Path,
        default=Path("/etc/sentinel-bs"),
    )
    abort_token = trust_rotate_abort.add_mutually_exclusive_group(required=True)
    abort_token.add_argument("--token", default=None)
    abort_token.add_argument("--token-stdin", action="store_true")

    authority_rotate = subparsers.add_parser(
        "trust-rotate-authority",
        help="root-only staged rotation of the pinned policy authority key",
    )
    authority_rotate.add_argument("--hub-http-url", required=True)
    authority_rotate.add_argument(
        "--policy-trust-dir",
        type=Path,
        default=Path("/etc/sentinel-bs"),
    )
    authority_rotate_token = authority_rotate.add_mutually_exclusive_group(required=True)
    authority_rotate_token.add_argument("--token", default=None)
    authority_rotate_token.add_argument("--token-stdin", action="store_true")

    authority_rotate_abort = subparsers.add_parser(
        "trust-rotate-authority-abort",
        help="root-only abort of a pre-activation policy authority rotation",
    )
    authority_rotate_abort.add_argument("--hub-http-url", required=True)
    authority_rotate_abort.add_argument(
        "--policy-trust-dir",
        type=Path,
        default=Path("/etc/sentinel-bs"),
    )
    authority_abort_token = authority_rotate_abort.add_mutually_exclusive_group(required=True)
    authority_abort_token.add_argument("--token", default=None)
    authority_abort_token.add_argument("--token-stdin", action="store_true")

    return parser


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    values = list(sys.argv[1:] if argv is None else argv)
    if not values:
        values = ["run"]
    return build_parser().parse_args(values)


async def _run_agent(args: argparse.Namespace) -> None:
    await _complete_pending_lifecycle_handoff()
    identity = resolve_run_identity(args.identity_path)
    runtime = AgentRuntime(
        identity=identity,
        hostname=socket.getfqdn(),
        hub_ws_url=args.hub_ws_url,
        config_manager=ConfigManager(args.config_path),
    )
    await runtime.run(asyncio.Event())


async def _run_enrollment(args: argparse.Namespace) -> None:
    if args.token_stdin:
        token = sys.stdin.readline().rstrip("\r\n")
    else:
        token = args.token or ""
    identity = await enroll_identity(
        identity_path=args.identity_path,
        hub_http_url=args.hub_http_url,
        token=token,
        hostname=args.hostname or socket.getfqdn(),
        policy_trust_dir=args.policy_trust_dir,
    )
    print(f"enrolled host_id={identity.host_id}")


async def _run_trust_migration(args: argparse.Namespace) -> None:
    if args.token_stdin:
        token = sys.stdin.readline().rstrip("\r\n")
    else:
        token = args.token or ""
    await migrate_root_trust(
        hub_http_url=args.hub_http_url,
        token=token,
        host_id=args.host_id,
        policy_trust_dir=args.policy_trust_dir,
    )
    print(f"trust migrated host_id={args.host_id}")


async def _run_credential_recovery(args: argparse.Namespace) -> None:
    if args.token_stdin:
        token = sys.stdin.readline().rstrip("\r\n")
    else:
        token = args.token or ""
    restart_func: RestartCallable = (
        (lambda: None) if args.no_systemctl else _restart_agent_service
    )
    recovered = await recover_root_credential(
        identity_path=args.identity_path,
        hub_http_url=args.hub_http_url,
        token=token,
        policy_trust_dir=args.policy_trust_dir,
        restart_func=restart_func,
    )
    print(f"credential recovered host_id={recovered.host_id}")


async def _run_attestation_rotation(args: argparse.Namespace) -> None:
    if args.token_stdin:
        token = sys.stdin.readline().rstrip("\r\n")
    else:
        token = args.token or ""
    rotated = await rotate_root_attestation(
        hub_http_url=args.hub_http_url,
        token=token,
        policy_trust_dir=args.policy_trust_dir,
    )
    print(f"attestation rotated host_id={rotated.host_id} key_id={rotated.attestation_key_id}")


async def _run_attestation_rotation_abort(args: argparse.Namespace) -> None:
    if args.token_stdin:
        token = sys.stdin.readline().rstrip("\r\n")
    else:
        token = args.token or ""
    result = await abort_root_attestation(
        hub_http_url=args.hub_http_url,
        token=token,
        policy_trust_dir=args.policy_trust_dir,
    )
    print(f"attestation rotation aborted rotation_id={result.rotation_id}")


async def _run_authority_rotation(args: argparse.Namespace) -> None:
    if args.token_stdin:
        token = sys.stdin.readline().rstrip("\r\n")
    else:
        token = args.token or ""
    rotated = await rotate_root_authority(
        hub_http_url=args.hub_http_url,
        token=token,
        policy_trust_dir=args.policy_trust_dir,
    )
    print(f"authority rotated host_id={rotated.host_id} key_id={rotated.authority_key_id}")


async def _run_authority_rotation_abort(args: argparse.Namespace) -> None:
    if args.token_stdin:
        token = sys.stdin.readline().rstrip("\r\n")
    else:
        token = args.token or ""
    result = await abort_root_authority(
        hub_http_url=args.hub_http_url,
        token=token,
        policy_trust_dir=args.policy_trust_dir,
    )
    print(f"authority rotation aborted rotation_id={result.rotation_id}")


def main(argv: Sequence[str] | None = None) -> None:
    args = parse_args(argv)
    try:
        if args.command == "enroll":
            asyncio.run(_run_enrollment(args))
        elif args.command == "trust-migrate":
            asyncio.run(_run_trust_migration(args))
        elif args.command == "credential-recover":
            asyncio.run(_run_credential_recovery(args))
        elif args.command == "trust-rotate-attestation":
            asyncio.run(_run_attestation_rotation(args))
        elif args.command == "trust-rotate-attestation-abort":
            asyncio.run(_run_attestation_rotation_abort(args))
        elif args.command == "trust-rotate-authority":
            asyncio.run(_run_authority_rotation(args))
        elif args.command == "trust-rotate-authority-abort":
            asyncio.run(_run_authority_rotation_abort(args))
        else:
            asyncio.run(_run_agent(args))
    except KeyboardInterrupt:
        pass
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from exc


if __name__ == "__main__":
    main()
