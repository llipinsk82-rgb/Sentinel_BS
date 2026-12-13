from __future__ import annotations

import asyncio
import base64
import binascii
import json
import os
import random
import sys
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidHandshake

from sentinel_bs_shared.policy_crypto import SignatureEnvelopeV1, key_id_for_public_key
from sentinel_bs_shared.release_runtime import current_release_id
from sentinel_bs_shared.protocol import (
    Envelope,
    HeartbeatPayload,
    HelloAckPayloadV1,
    MessageType,
    PolicyStateAttestationPayloadV1,
    PolicyStateChallengePayloadV1,
    PolicyApplyPayloadV1,
    PolicyApplyResultPayloadV1,
    RuntimeConfigPayloadV1,
    RuntimeConfigReadPayloadV1,
    RuntimeConfigSavePayloadV1,
    RuntimeConfigSaveResultPayloadV1,
)

from . import __version__
from .client import AgentClient, AgentIdentity
from .config import AgentConfigSnapshot, ConfigError, ConfigManager
from .executor import ExecutionStatus, OperationExecutor, OperationRequest
from .identity import AgentIdentityFile, load_identity, save_identity
from .job_runner import AgentJobRunner
from .privileged import PolicyControlError, UnixPrivilegedClient
from .telemetry import collect_host_telemetry, collect_service_health

EnrollFunc = Callable[..., Awaitable[AgentIdentityFile]]
ExecvFunc = Callable[[str, list[str]], object]
LifecycleRestartCallback = Callable[[], Awaitable[None]]
DEFAULT_LIFECYCLE_HANDOFF_MARKER = Path("/etc/sentinel-bs/.lifecycle-handoff.pending")


def exec_current_agent(
    *,
    root: str | Path = "/",
    argv: list[str] | None = None,
    execv: ExecvFunc = os.execv,
) -> None:
    base = Path(root)
    release_id = current_release_id(base)
    if release_id is None:
        raise RuntimeError("current release unavailable")
    release_root = base / "opt/sentinel-bs/releases" / release_id
    binary = release_root / "venv/bin/sentinel-bs-agent"
    try:
        if binary.is_symlink() or not binary.is_file():
            raise RuntimeError("current release unavailable")
        resolved_binary = binary.resolve(strict=True)
        resolved_release = release_root.resolve(strict=True)
        resolved_binary.relative_to(resolved_release)
    except (OSError, ValueError) as exc:
        raise RuntimeError("current release unavailable") from exc
    arguments = list(sys.argv[1:] if argv is None else argv)
    execv(str(resolved_binary), [str(resolved_binary), *arguments])


async def _complete_pending_lifecycle_handoff(
    *,
    marker_path: str | Path = DEFAULT_LIFECYCLE_HANDOFF_MARKER,
    privileged_client: UnixPrivilegedClient | None = None,
) -> None:
    marker = Path(marker_path)
    try:
        content = marker.read_text(encoding="ascii")
    except FileNotFoundError:
        return
    except (OSError, UnicodeError) as exc:
        raise RuntimeError("lifecycle handoff marker unreadable") from exc
    release_id = content[:-1] if content.endswith("\n") else ""
    if (
        content != release_id + "\n"
        or len(release_id) != 40
        or any(char not in "0123456789abcdef" for char in release_id)
        or current_release_id(Path("/")) != release_id
    ):
        raise RuntimeError("lifecycle handoff marker mismatch")
    client = privileged_client or UnixPrivilegedClient()
    result = await client.execute(
        OperationRequest(
            operation="lifecycle_handoff",
            args={"release_id": release_id},
            timeout_seconds=30,
        )
    )
    if result.status is not ExecutionStatus.SUCCESS:
        raise RuntimeError(result.error_code or "lifecycle handoff failed")
    # The helper clears the root-owned marker only after both service handoff
    # commands have been accepted.  If that post-response step fails, fail the
    # startup so systemd retries rather than leaving stale unit state forever.
    # The transient finalizer waits for a synchronous systemd stop before
    # clearing the marker. One second was too short for a healthy handoff and
    # caused a needless restart on live OS2. Keep the wait bounded (15s).
    for _ in range(300):
        if not marker.exists():
            return
        await asyncio.sleep(0.05)
    raise RuntimeError("lifecycle handoff marker not cleared")


async def _confirm_current_lifecycle_update(
    *, privileged_client: UnixPrivilegedClient | None = None
) -> bool:
    release_id = current_release_id(Path("/"))
    if release_id is None:
        return False
    client = privileged_client or UnixPrivilegedClient()
    result = await client.execute(
        OperationRequest(
            operation="lifecycle_confirm",
            args={"release_id": release_id},
            timeout_seconds=30,
        )
    )
    if result.status is not ExecutionStatus.SUCCESS:
        # A co-hosted or legacy Agent may briefly start against a resident
        # privileged helper from the previous release. Older helpers do not
        # implement lifecycle_confirm. Treat that one compatibility response
        # as "not confirmed"; a real OTA trial still remains unconfirmed and
        # its independent local guard will roll back on deadline.
        if result.error_code == "unsupported_operation":
            return False
        raise RuntimeError(result.error_code or "lifecycle confirmation failed")
    try:
        payload = json.loads(result.stdout)
    except (TypeError, json.JSONDecodeError) as exc:
        raise RuntimeError("invalid lifecycle confirmation response") from exc
    if (
        not isinstance(payload, dict)
        or set(payload) != {"release_id", "confirmed"}
        or payload.get("release_id") != release_id
        or type(payload.get("confirmed")) is not bool
    ):
        raise RuntimeError("invalid lifecycle confirmation response")
    return bool(payload["confirmed"])


async def _default_lifecycle_restart(
    *, privileged_client: UnixPrivilegedClient | None = None
) -> None:
    release_id = current_release_id(Path("/"))
    if release_id is None:
        raise RuntimeError("current release unavailable")
    client = privileged_client or UnixPrivilegedClient()
    result = await client.execute(
        OperationRequest(
            operation="lifecycle_handoff",
            args={"release_id": release_id},
            timeout_seconds=30,
        )
    )
    if result.status is not ExecutionStatus.SUCCESS:
        raise RuntimeError(result.error_code or "lifecycle handoff failed")


@dataclass(frozen=True, slots=True)
class TrustedEnrollmentResult:
    identity: AgentIdentityFile
    authority_public_key: bytes
    authority_key_id: str


@dataclass(frozen=True, slots=True)
class TrustMigrationResult:
    authority_public_key: bytes
    authority_key_id: str


@dataclass(frozen=True, slots=True)
class CredentialRecoveryResult:
    host_id: str
    credential: str


@dataclass(frozen=True, slots=True)
class AttestationRotationStageResult:
    rotation_id: str
    state: str
    expected_generation: int
    target_generation: int
    old_key_id: str
    new_key_id: str
    activation_nonce: bytes


@dataclass(frozen=True, slots=True)
class AttestationRotationStateResult:
    rotation_id: str
    state: str
    expected_generation: int
    target_generation: int
    old_key_id: str
    new_key_id: str | None


@dataclass(frozen=True, slots=True)
class AuthorityRotationStateResult:
    rotation_id: str
    state: str
    expected_generation: int
    target_generation: int
    old_key_id: str
    new_key_id: str | None
    expires_at: datetime


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode_32(value: object) -> bytes:
    if not isinstance(value, str) or not value or "=" in value:
        raise RuntimeError("invalid authority public key")
    padding = "=" * ((4 - len(value) % 4) % 4)
    try:
        raw = base64.b64decode(value + padding, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise RuntimeError("invalid authority public key") from exc
    if len(raw) != 32 or _b64u_encode(raw) != value:
        raise RuntimeError("invalid authority public key")
    return raw


async def enroll_root_trusted_once(
    hub_http_url: str,
    token: str,
    hostname: str,
    agent_version: str = __version__,
    *,
    attestation_public_key: bytes,
    attestation_key_id: str,
) -> TrustedEnrollmentResult:
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("policy trust enrollment requires verified HTTPS")
    if len(attestation_public_key) != 32:
        raise RuntimeError("invalid attestation public key")
    url = f"{hub_http_url.rstrip('/')}/api/enroll"
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(
            url,
            json={
                "token": token,
                "hostname": hostname,
                "agent_version": agent_version,
                "attestation_public_key_b64u": _b64u_encode(attestation_public_key),
                "attestation_key_id": attestation_key_id,
            },
        )
    response.raise_for_status()
    payload = response.json()
    authority_public_key = _b64u_decode_32(payload.get("authority_public_key_b64u"))
    authority_key_id = payload.get("authority_key_id")
    if not isinstance(authority_key_id, str):
        raise RuntimeError("missing authority key id")
    authority_public = Ed25519PublicKey.from_public_bytes(authority_public_key)
    if key_id_for_public_key(authority_public) != authority_key_id:
        raise RuntimeError("authority key id mismatch")
    return TrustedEnrollmentResult(
        identity=AgentIdentityFile(
            host_id=str(payload["host_id"]),
            credential=str(payload["credential"]),
        ),
        authority_public_key=authority_public_key,
        authority_key_id=authority_key_id,
    )


async def migrate_root_trust_once(
    hub_http_url: str,
    token: str,
    host_id: str,
    *,
    attestation_public_key: bytes,
    attestation_key_id: str,
) -> TrustMigrationResult:
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("policy trust migration requires verified HTTPS")
    if len(attestation_public_key) != 32:
        raise RuntimeError("invalid attestation public key")
    url = f"{hub_http_url.rstrip('/')}/api/trust/migrate"
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(
            url,
            json={
                "token": token,
                "host_id": host_id,
                "attestation_public_key_b64u": _b64u_encode(attestation_public_key),
                "attestation_key_id": attestation_key_id,
            },
        )
    response.raise_for_status()
    payload = response.json()
    authority_public_key = _b64u_decode_32(payload.get("authority_public_key_b64u"))
    authority_key_id = payload.get("authority_key_id")
    if not isinstance(authority_key_id, str):
        raise RuntimeError("missing authority key id")
    authority_public = Ed25519PublicKey.from_public_bytes(authority_public_key)
    if key_id_for_public_key(authority_public) != authority_key_id:
        raise RuntimeError("authority key id mismatch")
    return TrustMigrationResult(
        authority_public_key=authority_public_key,
        authority_key_id=authority_key_id,
    )


async def recover_root_credential_once(
    hub_http_url: str,
    token: str,
    host_id: str,
    *,
    attestation_key_id: str,
    signature: bytes,
) -> CredentialRecoveryResult:
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("credential recovery requires verified HTTPS")
    if not token or not attestation_key_id or len(signature) != 64:
        raise RuntimeError("invalid credential recovery request")
    url = f"{hub_http_url.rstrip('/')}/api/credential/recover"
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(
            url,
            json={
                "token": token,
                "host_id": host_id,
                "attestation_key_id": attestation_key_id,
                "signature_b64u": _b64u_encode(signature),
            },
        )
    response.raise_for_status()
    payload = response.json()
    recovered_host_id = str(payload.get("host_id", ""))
    credential = str(payload.get("credential", ""))
    if recovered_host_id != host_id or not credential:
        raise RuntimeError("invalid credential recovery response")
    return CredentialRecoveryResult(host_id=recovered_host_id, credential=credential)


def _decode_rotation_b64u_32(value: object) -> bytes:
    if not isinstance(value, str) or not value or "=" in value:
        raise RuntimeError("invalid attestation rotation response")
    padding = "=" * ((4 - len(value) % 4) % 4)
    try:
        raw = base64.b64decode(value + padding, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise RuntimeError("invalid attestation rotation response") from exc
    if len(raw) != 32 or _b64u_encode(raw) != value:
        raise RuntimeError("invalid attestation rotation response")
    return raw


def _rotation_state_result(payload: object) -> AttestationRotationStateResult:
    if not isinstance(payload, dict):
        raise RuntimeError("invalid attestation rotation response")
    rotation_id = payload.get("rotation_id")
    state = payload.get("state")
    expected_generation = payload.get("expected_generation")
    target_generation = payload.get("target_generation")
    old_key_id = payload.get("old_key_id")
    new_key_id = payload.get("new_key_id")
    if (
        not isinstance(rotation_id, str)
        or state not in {"issued", "staged", "activated", "aborted"}
        or isinstance(expected_generation, bool)
        or not isinstance(expected_generation, int)
        or expected_generation < 1
        or isinstance(target_generation, bool)
        or not isinstance(target_generation, int)
        or target_generation != expected_generation + 1
        or not isinstance(old_key_id, str)
        or (new_key_id is not None and not isinstance(new_key_id, str))
    ):
        raise RuntimeError("invalid attestation rotation response")
    return AttestationRotationStateResult(
        rotation_id=rotation_id,
        state=state,
        expected_generation=expected_generation,
        target_generation=target_generation,
        old_key_id=old_key_id,
        new_key_id=new_key_id,
    )


async def stage_attestation_rotation_once(
    hub_http_url: str,
    token: str,
    envelope: SignatureEnvelopeV1,
) -> AttestationRotationStageResult:
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("attestation rotation requires verified HTTPS")
    if not token:
        raise RuntimeError("invalid attestation rotation request")
    url = f"{hub_http_url.rstrip('/')}/api/trust/attestation/stage"
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(
            url,
            json={"token": token, "envelope": envelope.model_dump(mode="json")},
        )
    response.raise_for_status()
    payload = response.json()
    state = _rotation_state_result(payload)
    nonce = _decode_rotation_b64u_32(
        payload.get("activation_nonce_b64u") if isinstance(payload, dict) else None
    )
    if state.state != "staged" or state.new_key_id is None:
        raise RuntimeError("invalid attestation rotation response")
    return AttestationRotationStageResult(
        rotation_id=state.rotation_id,
        state=state.state,
        expected_generation=state.expected_generation,
        target_generation=state.target_generation,
        old_key_id=state.old_key_id,
        new_key_id=state.new_key_id,
        activation_nonce=nonce,
    )


async def activate_attestation_rotation_once(
    hub_http_url: str,
    token: str,
    envelope: SignatureEnvelopeV1,
) -> AttestationRotationStateResult:
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("attestation rotation requires verified HTTPS")
    if not token:
        raise RuntimeError("invalid attestation rotation request")
    url = f"{hub_http_url.rstrip('/')}/api/trust/attestation/activate"
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(
            url,
            json={"token": token, "envelope": envelope.model_dump(mode="json")},
        )
    response.raise_for_status()
    return _rotation_state_result(response.json())


async def abort_attestation_rotation_once(
    hub_http_url: str,
    token: str,
    envelope: SignatureEnvelopeV1,
) -> AttestationRotationStateResult:
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("attestation rotation requires verified HTTPS")
    if not token:
        raise RuntimeError("invalid attestation rotation request")
    url = f"{hub_http_url.rstrip('/')}/api/trust/attestation/abort"
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(
            url,
            json={"token": token, "envelope": envelope.model_dump(mode="json")},
        )
    response.raise_for_status()
    return _rotation_state_result(response.json())


async def attestation_rotation_status_once(
    hub_http_url: str,
    rotation_id: str,
    envelope: SignatureEnvelopeV1,
) -> AttestationRotationStateResult:
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("attestation rotation requires verified HTTPS")
    if not rotation_id:
        raise RuntimeError("invalid attestation rotation request")
    url = f"{hub_http_url.rstrip('/')}/api/trust/attestation/status"
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(
            url,
            json={
                "rotation_id": rotation_id,
                "envelope": envelope.model_dump(mode="json"),
            },
        )
    response.raise_for_status()
    return _rotation_state_result(response.json())


def _authority_rotation_state_result(payload: object) -> AuthorityRotationStateResult:
    if not isinstance(payload, dict) or set(payload) != {
        "rotation_id",
        "state",
        "expected_generation",
        "target_generation",
        "old_key_id",
        "new_key_id",
        "expires_at",
    }:
        raise RuntimeError("invalid authority rotation response")
    rotation_id = payload.get("rotation_id")
    state = payload.get("state")
    expected_generation = payload.get("expected_generation")
    target_generation = payload.get("target_generation")
    old_key_id = payload.get("old_key_id")
    new_key_id = payload.get("new_key_id")
    expires_at_raw = payload.get("expires_at")
    try:
        expires_at = datetime.fromisoformat(str(expires_at_raw))
    except ValueError as exc:
        raise RuntimeError("invalid authority rotation response") from exc
    if (
        not isinstance(rotation_id, str)
        or state not in {"issued", "staged", "activated", "aborted"}
        or isinstance(expected_generation, bool)
        or not isinstance(expected_generation, int)
        or expected_generation < 1
        or isinstance(target_generation, bool)
        or not isinstance(target_generation, int)
        or target_generation != expected_generation + 1
        or not isinstance(old_key_id, str)
        or (new_key_id is not None and not isinstance(new_key_id, str))
        or expires_at.tzinfo is None
    ):
        raise RuntimeError("invalid authority rotation response")
    return AuthorityRotationStateResult(
        rotation_id=rotation_id,
        state=state,
        expected_generation=expected_generation,
        target_generation=target_generation,
        old_key_id=old_key_id,
        new_key_id=new_key_id,
        expires_at=expires_at,
    )


async def stage_authority_rotation_once(
    hub_http_url: str,
    token: str,
    envelope: SignatureEnvelopeV1,
) -> SignatureEnvelopeV1:
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("authority rotation requires verified HTTPS")
    if not token:
        raise RuntimeError("invalid authority rotation request")
    url = f"{hub_http_url.rstrip('/')}/api/trust/authority/stage"
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(
            url,
            json={"token": token, "envelope": envelope.model_dump(mode="json")},
        )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict) or set(payload) != {"authorization"}:
        raise RuntimeError("invalid authority rotation response")
    try:
        return SignatureEnvelopeV1.model_validate(payload["authorization"])
    except Exception as exc:
        raise RuntimeError("invalid authority rotation response") from exc


async def activate_authority_rotation_once(
    hub_http_url: str,
    token: str,
    envelope: SignatureEnvelopeV1,
) -> AuthorityRotationStateResult:
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("authority rotation requires verified HTTPS")
    if not token:
        raise RuntimeError("invalid authority rotation request")
    url = f"{hub_http_url.rstrip('/')}/api/trust/authority/activate"
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(
            url,
            json={"token": token, "envelope": envelope.model_dump(mode="json")},
        )
    response.raise_for_status()
    return _authority_rotation_state_result(response.json())


async def abort_authority_rotation_once(
    hub_http_url: str,
    token: str,
    envelope: SignatureEnvelopeV1,
) -> AuthorityRotationStateResult:
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("authority rotation requires verified HTTPS")
    if not token:
        raise RuntimeError("invalid authority rotation request")
    url = f"{hub_http_url.rstrip('/')}/api/trust/authority/abort"
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(
            url,
            json={"token": token, "envelope": envelope.model_dump(mode="json")},
        )
    response.raise_for_status()
    return _authority_rotation_state_result(response.json())


async def authority_rotation_status_once(
    hub_http_url: str,
    rotation_id: str,
    envelope: SignatureEnvelopeV1,
) -> AuthorityRotationStateResult:
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("authority rotation requires verified HTTPS")
    if not rotation_id:
        raise RuntimeError("invalid authority rotation request")
    url = f"{hub_http_url.rstrip('/')}/api/trust/authority/status"
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(
            url,
            json={
                "rotation_id": rotation_id,
                "envelope": envelope.model_dump(mode="json"),
            },
        )
    response.raise_for_status()
    return _authority_rotation_state_result(response.json())


async def authority_rotation_accept_once(
    hub_http_url: str,
    rotation_id: str,
    envelope: SignatureEnvelopeV1,
) -> SignatureEnvelopeV1:
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("authority rotation requires verified HTTPS")
    if not rotation_id:
        raise RuntimeError("invalid authority rotation request")
    url = f"{hub_http_url.rstrip('/')}/api/trust/authority/accept"
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(
            url,
            json={
                "rotation_id": rotation_id,
                "envelope": envelope.model_dump(mode="json"),
            },
        )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict) or set(payload) != {"acceptance"}:
        raise RuntimeError("invalid authority rotation response")
    try:
        return SignatureEnvelopeV1.model_validate(payload["acceptance"])
    except Exception as exc:
        raise RuntimeError("invalid authority rotation response") from exc


async def enroll_once(
    hub_http_url: str,
    token: str,
    hostname: str,
    agent_version: str = __version__,
) -> AgentIdentityFile:
    url = f"{hub_http_url.rstrip('/')}/api/enroll"
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(
            url,
            json={
                "token": token,
                "hostname": hostname,
                "agent_version": agent_version,
            },
        )
    response.raise_for_status()
    payload = response.json()
    return AgentIdentityFile(
        host_id=str(payload["host_id"]),
        credential=str(payload["credential"]),
    )


async def ensure_identity(
    path: str | Path,
    *,
    hub_http_url: str,
    enrollment_token: str | None,
    hostname: str,
    agent_version: str = __version__,
    enroll_func: EnrollFunc = enroll_once,
) -> AgentIdentityFile:
    existing = load_identity(path)
    if existing is not None:
        return existing
    if not enrollment_token:
        raise RuntimeError("agent identity missing and enrollment token not provided")
    identity = await enroll_func(
        hub_http_url,
        enrollment_token,
        hostname,
        agent_version,
    )
    save_identity(path, identity)
    return identity


class AgentRuntime:
    def __init__(
        self,
        *,
        identity: AgentIdentityFile,
        hostname: str,
        hub_ws_url: str,
        config_manager: ConfigManager,
        heartbeat_interval: float = 10.0,
        config_poll_interval: float = 1.0,
        max_backoff: float = 30.0,
        jitter_fn: Callable[[], float] | None = None,
        backoff_sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
        privileged_client: UnixPrivilegedClient | None = None,
        lifecycle_restart_callback: LifecycleRestartCallback | None = None,
    ) -> None:
        if heartbeat_interval <= 0 or config_poll_interval <= 0 or max_backoff <= 0:
            raise ValueError("runtime intervals must be positive")
        self.identity = identity
        self.hostname = hostname
        self.hub_ws_url = hub_ws_url
        self.config_manager = config_manager
        self.heartbeat_interval = heartbeat_interval
        self.config_poll_interval = config_poll_interval
        self.max_backoff = max_backoff
        self.jitter_fn = jitter_fn or (lambda: random.uniform(0.0, 0.25))
        self.backoff_sleep_fn = backoff_sleep_fn
        self.monotonic_fn = monotonic_fn
        self.privileged_client = privileged_client or UnixPrivilegedClient()
        self.lifecycle_restart_callback = lifecycle_restart_callback or _default_lifecycle_restart
        self._session_ready = False
        self._job_runner: AgentJobRunner | None = None
        self._config_publish_lock = asyncio.Lock()
        self._published_snapshot: AgentConfigSnapshot | None = None
        self.policy_manager_negotiated = False

    async def run(self, stop_event: asyncio.Event) -> None:
        attempt = 0
        while not stop_event.is_set():
            self._session_ready = False
            try:
                await self._run_session(stop_event)
                if stop_event.is_set():
                    return
            except asyncio.CancelledError:
                raise
            except (OSError, ConnectionClosed, InvalidHandshake):
                if stop_event.is_set():
                    return
                if self._session_ready:
                    attempt = 0
                delay = min(2**attempt, self.max_backoff) + max(0.0, self.jitter_fn())
                attempt += 1
                await self.backoff_sleep_fn(delay)

    def _configure_job_runner(self, snapshot: AgentConfigSnapshot) -> AgentJobRunner:
        if self._job_runner is None:
            self._job_runner = AgentJobRunner(
                OperationExecutor(
                    snapshot.policy, privileged_client=self.privileged_client
                ),
                max_parallel=snapshot.policy.limits.max_parallel_jobs,
                cache_size=snapshot.policy.limits.job_cache_size,
                after_lifecycle_update=self.lifecycle_restart_callback,
            )
        return self._job_runner

    async def _publish_loaded_config(
        self,
        snapshot: AgentConfigSnapshot,
        *,
        client: AgentClient,
        runner: AgentJobRunner,
    ) -> None:
        async with self._config_publish_lock:
            runner.apply_policy(
                snapshot.policy,
                max_parallel=snapshot.policy.limits.max_parallel_jobs,
                cache_size=snapshot.policy.limits.job_cache_size,
            )
            client.config = snapshot
            self._published_snapshot = snapshot

    async def _run_session(self, stop_event: asyncio.Event) -> None:
        snapshot = self.config_manager.load()
        client = AgentClient(
            AgentIdentity(
                host_id=self.identity.host_id,
                hostname=self.hostname,
                credential=self.identity.credential,
            ),
            self.hub_ws_url,
            config=snapshot,
        )
        headers = {"Authorization": f"Bearer {self.identity.credential}"}

        async with connect(self.hub_ws_url, additional_headers=headers) as websocket:
            send_lock = asyncio.Lock()

            async def send_envelope(message: Envelope) -> None:
                async with send_lock:
                    await websocket.send(message.model_dump_json())

            await send_envelope(client.build_hello())
            raw_reply = await websocket.recv()
            if not isinstance(raw_reply, str):
                raise RuntimeError("Hub returned binary hello response")
            reply = Envelope.model_validate_json(raw_reply)
            if reply.message_type is not MessageType.PONG or reply.host_id != self.identity.host_id:
                raise RuntimeError("Hub rejected agent hello")
            if reply.payload:
                ack = HelloAckPayloadV1.model_validate(reply.payload)
                self.policy_manager_negotiated = "policy_manager_v1" in ack.control_features
                runtime_config_read_negotiated = self.policy_manager_negotiated
                job_progress_negotiated = "job_progress_v1" in ack.control_features
            else:
                self.policy_manager_negotiated = False
                runtime_config_read_negotiated = False
                job_progress_negotiated = False

            await _confirm_current_lifecycle_update(
                privileged_client=self.privileged_client
            )
            self._session_ready = True
            runner = self._configure_job_runner(snapshot)
            runner.set_progress_enabled(job_progress_negotiated)
            await self._publish_loaded_config(snapshot, client=client, runner=runner)
            await send_envelope(client.build_capabilities_update(self._published_snapshot))
            await runner.replay_pending(self.identity.host_id, send_envelope)
            job_tasks: set[asyncio.Task[None]] = set()

            async def receiver_loop() -> None:
                while True:
                    raw = await websocket.recv()
                    if not isinstance(raw, str):
                        raise RuntimeError("Hub returned binary protocol frame")
                    message = Envelope.model_validate_json(raw)
                    if message.host_id != self.identity.host_id:
                        raise RuntimeError("Hub message host_id mismatch")
                    if message.message_type is MessageType.JOB_DISPATCH:
                        task = asyncio.create_task(
                            runner.handle_dispatch(message, send_envelope)
                        )
                        job_tasks.add(task)

                        def consume(done: asyncio.Task[None]) -> None:
                            job_tasks.discard(done)
                            if done.cancelled():
                                return
                            done.exception()

                        task.add_done_callback(consume)
                        continue
                    if message.message_type is MessageType.JOB_CANCEL:
                        await runner.handle_cancel(message)
                        continue
                    if message.message_type is MessageType.PING:
                        await send_envelope(
                            Envelope.new(MessageType.PONG, host_id=self.identity.host_id)
                        )
                        continue
                    if message.message_type is MessageType.POLICY_APPLY:
                        if not self.policy_manager_negotiated:
                            raise RuntimeError("unnegotiated policy control frame")
                        apply_payload = PolicyApplyPayloadV1.model_validate(message.payload)
                        try:
                            helper = await self.privileged_client.apply_policy(
                                apply_payload.authorization
                            )
                        except PolicyControlError as exc:
                            failure = PolicyApplyResultPayloadV1(
                                request_id=apply_payload.request_id,
                                status=(
                                    "unknown"
                                    if exc.error_code
                                    in {"invalid_helper_response", "policy_apply_state_unknown"}
                                    else "failed"
                                ),
                                observed_config_digest=None,
                                runtime_config_revision=None,
                                safe_error_code=exc.error_code,
                            )
                            await send_envelope(
                                Envelope.new(
                                    MessageType.POLICY_APPLY_RESULT,
                                    host_id=self.identity.host_id,
                                    payload=failure.model_dump(mode="json"),
                                )
                            )
                            continue
                        status = str(helper["status"])
                        request_id = str(helper["request_id"])
                        observed = str(helper["observed_config_digest"])
                        revision = None
                        if status == "helper_success":
                            loaded = self.config_manager.load()
                            if loaded.config_digest != observed:
                                status = "unknown"
                            else:
                                await self._publish_loaded_config(loaded, client=client, runner=runner)
                                snapshot = loaded
                                revision = loaded.revision
                        result = PolicyApplyResultPayloadV1(
                            request_id=request_id, status=status,
                            observed_config_digest=observed, runtime_config_revision=revision,
                            safe_error_code=(None if status in {"helper_success", "conflict"} else "reload_mismatch"),
                        )
                        await send_envelope(Envelope.new(
                            MessageType.POLICY_APPLY_RESULT, host_id=self.identity.host_id,
                            payload=result.model_dump(mode="json"),
                        ))
                        continue
                    if message.message_type is MessageType.POLICY_STATE_CHALLENGE:
                        if not self.policy_manager_negotiated:
                            raise RuntimeError("unnegotiated policy control frame")
                        challenge = PolicyStateChallengePayloadV1.model_validate(message.payload)
                        try:
                            attestation = await self.privileged_client.attest_policy_state(
                                challenge, expected_host_id=self.identity.host_id
                            )
                        except PolicyControlError:
                            continue
                        payload = PolicyStateAttestationPayloadV1(
                            challenge_id=challenge.challenge_id,
                            attestation=attestation,
                        )
                        await send_envelope(
                            Envelope.new(
                                MessageType.POLICY_STATE_ATTESTATION,
                                host_id=self.identity.host_id,
                                payload=payload.model_dump(mode="json"),
                            )
                        )
                        continue
                    if message.message_type is MessageType.RUNTIME_CONFIG_READ:
                        if not runtime_config_read_negotiated:
                            raise RuntimeError("unnegotiated runtime config frame")
                        request = RuntimeConfigReadPayloadV1.model_validate(message.payload)
                        # ConfigManager validates the on-disk runtime config; this is deliberately
                        # not a root attestation and is only used for owner read-only display.
                        loaded = self.config_manager.load()
                        if loaded.managed_config is None:
                            raise RuntimeError("runtime config is not managed-config compatible")
                        response = RuntimeConfigPayloadV1(
                            request_id=request.request_id, config=loaded.managed_config
                        )
                        await send_envelope(
                            Envelope.new(
                                MessageType.RUNTIME_CONFIG,
                                host_id=self.identity.host_id,
                                payload=response.model_dump(mode="json", exclude_none=True),
                            )
                        )
                        continue
                    if message.message_type is MessageType.RUNTIME_CONFIG_SAVE:
                        if not runtime_config_read_negotiated:
                            raise RuntimeError("unnegotiated runtime config frame")
                        request = RuntimeConfigSavePayloadV1.model_validate(message.payload)
                        try:
                            helper = await self.privileged_client.save_runtime_config(
                                expected_config_digest=request.expected_config_digest,
                                config=request.config,
                            )
                            status = str(helper["status"])
                            observed = str(helper["observed_config_digest"])
                            revision = None
                            if status == "saved":
                                loaded = self.config_manager.load()
                                if loaded.config_digest != observed:
                                    status = "failed"
                                else:
                                    await self._publish_loaded_config(loaded, client=client, runner=runner)
                                    snapshot = loaded
                                    revision = loaded.revision
                            result = RuntimeConfigSaveResultPayloadV1(
                                request_id=request.request_id, status=status,
                                observed_config_digest=observed,
                                runtime_config_revision=revision,
                                safe_error_code=None if status in {"saved", "conflict"} else "reload_mismatch",
                            )
                        except PolicyControlError as exc:
                            result = RuntimeConfigSaveResultPayloadV1(
                                request_id=request.request_id, status="failed",
                                safe_error_code=exc.error_code,
                            )
                        await send_envelope(Envelope.new(
                            MessageType.RUNTIME_CONFIG_SAVE_RESULT, host_id=self.identity.host_id,
                            payload=result.model_dump(mode="json"),
                        ))
                        continue
                    raise RuntimeError(f"unexpected Hub message: {message.message_type}")

            async def maintenance_loop() -> None:
                nonlocal snapshot
                current_snapshot = snapshot
                next_heartbeat = self.monotonic_fn() + self.heartbeat_interval
                while not stop_event.is_set():
                    try:
                        await asyncio.wait_for(
                            stop_event.wait(), timeout=self.config_poll_interval
                        )
                    except TimeoutError:
                        pass
                    if stop_event.is_set():
                        return

                    try:
                        loaded = self.config_manager.load()
                    except ConfigError:
                        loaded = current_snapshot

                    if loaded.revision != current_snapshot.revision:
                        await self._publish_loaded_config(loaded, client=client, runner=runner)
                        current_snapshot = loaded
                        snapshot = loaded
                        await send_envelope(
                            client.build_capabilities_update(self._published_snapshot)
                        )

                    now = self.monotonic_fn()
                    if now >= next_heartbeat:
                        service_health = await collect_service_health(
                            current_snapshot, self.privileged_client
                        )
                        heartbeat = Envelope.new(
                            MessageType.HEARTBEAT,
                            host_id=self.identity.host_id,
                            payload=HeartbeatPayload(
                                status="ok",
                                telemetry=collect_host_telemetry(
                                    current_snapshot, service_health=service_health
                                ),
                            ).model_dump(mode="json"),
                        )
                        await send_envelope(heartbeat)
                        next_heartbeat = now + self.heartbeat_interval

            receiver = asyncio.create_task(receiver_loop())
            maintenance = asyncio.create_task(maintenance_loop())
            stopper = asyncio.create_task(stop_event.wait())
            tasks = {receiver, maintenance, stopper}
            try:
                done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                if stopper in done and stop_event.is_set():
                    await runner.cancel_all()
                    return
                for task in done:
                    if task is stopper:
                        continue
                    task.result()
            finally:
                for task in tasks:
                    if not task.done():
                        task.cancel()
                # Active host jobs are intentionally not cancelled on a transient
                # WebSocket loss. AgentJobRunner keeps them and replays bounded
                # state/result after the next authenticated session.
                await asyncio.gather(*tasks, return_exceptions=True)
