from __future__ import annotations

import base64
import binascii
import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, field_validator, model_validator

from .windows_config import WindowsManagedConfigV1
from .policy_control import AgentConfigV1
from .policy_crypto import SignatureEnvelopeV1

PROTOCOL_VERSION = 1


class MessageType(StrEnum):
    HELLO = "hello"
    HEARTBEAT = "heartbeat"
    CAPABILITIES_UPDATE = "capabilities_update"
    JOB_DISPATCH = "job_dispatch"
    JOB_ACK = "job_ack"
    JOB_PROGRESS = "job_progress"
    JOB_CANCEL = "job_cancel"
    JOB_RESULT = "job_result"
    ERROR = "error"
    PING = "ping"
    PONG = "pong"
    POLICY_STATE_CHALLENGE = "policy_state_challenge"
    POLICY_STATE_ATTESTATION = "policy_state_attestation"
    POLICY_APPLY = "policy_apply"
    POLICY_APPLY_RESULT = "policy_apply_result"
    RUNTIME_CONFIG_READ = "runtime_config_read"
    RUNTIME_CONFIG = "runtime_config"
    RUNTIME_CONFIG_SAVE = "runtime_config_save"
    RUNTIME_CONFIG_SAVE_RESULT = "runtime_config_save_result"


class HostConfigSummaryPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    config_digest: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    allowed_command_count: Annotated[StrictInt, Field(ge=0, le=100000)] = 0
    allowed_path_count: Annotated[StrictInt, Field(ge=0, le=100000)] = 0
    allowed_service_count: Annotated[StrictInt, Field(ge=0, le=100000)] = 0
    policy_manager_compatible: StrictBool = False


class HostServiceStatePayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1, max_length=128)
    state: Literal[
        "active",
        "inactive",
        "failed",
        "activating",
        "deactivating",
        "reloading",
        "maintenance",
        "refreshing",
        "unknown",
    ]


class HostServiceHealthPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    services: list[HostServiceStatePayload] = Field(default_factory=list, max_length=16)
    truncated: StrictBool = False


class HostTelemetryPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    os_name: str = Field(min_length=1, max_length=128)
    os_version: str = Field(default="", max_length=128)
    kernel_release: str = Field(min_length=1, max_length=128)
    architecture: str = Field(min_length=1, max_length=64)
    cpu_count: Annotated[StrictInt, Field(ge=1, le=4096)] | None = None
    memory_total_bytes: Annotated[StrictInt, Field(ge=0, le=2**63 - 1)] | None = None
    memory_available_bytes: Annotated[StrictInt, Field(ge=0, le=2**63 - 1)] | None = None
    storage_total_bytes: Annotated[StrictInt, Field(ge=0, le=2**63 - 1)] | None = None
    storage_free_bytes: Annotated[StrictInt, Field(ge=0, le=2**63 - 1)] | None = None
    uptime_seconds: Annotated[StrictInt, Field(ge=0, le=2**63 - 1)] | None = None
    release_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")
    config: HostConfigSummaryPayload | None = None
    service_health: HostServiceHealthPayload | None = None


class HelloPayload(BaseModel):
    hostname: str
    agent_version: str
    capabilities: list[str]
    capabilities_hash: str
    config_revision: int = Field(ge=1)
    control_features: list[str] = Field(default_factory=list)
    # Kept separate from the policy-control acknowledgement so pre-runtime-config
    # hubs still negotiate policy_manager_v1 exactly as before.
    runtime_config_read: StrictBool = False
    # Separate opt-in flag: older Hubs ignore this unknown field while still
    # matching the legacy control_features list exactly.
    job_progress: StrictBool = False
    # Separate opt-in preserves older Hubs' exact control_features matching.
    windows_managed_config: StrictBool = False
    host_admin_support: StrictBool = False
    telemetry: HostTelemetryPayload | None = None


class _StrictPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _canonical_uuid(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("identifier must be a UUID string")
    try:
        parsed = UUID(value)
    except (ValueError, AttributeError) as exc:
        raise ValueError("identifier must be a UUID string") from exc
    canonical = str(parsed)
    if value != canonical:
        raise ValueError("UUID string must be canonical")
    return canonical


_B64U_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_ERROR_RE = re.compile(r"^[a-z0-9_]{1,64}$")


def _nonce_b64u_32(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or "=" in value
        or _B64U_RE.fullmatch(value) is None
    ):
        raise ValueError("nonce must be unpadded base64url")
    padding = "=" * ((4 - len(value) % 4) % 4)
    try:
        decoded = base64.b64decode(value + padding, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("nonce must be unpadded base64url") from exc
    if len(decoded) != 32:
        raise ValueError("nonce must encode exactly 32 bytes")
    return value


def _optional_digest(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or _DIGEST_RE.fullmatch(value) is None:
        raise ValueError("digest must be lowercase sha256 hex")
    return value


class HelloAckPayloadV1(_StrictPayload):
    version: Literal["policy-manager-hello-v1"] = "policy-manager-hello-v1"
    control_features: list[Literal["policy_manager_v1", "job_progress_v1"]]

    @field_validator("control_features")
    @classmethod
    def exact_feature(cls, value: list[str]) -> list[str]:
        if not value or value[0] != "policy_manager_v1":
            raise ValueError("control_features must start with policy_manager_v1")
        if len(value) != len(set(value)) or any(
            item not in {"policy_manager_v1", "job_progress_v1"} for item in value
        ):
            raise ValueError("unsupported or duplicate control feature")
        return value


class PolicyStateChallengePayloadV1(_StrictPayload):
    version: Literal["policy-state-challenge-v1"] = "policy-state-challenge-v1"
    challenge_id: str
    nonce_b64u: str
    expires_at: StrictInt = Field(gt=0)

    @field_validator("challenge_id", mode="before")
    @classmethod
    def validate_challenge_id(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("nonce_b64u", mode="before")
    @classmethod
    def validate_nonce(cls, value: object) -> str:
        return _nonce_b64u_32(value)


class PolicyStateAttestationPayloadV1(_StrictPayload):
    version: Literal["policy-state-attestation-envelope-v1"] = (
        "policy-state-attestation-envelope-v1"
    )
    challenge_id: str
    attestation: SignatureEnvelopeV1

    @field_validator("challenge_id", mode="before")
    @classmethod
    def validate_challenge_id(cls, value: object) -> str:
        return _canonical_uuid(value)


class RuntimeConfigReadPayloadV1(_StrictPayload):
    """Authenticated, non-authoritative request for the agent's loaded config."""

    version: Literal["runtime-config-read-v1"] = "runtime-config-read-v1"
    request_id: str

    @field_validator("request_id", mode="before")
    @classmethod
    def validate_request_id(cls, value: object) -> str:
        return _canonical_uuid(value)


class WindowsRuntimeConfigV1(_StrictPayload):
    """Native Windows YAML; never coerce Windows rules into the POSIX schema."""
    platform: Literal["windows"] = "windows"
    yaml_text: str = Field(min_length=1, max_length=131072)
    writable: StrictBool = False

    @field_validator("yaml_text")
    @classmethod
    def bound_yaml_bytes(cls, value: str) -> str:
        if len(value.encode("utf-8")) > 131072 or "\x00" in value:
            raise ValueError("invalid Windows config size or content")
        return value


class WindowsManagedRuntimeConfigV1(_StrictPayload):
    """Negotiated Windows transport; YAML exists only at file/editor boundaries."""

    platform: Literal["windows"] = "windows"
    version: Literal["windows-managed-config-v1"] = "windows-managed-config-v1"
    config: WindowsManagedConfigV1
    writable: StrictBool = False


class RuntimeConfigPayloadV1(_StrictPayload):
    """Reply to RuntimeConfigReadPayloadV1; it carries no credentials or trust material."""

    version: Literal["runtime-config-v1"] = "runtime-config-v1"
    request_id: str
    config: AgentConfigV1 | WindowsRuntimeConfigV1 | WindowsManagedRuntimeConfigV1
    observed_config_digest: str | None = None
    runtime_config_revision: Annotated[StrictInt, Field(ge=1)] | None = None

    @field_validator("observed_config_digest", mode="before")
    @classmethod
    def validate_observed_digest(cls, value: object) -> str | None:
        return _optional_digest(value)

    @model_validator(mode="after")
    def require_windows_observation(self):
        if isinstance(self.config, WindowsManagedRuntimeConfigV1):
            if self.observed_config_digest is None or self.runtime_config_revision is None:
                raise ValueError("typed Windows read requires observed digest and revision")
        return self

    @field_validator("request_id", mode="before")
    @classmethod
    def validate_request_id(cls, value: object) -> str:
        return _canonical_uuid(value)


class RuntimeConfigSavePayloadV1(_StrictPayload):
    """Owner-authorized save carried only over an authenticated Hub session."""

    version: Literal["runtime-config-save-v1"] = "runtime-config-save-v1"
    request_id: str
    expected_config_digest: str
    config: AgentConfigV1 | WindowsRuntimeConfigV1 | WindowsManagedRuntimeConfigV1

    @field_validator("request_id", mode="before")
    @classmethod
    def validate_request_id(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("expected_config_digest", mode="before")
    @classmethod
    def validate_expected_digest(cls, value: object) -> str:
        digest = _optional_digest(value)
        if digest is None:
            raise ValueError("expected_config_digest is required")
        return digest


class RuntimeConfigSaveResultPayloadV1(_StrictPayload):
    version: Literal["runtime-config-save-result-v1"] = "runtime-config-save-result-v1"
    request_id: str
    status: Literal["saved", "conflict", "failed"]
    observed_config_digest: str | None = None
    runtime_config_revision: Annotated[StrictInt, Field(ge=1)] | None = None
    safe_error_code: str | None = None

    @field_validator("request_id", mode="before")
    @classmethod
    def validate_request_id(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("observed_config_digest", mode="before")
    @classmethod
    def validate_observed_digest(cls, value: object) -> str | None:
        return _optional_digest(value)

    @field_validator("safe_error_code", mode="before")
    @classmethod
    def validate_safe_error_code(cls, value: object) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str) or _SAFE_ERROR_RE.fullmatch(value) is None:
            raise ValueError("safe_error_code is invalid")
        return value


class PolicyApplyPayloadV1(_StrictPayload):
    version: Literal["policy-apply-envelope-v1"] = "policy-apply-envelope-v1"
    request_id: str
    authorization: SignatureEnvelopeV1

    @field_validator("request_id", mode="before")
    @classmethod
    def validate_request_id(cls, value: object) -> str:
        return _canonical_uuid(value)


class PolicyApplyResultPayloadV1(_StrictPayload):
    version: Literal["policy-apply-result-v1"] = "policy-apply-result-v1"
    request_id: str
    status: Literal["helper_success", "conflict", "failed", "unknown"]
    observed_config_digest: str | None = None
    runtime_config_revision: Annotated[StrictInt, Field(ge=1)] | None = None
    safe_error_code: str | None = None

    @field_validator("request_id", mode="before")
    @classmethod
    def validate_request_id(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("observed_config_digest", mode="before")
    @classmethod
    def validate_observed_digest(cls, value: object) -> str | None:
        return _optional_digest(value)

    @field_validator("safe_error_code", mode="before")
    @classmethod
    def validate_safe_error_code(cls, value: object) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str) or _SAFE_ERROR_RE.fullmatch(value) is None:
            raise ValueError("safe_error_code is invalid")
        return value


class HeartbeatPayload(BaseModel):
    status: str
    telemetry: HostTelemetryPayload | None = None


class CapabilitiesUpdatePayload(BaseModel):
    capabilities: list[str]
    capabilities_hash: str
    config_revision: int = Field(ge=1)
    label: str | None = None


class JobDispatchPayload(BaseModel):
    operation: str
    args: dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: float = Field(gt=0)


class JobAckPayload(BaseModel):
    status: Literal["running"] = "running"


class JobProgressPayload(_StrictPayload):
    sequence: Annotated[StrictInt, Field(ge=0, le=2**63 - 1)]
    stage: str | None = Field(default=None, max_length=128)
    percent: float | None = Field(default=None, ge=0, le=100)
    eta_seconds: float | None = Field(default=None, ge=0)
    speed_bps: float | None = Field(default=None, ge=0)
    bytes_done: Annotated[StrictInt, Field(ge=0, le=2**63 - 1)] | None = None
    bytes_total: Annotated[StrictInt, Field(ge=0, le=2**63 - 1)] | None = None
    stdout_tail: str = Field(default="", max_length=16384)
    stderr_tail: str = Field(default="", max_length=16384)
    execution_ms: Annotated[StrictInt, Field(ge=0, le=2**63 - 1)] = 0
    suspended: StrictBool = False

    @field_validator("eta_seconds", "speed_bps")
    @classmethod
    def finite_metrics(cls, value: float | None) -> float | None:
        if value is not None and (value != value or value in {float("inf"), float("-inf")}):
            raise ValueError("progress metric must be finite")
        return value

    @field_validator("bytes_total")
    @classmethod
    def total_bounds_done(cls, value: int | None, info):
        done = info.data.get("bytes_done")
        if value is not None and done is not None and done > value:
            raise ValueError("bytes_done exceeds bytes_total")
        return value


class JobCancelPayload(_StrictPayload):
    reason: str = Field(default="operator_cancelled", pattern=r"^[a-z0-9_]{1,64}$")


class JobResultPayload(BaseModel):
    status: Literal["success", "failed", "timed_out", "cancelled"]
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    truncated: bool = False
    duration_ms: int = Field(ge=0)
    error_code: str | None = None


class Envelope(BaseModel):
    protocol_version: Literal[1] = PROTOCOL_VERSION
    message_id: str
    message_type: MessageType
    host_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    job_id: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)

    @field_validator("message_id", "host_id")
    @classmethod
    def identifiers_must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("identifier must not be blank")
        return value

    @classmethod
    def new(
        cls,
        message_type: MessageType,
        *,
        host_id: str,
        payload: dict[str, Any] | None = None,
        job_id: str | None = None,
    ) -> "Envelope":
        return cls(
            message_id=str(uuid4()),
            message_type=message_type,
            host_id=host_id,
            job_id=job_id,
            payload=payload or {},
        )
