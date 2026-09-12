from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator

PROTOCOL_VERSION = 1


class MessageType(StrEnum):
    HELLO = "hello"
    HEARTBEAT = "heartbeat"
    CAPABILITIES_UPDATE = "capabilities_update"
    JOB_DISPATCH = "job_dispatch"
    JOB_ACK = "job_ack"
    JOB_PROGRESS = "job_progress"
    JOB_RESULT = "job_result"
    ERROR = "error"
    PING = "ping"
    PONG = "pong"


class HelloPayload(BaseModel):
    hostname: str
    agent_version: str
    capabilities: list[str]
    capabilities_hash: str
    config_revision: int = Field(ge=1)


class HeartbeatPayload(BaseModel):
    status: str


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
