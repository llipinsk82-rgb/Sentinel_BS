from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum


class HostStatus(StrEnum):
    ONLINE = "online"
    RECONNECTING = "reconnecting"
    OFFLINE = "offline"
    DISABLED = "disabled"
    REVOKED = "revoked"


@dataclass(frozen=True, slots=True)
class HostRecord:
    host_id: str
    hostname: str
    label: str | None
    agent_version: str
    credential_hash: str
    status: HostStatus = HostStatus.OFFLINE
    last_seen_at: datetime | None = None
    capabilities: list[str] = field(default_factory=list)
    capabilities_hash: str = ""
    config_revision: int = 1
    telemetry: dict[str, object] = field(default_factory=dict)
    telemetry_updated_at: datetime | None = None
