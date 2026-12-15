from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field


from sentinel_bs_shared.protocol import (
    CapabilitiesUpdatePayload,
    Envelope,
    HelloPayload,
    MessageType,
)

from .. import __version__
from .config import AgentConfigSnapshot
from .transport import connect_hub
from .telemetry import collect_host_telemetry


@dataclass(frozen=True, slots=True)
class AgentIdentity:
    host_id: str
    hostname: str
    agent_version: str = __version__
    credential: str | None = field(default=None, repr=False)


class AgentClient:
    def __init__(
        self,
        identity: AgentIdentity,
        hub_ws_url: str,
        config: AgentConfigSnapshot | None = None,
        *,
        windows_config_read: bool = False,
        windows_config_write: bool = False,
        lifecycle_download: bool = False,
    ) -> None:
        self.identity = identity
        self.hub_ws_url = hub_ws_url
        self.config = config
        self.windows_config_read = windows_config_read
        self.windows_config_write = windows_config_write
        self.lifecycle_download = lifecycle_download

    def build_hello(self) -> Envelope:
        if self.config is None:
            capabilities = ["ping"]
            capabilities_hash = hashlib.sha256(
                json.dumps(capabilities, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            config_revision = 1
        else:
            capabilities = self.config.capabilities
            capabilities_hash = self.config.capabilities_hash
            config_revision = self.config.revision
        payload = HelloPayload(
            host_admin_support=True,
            hostname=self.identity.hostname,
            agent_version=self.identity.agent_version,
            capabilities=capabilities,
            capabilities_hash=capabilities_hash,
            config_revision=config_revision,
            telemetry=collect_host_telemetry(self.config),
            job_progress=True,
            windows_managed_config=self.windows_config_read,
            control_features=(
                (
                    ["windows_runtime_config_v1"]
                    + (["windows_runtime_config_save_v1"] if self.windows_config_write else [])
                )
                if self.windows_config_read
                else []
            )
            + (
                ["lifecycle_download_v1"]
                if self.lifecycle_download and "lifecycle_update" in capabilities
                else []
            ),
        )
        return Envelope.new(
            MessageType.HELLO,
            host_id=self.identity.host_id,
            payload=payload.model_dump(),
        )


    def build_capabilities_update(
        self, snapshot: AgentConfigSnapshot | None = None
    ) -> Envelope:
        current = snapshot or self.config
        if current is None:
            raise ValueError("agent config is required for capabilities update")
        payload = CapabilitiesUpdatePayload(
            capabilities=current.capabilities,
            capabilities_hash=current.capabilities_hash,
            config_revision=current.revision,
            label=current.label,
        )
        return Envelope.new(
            MessageType.CAPABILITIES_UPDATE,
            host_id=self.identity.host_id,
            payload=payload.model_dump(),
        )

    async def run_once(self) -> Envelope:
        headers = None
        if self.identity.credential is not None:
            headers = {"Authorization": f"Bearer {self.identity.credential}"}
        async with connect_hub(self.hub_ws_url, additional_headers=headers) as websocket:
            await websocket.send(self.build_hello().model_dump_json())
            reply = await websocket.recv()
        if not isinstance(reply, str):
            raise ValueError("Hub returned a binary WebSocket frame")
        return Envelope.model_validate_json(reply)
