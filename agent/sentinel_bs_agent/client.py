from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from websockets.asyncio.client import connect

from sentinel_bs_shared.protocol import (
    CapabilitiesUpdatePayload,
    Envelope,
    HelloPayload,
    MessageType,
)

from . import __version__
from .config import AgentConfigSnapshot
from .telemetry import collect_host_telemetry
from .lifecycle_download import origin_from_ws


@dataclass(frozen=True, slots=True)
class AgentIdentity:
    host_id: str
    hostname: str
    agent_version: str = __version__
    credential: str | None = None


class AgentClient:
    def __init__(
        self,
        identity: AgentIdentity,
        hub_ws_url: str,
        config: AgentConfigSnapshot | None = None,
    ) -> None:
        self.identity = identity
        self.hub_ws_url = hub_ws_url
        self.config = config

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
        control_features = ["policy_manager_v1"]
        if "lifecycle_update" in capabilities:
            try:
                origin_from_ws(self.hub_ws_url)
            except ValueError:
                pass
            else:
                control_features.append("lifecycle_download_v1")
        payload = HelloPayload(
            host_admin_support=True,
            hostname=self.identity.hostname,
            agent_version=self.identity.agent_version,
            capabilities=capabilities,
            capabilities_hash=capabilities_hash,
            config_revision=config_revision,
            control_features=control_features,
            runtime_config_read=True,
            job_progress=True,
            telemetry=collect_host_telemetry(self.config),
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
        async with connect(self.hub_ws_url, additional_headers=headers) as websocket:
            await websocket.send(self.build_hello().model_dump_json())
            reply = await websocket.recv()
        if not isinstance(reply, str):
            raise ValueError("Hub returned a binary WebSocket frame")
        return Envelope.model_validate_json(reply)
