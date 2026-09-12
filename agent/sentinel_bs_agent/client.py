from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from websockets.asyncio.client import connect

from sentinel_bs_shared.protocol import Envelope, HelloPayload, MessageType

from . import __version__


@dataclass(frozen=True, slots=True)
class AgentIdentity:
    host_id: str
    hostname: str
    agent_version: str = __version__


class AgentClient:
    def __init__(self, identity: AgentIdentity, hub_ws_url: str) -> None:
        self.identity = identity
        self.hub_ws_url = hub_ws_url

    def build_hello(self) -> Envelope:
        capabilities = ["ping"]
        capabilities_hash = hashlib.sha256(
            json.dumps(capabilities, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        payload = HelloPayload(
            hostname=self.identity.hostname,
            agent_version=self.identity.agent_version,
            capabilities=capabilities,
            capabilities_hash=capabilities_hash,
            config_revision=1,
        )
        return Envelope.new(
            MessageType.HELLO,
            host_id=self.identity.host_id,
            payload=payload.model_dump(),
        )

    async def run_once(self) -> Envelope:
        async with connect(self.hub_ws_url) as websocket:
            await websocket.send(self.build_hello().model_dump_json())
            reply = await websocket.recv()
        if not isinstance(reply, str):
            raise ValueError("Hub returned a binary WebSocket frame")
        return Envelope.model_validate_json(reply)
