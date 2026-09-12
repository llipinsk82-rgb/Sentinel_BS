from __future__ import annotations

import asyncio
from dataclasses import dataclass

from fastapi import WebSocket

from sentinel_bs_shared.protocol import Envelope


class SessionUnavailable(RuntimeError):
    pass


@dataclass(slots=True)
class _AgentSession:
    websocket: WebSocket
    send_lock: asyncio.Lock


class AgentSessionRegistry:
    def __init__(self) -> None:
        self._sessions: dict[str, _AgentSession] = {}

    def connect(self, host_id: str, websocket: WebSocket) -> None:
        self._sessions[host_id] = _AgentSession(websocket, asyncio.Lock())

    def disconnect(self, host_id: str) -> None:
        self._sessions.pop(host_id, None)

    def is_connected(self, host_id: str) -> bool:
        return host_id in self._sessions

    def host_ids(self) -> list[str]:
        return sorted(self._sessions)

    async def send(self, host_id: str, message: Envelope) -> None:
        session = self._sessions.get(host_id)
        if session is None:
            raise SessionUnavailable(host_id)
        async with session.send_lock:
            await session.websocket.send_text(message.model_dump_json())
