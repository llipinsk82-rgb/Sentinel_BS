from __future__ import annotations

import asyncio
from dataclasses import dataclass

from fastapi import WebSocket

from sentinel_bs_shared.protocol import Envelope


class SessionUnavailable(RuntimeError):
    def __init__(self, host_id: str, *, invalidated_current: bool = False) -> None:
        self.host_id = host_id
        self.invalidated_current = invalidated_current
        super().__init__(host_id)


class SessionAlreadyConnected(SessionUnavailable):
    pass


@dataclass(frozen=True, slots=True)
class SessionHandle:
    generation: int


@dataclass(slots=True)
class _AgentSession:
    websocket: WebSocket
    send_lock: asyncio.Lock
    handle: SessionHandle


class AgentSessionRegistry:
    def __init__(self) -> None:
        self._sessions: dict[str, _AgentSession] = {}
        self._next_generation = 1

    def connect(self, host_id: str, websocket: WebSocket) -> SessionHandle:
        if host_id in self._sessions:
            raise SessionAlreadyConnected(host_id)
        handle = SessionHandle(self._next_generation)
        self._next_generation += 1
        self._sessions[host_id] = _AgentSession(websocket, asyncio.Lock(), handle)
        return handle

    def disconnect(self, host_id: str, handle: SessionHandle) -> bool:
        session = self._sessions.get(host_id)
        if session is None or session.handle != handle:
            return False
        del self._sessions[host_id]
        return True

    def is_connected(self, host_id: str) -> bool:
        return host_id in self._sessions

    def invalidate(self, host_id: str) -> bool:
        return self._sessions.pop(host_id, None) is not None

    def host_ids(self) -> list[str]:
        return sorted(self._sessions)

    async def send(self, host_id: str, message: Envelope) -> None:
        session = self._sessions.get(host_id)
        if session is None:
            raise SessionUnavailable(host_id)
        async with session.send_lock:
            if self._sessions.get(host_id) is not session:
                raise SessionUnavailable(host_id)
            try:
                await session.websocket.send_text(message.model_dump_json())
            except Exception as exc:
                invalidated_current = False
                if self._sessions.get(host_id) is session:
                    del self._sessions[host_id]
                    invalidated_current = True
                raise SessionUnavailable(
                    host_id, invalidated_current=invalidated_current
                ) from exc
