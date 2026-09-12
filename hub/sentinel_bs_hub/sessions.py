from __future__ import annotations

from fastapi import WebSocket


class AgentSessionRegistry:
    def __init__(self) -> None:
        self._sessions: dict[str, WebSocket] = {}

    def connect(self, host_id: str, websocket: WebSocket) -> None:
        self._sessions[host_id] = websocket

    def disconnect(self, host_id: str) -> None:
        self._sessions.pop(host_id, None)

    def is_connected(self, host_id: str) -> bool:
        return host_id in self._sessions

    def host_ids(self) -> list[str]:
        return sorted(self._sessions)
