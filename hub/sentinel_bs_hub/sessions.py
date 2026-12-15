from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Callable
from uuid import uuid4

from fastapi import WebSocket

from sentinel_bs_shared.protocol import (
    Envelope,
    MessageType,
    PolicyStateAttestationPayloadV1,
    PolicyStateChallengePayloadV1,
    PolicyApplyPayloadV1,
    PolicyApplyResultPayloadV1,
    RuntimeConfigPayloadV1,
    RuntimeConfigReadPayloadV1,
    RuntimeConfigSavePayloadV1,
    RuntimeConfigSaveResultPayloadV1,
    WindowsRuntimeConfigV1, WindowsManagedRuntimeConfigV1,
)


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
    control_features: frozenset[str]


SessionRemovalCallback = Callable[[str, SessionHandle], None]


class AgentSessionRegistry:
    def __init__(self, *, on_remove: SessionRemovalCallback | None = None) -> None:
        self._sessions: dict[str, _AgentSession] = {}
        self._on_remove = on_remove
        self._next_generation = 1
        self._policy_state_waiters: dict[
            tuple[str, int, str], asyncio.Future[PolicyStateAttestationPayloadV1]
        ] = {}
        self._policy_apply_waiters: dict[
            tuple[str, int, str], asyncio.Future[PolicyApplyResultPayloadV1]
        ] = {}
        self._runtime_config_waiters: dict[
            tuple[str, int, str], asyncio.Future[RuntimeConfigPayloadV1]
        ] = {}
        self._runtime_config_save_waiters: dict[
            tuple[str, int, str], asyncio.Future[RuntimeConfigSaveResultPayloadV1]
        ] = {}

    def set_on_remove(self, callback: SessionRemovalCallback | None) -> None:
        self._on_remove = callback

    def _remove_session(
        self,
        host_id: str,
        *,
        handle: SessionHandle | None = None,
        session: _AgentSession | None = None,
    ) -> _AgentSession | None:
        current = self._sessions.get(host_id)
        if current is None:
            return None
        if handle is not None and current.handle != handle:
            return None
        if session is not None and current is not session:
            return None
        del self._sessions[host_id]
        self._fail_generation_waiters(host_id, current.handle.generation)
        if self._on_remove is not None:
            self._on_remove(host_id, current.handle)
        return current

    def _fail_generation_waiters(self, host_id: str, generation: int) -> None:
        """Wake in-flight callers immediately; late replies are fenced by generation."""
        for waiters in (
            self._policy_state_waiters,
            self._policy_apply_waiters,
            self._runtime_config_waiters,
            self._runtime_config_save_waiters,
        ):
            for key, waiter in tuple(waiters.items()):
                if key[:2] == (host_id, generation) and not waiter.done():
                    waiter.set_exception(SessionUnavailable(host_id, invalidated_current=True))

    def connect(
        self,
        host_id: str,
        websocket: WebSocket,
        *,
        control_features: frozenset[str] = frozenset(),
    ) -> SessionHandle:
        if host_id in self._sessions:
            raise SessionAlreadyConnected(host_id)
        handle = SessionHandle(self._next_generation)
        self._next_generation += 1
        self._sessions[host_id] = _AgentSession(
            websocket, asyncio.Lock(), handle, control_features
        )
        return handle

    def disconnect(self, host_id: str, handle: SessionHandle) -> bool:
        return self._remove_session(host_id, handle=handle) is not None

    def is_connected(self, host_id: str) -> bool:
        return host_id in self._sessions

    def is_current(self, host_id: str, handle: SessionHandle) -> bool:
        session = self._sessions.get(host_id)
        return session is not None and session.handle == handle

    def supports(self, host_id: str, feature: str) -> bool:
        session = self._sessions.get(host_id)
        return session is not None and feature in session.control_features

    async def request_policy_state(
        self,
        host_id: str,
        challenge: PolicyStateChallengePayloadV1,
        *,
        timeout: float = 10.0,
    ) -> PolicyStateAttestationPayloadV1:
        session = self._sessions.get(host_id)
        if session is None or "policy_manager_v1" not in session.control_features:
            raise SessionUnavailable(host_id)
        key = (host_id, session.handle.generation, challenge.challenge_id)
        loop = asyncio.get_running_loop()
        waiter: asyncio.Future[PolicyStateAttestationPayloadV1] = loop.create_future()
        self._policy_state_waiters[key] = waiter
        try:
            await self.send(
                host_id,
                Envelope.new(
                    MessageType.POLICY_STATE_CHALLENGE,
                    host_id=host_id,
                    payload=challenge.model_dump(mode="json"),
                ),
            )
            if self._sessions.get(host_id) is not session:
                raise SessionUnavailable(host_id)
            return await asyncio.wait_for(waiter, timeout=timeout)
        finally:
            self._policy_state_waiters.pop(key, None)

    def resolve_policy_state(
        self,
        host_id: str,
        handle: SessionHandle,
        payload: PolicyStateAttestationPayloadV1,
    ) -> bool:
        session = self._sessions.get(host_id)
        if session is None or session.handle != handle:
            return False
        key = (host_id, handle.generation, payload.challenge_id)
        waiter = self._policy_state_waiters.get(key)
        if waiter is None or waiter.done():
            return False
        waiter.set_result(payload)
        return True

    async def request_policy_apply(
        self, host_id: str, request_id: str, payload: PolicyApplyPayloadV1, *, timeout: float = 15.0
    ) -> PolicyApplyResultPayloadV1:
        session = self._sessions.get(host_id)
        if session is None or "policy_manager_v1" not in session.control_features:
            raise SessionUnavailable(host_id)
        key = (host_id, session.handle.generation, request_id)
        loop = asyncio.get_running_loop()
        waiter: asyncio.Future[PolicyApplyResultPayloadV1] = loop.create_future()
        if key in self._policy_apply_waiters:
            raise SessionUnavailable(host_id)
        self._policy_apply_waiters[key] = waiter
        try:
            await self.send(host_id, Envelope.new(MessageType.POLICY_APPLY, host_id=host_id, payload=payload.model_dump(mode="json")))
            if self._sessions.get(host_id) is not session:
                raise SessionUnavailable(host_id)
            return await asyncio.wait_for(waiter, timeout=timeout)
        finally:
            self._policy_apply_waiters.pop(key, None)

    def resolve_policy_apply(
        self, host_id: str, handle: SessionHandle, payload: PolicyApplyResultPayloadV1
    ) -> bool:
        session = self._sessions.get(host_id)
        if session is None or session.handle != handle:
            return False
        key = (host_id, handle.generation, payload.request_id)
        waiter = self._policy_apply_waiters.get(key)
        if waiter is None or waiter.done():
            return False
        waiter.set_result(payload)
        return True

    async def request_runtime_config(
        self, host_id: str, *, timeout: float = 5.0
    ) -> RuntimeConfigPayloadV1:
        session = self._sessions.get(host_id)
        if session is None or "runtime_config_read_v1" not in session.control_features:
            raise SessionUnavailable(host_id)
        request_id = str(uuid4())
        key = (host_id, session.handle.generation, request_id)
        waiter: asyncio.Future[RuntimeConfigPayloadV1] = asyncio.get_running_loop().create_future()
        self._runtime_config_waiters[key] = waiter
        try:
            request = RuntimeConfigReadPayloadV1(request_id=request_id)
            await self.send(
                host_id,
                Envelope.new(
                    MessageType.RUNTIME_CONFIG_READ,
                    host_id=host_id,
                    payload=request.model_dump(mode="json"),
                ),
            )
            if self._sessions.get(host_id) is not session:
                raise SessionUnavailable(host_id)
            return await asyncio.wait_for(waiter, timeout=timeout)
        finally:
            self._runtime_config_waiters.pop(key, None)

    def resolve_runtime_config(
        self, host_id: str, handle: SessionHandle, payload: RuntimeConfigPayloadV1
    ) -> bool:
        session = self._sessions.get(host_id)
        if session is None or session.handle != handle:
            return False
        if not self._config_matches_session(session, payload.config):
            return False
        waiter = self._runtime_config_waiters.get(
            (host_id, handle.generation, payload.request_id)
        )
        if waiter is None or waiter.done():
            return False
        waiter.set_result(payload)
        return True

    @staticmethod
    def _config_matches_session(session, config) -> bool:
        if "windows_managed_config_v1" in session.control_features:
            return isinstance(config, WindowsManagedRuntimeConfigV1)
        if "windows_runtime_config_v1" in session.control_features:
            return isinstance(config, WindowsRuntimeConfigV1)
        return not isinstance(config, (WindowsRuntimeConfigV1, WindowsManagedRuntimeConfigV1))

    async def save_runtime_config(self, host_id: str, *, expected_config_digest: str, config, timeout: float = 15.0) -> RuntimeConfigSaveResultPayloadV1:
        session = self._sessions.get(host_id)
        if session is None or "runtime_config_save_v1" not in session.control_features:
            raise SessionUnavailable(host_id)
        document = getattr(config, "config", config)
        if (getattr(getattr(document, "features", None), "host_admin_v1", False)
                and "host_admin_v1" not in session.control_features):
            raise SessionUnavailable(host_id)
        if not self._config_matches_session(session, config):
            raise SessionUnavailable(host_id)
        request_id = str(uuid4())
        key = (host_id, session.handle.generation, request_id)
        waiter: asyncio.Future[RuntimeConfigSaveResultPayloadV1] = asyncio.get_running_loop().create_future()
        self._runtime_config_save_waiters[key] = waiter
        try:
            payload = RuntimeConfigSavePayloadV1(request_id=request_id, expected_config_digest=expected_config_digest, config=config)
            await self.send(host_id, Envelope.new(MessageType.RUNTIME_CONFIG_SAVE, host_id=host_id, payload=payload.model_dump(mode="json")))
            if self._sessions.get(host_id) is not session:
                raise SessionUnavailable(host_id)
            return await asyncio.wait_for(waiter, timeout=timeout)
        finally:
            self._runtime_config_save_waiters.pop(key, None)

    def resolve_runtime_config_save(self, host_id: str, handle: SessionHandle, payload: RuntimeConfigSaveResultPayloadV1) -> bool:
        session = self._sessions.get(host_id)
        if session is None or session.handle != handle:
            return False
        waiter = self._runtime_config_save_waiters.get((host_id, handle.generation, payload.request_id))
        if waiter is None or waiter.done():
            return False
        waiter.set_result(payload)
        return True

    def invalidate(self, host_id: str) -> bool:
        return self._remove_session(host_id) is not None

    async def close(self, host_id: str, *, code: int = 1008) -> bool:
        session = self._remove_session(host_id)
        if session is None:
            return False
        async with session.send_lock:
            try:
                await session.websocket.close(code=code)
            except Exception:
                pass
        return True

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
                invalidated_current = (
                    self._remove_session(host_id, session=session) is not None
                )
                raise SessionUnavailable(
                    host_id, invalidated_current=invalidated_current
                ) from exc
