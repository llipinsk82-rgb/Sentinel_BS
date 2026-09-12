from __future__ import annotations

import asyncio
import random
import time
from collections.abc import Awaitable, Callable
from pathlib import Path

import httpx
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidHandshake

from sentinel_bs_shared.protocol import Envelope, HeartbeatPayload, MessageType

from . import __version__
from .client import AgentClient, AgentIdentity
from .config import ConfigError, ConfigManager
from .identity import AgentIdentityFile, load_identity, save_identity

EnrollFunc = Callable[..., Awaitable[AgentIdentityFile]]


async def enroll_once(
    hub_http_url: str,
    token: str,
    hostname: str,
    agent_version: str = __version__,
) -> AgentIdentityFile:
    url = f"{hub_http_url.rstrip('/')}/api/enroll"
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(
            url,
            json={
                "token": token,
                "hostname": hostname,
                "agent_version": agent_version,
            },
        )
    response.raise_for_status()
    payload = response.json()
    return AgentIdentityFile(
        host_id=str(payload["host_id"]),
        credential=str(payload["credential"]),
    )


async def ensure_identity(
    path: str | Path,
    *,
    hub_http_url: str,
    enrollment_token: str | None,
    hostname: str,
    agent_version: str = __version__,
    enroll_func: EnrollFunc = enroll_once,
) -> AgentIdentityFile:
    existing = load_identity(path)
    if existing is not None:
        return existing
    if not enrollment_token:
        raise RuntimeError("agent identity missing and enrollment token not provided")
    identity = await enroll_func(
        hub_http_url,
        enrollment_token,
        hostname,
        agent_version,
    )
    save_identity(path, identity)
    return identity


class AgentRuntime:
    def __init__(
        self,
        *,
        identity: AgentIdentityFile,
        hostname: str,
        hub_ws_url: str,
        config_manager: ConfigManager,
        heartbeat_interval: float = 10.0,
        config_poll_interval: float = 1.0,
        max_backoff: float = 30.0,
        jitter_fn: Callable[[], float] | None = None,
        backoff_sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        if heartbeat_interval <= 0 or config_poll_interval <= 0 or max_backoff <= 0:
            raise ValueError("runtime intervals must be positive")
        self.identity = identity
        self.hostname = hostname
        self.hub_ws_url = hub_ws_url
        self.config_manager = config_manager
        self.heartbeat_interval = heartbeat_interval
        self.config_poll_interval = config_poll_interval
        self.max_backoff = max_backoff
        self.jitter_fn = jitter_fn or (lambda: random.uniform(0.0, 0.25))
        self.backoff_sleep_fn = backoff_sleep_fn
        self.monotonic_fn = monotonic_fn
        self._session_ready = False

    async def run(self, stop_event: asyncio.Event) -> None:
        attempt = 0
        while not stop_event.is_set():
            self._session_ready = False
            try:
                await self._run_session(stop_event)
                if stop_event.is_set():
                    return
            except asyncio.CancelledError:
                raise
            except (OSError, ConnectionClosed, InvalidHandshake):
                if stop_event.is_set():
                    return
                if self._session_ready:
                    attempt = 0
                delay = min(2**attempt, self.max_backoff) + max(0.0, self.jitter_fn())
                attempt += 1
                await self.backoff_sleep_fn(delay)

    async def _run_session(self, stop_event: asyncio.Event) -> None:
        snapshot = self.config_manager.load()
        client = AgentClient(
            AgentIdentity(
                host_id=self.identity.host_id,
                hostname=self.hostname,
                credential=self.identity.credential,
            ),
            self.hub_ws_url,
            config=snapshot,
        )
        headers = {"Authorization": f"Bearer {self.identity.credential}"}

        async with connect(self.hub_ws_url, additional_headers=headers) as websocket:
            await websocket.send(client.build_hello().model_dump_json())
            raw_reply = await websocket.recv()
            if not isinstance(raw_reply, str):
                raise RuntimeError("Hub returned binary hello response")
            reply = Envelope.model_validate_json(raw_reply)
            if reply.message_type is not MessageType.PONG or reply.host_id != self.identity.host_id:
                raise RuntimeError("Hub rejected agent hello")

            self._session_ready = True
            await websocket.send(client.build_capabilities_update(snapshot).model_dump_json())
            current_snapshot = snapshot
            next_heartbeat = self.monotonic_fn() + self.heartbeat_interval

            while not stop_event.is_set():
                try:
                    await asyncio.wait_for(
                        stop_event.wait(), timeout=self.config_poll_interval
                    )
                except TimeoutError:
                    pass
                if stop_event.is_set():
                    return

                try:
                    loaded = self.config_manager.load()
                except ConfigError:
                    loaded = current_snapshot

                if loaded.revision != current_snapshot.revision:
                    current_snapshot = loaded
                    client.config = loaded
                    await websocket.send(
                        client.build_capabilities_update(loaded).model_dump_json()
                    )

                now = self.monotonic_fn()
                if now >= next_heartbeat:
                    heartbeat = Envelope.new(
                        MessageType.HEARTBEAT,
                        host_id=self.identity.host_id,
                        payload=HeartbeatPayload(status="ok").model_dump(),
                    )
                    await websocket.send(heartbeat.model_dump_json())
                    next_heartbeat = now + self.heartbeat_interval
