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
from .config import AgentConfigSnapshot, ConfigError, ConfigManager
from .executor import OperationExecutor
from .identity import AgentIdentityFile, load_identity, save_identity
from .job_runner import AgentJobRunner
from .privileged import UnixPrivilegedClient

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
        privileged_client: UnixPrivilegedClient | None = None,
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
        self.privileged_client = privileged_client or UnixPrivilegedClient()
        self._session_ready = False
        self._job_runner: AgentJobRunner | None = None
        self._config_publish_lock = asyncio.Lock()
        self._published_snapshot: AgentConfigSnapshot | None = None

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

    def _configure_job_runner(self, snapshot: AgentConfigSnapshot) -> AgentJobRunner:
        if self._job_runner is None:
            self._job_runner = AgentJobRunner(
                OperationExecutor(
                    snapshot.policy, privileged_client=self.privileged_client
                ),
                max_parallel=snapshot.policy.limits.max_parallel_jobs,
                cache_size=snapshot.policy.limits.job_cache_size,
            )
        return self._job_runner

    async def _publish_loaded_config(
        self,
        snapshot: AgentConfigSnapshot,
        *,
        client: AgentClient,
        runner: AgentJobRunner,
    ) -> None:
        async with self._config_publish_lock:
            runner.apply_policy(
                snapshot.policy,
                max_parallel=snapshot.policy.limits.max_parallel_jobs,
                cache_size=snapshot.policy.limits.job_cache_size,
            )
            client.config = snapshot
            self._published_snapshot = snapshot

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
            send_lock = asyncio.Lock()

            async def send_envelope(message: Envelope) -> None:
                async with send_lock:
                    await websocket.send(message.model_dump_json())

            await send_envelope(client.build_hello())
            raw_reply = await websocket.recv()
            if not isinstance(raw_reply, str):
                raise RuntimeError("Hub returned binary hello response")
            reply = Envelope.model_validate_json(raw_reply)
            if reply.message_type is not MessageType.PONG or reply.host_id != self.identity.host_id:
                raise RuntimeError("Hub rejected agent hello")

            self._session_ready = True
            runner = self._configure_job_runner(snapshot)
            await self._publish_loaded_config(snapshot, client=client, runner=runner)
            await send_envelope(client.build_capabilities_update(self._published_snapshot))
            job_tasks: set[asyncio.Task[None]] = set()

            async def receiver_loop() -> None:
                while True:
                    raw = await websocket.recv()
                    if not isinstance(raw, str):
                        raise RuntimeError("Hub returned binary protocol frame")
                    message = Envelope.model_validate_json(raw)
                    if message.host_id != self.identity.host_id:
                        raise RuntimeError("Hub message host_id mismatch")
                    if message.message_type is MessageType.JOB_DISPATCH:
                        task = asyncio.create_task(
                            runner.handle_dispatch(message, send_envelope)
                        )
                        job_tasks.add(task)

                        def consume(done: asyncio.Task[None]) -> None:
                            job_tasks.discard(done)
                            if done.cancelled():
                                return
                            done.exception()

                        task.add_done_callback(consume)
                        continue
                    if message.message_type is MessageType.PING:
                        await send_envelope(
                            Envelope.new(MessageType.PONG, host_id=self.identity.host_id)
                        )
                        continue
                    raise RuntimeError(f"unexpected Hub message: {message.message_type}")

            async def maintenance_loop() -> None:
                nonlocal snapshot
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
                        await self._publish_loaded_config(loaded, client=client, runner=runner)
                        current_snapshot = loaded
                        snapshot = loaded
                        await send_envelope(
                            client.build_capabilities_update(self._published_snapshot)
                        )

                    now = self.monotonic_fn()
                    if now >= next_heartbeat:
                        heartbeat = Envelope.new(
                            MessageType.HEARTBEAT,
                            host_id=self.identity.host_id,
                            payload=HeartbeatPayload(status="ok").model_dump(),
                        )
                        await send_envelope(heartbeat)
                        next_heartbeat = now + self.heartbeat_interval

            receiver = asyncio.create_task(receiver_loop())
            maintenance = asyncio.create_task(maintenance_loop())
            stopper = asyncio.create_task(stop_event.wait())
            tasks = {receiver, maintenance, stopper}
            try:
                done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                if stopper in done and stop_event.is_set():
                    return
                for task in done:
                    if task is stopper:
                        continue
                    task.result()
            finally:
                for task in tasks:
                    if not task.done():
                        task.cancel()
                if job_tasks:
                    for task in list(job_tasks):
                        if not task.done():
                            task.cancel()
                    await asyncio.gather(*job_tasks, return_exceptions=True)
                await asyncio.gather(*tasks, return_exceptions=True)
