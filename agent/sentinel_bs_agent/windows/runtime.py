from __future__ import annotations

import asyncio
import os
import random
import time
from collections.abc import Awaitable, Callable
from pathlib import Path

import httpx
from pydantic import ValidationError
from sentinel_bs_shared.windows_config import render_windows_config_yaml
from websockets.exceptions import ConnectionClosed, InvalidHandshake

from sentinel_bs_shared.protocol import (
    Envelope, HeartbeatPayload, MessageType, RuntimeConfigReadPayloadV1,
    RuntimeConfigPayloadV1, RuntimeConfigSavePayloadV1, RuntimeConfigSaveResultPayloadV1,
    WindowsRuntimeConfigV1, WindowsManagedRuntimeConfigV1,
)
from .config_edit import ConfigConflict, digest, observe_config, save_config
from .windows_acl import is_local_system
from .lifecycle_update import WindowsLifecycleController, WindowsLifecycleError

from .. import __version__
from .client import AgentClient, AgentIdentity
from .config import AgentConfigSnapshot, ConfigError, ConfigManager
from .executor import OperationExecutor, PrivilegedClient
from .identity import AgentIdentityFile, load_identity, save_identity
from .job_runner import AgentJobRunner
from .transport import connect_hub, validate_endpoint
from .telemetry import collect_host_telemetry

EnrollFunc = Callable[..., Awaitable[AgentIdentityFile]]


async def enroll_once(
    hub_http_url: str,
    token: str,
    hostname: str,
    agent_version: str = __version__,
) -> AgentIdentityFile:
    url = f"{validate_endpoint(hub_http_url, websocket=False).rstrip('/')}/api/enroll"
    async with httpx.AsyncClient(timeout=10.0, trust_env=False, follow_redirects=False) as client:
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
        privileged_client: PrivilegedClient | None = None,
    ) -> None:
        if heartbeat_interval <= 0 or config_poll_interval <= 0 or max_backoff <= 0:
            raise ValueError("runtime intervals must be positive")
        self.identity = identity
        self.hostname = hostname
        self.hub_ws_url = validate_endpoint(hub_ws_url, websocket=True)
        self.config_manager = config_manager
        self.heartbeat_interval = heartbeat_interval
        self.config_poll_interval = config_poll_interval
        self.max_backoff = max_backoff
        self.jitter_fn = jitter_fn or (lambda: random.uniform(0.0, 0.25))
        self.backoff_sleep_fn = backoff_sleep_fn
        self.monotonic_fn = monotonic_fn
        self.privileged_client = privileged_client
        self.lifecycle_controller = (
            WindowsLifecycleController(
                data_root=self.config_manager.path.parent,
                hub_ws_url=self.hub_ws_url,
            )
            if is_local_system()
            else None
        )
        self._session_ready = False
        self._job_runner: AgentJobRunner | None = None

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
            except (OSError, TimeoutError, ConnectionClosed, InvalidHandshake):
                if stop_event.is_set():
                    return
                if self._session_ready:
                    attempt = 0
                delay = min(2**min(attempt, 30), self.max_backoff) + max(0.0, self.jitter_fn())
                attempt += 1
                await self.backoff_sleep_fn(delay)

    def _configure_job_runner(self, snapshot: AgentConfigSnapshot) -> AgentJobRunner:
        if self._job_runner is None:
            self._job_runner = AgentJobRunner(
                OperationExecutor(
                    snapshot.policy,
                    privileged_client=self.privileged_client,
                    lifecycle_client=self.lifecycle_controller,
                ),
                max_parallel=snapshot.policy.limits.max_parallel_jobs,
                cache_size=snapshot.policy.limits.job_cache_size,
                after_lifecycle_update=(
                    self.lifecycle_controller.start_pending
                    if self.lifecycle_controller is not None
                    else None
                ),
            )
        else:
            self._job_runner.apply_policy(snapshot.policy, max_parallel=snapshot.policy.limits.max_parallel_jobs, cache_size=snapshot.policy.limits.job_cache_size)
        return self._job_runner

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
            windows_config_read=True,
            windows_config_write=is_local_system(),
            lifecycle_download=(
                self.lifecycle_controller is not None
                and "lifecycle_update" in snapshot.capabilities
            ),
        )
        headers = {"Authorization": f"Bearer {self.identity.credential}"}

        async with connect_hub(self.hub_ws_url, additional_headers=headers) as websocket:
            send_lock = asyncio.Lock()

            async def send_envelope(message: Envelope) -> None:
                async with send_lock:
                    await websocket.send(message.model_dump_json())

            await send_envelope(client.build_hello())
            raw_reply = await asyncio.wait_for(websocket.recv(), timeout=10)
            if not isinstance(raw_reply, str):
                raise RuntimeError("Hub returned binary hello response")
            reply = Envelope.model_validate_json(raw_reply)
            if reply.message_type is not MessageType.PONG or reply.host_id != self.identity.host_id:
                raise RuntimeError("Hub rejected agent hello")

            windows_config_negotiated = reply.payload.get("windows_runtime_config_v1") is True
            typed_config_negotiated = windows_config_negotiated and reply.payload.get("windows_managed_config_v1") is True
            job_progress_negotiated = reply.payload.get("job_progress_v1") is True
            if self.lifecycle_controller is not None:
                try:
                    await self.lifecycle_controller.confirm_current()
                except WindowsLifecycleError as exc:
                    raise RuntimeError("Windows lifecycle confirmation failed") from exc
            self._session_ready = True
            await send_envelope(client.build_capabilities_update(snapshot))
            runner = self._configure_job_runner(snapshot)
            runner.set_progress_enabled(job_progress_negotiated)
            await runner.replay_pending(self.identity.host_id, send_envelope)
            job_tasks: set[asyncio.Task[None]] = set()

            async def receiver_loop() -> None:
                nonlocal snapshot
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
                    if message.message_type is MessageType.JOB_CANCEL:
                        await runner.handle_cancel(message)
                        continue
                    if message.message_type is MessageType.PING:
                        await send_envelope(
                            Envelope.new(MessageType.PONG, host_id=self.identity.host_id)
                        )
                        continue
                    if message.message_type is MessageType.RUNTIME_CONFIG_READ:
                        if not windows_config_negotiated:
                            raise RuntimeError("unnegotiated Windows config read")
                        request = RuntimeConfigReadPayloadV1.model_validate(message.payload)
                        try:
                            document, observed, revision = observe_config(self.config_manager, typed=typed_config_negotiated)
                        except (OSError, ValueError):
                            # A locally invalid/missing file must not disconnect the agent.
                            # The owner read request expires; the last valid runtime policy stays active.
                            continue
                        response = RuntimeConfigPayloadV1(request_id=request.request_id, config=document,
                            **({"observed_config_digest": observed, "runtime_config_revision": revision} if typed_config_negotiated else {}))
                        await send_envelope(Envelope.new(MessageType.RUNTIME_CONFIG, host_id=self.identity.host_id,
                            payload=response.model_dump(mode="json", exclude_none=True)))
                        continue
                    if message.message_type is MessageType.RUNTIME_CONFIG_SAVE:
                        if not windows_config_negotiated:
                            raise RuntimeError("unnegotiated Windows config save")
                        try:
                            request = RuntimeConfigSavePayloadV1.model_validate(message.payload)
                        except ValidationError:
                            request_id = RuntimeConfigReadPayloadV1(request_id=message.payload.get("request_id")).request_id
                            result = RuntimeConfigSaveResultPayloadV1(request_id=request_id, status="failed", safe_error_code="invalid_config")
                            await send_envelope(Envelope.new(MessageType.RUNTIME_CONFIG_SAVE_RESULT, host_id=self.identity.host_id,
                                payload=result.model_dump(mode="json")))
                            continue
                        result = RuntimeConfigSaveResultPayloadV1(request_id=request.request_id, status="failed", safe_error_code="config_save_denied")
                        expected_type = WindowsManagedRuntimeConfigV1 if typed_config_negotiated else WindowsRuntimeConfigV1
                        if isinstance(request.config, expected_type):
                            try:
                                loaded = save_config(self.config_manager, request.expected_config_digest, request.config)
                                _, observed, revision = observe_config(self.config_manager, typed=typed_config_negotiated)
                                desired_text = render_windows_config_yaml(request.config.config) if typed_config_negotiated else request.config.yaml_text
                                if revision != loaded.revision or observed != digest(desired_text):
                                    raise ConfigError("config changed after save")
                            except ConfigConflict:
                                result = RuntimeConfigSaveResultPayloadV1(request_id=request.request_id, status="conflict")
                            except ConfigError:
                                result = RuntimeConfigSaveResultPayloadV1(request_id=request.request_id, status="failed", safe_error_code="invalid_config")
                            except (OSError, ValueError):
                                pass
                            else:
                                snapshot = loaded
                                client.config = loaded
                                runner.apply_policy(loaded.policy, max_parallel=loaded.policy.limits.max_parallel_jobs, cache_size=loaded.policy.limits.job_cache_size)
                                await send_envelope(client.build_capabilities_update(loaded))
                                result = RuntimeConfigSaveResultPayloadV1(request_id=request.request_id, status="saved",
                                    observed_config_digest=observed, runtime_config_revision=revision)
                        await send_envelope(Envelope.new(MessageType.RUNTIME_CONFIG_SAVE_RESULT, host_id=self.identity.host_id,
                            payload=result.model_dump(mode="json")))
                        continue
                    raise RuntimeError(f"unexpected Hub message: {message.message_type}")

            async def maintenance_loop() -> None:
                nonlocal snapshot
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
                        loaded = snapshot

                    if loaded.revision != snapshot.revision:
                        snapshot = loaded
                        client.config = loaded
                        runner.apply_policy(loaded.policy, max_parallel=loaded.policy.limits.max_parallel_jobs, cache_size=loaded.policy.limits.job_cache_size)
                        await send_envelope(client.build_capabilities_update(loaded))

                    now = self.monotonic_fn()
                    if now >= next_heartbeat:
                        heartbeat = Envelope.new(
                            MessageType.HEARTBEAT,
                            host_id=self.identity.host_id,
                            payload=HeartbeatPayload(
                                status="ok", telemetry=collect_host_telemetry(snapshot)
                            ).model_dump(),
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
                    await runner.cancel_all()
                    return
                for task in done:
                    if task is stopper:
                        continue
                    task.result()
            finally:
                for task in tasks:
                    if not task.done():
                        task.cancel()
                # Active host jobs are intentionally not cancelled on a transient
                # WebSocket loss. AgentJobRunner keeps them and replays bounded
                # state/result after the next authenticated session.
                await asyncio.gather(*tasks, return_exceptions=True)
