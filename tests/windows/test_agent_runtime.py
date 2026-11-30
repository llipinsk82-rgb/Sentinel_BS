import asyncio
import os
import sys
from pathlib import Path

import pytest
from websockets.asyncio.server import serve

from sentinel_bs_agent.windows.config import ConfigManager
from sentinel_bs_agent.windows.identity import AgentIdentityFile, load_identity, save_identity
from sentinel_bs_agent.windows.runtime import AgentRuntime, ensure_identity
from sentinel_bs_shared.protocol import Envelope, MessageType


@pytest.mark.asyncio
async def test_existing_identity_is_reused_without_enrollment(tmp_path) -> None:
    path = tmp_path / "identity.json"
    existing = AgentIdentityFile("host-existing", "credential-existing")
    save_identity(path, existing)

    async def must_not_enroll(*args, **kwargs):
        raise AssertionError("enrollment called despite existing identity")

    resolved = await ensure_identity(
        path,
        hub_http_url="http://127.0.0.1:8780",
        enrollment_token=None,
        hostname="os1.blackserv.eu",
        agent_version="0.1.0",
        enroll_func=must_not_enroll,
    )

    assert resolved == existing


@pytest.mark.asyncio
async def test_missing_identity_enrolls_once_and_persists(tmp_path) -> None:
    path = tmp_path / "identity.json"
    calls = 0

    async def enroll(*args, **kwargs):
        nonlocal calls
        calls += 1
        return AgentIdentityFile("host-new", "credential-new")

    first = await ensure_identity(
        path,
        hub_http_url="http://hub",
        enrollment_token="one-time-token",
        hostname="os1.blackserv.eu",
        agent_version="0.1.0",
        enroll_func=enroll,
    )
    second = await ensure_identity(
        path,
        hub_http_url="http://hub",
        enrollment_token=None,
        hostname="os1.blackserv.eu",
        agent_version="0.1.0",
        enroll_func=enroll,
    )

    assert calls == 1
    assert first == second == AgentIdentityFile("host-new", "credential-new")
    assert load_identity(path) == first


@pytest.mark.asyncio
async def test_runtime_reconnects_and_sends_hello_again(tmp_path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text("agent:\n  label: os1\nfeatures:\n  ping: true\n")
    config = ConfigManager(config_path)
    identity = AgentIdentityFile("host-1", "credential-1")
    stop = asyncio.Event()
    connections = 0
    hellos: list[Envelope] = []
    backoff_delays: list[float] = []

    async def handler(websocket) -> None:
        nonlocal connections
        connections += 1
        hello = Envelope.model_validate_json(await websocket.recv())
        hellos.append(hello)
        await websocket.send(
            Envelope.new(MessageType.PONG, host_id=identity.host_id).model_dump_json()
        )
        update = Envelope.model_validate_json(await websocket.recv())
        assert update.message_type is MessageType.CAPABILITIES_UPDATE
        if connections == 1:
            await websocket.close()
            return
        while True:
            message = Envelope.model_validate_json(await websocket.recv())
            if message.message_type is MessageType.HEARTBEAT:
                stop.set()
                return

    async def backoff_sleep(delay: float) -> None:
        backoff_delays.append(delay)
        await asyncio.sleep(0)

    async with serve(handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        runtime = AgentRuntime(
            identity=identity,
            hostname="os1.blackserv.eu",
            hub_ws_url=f"ws://127.0.0.1:{port}",
            config_manager=config,
            heartbeat_interval=0.01,
            config_poll_interval=0.005,
            max_backoff=0.01,
            jitter_fn=lambda: 0.0,
            backoff_sleep_fn=backoff_sleep,
        )
        await asyncio.wait_for(runtime.run(stop), timeout=2)

    assert connections >= 2
    assert len(hellos) >= 2
    assert all(message.message_type is MessageType.HELLO for message in hellos)
    assert backoff_delays and backoff_delays[0] == pytest.approx(0.01)


@pytest.mark.asyncio
async def test_runtime_hot_reloads_config_and_sends_update(tmp_path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text("agent:\n  label: os1\nfeatures:\n  ping: true\n")
    config = ConfigManager(config_path)
    identity = AgentIdentityFile("host-1", "credential-1")
    stop = asyncio.Event()
    updates: list[Envelope] = []

    async def handler(websocket) -> None:
        hello = Envelope.model_validate_json(await websocket.recv())
        await websocket.send(
            Envelope.new(MessageType.PONG, host_id=hello.host_id).model_dump_json()
        )
        first_update = Envelope.model_validate_json(await websocket.recv())
        updates.append(first_update)
        config_path.write_text(
            "agent:\n  label: os1-new\nfeatures:\n  heartbeat: true\n  ping: true\n"
        )
        while True:
            message = Envelope.model_validate_json(await websocket.recv())
            if message.message_type is MessageType.CAPABILITIES_UPDATE:
                updates.append(message)
                if message.payload["config_revision"] == 2:
                    stop.set()
                    return

    async with serve(handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        runtime = AgentRuntime(
            identity=identity,
            hostname="os1.blackserv.eu",
            hub_ws_url=f"ws://127.0.0.1:{port}",
            config_manager=config,
            heartbeat_interval=10,
            config_poll_interval=0.01,
            jitter_fn=lambda: 0.0,
        )
        await asyncio.wait_for(runtime.run(stop), timeout=2)

    assert [message.payload["config_revision"] for message in updates] == [1, 2]
    assert updates[-1].payload["label"] == "os1-new"
    assert updates[-1].payload["capabilities"] == ["heartbeat", "ping"]


@pytest.mark.asyncio
async def test_runtime_keeps_last_known_good_policy_when_config_becomes_invalid(tmp_path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text("agent:\n  label: os1\nfeatures:\n  ping: true\n")
    config = ConfigManager(config_path)
    identity = AgentIdentityFile("host-1", "credential-1")
    stop = asyncio.Event()
    revisions: list[int] = []
    heartbeats = 0

    async def handler(websocket) -> None:
        nonlocal heartbeats
        hello = Envelope.model_validate_json(await websocket.recv())
        await websocket.send(
            Envelope.new(MessageType.PONG, host_id=hello.host_id).model_dump_json()
        )
        first_update = Envelope.model_validate_json(await websocket.recv())
        revisions.append(first_update.payload["config_revision"])
        config_path.write_text("allowed_commands: invalid-value\n")
        while True:
            message = Envelope.model_validate_json(await websocket.recv())
            if message.message_type is MessageType.CAPABILITIES_UPDATE:
                revisions.append(message.payload["config_revision"])
            if message.message_type is MessageType.HEARTBEAT:
                heartbeats += 1
                if heartbeats >= 2:
                    stop.set()
                    return

    async with serve(handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        runtime = AgentRuntime(
            identity=identity,
            hostname="os1.blackserv.eu",
            hub_ws_url=f"ws://127.0.0.1:{port}",
            config_manager=config,
            heartbeat_interval=0.01,
            config_poll_interval=0.005,
            jitter_fn=lambda: 0.0,
        )
        await asyncio.wait_for(runtime.run(stop), timeout=2)

    assert revisions == [1]
    assert heartbeats >= 2
    assert config.snapshot is not None
    assert config.snapshot.revision == 1
    assert config.snapshot.label == "os1"


@pytest.mark.asyncio
async def test_invalid_reload_keeps_last_known_good_executor_policy(tmp_path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "allowed_commands:\n"
        f"  - {sys.executable if os.name == 'nt' else Path(sys.executable).name}\n"
        "features:\n"
        "  exec: true\n"
        "  heartbeat: true\n"
    )
    config = ConfigManager(config_path)
    identity = AgentIdentityFile("host-1", "credential-1")
    stop = asyncio.Event()
    results: list[Envelope] = []

    async def handler(websocket) -> None:
        hello = Envelope.model_validate_json(await websocket.recv())
        await websocket.send(
            Envelope.new(MessageType.PONG, host_id=hello.host_id).model_dump_json()
        )
        first_update = Envelope.model_validate_json(await websocket.recv())
        assert first_update.payload["config_revision"] == 1
        config_path.write_text("allowed_commands: invalid-value\n")

        heartbeat_count = 0
        while heartbeat_count < 2:
            message = Envelope.model_validate_json(await websocket.recv())
            assert message.message_type is not MessageType.CAPABILITIES_UPDATE
            if message.message_type is MessageType.HEARTBEAT:
                heartbeat_count += 1

        await websocket.send(
            Envelope.new(
                MessageType.JOB_DISPATCH,
                host_id=identity.host_id,
                job_id="lkg-job",
                payload={
                    "operation": "exec",
                    "args": {"argv": [sys.executable, "-c", "pass"]},
                    "timeout_seconds": 5.0,
                },
            ).model_dump_json()
        )
        while True:
            message = Envelope.model_validate_json(await websocket.recv())
            if message.job_id != "lkg-job":
                continue
            results.append(message)
            if message.message_type is MessageType.JOB_RESULT:
                stop.set()
                return

    async with serve(handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        runtime = AgentRuntime(
            identity=identity,
            hostname="os1.blackserv.eu",
            hub_ws_url=f"ws://127.0.0.1:{port}",
            config_manager=config,
            heartbeat_interval=0.01,
            config_poll_interval=0.005,
            jitter_fn=lambda: 0.0,
        )
        await asyncio.wait_for(runtime.run(stop), timeout=10)

    assert [message.message_type for message in results] == [
        MessageType.JOB_ACK,
        MessageType.JOB_RESULT,
    ]
    assert results[-1].payload["status"] == "success"
    assert config.snapshot is not None
    assert config.snapshot.revision == 1
    assert config.snapshot.policy.resolve_exec_rule([sys.executable]).command == Path(sys.executable).name
