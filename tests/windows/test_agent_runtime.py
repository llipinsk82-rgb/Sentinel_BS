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


pytestmark = pytest.mark.usefixtures("developer_python_acl")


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


@pytest.mark.asyncio
@pytest.mark.parametrize("typed", [False, True])
async def test_windows_runtime_config_read_save_and_conflict(tmp_path, monkeypatch, typed):
    from uuid import uuid4
    from sentinel_bs_agent.windows import runtime as runtime_module, config_edit
    from sentinel_bs_shared.protocol import (
        HelloPayload, WindowsRuntimeConfigV1, RuntimeConfigPayloadV1,
        RuntimeConfigSavePayloadV1, RuntimeConfigSaveResultPayloadV1,
        RuntimeConfigReadPayloadV1, WindowsManagedRuntimeConfigV1,
    )
    from sentinel_bs_shared.windows_config import parse_windows_config_yaml, render_windows_config_yaml
    import shutil
    path = tmp_path / "config.yaml"
    base = "agent: {}\nfeatures: {heartbeat: true}\n"
    desired = "agent: {label: updated}\nfeatures: {heartbeat: true}\n"
    if typed:
        desired = render_windows_config_yaml(parse_windows_config_yaml(desired))
    path.write_bytes(base.encode())
    manager = ConfigManager(path)
    identity = AgentIdentityFile("host-1", "credential-1")
    stop = asyncio.Event()
    completed = asyncio.Event()
    monkeypatch.setattr(config_edit, "is_local_system", lambda: True)
    monkeypatch.setattr(runtime_module, "is_local_system", lambda: True)
    if os.name != "nt":
        def replace_fixture(destination, candidate, backup):
            if backup is not None:
                shutil.copy2(destination, backup)
            os.replace(candidate, destination)
        monkeypatch.setattr(config_edit, "_replace_file", replace_fixture)

    async def handler(ws):
        try:
            hello = Envelope.model_validate_json(await ws.recv())
            assert HelloPayload.model_validate(hello.payload).control_features == ["windows_runtime_config_v1","windows_runtime_config_save_v1"]
            async def send(kind, payload):
                await ws.send(Envelope.new(kind,host_id=identity.host_id,payload=payload).model_dump_json())
            async def receive(kind):
                while True:
                    envelope = Envelope.model_validate_json(await ws.recv())
                    if envelope.message_type is kind:
                        return envelope.payload
            assert hello.payload["windows_managed_config"] is True
            await send(MessageType.PONG, {"windows_runtime_config_v1": True, **({"windows_managed_config_v1": True} if typed else {})})
            await receive(MessageType.CAPABILITIES_UPDATE)
            request_id = str(uuid4())
            await send(MessageType.RUNTIME_CONFIG_READ, RuntimeConfigReadPayloadV1(request_id=request_id).model_dump(mode="json"))
            read = RuntimeConfigPayloadV1.model_validate(await receive(MessageType.RUNTIME_CONFIG))
            assert read.request_id == request_id and read.config.writable
            if typed:
                assert read.config.config == parse_windows_config_yaml(base)
                assert read.observed_config_digest == config_edit.digest(base)
                assert read.runtime_config_revision == 1
            else:
                assert read.config.yaml_text == base
            for expected, text, status in [
                ("0"*64,desired,"conflict"),
                (config_edit.digest(base),"features: [","failed"),
                (config_edit.digest(base),desired,"saved"),
            ]:
                request_id = str(uuid4())
                document = WindowsRuntimeConfigV1(yaml_text=text)
                if typed and status != "failed":
                    document = WindowsManagedRuntimeConfigV1(config=parse_windows_config_yaml(text))
                payload = RuntimeConfigSavePayloadV1(request_id=request_id, expected_config_digest=expected,
                    config=document).model_dump(mode="json")
                if typed and status == "failed":
                    payload["config"] = {"platform": "windows", "version": "windows-managed-config-v1",
                        "config": {"features": {"exec": "yes"}}}
                await send(MessageType.RUNTIME_CONFIG_SAVE, payload)
                if status == "saved":
                    update = await receive(MessageType.CAPABILITIES_UPDATE)
                    assert update["label"] == "updated"
                result = RuntimeConfigSaveResultPayloadV1.model_validate(await receive(MessageType.RUNTIME_CONFIG_SAVE_RESULT))
                assert result.request_id == request_id and result.status == status
                if status == "saved":
                    assert result.observed_config_digest == config_edit.digest(desired)
                    assert result.runtime_config_revision == 2
                elif text == "features: [":
                    assert result.safe_error_code == "invalid_config"
            completed.set()
        finally:
            stop.set()

    # Exercise the actual runtime loop with an in-memory duplex transport. No
    # listener or native Windows APIs are required for protocol coverage.
    from contextlib import asynccontextmanager
    incoming, outgoing = asyncio.Queue(), asyncio.Queue()
    class Endpoint:
        def __init__(self, inbound, outbound):
            self.inbound, self.outbound = inbound, outbound
        async def recv(self):
            return await self.inbound.get()
        async def send(self, value):
            await self.outbound.put(value)
    @asynccontextmanager
    async def connect(*args, **kwargs):
        yield Endpoint(incoming, outgoing)
    monkeypatch.setattr(runtime_module, "connect_hub", connect)
    runtime = AgentRuntime(identity=identity, hostname="windows-fixture",
        hub_ws_url="ws://127.0.0.1:8780", config_manager=manager,
        heartbeat_interval=1, config_poll_interval=0.1)
    runtime.lifecycle_controller = None  # This test covers config, not OTA confirmation.
    await asyncio.wait_for(asyncio.gather(
        runtime._run_session(stop), handler(Endpoint(outgoing, incoming))), timeout=10)
    assert completed.is_set()
    assert path.read_bytes() == desired.encode()
    backups=list(tmp_path.glob("config.yaml.bak-*"))
    assert len(backups)==1 and backups[0].read_bytes()==base.encode()
