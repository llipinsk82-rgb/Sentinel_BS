import asyncio
import sys
from pathlib import Path

import pytest
from websockets.asyncio.server import serve

import sentinel_bs_agent.runtime as runtime_module
from sentinel_bs_agent.config import ConfigManager
from sentinel_bs_agent.executor import ExecutionResult, ExecutionStatus
from sentinel_bs_agent.identity import AgentIdentityFile, load_identity, save_identity
from sentinel_bs_agent.runtime import AgentRuntime, ensure_identity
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
        "  - 'true'\n"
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
                    "args": {"argv": ["true"]},
                    "timeout_seconds": 1.0,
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
        await asyncio.wait_for(runtime.run(stop), timeout=2)

    assert [message.message_type for message in results] == [
        MessageType.JOB_ACK,
        MessageType.JOB_RESULT,
    ]
    assert results[-1].payload["status"] == "success"
    assert config.snapshot is not None
    assert config.snapshot.revision == 1
    assert config.snapshot.policy.resolve_exec_rule(["true"]).command == "true"


@pytest.mark.asyncio
async def test_runtime_hot_reload_resizes_parallel_admission_without_restart(tmp_path) -> None:
    config_path = tmp_path / "config.yaml"
    python_name = "python3"
    config_path.write_text(
        f"allowed_commands:\n  - {python_name}\n"
        "features:\n  exec: true\n  heartbeat: true\n"
        "limits:\n  max_parallel_jobs: 1\n"
    )
    config = ConfigManager(config_path)
    identity = AgentIdentityFile("host-1", "credential-1")
    stop = asyncio.Event()
    job_messages: list[Envelope] = []

    async def handler(websocket) -> None:
        hello = Envelope.model_validate_json(await websocket.recv())
        await websocket.send(
            Envelope.new(MessageType.PONG, host_id=hello.host_id).model_dump_json()
        )
        first_update = Envelope.model_validate_json(await websocket.recv())
        assert first_update.payload["config_revision"] == 1

        config_path.write_text(
            f"allowed_commands:\n  - {python_name}\n"
            "features:\n  exec: true\n  heartbeat: true\n"
            "limits:\n  max_parallel_jobs: 3\n"
        )

        while True:
            update = Envelope.model_validate_json(await websocket.recv())
            if (
                update.message_type is MessageType.CAPABILITIES_UPDATE
                and update.payload["config_revision"] == 2
            ):
                break

        for idx in range(3):
            await websocket.send(
                Envelope.new(
                    MessageType.JOB_DISPATCH,
                    host_id=identity.host_id,
                    job_id=f"resize-{idx}",
                    payload={
                        "operation": "exec",
                        "args": {
                            "argv": [
                                "python3",
                                "-c",
                                "import time; time.sleep(0.12)",
                            ]
                        },
                        "timeout_seconds": 1.0,
                    },
                ).model_dump_json()
            )

        results = 0
        while results < 3:
            message = Envelope.model_validate_json(await websocket.recv())
            if message.job_id and message.job_id.startswith("resize-"):
                job_messages.append(message)
                if message.message_type is MessageType.JOB_RESULT:
                    results += 1
        stop.set()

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
        await asyncio.wait_for(runtime.run(stop), timeout=3)

    assert [message.message_type for message in job_messages[:3]] == [
        MessageType.JOB_ACK,
        MessageType.JOB_ACK,
        MessageType.JOB_ACK,
    ]


@pytest.mark.asyncio
async def test_runtime_disables_policy_control_on_legacy_empty_pong(tmp_path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text("agent:\n  label: os1\nfeatures:\n  ping: true\n")
    identity = AgentIdentityFile("host-policy-legacy", "credential")
    stop = asyncio.Event()

    async def handler(websocket) -> None:
        hello = Envelope.model_validate_json(await websocket.recv())
        assert hello.payload["control_features"] == ["policy_manager_v1"]
        assert hello.payload["runtime_config_read"] is True
        await websocket.send(Envelope.new(MessageType.PONG, host_id=hello.host_id).model_dump_json())
        await websocket.recv()
        stop.set()

    async with serve(handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        runtime = AgentRuntime(identity=identity, hostname="os1", hub_ws_url=f"ws://127.0.0.1:{port}", config_manager=ConfigManager(config_path), config_poll_interval=0.01)
        await asyncio.wait_for(runtime.run(stop), timeout=2)
    assert runtime.policy_manager_negotiated is False

@pytest.mark.asyncio
async def test_runtime_accepts_exact_policy_manager_ack(tmp_path) -> None:
    from sentinel_bs_shared.protocol import HelloAckPayloadV1
    config_path = tmp_path / "config.yaml"
    config_path.write_text("agent:\n  label: os1\nfeatures:\n  ping: true\n")
    identity = AgentIdentityFile("host-policy-new", "credential")
    stop = asyncio.Event()

    async def handler(websocket) -> None:
        hello = Envelope.model_validate_json(await websocket.recv())
        ack = HelloAckPayloadV1(control_features=["policy_manager_v1"])
        await websocket.send(Envelope.new(MessageType.PONG, host_id=hello.host_id, payload=ack.model_dump()).model_dump_json())
        await websocket.recv()
        stop.set()

    async with serve(handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        runtime = AgentRuntime(identity=identity, hostname="os1", hub_ws_url=f"ws://127.0.0.1:{port}", config_manager=ConfigManager(config_path), config_poll_interval=0.01)
        await asyncio.wait_for(runtime.run(stop), timeout=2)
    assert runtime.policy_manager_negotiated is True

@pytest.mark.asyncio
async def test_runtime_rejects_malformed_nonempty_pong(tmp_path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text("agent:\n  label: os1\nfeatures:\n  ping: true\n")
    identity = AgentIdentityFile("host-policy-bad", "credential")
    stop = asyncio.Event()

    async def handler(websocket) -> None:
        hello = Envelope.model_validate_json(await websocket.recv())
        await websocket.send(Envelope.new(MessageType.PONG, host_id=hello.host_id, payload={"control_features": ["policy_manager_v1"], "unexpected": True}).model_dump_json())
        await asyncio.sleep(0.05)
        stop.set()

    async with serve(handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        runtime = AgentRuntime(identity=identity, hostname="os1", hub_ws_url=f"ws://127.0.0.1:{port}", config_manager=ConfigManager(config_path), max_backoff=0.01, jitter_fn=lambda: 0.0, backoff_sleep_fn=lambda delay: asyncio.sleep(0))
        with pytest.raises(Exception):
            await asyncio.wait_for(runtime._run_session(stop), timeout=1)


@pytest.mark.asyncio
async def test_policy_apply_reload_digest_mismatch_is_unknown(tmp_path, monkeypatch) -> None:
    # No installed OTA trial in this policy/service-only fixture.
    monkeypatch.setattr(runtime_module, "current_release_id", lambda _root: None)
    import base64
    from sentinel_bs_shared.policy_crypto import SignatureEnvelopeV1
    from sentinel_bs_shared.protocol import (
        HelloAckPayloadV1,
        PolicyApplyPayloadV1,
        PolicyApplyResultPayloadV1,
    )

    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "agent:\n  label: os1\nfeatures:\n  heartbeat: true\n",
        encoding="utf-8",
    )
    identity = AgentIdentityFile("host-policy-mismatch", "credential")
    stop = asyncio.Event()
    request_id = "00000000-0000-0000-0000-000000000123"

    class FakePrivilegedClient:
        async def apply_policy(self, authorization):
            return {
                "status": "helper_success",
                "request_id": request_id,
                "observed_config_digest": "f" * 64,
            }

    def b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    authorization = SignatureEnvelopeV1(
        key_id="fixture-key",
        payload_b64u=b64u(b"fixture"),
        signature_b64u=b64u(b"s" * 64),
    )
    results: list[PolicyApplyResultPayloadV1] = []

    async def handler(websocket) -> None:
        hello = Envelope.model_validate_json(await websocket.recv())
        ack = HelloAckPayloadV1(control_features=["policy_manager_v1"])
        await websocket.send(
            Envelope.new(
                MessageType.PONG,
                host_id=hello.host_id,
                payload=ack.model_dump(mode="json"),
            ).model_dump_json()
        )
        await websocket.recv()  # initial capabilities update
        await websocket.send(
            Envelope.new(
                MessageType.POLICY_APPLY,
                host_id=hello.host_id,
                payload=PolicyApplyPayloadV1(
                    request_id=request_id,
                    authorization=authorization,
                ).model_dump(mode="json"),
            ).model_dump_json()
        )
        while True:
            message = Envelope.model_validate_json(await websocket.recv())
            if message.message_type is MessageType.POLICY_APPLY_RESULT:
                results.append(PolicyApplyResultPayloadV1.model_validate(message.payload))
                stop.set()
                return

    async with serve(handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        runtime = AgentRuntime(
            identity=identity,
            hostname="os1",
            hub_ws_url=f"ws://127.0.0.1:{port}",
            config_manager=ConfigManager(config_path),
            privileged_client=FakePrivilegedClient(),
            config_poll_interval=0.01,
        )
        await asyncio.wait_for(runtime.run(stop), timeout=2)

    assert len(results) == 1
    assert results[0].status == "unknown"
    assert results[0].observed_config_digest == "f" * 64
    assert results[0].runtime_config_revision is None
    assert results[0].safe_error_code == "reload_mismatch"


@pytest.mark.asyncio
async def test_policy_attestation_helper_failure_does_not_cancel_inflight_job(tmp_path, monkeypatch) -> None:
    # No installed OTA trial in this policy/service-only fixture.
    monkeypatch.setattr(runtime_module, "current_release_id", lambda _root: None)
    import base64

    from sentinel_bs_agent.privileged import PolicyControlError
    from sentinel_bs_shared.protocol import HelloAckPayloadV1, PolicyStateChallengePayloadV1

    config_path = tmp_path / "config.yaml"
    python_name = "python3"
    config_path.write_text(
        f"allowed_commands:\n  - {python_name}\n"
        "features:\n  exec: true\n  heartbeat: true\n",
        encoding="utf-8",
    )
    identity = AgentIdentityFile("host-policy-helper-failure", "credential")
    stop = asyncio.Event()
    job_messages: list[Envelope] = []

    class FakePrivilegedClient:
        async def attest_policy_state(self, challenge, *, expected_host_id):
            raise PolicyControlError("privileged_helper_unavailable")

    async def handler(websocket) -> None:
        hello = Envelope.model_validate_json(await websocket.recv())
        ack = HelloAckPayloadV1(control_features=["policy_manager_v1"])
        await websocket.send(
            Envelope.new(
                MessageType.PONG,
                host_id=hello.host_id,
                payload=ack.model_dump(mode="json"),
            ).model_dump_json()
        )
        await websocket.recv()  # initial capabilities update
        await websocket.send(
            Envelope.new(
                MessageType.JOB_DISPATCH,
                host_id=hello.host_id,
                job_id="survive-helper-failure",
                payload={
                    "operation": "exec",
                    "args": {
                        "argv": [
                            "python3",
                            "-c",
                            "import time; time.sleep(0.15); print('ok')",
                        ]
                    },
                    "timeout_seconds": 1.0,
                },
            ).model_dump_json()
        )
        while True:
            message = Envelope.model_validate_json(await websocket.recv())
            if message.job_id == "survive-helper-failure":
                job_messages.append(message)
                if message.message_type is MessageType.JOB_ACK:
                    break

        challenge = PolicyStateChallengePayloadV1(
            challenge_id="00000000-0000-0000-0000-000000000123",
            nonce_b64u=base64.urlsafe_b64encode(b"n" * 32).rstrip(b"=").decode("ascii"),
            expires_at=2_000_000_000,
        )
        await websocket.send(
            Envelope.new(
                MessageType.POLICY_STATE_CHALLENGE,
                host_id=hello.host_id,
                payload=challenge.model_dump(mode="json"),
            ).model_dump_json()
        )

        while True:
            message = Envelope.model_validate_json(await websocket.recv())
            if message.job_id != "survive-helper-failure":
                continue
            job_messages.append(message)
            if message.message_type is MessageType.JOB_RESULT:
                stop.set()
                return

    async with serve(handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        runtime = AgentRuntime(
            identity=identity,
            hostname="os1",
            hub_ws_url=f"ws://127.0.0.1:{port}",
            config_manager=ConfigManager(config_path),
            privileged_client=FakePrivilegedClient(),
            heartbeat_interval=10,
            config_poll_interval=0.01,
        )
        await asyncio.wait_for(runtime.run(stop), timeout=2)

    assert [message.message_type for message in job_messages] == [
        MessageType.JOB_ACK,
        MessageType.JOB_RESULT,
    ]
    assert job_messages[-1].payload["status"] == "success"
    assert job_messages[-1].payload["stdout"].strip() == "ok"


@pytest.mark.parametrize(
    ("helper_error_code", "expected_apply_status"),
    [
        ("privileged_helper_unavailable", "failed"),
        ("policy_apply_state_unknown", "unknown"),
    ],
)
@pytest.mark.asyncio
async def test_policy_apply_helper_failure_does_not_cancel_inflight_job(
    tmp_path, helper_error_code, expected_apply_status, monkeypatch
) -> None:
    monkeypatch.setattr(runtime_module, "current_release_id", lambda _root: None)
    import base64

    from sentinel_bs_agent.privileged import PolicyControlError
    from sentinel_bs_shared.policy_crypto import SignatureEnvelopeV1
    from sentinel_bs_shared.protocol import (
        HelloAckPayloadV1,
        PolicyApplyPayloadV1,
        PolicyApplyResultPayloadV1,
    )

    config_path = tmp_path / "config.yaml"
    python_name = "python3"
    config_path.write_text(
        f"allowed_commands:\n  - {python_name}\n"
        "features:\n  exec: true\n  heartbeat: true\n",
        encoding="utf-8",
    )
    identity = AgentIdentityFile("host-policy-apply-helper-failure", "credential")
    stop = asyncio.Event()
    job_messages: list[Envelope] = []
    apply_results: list[PolicyApplyResultPayloadV1] = []
    request_id = "00000000-0000-0000-0000-000000000124"

    class FakePrivilegedClient:
        async def apply_policy(self, authorization):
            raise PolicyControlError(helper_error_code)

    def b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    authorization = SignatureEnvelopeV1(
        key_id="fixture-key",
        payload_b64u=b64u(b"fixture"),
        signature_b64u=b64u(b"s" * 64),
    )

    async def handler(websocket) -> None:
        hello = Envelope.model_validate_json(await websocket.recv())
        ack = HelloAckPayloadV1(control_features=["policy_manager_v1"])
        await websocket.send(
            Envelope.new(
                MessageType.PONG,
                host_id=hello.host_id,
                payload=ack.model_dump(mode="json"),
            ).model_dump_json()
        )
        await websocket.recv()  # initial capabilities update
        await websocket.send(
            Envelope.new(
                MessageType.JOB_DISPATCH,
                host_id=hello.host_id,
                job_id="survive-apply-helper-failure",
                payload={
                    "operation": "exec",
                    "args": {
                        "argv": [
                            "python3",
                            "-c",
                            "import time; time.sleep(0.15); print('ok')",
                        ]
                    },
                    "timeout_seconds": 1.0,
                },
            ).model_dump_json()
        )
        while True:
            message = Envelope.model_validate_json(await websocket.recv())
            if message.job_id == "survive-apply-helper-failure":
                job_messages.append(message)
                if message.message_type is MessageType.JOB_ACK:
                    break

        await websocket.send(
            Envelope.new(
                MessageType.POLICY_APPLY,
                host_id=hello.host_id,
                payload=PolicyApplyPayloadV1(
                    request_id=request_id,
                    authorization=authorization,
                ).model_dump(mode="json"),
            ).model_dump_json()
        )

        while True:
            message = Envelope.model_validate_json(await websocket.recv())
            if message.message_type is MessageType.POLICY_APPLY_RESULT:
                apply_results.append(PolicyApplyResultPayloadV1.model_validate(message.payload))
                continue
            if message.job_id != "survive-apply-helper-failure":
                continue
            job_messages.append(message)
            if message.message_type is MessageType.JOB_RESULT:
                stop.set()
                return

    async with serve(handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        runtime = AgentRuntime(
            identity=identity,
            hostname="os1",
            hub_ws_url=f"ws://127.0.0.1:{port}",
            config_manager=ConfigManager(config_path),
            privileged_client=FakePrivilegedClient(),
            heartbeat_interval=10,
            config_poll_interval=0.01,
        )
        await asyncio.wait_for(runtime.run(stop), timeout=2)

    assert [message.message_type for message in job_messages] == [
        MessageType.JOB_ACK,
        MessageType.JOB_RESULT,
    ]
    assert job_messages[-1].payload["status"] == "success"
    assert job_messages[-1].payload["stdout"].strip() == "ok"

    assert len(apply_results) == 1
    assert apply_results[0].request_id == request_id
    assert apply_results[0].status == expected_apply_status
    assert apply_results[0].observed_config_digest is None
    assert apply_results[0].safe_error_code == helper_error_code


@pytest.mark.asyncio
async def test_runtime_heartbeat_includes_policy_listed_service_health(tmp_path, monkeypatch) -> None:
    # No installed OTA trial in this policy/service-only fixture.
    monkeypatch.setattr(runtime_module, "current_release_id", lambda _root: None)
    from sentinel_bs_agent.executor import ExecutionResult, ExecutionStatus

    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
agent:
  label: os1
features:
  services: true
services:
  sentinel-agent:
    unit: sentinel-bs-agent.service
    actions: [is-active]
    privileged: true
""".strip() + "\n",
        encoding="utf-8",
    )
    config = ConfigManager(config_path)
    identity = AgentIdentityFile("host-1", "credential-1")
    stop = asyncio.Event()
    heartbeats: list[Envelope] = []

    class FakePrivilegedClient:
        def __init__(self) -> None:
            self.requests = []

        async def execute(self, request):
            self.requests.append(request)
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout="active\n",
                stderr="",
                truncated=False,
                duration_ms=1,
            )

    privileged = FakePrivilegedClient()

    async def handler(websocket) -> None:
        hello = Envelope.model_validate_json(await websocket.recv())
        await websocket.send(
            Envelope.new(MessageType.PONG, host_id=hello.host_id).model_dump_json()
        )
        update = Envelope.model_validate_json(await websocket.recv())
        assert update.message_type is MessageType.CAPABILITIES_UPDATE
        while True:
            message = Envelope.model_validate_json(await websocket.recv())
            if message.message_type is MessageType.HEARTBEAT:
                heartbeats.append(message)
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
            privileged_client=privileged,
        )
        await asyncio.wait_for(runtime.run(stop), timeout=2)

    assert len(heartbeats) == 1
    service_health = heartbeats[0].payload["telemetry"]["service_health"]
    assert service_health == {
        "services": [{"name": "sentinel-agent", "state": "active"}],
        "truncated": False,
    }
    assert len(privileged.requests) == 1
    assert privileged.requests[0].args == {
        "service": "sentinel-agent",
        "action": "is-active",
    }


def test_exec_current_agent_uses_selected_release_and_preserves_run_arguments(tmp_path) -> None:
    release_id = "a" * 40
    release = tmp_path / "opt/sentinel-bs/releases" / release_id
    binary = release / "venv/bin/sentinel-bs-agent"
    binary.parent.mkdir(parents=True)
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    current = tmp_path / "opt/sentinel-bs/current"
    current.parent.mkdir(parents=True, exist_ok=True)
    current.symlink_to(Path("releases") / release_id)
    calls: list[tuple[str, list[str]]] = []

    runtime_module.exec_current_agent(
        root=tmp_path,
        argv=["run", "--config-path", "/etc/sentinel-bs/config.yaml"],
        execv=lambda path, args: calls.append((path, list(args))),
    )

    assert calls == [
        (
            str(binary.resolve()),
            [
                str(binary.resolve()),
                "run",
                "--config-path",
                "/etc/sentinel-bs/config.yaml",
            ],
        )
    ]


def test_exec_current_agent_fails_closed_without_canonical_current_release(tmp_path) -> None:
    with pytest.raises(RuntimeError, match="current release unavailable"):
        runtime_module.exec_current_agent(
            root=tmp_path,
            argv=["run"],
            execv=lambda _path, _args: pytest.fail("execv must not run"),
        )


@pytest.mark.asyncio
async def test_runtime_wires_lifecycle_restart_after_successful_job_result(tmp_path) -> None:
    config_path = tmp_path / "config-lifecycle.yaml"
    config_path.write_text("features:\n  lifecycle_update: true\n", encoding="utf-8")
    snapshot = ConfigManager(config_path).load()
    restarted = False

    class FakePrivilegedClient:
        async def execute(self, request):
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout='{"release_id":"' + ("b" * 40) + '","restart_required":true}',
                stderr="",
                truncated=False,
                duration_ms=1,
            )

    async def restart() -> None:
        nonlocal restarted
        restarted = True

    runtime = AgentRuntime(
        identity=AgentIdentityFile("host-1", "credential-1"),
        hostname="os1",
        hub_ws_url="ws://127.0.0.1:8780/agent/ws",
        config_manager=ConfigManager(config_path),
        privileged_client=FakePrivilegedClient(),
        lifecycle_restart_callback=restart,
    )
    runner = runtime._configure_job_runner(snapshot)
    sent: list[Envelope] = []

    async def send(message: Envelope) -> None:
        sent.append(message)

    await runner.handle_dispatch(
        Envelope.new(
            MessageType.JOB_DISPATCH,
            host_id="host-1",
            job_id="job-update",
            payload={
                "operation": "lifecycle_update",
                "args": {"release_id": "b" * 40, "archive_sha256": "c" * 64},
                "timeout_seconds": 120,
            },
        ),
        send,
    )

    assert [message.message_type for message in sent] == [
        MessageType.JOB_ACK,
        MessageType.JOB_RESULT,
    ]
    assert restarted is True


@pytest.mark.asyncio
async def test_default_lifecycle_restart_requests_privileged_systemd_handoff(monkeypatch) -> None:
    release_id = "d" * 40
    calls = []

    class FakePrivilegedClient:
        async def execute(self, request):
            calls.append(request)
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout='{"release_id":"' + release_id + '","handoff_queued":true}',
                stderr="",
                truncated=False,
                duration_ms=1,
            )

    monkeypatch.setattr(runtime_module, "current_release_id", lambda _root: release_id)
    await runtime_module._default_lifecycle_restart(
        privileged_client=FakePrivilegedClient(),
    )

    assert len(calls) == 1
    assert calls[0].operation == "lifecycle_handoff"
    assert calls[0].args == {"release_id": release_id}


@pytest.mark.asyncio
async def test_pending_lifecycle_handoff_bootstraps_from_new_agent_startup(tmp_path, monkeypatch) -> None:
    release_id = "e" * 40
    marker = tmp_path / ".lifecycle-handoff.pending"
    marker.write_text(release_id + "\n", encoding="utf-8")
    calls = []

    class FakePrivilegedClient:
        async def execute(self, request):
            calls.append(request)
            marker.unlink()
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout='{"release_id":"' + release_id + '","handoff_queued":true}',
                stderr="",
                truncated=False,
                duration_ms=1,
            )

    monkeypatch.setattr(runtime_module, "current_release_id", lambda _root: release_id)
    await runtime_module._complete_pending_lifecycle_handoff(
        marker_path=marker,
        privileged_client=FakePrivilegedClient(),
    )

    assert len(calls) == 1
    assert calls[0].operation == "lifecycle_handoff"
    assert calls[0].args == {"release_id": release_id}
    assert not marker.exists()
@pytest.mark.asyncio
async def test_pending_lifecycle_handoff_does_not_accept_success_until_marker_clears(tmp_path, monkeypatch) -> None:
    release_id = "d" * 40
    marker = tmp_path / ".lifecycle-handoff.pending"
    marker.write_text(release_id + "\n", encoding="utf-8")

    class FakePrivilegedClient:
        async def execute(self, _request):
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout='{"release_id":"' + release_id + '","handoff_queued":true}',
                stderr="",
                truncated=False,
                duration_ms=1,
            )

    async def no_wait(_delay):
        return None

    monkeypatch.setattr(runtime_module, "current_release_id", lambda _root: release_id)
    monkeypatch.setattr(runtime_module.asyncio, "sleep", no_wait)

    with pytest.raises(RuntimeError, match="lifecycle handoff marker not cleared"):
        await runtime_module._complete_pending_lifecycle_handoff(
            marker_path=marker,
            privileged_client=FakePrivilegedClient(),
        )

    assert marker.read_text(encoding="utf-8") == release_id + "\n"


@pytest.mark.asyncio
async def test_pending_lifecycle_handoff_allows_slow_systemd_finalizer(tmp_path, monkeypatch) -> None:
    release_id = "c" * 40
    marker = tmp_path / ".lifecycle-handoff.pending"
    marker.write_text(release_id + "\n", encoding="utf-8")
    poll_count = 0

    class FakePrivilegedClient:
        async def execute(self, request):
            assert request.operation == "lifecycle_handoff"
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS, exit_code=0,
                stdout='{"release_id":"' + release_id + '","handoff_queued":true}',
                stderr="", truncated=False, duration_ms=1,
            )

    async def simulated_sleep(delay):
        nonlocal poll_count
        assert delay == 0.05
        poll_count += 1
        # Simulate a finalizer that takes 1.5s to stop the old helper.
        if poll_count == 30:
            marker.unlink()

    monkeypatch.setattr(runtime_module, "current_release_id", lambda _root: release_id)
    monkeypatch.setattr(runtime_module.asyncio, "sleep", simulated_sleep)
    await runtime_module._complete_pending_lifecycle_handoff(
        marker_path=marker, privileged_client=FakePrivilegedClient()
    )
    assert poll_count == 30
    assert not marker.exists()


@pytest.mark.asyncio
async def test_pending_lifecycle_handoff_mismatch_still_fails_closed(tmp_path, monkeypatch) -> None:
    marker = tmp_path / ".lifecycle-handoff.pending"
    marker.write_text("a" * 40 + "\n", encoding="ascii")
    monkeypatch.setattr(runtime_module, "current_release_id", lambda _root: "b" * 40)

    class UnexpectedClient:
        async def execute(self, request):
            pytest.fail("mismatched handoff must not reach the helper")

    with pytest.raises(RuntimeError, match="lifecycle handoff marker mismatch"):
        await runtime_module._complete_pending_lifecycle_handoff(
            marker_path=marker, privileged_client=UnexpectedClient(),
        )
    assert marker.read_text(encoding="ascii") == "a" * 40 + "\n"


@pytest.mark.asyncio
async def test_confirm_current_lifecycle_update_uses_exact_selected_release(monkeypatch) -> None:
    release_id = "8" * 40
    calls = []

    class FakePrivilegedClient:
        async def execute(self, request):
            calls.append(request)
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout='{"release_id":"' + release_id + '","confirmed":true}',
                stderr="",
                truncated=False,
                duration_ms=1,
            )

    monkeypatch.setattr(runtime_module, "current_release_id", lambda _root: release_id)
    assert await runtime_module._confirm_current_lifecycle_update(
        privileged_client=FakePrivilegedClient()
    ) is True
    assert len(calls) == 1
    assert calls[0].operation == "lifecycle_confirm"
    assert calls[0].args == {"release_id": release_id}


@pytest.mark.asyncio
async def test_confirm_current_lifecycle_update_tolerates_legacy_helper(monkeypatch) -> None:
    release_id = "7" * 40

    class FakePrivilegedClient:
        async def execute(self, request):
            assert request.operation == "lifecycle_confirm"
            return ExecutionResult(
                status=ExecutionStatus.FAILED,
                exit_code=None,
                stdout="",
                stderr="",
                truncated=False,
                duration_ms=1,
                error_code="unsupported_operation",
            )

    monkeypatch.setattr(runtime_module, "current_release_id", lambda _root: release_id)
    assert await runtime_module._confirm_current_lifecycle_update(
        privileged_client=FakePrivilegedClient()
    ) is False


@pytest.mark.asyncio
async def test_confirm_current_lifecycle_update_keeps_other_helper_errors_fatal(monkeypatch) -> None:
    release_id = "6" * 40

    class FakePrivilegedClient:
        async def execute(self, _request):
            return ExecutionResult(
                status=ExecutionStatus.FAILED,
                exit_code=None,
                stdout="",
                stderr="",
                truncated=False,
                duration_ms=1,
                error_code="policy_denied",
            )

    monkeypatch.setattr(runtime_module, "current_release_id", lambda _root: release_id)
    with pytest.raises(RuntimeError, match="policy_denied"):
        await runtime_module._confirm_current_lifecycle_update(
            privileged_client=FakePrivilegedClient()
        )


@pytest.mark.asyncio
async def test_confirm_current_lifecycle_update_is_noop_without_selected_release(monkeypatch) -> None:
    class FakePrivilegedClient:
        async def execute(self, _request):
            pytest.fail("helper must not be contacted")

    monkeypatch.setattr(runtime_module, "current_release_id", lambda _root: None)
    assert await runtime_module._confirm_current_lifecycle_update(
        privileged_client=FakePrivilegedClient()
    ) is False
