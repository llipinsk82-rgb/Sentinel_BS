import pytest

from sentinel_bs_agent.client import AgentClient, AgentIdentity
from sentinel_bs_shared.protocol import HelloPayload, MessageType


def test_build_hello_contains_stable_identity() -> None:
    client = AgentClient(
        AgentIdentity("host-test", "os1.blackserv.eu"),
        "ws://127.0.0.1:8780/agent/ws",
    )

    message = client.build_hello()
    payload = HelloPayload.model_validate(message.payload)

    assert message.host_id == "host-test"
    assert message.message_type is MessageType.HELLO
    assert payload.hostname == "os1.blackserv.eu"
    assert payload.capabilities == ["ping"]
    assert payload.config_revision == 1
    assert payload.capabilities_hash


def test_new_agent_advertises_policy_manager_and_runtime_config_read():
    client = AgentClient(AgentIdentity("host-test", "os1.blackserv.eu"), "ws://127.0.0.1:8780/agent/ws")
    payload = HelloPayload.model_validate(client.build_hello().payload)
    assert payload.control_features == ["policy_manager_v1"]
    assert payload.runtime_config_read is True


def test_build_hello_publishes_bounded_host_telemetry() -> None:
    client = AgentClient(
        AgentIdentity("host-test", "os1.blackserv.eu"),
        "ws://127.0.0.1:8780/agent/ws",
    )
    payload = HelloPayload.model_validate(client.build_hello().payload)
    assert payload.telemetry is not None
    assert payload.telemetry.os_name
    assert payload.telemetry.kernel_release
    assert payload.telemetry.architecture
    assert payload.telemetry.cpu_count is None or payload.telemetry.cpu_count >= 1
    assert payload.telemetry.memory_total_bytes is None or payload.telemetry.memory_total_bytes >= 0
    assert payload.telemetry.storage_total_bytes is None or payload.telemetry.storage_total_bytes >= 0
    assert payload.telemetry.uptime_seconds is None or payload.telemetry.uptime_seconds >= 0
