import pytest

from sentinel_bs_agent.windows.client import AgentClient, AgentIdentity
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


def test_windows_lifecycle_download_is_advertised_only_with_capability(tmp_path) -> None:
    from sentinel_bs_agent.windows.config import ConfigManager
    path = tmp_path / "config.yaml"
    path.write_text("features:\n  lifecycle_update: true\n", encoding="utf-8")
    snapshot = ConfigManager(path).load()
    client = AgentClient(
        AgentIdentity("host-test", "windows.example"),
        "wss://agents.example/agent/ws",
        config=snapshot,
        windows_config_read=True,
        windows_config_write=True,
        lifecycle_download=True,
    )
    payload = HelloPayload.model_validate(client.build_hello().payload)
    assert payload.control_features == [
        "windows_runtime_config_v1",
        "windows_runtime_config_save_v1",
        "lifecycle_download_v1",
    ]
