import pytest

from sentinel_bs_agent.windows.client import AgentClient, AgentIdentity
from sentinel_bs_shared.protocol import HelloPayload, MessageType
from sentinel_bs_agent.windows.config import ConfigError, ConfigManager


def test_config_revision_changes_only_for_semantic_change(tmp_path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text(
        "agent:\n  label: os1\nfeatures:\n  ping: true\n  shell: false\n"
    )
    manager = ConfigManager(path)

    first = manager.load()
    assert first.label == "os1"
    assert first.capabilities == ["ping"]
    assert first.revision == 1

    path.write_text(
        "features:\n  shell: false\n  ping: true\nagent:\n  label: os1\n"
    )
    same = manager.load()
    assert same.revision == 1
    assert same.capabilities_hash == first.capabilities_hash

    path.write_text(
        "agent:\n  label: os1\nfeatures:\n  heartbeat: true\n  ping: true\n"
    )
    changed = manager.load()
    assert changed.revision == 2
    assert changed.capabilities == ["heartbeat", "ping"]
    assert changed.capabilities_hash != first.capabilities_hash


def test_invalid_reload_preserves_last_valid_snapshot(tmp_path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text("agent:\n  label: os1\nfeatures:\n  ping: true\n")
    manager = ConfigManager(path)
    valid = manager.load()

    path.write_text("features: [")
    with pytest.raises(ConfigError):
        manager.load()

    assert manager.snapshot == valid


def test_agent_messages_use_current_config_snapshot(tmp_path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text("agent:\n  label: os1\nfeatures:\n  heartbeat: true\n  ping: true\n")
    snapshot = ConfigManager(path).load()
    client = AgentClient(
        AgentIdentity("host-1", "os1.blackserv.eu"),
        "ws://127.0.0.1:8780/agent/ws",
        config=snapshot,
    )

    hello = client.build_hello()
    hello_payload = HelloPayload.model_validate(hello.payload)
    update = client.build_capabilities_update()

    assert hello_payload.capabilities == ["heartbeat", "ping"]
    assert hello_payload.config_revision == 1
    assert update.message_type is MessageType.CAPABILITIES_UPDATE
    assert update.payload["label"] == "os1"
    assert update.payload["config_revision"] == 1


def test_windows_admin_lifecycle_capability_is_supported(tmp_path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text("features:\n  lifecycle_update: true\n", encoding="utf-8")
    snapshot = ConfigManager(path).load()
    assert snapshot.capabilities == ["lifecycle_update"]
    assert "lifecycle_update" in snapshot.policy.capabilities
