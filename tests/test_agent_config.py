import pytest

from sentinel_bs_agent.client import AgentClient, AgentIdentity
from sentinel_bs_shared.protocol import HelloPayload, MessageType
from sentinel_bs_agent.config import ConfigError, ConfigManager
from sentinel_bs_shared.policy_control import sha256_digest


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


def test_known_managed_config_gets_stable_config_digest(tmp_path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text(
        "agent:\n  label: os2\n"
        "allowed_commands:\n  - hostname\n"
        "file_ops:\n  paths:\n    - path: /opt\n      access: rw\n"
        "features:\n  exec: true\n  files: true\n  heartbeat: true\n"
    )
    snapshot = ConfigManager(path).load()

    assert snapshot.policy_manager_compatible is True
    assert snapshot.managed_config is not None
    assert snapshot.config_digest == sha256_digest(snapshot.managed_config)


def test_legacy_unknown_feature_remains_runnable_but_not_policy_mutable(tmp_path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text("features:\n  ping: true\n")
    snapshot = ConfigManager(path).load()

    assert snapshot.capabilities == ["ping"]
    assert snapshot.policy_manager_compatible is False
    assert snapshot.managed_config is None
    assert snapshot.config_digest is None


def test_managed_digest_is_stable_for_semantically_equivalent_yaml(tmp_path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text(
        "agent:\n  label: os2\n"
        "features:\n  heartbeat: true\n  files: true\n  exec: true\n"
        "allowed_commands:\n  - /usr/bin/hostname\n"
    )
    manager = ConfigManager(path)
    first = manager.load()

    path.write_text(
        "allowed_commands:\n  - hostname\n"
        "features:\n  exec: true\n  files: true\n  heartbeat: true\n"
        "agent:\n  label: os2\n"
    )
    same = manager.load()

    assert same.policy_manager_compatible is True
    assert same.config_digest == first.config_digest
    assert same.revision == first.revision


def test_file_rule_symlink_alias_does_not_expand_effective_runtime_policy(tmp_path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(outside, target_is_directory=True)
    path = tmp_path / "config.yaml"
    path.write_text(
        "features:\n  files: true\n"
        "file_ops:\n  paths:\n"
        f"    - path: {alias}\n"
        "      access: rw\n"
    )

    snapshot = ConfigManager(path).load()

    assert str(snapshot.policy.file_rules[0].path) == str(alias)
    from sentinel_bs_agent.policy import PolicyDenied
    with pytest.raises(PolicyDenied):
        snapshot.policy.authorize_write(alias / "secret.txt")


def test_full_example_profile_is_strict_managed_config() -> None:
    from pathlib import Path

    repo = Path(__file__).resolve().parents[1]
    snapshot = ConfigManager(repo / "config" / "examples" / "full.yaml").load()

    assert snapshot.policy_manager_compatible is True
    assert snapshot.managed_config is not None
    assert "systemd_debug" in snapshot.managed_config.playbooks
    assert snapshot.managed_config.security.file_url_timeout_seconds == 15
    assert "github.com" in snapshot.managed_config.security.trusted_fetch_hosts
    assert any("is-enabled" in rule.actions for rule in snapshot.managed_config.services.values())


def test_production_profiles_include_operator_guidance_without_fetch_authority() -> None:
    from pathlib import Path
    import yaml

    repo = Path(__file__).resolve().parents[1]
    profiles = sorted((repo / "config" / "production").glob("*.yaml"))
    assert profiles

    for profile in profiles:
        raw = yaml.safe_load(profile.read_text(encoding="utf-8"))
        snapshot = ConfigManager(profile).load()
        assert snapshot.policy_manager_compatible is True, profile.name
        assert snapshot.managed_config is not None
        assert "inspect_host_health" in snapshot.managed_config.playbooks, profile.name
        assert "agent_status" in snapshot.managed_config.playbooks, profile.name
        assert "security" in raw, profile.name
        assert snapshot.managed_config.security.trusted_fetch_hosts == (), profile.name
        assert snapshot.managed_config.security.file_url_timeout_seconds == 15, profile.name


def test_lifecycle_update_is_strict_managed_capability(tmp_path) -> None:
    path = tmp_path / "config-lifecycle-update.yaml"
    path.write_text(
        "features:\n  lifecycle_update: true\n  heartbeat: true\n",
        encoding="utf-8",
    )
    snapshot = ConfigManager(path).load()

    assert snapshot.policy_manager_compatible is True
    assert snapshot.managed_config is not None
    assert snapshot.capabilities == ["heartbeat", "lifecycle_update"]
    assert snapshot.policy.capabilities == frozenset({"heartbeat", "lifecycle_update"})


def test_managed_simple_command_prefixes_use_shared_normalization(tmp_path) -> None:
    path = tmp_path / "config-simple-prefix.yaml"
    path.write_text(
        "allowed_commands:\n"
        "  - sudo cp\n"
        "features:\n"
        "  exec: true\n",
        encoding="utf-8",
    )

    snapshot = ConfigManager(path).load()

    assert snapshot.policy_manager_compatible is True
    assert snapshot.managed_config is not None
    managed_rule = snapshot.managed_config.allowed_commands[0]
    assert managed_rule.argv_prefixes() == (("sudo", "cp"),)
    runtime_rule = snapshot.policy.command_rules[0]
    assert runtime_rule.command == "sudo"
    assert runtime_rule.allowed_subcommands == frozenset({"cp"})
    assert runtime_rule.privileged is True


def test_managed_config_uses_inferred_features_at_runtime(tmp_path) -> None:
    path = tmp_path / "config-inferred-runtime.yaml"
    path.write_text(
        "allowed_commands:\n"
        "  - hostname\n",
        encoding="utf-8",
    )

    snapshot = ConfigManager(path).load()

    assert snapshot.policy_manager_compatible is True
    assert snapshot.capabilities == ["exec", "heartbeat"]
    assert snapshot.policy.capabilities == frozenset({"exec", "heartbeat"})
    snapshot.policy.authorize_exec(["hostname"])
