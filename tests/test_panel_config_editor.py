from __future__ import annotations

import pytest
import yaml

from sentinel_bs_hub.panel.config_editor import (
    ConfigEditorError,
    parse_config_yaml,
    render_annotated_config,
)
from sentinel_bs_shared.policy_control import AgentConfigV1


def _full_config() -> AgentConfigV1:
    return AgentConfigV1.model_validate(
        {
            "agent": {"label": "Alpha"},
            "allowed_commands": [
                {
                    "command": "hostname",
                    "allowed_subcommands": None,
                    "privileged": False,
                },
                {
                    "command": "systemctl",
                    "allowed_subcommands": ["status"],
                    "privileged": True,
                },
            ],
            "file_ops": {
                "paths": [
                    {"path": "/etc", "access": "r"},
                    {"path": "/opt/blackserv", "access": "rw"},
                ]
            },
            "services": {
                "sentinel-agent": {
                    "unit": "sentinel-bs-agent.service",
                    "actions": ["is-active", "status"],
                    "privileged": True,
                }
            },
            "features": {
                "exec": True,
                "script_run": False,
                "files": True,
                "services": True,
                "git": True,
                "heartbeat": True,
                "lifecycle_update": False,
            },
            "limits": {
                "max_timeout_seconds": 120,
                "max_output_bytes": 65536,
                "max_read_bytes": 262144,
                "max_write_bytes": 262144,
                "max_parallel_jobs": 2,
                "job_cache_size": 128,
            },
            "playbooks": {
                "inspect_host_health": {
                    "description": "Inspect host health.",
                    "when": "Health diagnostics are requested.",
                    "steps": ["Run uptime."],
                    "requires": ["exec"],
                    "notes": ["Read-only diagnostics first."],
                }
            },
            "security": {
                "trusted_fetch_hosts": ["github.com"],
                "file_url_timeout_seconds": 15,
            },
        }
    )


def test_minimal_config_renders_simple_command_strings() -> None:
    config = AgentConfigV1.model_validate(
        {
            "allowed_commands": [
                {
                    "command": "git",
                    "allowed_subcommands": ["status", "log"],
                    "privileged": False,
                },
                "sudo cp",
                "sudo",
            ]
        }
    )

    rendered = render_annotated_config(config)
    payload = yaml.safe_load(rendered)

    assert set(payload["allowed_commands"]) == {"git log", "git status", "sudo", "sudo cp"}
    assert parse_config_yaml(rendered) == config


def test_legacy_privileged_rule_renders_structured_without_syntax_change() -> None:
    config = AgentConfigV1.model_validate(
        {
            "allowed_commands": [
                {
                    "command": "pct",
                    "allowed_subcommands": ["status", "list"],
                    "privileged": True,
                }
            ]
        }
    )

    rendered = render_annotated_config(config)
    payload = yaml.safe_load(rendered)

    assert payload["allowed_commands"] == [
        {
            "command": "pct",
            "allowed_subcommands": ["list", "status"],
            "privileged": True,
        }
    ]
    assert "sudo pct" not in rendered
    assert parse_config_yaml(rendered) == config


def test_minimal_config_omits_derived_defaults_and_round_trips() -> None:
    config = _full_config()

    first = render_annotated_config(config)
    second = render_annotated_config(config)
    payload = yaml.safe_load(first)

    assert first == second
    assert parse_config_yaml(first) == config
    assert payload["limits"]["max_timeout_seconds"] == 120
    assert payload["features"]["git"] is True
    assert payload["security"]["trusted_fetch_hosts"] == ["github.com"]
    assert "# - rm " in first
    assert "# - sudo rm " in first
    assert "# - {path: /, access: rw}" in first


def test_parse_config_yaml_rejects_duplicate_keys() -> None:
    with pytest.raises(ConfigEditorError) as exc_info:
        parse_config_yaml("features:\n  exec: true\nfeatures:\n  exec: false\n")

    assert exc_info.value.public_message == "Invalid YAML"
    assert exc_info.value.path is None
    assert str(exc_info.value) == "Invalid YAML"


def test_parse_config_yaml_rejects_more_than_one_mib() -> None:
    raw = "#" + ("x" * (1024 * 1024))

    with pytest.raises(ConfigEditorError) as exc_info:
        parse_config_yaml(raw)

    assert exc_info.value.public_message == "Config is too large"
    assert exc_info.value.path is None


def test_schema_error_reports_safe_field_path_when_available() -> None:
    with pytest.raises(ConfigEditorError) as exc_info:
        parse_config_yaml('features:\n  exec: "true"\n')

    assert exc_info.value.public_message == "Invalid config"
    assert exc_info.value.path == "features.exec"
    assert str(exc_info.value) == "Invalid config (features.exec)"

def test_commented_command_is_off_until_uncommented() -> None:
    config = AgentConfigV1.model_validate(
        {"allowed_commands": ["uptime"], "features": {"exec": True}}
    )
    shown = render_annotated_config(config)
    assert "# - rm " in shown
    assert [rule.command for rule in parse_config_yaml(shown).allowed_commands] == ["uptime"]

    enabled = shown.replace("  # - rm  # OFF", "  - rm  # ON", 1)
    assert {rule.command for rule in parse_config_yaml(enabled).allowed_commands} == {
        "uptime", "rm"
    }
    disabled = enabled.replace("  - rm  # ON", "  # - rm  # OFF", 1)
    assert parse_config_yaml(disabled) == config


def test_rendering_empty_lists_stays_valid_yaml() -> None:
    config = AgentConfigV1.model_validate({})
    shown = render_annotated_config(config)
    assert "allowed_commands: []" in shown
    assert "  paths: []" in shown
    assert "services: {}" in shown
    assert parse_config_yaml(shown) == config


def test_sudo_rule_is_visible_once_and_duplicate_has_clear_error() -> None:
    config = parse_config_yaml("allowed_commands: [sudo, 'sudo cp']\n")
    rendered = render_annotated_config(config)
    assert sum(line.startswith("  - sudo  #") for line in rendered.splitlines()) == 1
    assert parse_config_yaml(rendered) == config
    with pytest.raises(ConfigEditorError, match="Duplicate command rule: remove the repeated entry") as error:
        parse_config_yaml("allowed_commands: [sudo, sudo]\n")
    assert error.value.path == "allowed_commands"
