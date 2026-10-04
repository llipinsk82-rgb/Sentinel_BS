from __future__ import annotations

import pytest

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


def test_annotated_config_round_trips_authoritative_agent_config() -> None:
    config = _full_config()

    rendered = render_annotated_config(config)

    assert parse_config_yaml(rendered) == config


def test_annotated_config_is_deterministic_and_contains_all_section_markers() -> None:
    config = _full_config()

    first = render_annotated_config(config)
    second = render_annotated_config(config)

    assert first == second
    markers = (
        "# AGENT",
        "# COMMANDS",
        "# FILE ACCESS",
        "# SERVICES",
        "# FEATURES",
        "# LIMITS",
        "# PLAYBOOKS",
        "# SECURITY",
    )
    positions = [first.index(marker) for marker in markers]
    assert positions == sorted(positions)
    assert "# Example - remove # to enable:" in first


def test_commented_examples_are_semantically_inert() -> None:
    config = _full_config()

    rendered = render_annotated_config(config)
    parsed = parse_config_yaml(rendered)

    assert parsed == config
    assert "#  - command: journalctl" in rendered
    assert all(rule.command != "journalctl" for rule in parsed.allowed_commands)


def test_uncommented_valid_example_enters_semantic_config() -> None:
    rendered = render_annotated_config(_full_config())
    commented = (
        "#  - command: journalctl\n"
        "#    allowed_subcommands:\n"
        "#      - --version\n"
        "#    privileged: false"
    )
    active = (
        "  - command: journalctl\n"
        "    allowed_subcommands:\n"
        "      - --version\n"
        "    privileged: false"
    )
    assert commented in rendered

    parsed = parse_config_yaml(rendered.replace(commented, active, 1))

    assert any(rule.command == "journalctl" for rule in parsed.allowed_commands)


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


def _uncomment_enable_examples(raw: str) -> str:
    result: list[str] = []
    enabling = False
    for line in raw.splitlines():
        if line == "# Example - remove # to enable:":
            enabling = True
            result.append(line)
            continue
        if enabling and line.startswith("#  "):
            result.append(line[1:])
            continue
        enabling = False
        result.append(line)
    return "\n".join(result) + "\n"


def test_empty_collection_examples_can_be_uncommented_without_rewriting_parent_keys() -> None:
    rendered = render_annotated_config(AgentConfigV1())

    parsed = parse_config_yaml(_uncomment_enable_examples(rendered))

    assert [rule.command for rule in parsed.allowed_commands] == ["journalctl"]
    assert [(rule.path, rule.access) for rule in parsed.file_ops.paths] == [("/var/log", "r")]
    assert tuple(parsed.services) == ("nginx",)
    assert tuple(parsed.playbooks) == ("inspect_logs",)
