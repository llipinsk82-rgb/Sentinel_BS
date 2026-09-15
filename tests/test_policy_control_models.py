from importlib import import_module

import pytest
from pydantic import ValidationError


def test_signed_path_normalization_is_lexical_and_host_independent() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")

    normalize = policy_control.normalize_posix_path
    assert normalize("/opt//app/./x/../repo") == "/opt/app/repo"
    assert normalize("/") == "/"
    assert normalize("/etc/../var/log") == "/var/log"

    with pytest.raises(ValueError):
        normalize("relative/path")
    with pytest.raises(ValueError):
        normalize("/../../etc")


def test_agent_config_v1_defaults_are_explicit_and_strict() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    AgentConfigV1 = policy_control.AgentConfigV1

    config = AgentConfigV1.model_validate({})

    assert config.agent.label is None
    assert config.allowed_commands == ()
    assert config.file_ops.paths == ()
    assert config.services == {}
    assert config.features.model_dump() == {
        "exec": False,
        "script_run": False,
        "files": False,
        "services": False,
        "git": False,
        "heartbeat": False,
    }
    assert config.limits.model_dump() == {
        "max_timeout_seconds": 120,
        "max_output_bytes": 65536,
        "max_read_bytes": 262144,
        "max_write_bytes": 262144,
        "max_parallel_jobs": 2,
        "job_cache_size": 128,
    }


def test_agent_config_v1_rejects_unknown_fields_and_bool_as_int() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    AgentConfigV1 = policy_control.AgentConfigV1

    with pytest.raises(ValidationError):
        AgentConfigV1.model_validate({"unknown": 1})
    with pytest.raises(ValidationError):
        AgentConfigV1.model_validate({"features": {"shell": True}})
    with pytest.raises(ValidationError):
        AgentConfigV1.model_validate({"limits": {"max_parallel_jobs": True}})


def test_agent_config_v1_normalizes_paths_and_rejects_duplicate_semantics() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    AgentConfigV1 = policy_control.AgentConfigV1

    config = AgentConfigV1.model_validate(
        {"file_ops": {"paths": [{"path": "/opt//app/./repo", "access": "rw"}]}}
    )
    assert config.file_ops.paths[0].path == "/opt/app/repo"

    with pytest.raises(ValidationError):
        AgentConfigV1.model_validate(
            {
                "file_ops": {
                    "paths": [
                        {"path": "/opt/app/repo", "access": "r"},
                        {"path": "/opt//app/./repo", "access": "rw"},
                    ]
                }
            }
        )


def test_agent_config_v1_normalizes_commands_and_rejects_duplicate_semantics() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    AgentConfigV1 = policy_control.AgentConfigV1

    config = AgentConfigV1.model_validate(
        {
            "allowed_commands": [
                "/usr/bin/echo",
                {
                    "command": "/usr/bin/systemctl",
                    "allowed_subcommands": ["status", "restart"],
                    "privileged": True,
                },
            ]
        }
    )
    assert config.allowed_commands[0].command == "echo"
    assert config.allowed_commands[0].allowed_subcommands is None
    assert config.allowed_commands[0].privileged is False
    assert config.allowed_commands[1].command == "systemctl"
    assert config.allowed_commands[1].allowed_subcommands == ("restart", "status")

    with pytest.raises(ValidationError):
        AgentConfigV1.model_validate({"allowed_commands": ["/bin/echo", "echo"]})
    with pytest.raises(ValidationError):
        AgentConfigV1.model_validate(
            {
                "allowed_commands": [
                    {
                        "command": "systemctl",
                        "allowed_subcommands": ["status", "status"],
                    }
                ]
            }
        )


def test_agent_config_v1_rejects_invalid_service_actions_and_duplicates() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    AgentConfigV1 = policy_control.AgentConfigV1

    config = AgentConfigV1.model_validate(
        {
            "services": {
                "app": {
                    "unit": "blackserv-app.service",
                    "actions": ["restart", "status"],
                    "privileged": True,
                }
            }
        }
    )
    assert config.services["app"].actions == ("restart", "status")

    with pytest.raises(ValidationError):
        AgentConfigV1.model_validate(
            {"services": {"app": {"unit": "app.service", "actions": ["enable"]}}}
        )
    with pytest.raises(ValidationError):
        AgentConfigV1.model_validate(
            {
                "services": {
                    "app": {
                        "unit": "app.service",
                        "actions": ["status", "status"],
                    }
                }
            }
        )


def test_canonical_bytes_and_digest_are_stable_for_equivalent_input() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    AgentConfigV1 = policy_control.AgentConfigV1
    canonical_bytes = policy_control.canonical_bytes
    sha256_digest = policy_control.sha256_digest

    composed = AgentConfigV1.model_validate({"agent": {"label": "Caf\u00e9"}})
    decomposed = AgentConfigV1.model_validate({"agent": {"label": "Cafe\u0301"}})

    assert canonical_bytes(composed) == canonical_bytes(decomposed)
    assert sha256_digest(composed) == sha256_digest(decomposed)
    assert b'"exec":false' in canonical_bytes(composed)
    assert b'"max_timeout_seconds":120' in canonical_bytes(composed)
