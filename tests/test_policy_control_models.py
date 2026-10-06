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
        "heartbeat": True,
        "lifecycle_update": False,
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


def test_simple_command_strings_normalize_to_effective_argv_prefixes() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    AgentConfigV1 = policy_control.AgentConfigV1

    config = AgentConfigV1.model_validate(
        {
            "allowed_commands": [
                "hostname",
                "git status",
                "sudo cp",
                "sudo systemctl restart nginx",
                "sudo",
            ]
        }
    )

    prefixes = {
        prefix
        for rule in config.allowed_commands
        for prefix in rule.argv_prefixes()
    }
    assert ("hostname",) in prefixes
    assert ("git", "status") in prefixes
    assert ("sudo", "cp") in prefixes
    assert ("sudo", "systemctl", "restart", "nginx") in prefixes
    assert ("sudo",) in prefixes
    bare_sudo = next(
        rule for rule in config.allowed_commands if rule.argv_prefixes() == (("sudo",),)
    )
    assert bare_sudo.privileged is True


def test_command_prefixes_preserve_quoted_argument_boundaries() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    AgentConfigV1 = policy_control.AgentConfigV1

    config = AgentConfigV1.model_validate(
        {"allowed_commands": ["git log --format='subject with spaces'"]}
    )
    assert config.allowed_commands[0].argv_prefixes() == (
        ("git", "log", "--format=subject with spaces"),
    )

    with pytest.raises(ValidationError):
        AgentConfigV1.model_validate({"allowed_commands": ['git "unterminated']})


def test_duplicate_effective_command_prefix_is_rejected() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    AgentConfigV1 = policy_control.AgentConfigV1

    with pytest.raises(ValidationError):
        AgentConfigV1.model_validate(
            {"allowed_commands": ["git status", 'git "status"']}
        )

    distinct = AgentConfigV1.model_validate(
        {"allowed_commands": ["git status", "git log"]}
    )
    assert {
        prefix
        for rule in distinct.allowed_commands
        for prefix in rule.argv_prefixes()
    } == {("git", "status"), ("git", "log")}


def test_managed_config_infers_only_missing_operational_features() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    AgentConfigV1 = policy_control.AgentConfigV1

    minimal = AgentConfigV1.model_validate(
        {
            "allowed_commands": ["hostname"],
            "file_ops": {"paths": [{"path": "/opt", "access": "rw"}]},
            "services": {
                "sentinel-agent": {
                    "unit": "sentinel-bs-agent.service",
                    "actions": ["status"],
                    "privileged": True,
                }
            },
        }
    )

    assert minimal.features.exec is True
    assert minimal.features.files is True
    assert minimal.features.services is True
    assert minimal.features.heartbeat is True
    assert minimal.features.script_run is False
    assert minimal.features.git is False
    assert minimal.features.lifecycle_update is False


def test_explicit_feature_false_overrides_inference() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    AgentConfigV1 = policy_control.AgentConfigV1

    config = AgentConfigV1.model_validate(
        {
            "allowed_commands": ["hostname"],
            "features": {"exec": False, "heartbeat": False},
        }
    )

    assert config.features.exec is False
    assert config.features.heartbeat is False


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


def test_policy_document_v1_contains_only_policy_owned_fields() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    PolicyDocumentV1 = policy_control.PolicyDocumentV1

    policy = PolicyDocumentV1.model_validate({})
    assert set(policy.model_dump()) == {
        "allowed_commands",
        "file_ops",
        "services",
        "features",
        "limits",
    }

    with pytest.raises(ValidationError):
        PolicyDocumentV1.model_validate({"agent": {"label": "os2"}})


def test_agent_config_v1_known_canonical_fixture() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    AgentConfigV1 = policy_control.AgentConfigV1

    config = AgentConfigV1.model_validate(
        {
            "agent": {"label": "os2"},
            "allowed_commands": [
                "/usr/bin/echo",
                {
                    "command": "systemctl",
                    "allowed_subcommands": ["status", "restart"],
                    "privileged": True,
                },
            ],
            "file_ops": {
                "paths": [
                    {"path": "/opt//app", "access": "rw"},
                    {"path": "/etc", "access": "r"},
                ]
            },
            "services": {
                "app": {
                    "unit": "blackserv-app.service",
                    "actions": ["status", "restart"],
                    "privileged": True,
                }
            },
            "features": {
                "exec": True,
                "files": True,
                "git": True,
                "heartbeat": True,
                "services": True,
            },
        }
    )

    expected = (
        b'{"agent":{"label":"os2"},"allowed_commands":['
        b'{"allowed_subcommands":null,"command":"echo","privileged":false},'
        b'{"allowed_subcommands":["restart","status"],"command":"systemctl","privileged":true}],'
        b'"features":{"exec":true,"files":true,"git":true,"heartbeat":true,"lifecycle_update":false,"script_run":false,"services":true},'
        b'"file_ops":{"paths":[{"access":"r","path":"/etc"},{"access":"rw","path":"/opt/app"}]},'
        b'"limits":{"job_cache_size":128,"max_output_bytes":65536,"max_parallel_jobs":2,"max_read_bytes":262144,"max_timeout_seconds":120,"max_write_bytes":262144},'
        b'"services":{"app":{"actions":["restart","status"],"privileged":true,"unit":"blackserv-app.service"}}}'
    )
    assert policy_control.canonical_bytes(config) == expected
    assert policy_control.sha256_digest(config) == "dba9107433d56f98bf7baddc2e0b160d627834846094e62be72f88650ae2e750"


def test_agent_config_v1_enforces_spec_upper_bounds() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    AgentConfigV1 = policy_control.AgentConfigV1

    with pytest.raises(ValidationError):
        AgentConfigV1.model_validate({"agent": {"label": "x" * 129}})
    with pytest.raises(ValidationError):
        AgentConfigV1.model_validate({"limits": {"max_timeout_seconds": 3601}})
    with pytest.raises(ValidationError):
        AgentConfigV1.model_validate({"limits": {"max_parallel_jobs": 65}})
    with pytest.raises(ValidationError):
        AgentConfigV1.model_validate(
            {"file_ops": {"paths": [{"path": "/" + "x" * 4096, "access": "r"}]}}
        )


def test_agent_config_v1_rejects_runtime_unloadable_paths() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    AgentConfigV1 = policy_control.AgentConfigV1

    for path in ("/tmp/\x00bad", "/tmp/" + "x" * 256):
        with pytest.raises(ValidationError):
            AgentConfigV1.model_validate(
                {"file_ops": {"paths": [{"path": path, "access": "r"}]}}
            )


def test_agent_config_v1_accepts_playbooks_security_and_service_is_enabled() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    AgentConfigV1 = policy_control.AgentConfigV1

    config = AgentConfigV1.model_validate(
        {
            "services": {
                "agent": {
                    "unit": "sentinel-bs-agent.service",
                    "actions": ["status", "restart", "is-active", "is-enabled"],
                    "privileged": True,
                }
            },
            "playbooks": {
                "systemd_debug": {
                    "description": "Inspect managed systemd services.",
                    "when": "The operator asks for a service health snapshot.",
                    "steps": ["Inspect the agent service.", "Inspect each managed service."],
                    "requires": ["Managed services must be declared in services."],
                    "notes": ["Start with read-only actions."],
                }
            },
            "security": {
                "trusted_fetch_hosts": ["drop.blackserv.eu", "github.com"],
                "file_url_timeout_seconds": 15,
            },
        }
    )

    assert config.services["agent"].actions == (
        "is-active",
        "is-enabled",
        "restart",
        "status",
    )
    assert config.playbooks["systemd_debug"].steps == (
        "Inspect the agent service.",
        "Inspect each managed service.",
    )
    assert config.security.trusted_fetch_hosts == ("drop.blackserv.eu", "github.com")
    assert config.security.file_url_timeout_seconds == 15


def test_agent_config_v1_rejects_invalid_playbook_and_fetch_host_policy() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    AgentConfigV1 = policy_control.AgentConfigV1

    with pytest.raises(ValidationError):
        AgentConfigV1.model_validate(
            {
                "playbooks": {
                    "bad": {
                        "description": "x",
                        "when": "y",
                        "steps": [],
                    }
                }
            }
        )

    with pytest.raises(ValidationError):
        AgentConfigV1.model_validate(
            {"security": {"trusted_fetch_hosts": ["https://example.com/path"]}}
        )

    with pytest.raises(ValidationError):
        AgentConfigV1.model_validate(
            {"security": {"trusted_fetch_hosts": ["GitHub.com", "github.com"]}}
        )


def test_new_empty_sections_do_not_change_legacy_canonical_bytes() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    AgentConfigV1 = policy_control.AgentConfigV1
    canonical_bytes = policy_control.canonical_bytes

    legacy = AgentConfigV1.model_validate({"agent": {"label": "os2"}})
    explicit_empty = AgentConfigV1.model_validate(
        {
            "agent": {"label": "os2"},
            "playbooks": {},
            "security": {
                "trusted_fetch_hosts": [],
                "file_url_timeout_seconds": 15,
            },
        }
    )

    assert canonical_bytes(explicit_empty) == canonical_bytes(legacy)


def test_agent_config_operator_metadata_round_trips_and_policy_projection_excludes_it() -> None:
    policy_control = import_module("sentinel_bs_shared.policy_control")
    AgentConfigV1 = policy_control.AgentConfigV1
    sha256_digest = policy_control.sha256_digest

    base = AgentConfigV1.model_validate({"agent": {"label": "os2"}})
    enriched = AgentConfigV1.model_validate(
        {
            "agent": {"label": "os2"},
            "playbooks": {
                "health": {
                    "description": "Inspect host health.",
                    "when": "The operator asks for health.",
                    "steps": ["Run uptime."],
                }
            },
            "security": {
                "trusted_fetch_hosts": ["github.com"],
                "file_url_timeout_seconds": 15,
            },
        }
    )

    dumped = enriched.model_dump(mode="json")
    assert "playbooks" in dumped
    assert "security" in dumped
    round_tripped = AgentConfigV1.model_validate(dumped)
    assert sha256_digest(round_tripped) == sha256_digest(enriched)

    policy = enriched.policy_document()
    policy_payload = policy.model_dump(mode="json")
    assert "playbooks" not in policy_payload
    assert "security" not in policy_payload
    assert sha256_digest(enriched) != sha256_digest(base)
