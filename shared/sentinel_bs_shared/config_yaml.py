from __future__ import annotations

import shlex

from .policy_control import AgentConfigV1, CommandRuleV1, LimitsV1, SecurityV1


def render_command_rule_items(
    rule: CommandRuleV1,
) -> tuple[str | dict[str, object], ...]:
    if rule.privileged and rule.command != "sudo":
        return (
            {
                "command": rule.command,
                "allowed_subcommands": (
                    list(rule.allowed_subcommands)
                    if rule.allowed_subcommands is not None
                    else None
                ),
                "privileged": True,
            },
        )
    return tuple(shlex.join(prefix) for prefix in rule.argv_prefixes())


def render_minimal_agent_config(config: AgentConfigV1) -> dict[str, object]:
    payload: dict[str, object] = {}

    if config.agent.label is not None:
        payload["agent"] = {"label": config.agent.label}

    command_items = [
        item
        for rule in config.allowed_commands
        for item in render_command_rule_items(rule)
    ]
    if command_items:
        payload["allowed_commands"] = command_items

    if config.file_ops.paths:
        payload["file_ops"] = {
            "paths": [
                rule.model_dump(mode="json")
                for rule in config.file_ops.paths
            ]
        }

    if config.services:
        payload["services"] = {
            name: rule.model_dump(mode="json")
            for name, rule in config.services.items()
        }

    inferred_features = {
        "exec": bool(config.allowed_commands),
        "script_run": False,
        "files": bool(config.file_ops.paths),
        "services": bool(config.services),
        "git": False,
        "heartbeat": True,
        "lifecycle_update": False,
        "host_admin_v1": False,
    }
    feature_values = config.features.model_dump(mode="json")
    feature_overrides = {
        name: value
        for name, value in feature_values.items()
        if value != inferred_features[name]
    }
    if feature_overrides:
        payload["features"] = feature_overrides

    default_limits = LimitsV1().model_dump(mode="json")
    limit_values = config.limits.model_dump(mode="json")
    limit_overrides = {
        name: value
        for name, value in limit_values.items()
        if value != default_limits[name]
    }
    if limit_overrides:
        payload["limits"] = limit_overrides

    if config.playbooks:
        payload["playbooks"] = {
            name: playbook.model_dump(mode="json")
            for name, playbook in config.playbooks.items()
        }

    default_security = SecurityV1().model_dump(mode="json")
    security_values = config.security.model_dump(mode="json")
    security_overrides = {
        name: value
        for name, value in security_values.items()
        if value != default_security[name]
    }
    if security_overrides:
        payload["security"] = security_overrides

    return payload
