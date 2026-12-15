from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from sentinel_bs_shared.policy_control import AgentConfigV1, normalize_posix_path, sha256_digest

from .policy import (
    CommandRule,
    FileRule,
    LocalPolicy,
    PolicyLimits,
    ServiceRule,
)


class ConfigError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class AgentConfigSnapshot:
    label: str | None
    capabilities: list[str]
    capabilities_hash: str
    revision: int
    policy: LocalPolicy
    managed_config: AgentConfigV1 | None
    config_digest: str | None
    policy_manager_compatible: bool


class ConfigManager:
    _ALLOWED_SERVICE_ACTIONS = frozenset(
        {"status", "start", "stop", "restart", "reload", "is-active", "is-enabled"}
    )

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._snapshot: AgentConfigSnapshot | None = None

    @property
    def snapshot(self) -> AgentConfigSnapshot | None:
        return self._snapshot

    def load(self) -> AgentConfigSnapshot:
        try:
            raw = yaml.safe_load(self.path.read_text(encoding="utf-8"))
            decoded = {} if raw is None else raw
            try:
                managed_config = AgentConfigV1.model_validate(decoded)
            except ValidationError:
                managed_config = None
                config_digest = None
                label, capabilities, policy = self._validate(raw)
            else:
                config_digest = sha256_digest(managed_config)
                label, capabilities, policy = self._validate_managed(managed_config)
        except ConfigError:
            raise
        except Exception as exc:
            raise ConfigError("invalid agent config") from exc

        canonical = json.dumps(
            {
                "label": label,
                "capabilities": capabilities,
                "policy": policy.canonical(),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        capabilities_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

        policy_manager_compatible = managed_config is not None
        if (
            self._snapshot is not None
            and self._snapshot.capabilities_hash == capabilities_hash
            and self._snapshot.config_digest == config_digest
            and self._snapshot.policy_manager_compatible == policy_manager_compatible
        ):
            return self._snapshot

        revision = 1 if self._snapshot is None else self._snapshot.revision + 1
        snapshot = AgentConfigSnapshot(
            label=label,
            capabilities=capabilities,
            capabilities_hash=capabilities_hash,
            revision=revision,
            policy=policy,
            managed_config=managed_config,
            config_digest=config_digest,
            policy_manager_compatible=policy_manager_compatible,
        )
        self._snapshot = snapshot
        return snapshot

    @staticmethod
    def _validate_managed(
        config: AgentConfigV1,
    ) -> tuple[str | None, list[str], LocalPolicy]:
        capabilities = sorted(
            name
            for name, enabled in config.features.model_dump(mode="python").items()
            if enabled
        )
        command_rules = tuple(
            CommandRule(
                command=rule.command,
                allowed_subcommands=(
                    frozenset(rule.allowed_subcommands)
                    if rule.allowed_subcommands is not None
                    else None
                ),
                privileged=rule.privileged,
            )
            for rule in config.allowed_commands
        )
        file_rules = tuple(
            FileRule(path=Path(rule.path), access=rule.access)
            for rule in config.file_ops.paths
        )
        service_rules = tuple(
            ServiceRule(
                name=name,
                unit=rule.unit,
                actions=frozenset(rule.actions),
                privileged=rule.privileged,
            )
            for name, rule in config.services.items()
        )
        policy = LocalPolicy(
            capabilities=frozenset(capabilities),
            command_rules=command_rules,
            file_rules=file_rules,
            service_rules=service_rules,
            limits=PolicyLimits(**config.limits.model_dump(mode="python")),
        )
        return config.agent.label, capabilities, policy

    @classmethod
    def _validate(cls, raw: Any) -> tuple[str | None, list[str], LocalPolicy]:
        if raw is None:
            raw = {}
        if not isinstance(raw, dict):
            raise ConfigError("config root must be a mapping")

        agent = raw.get("agent", {})
        features = raw.get("features", {})
        if not isinstance(agent, dict) or not isinstance(features, dict):
            raise ConfigError("agent and features must be mappings")

        label = agent.get("label")
        if label is not None:
            if not isinstance(label, str) or not label.strip():
                raise ConfigError("agent.label must be a non-empty string")
            label = label.strip()

        capabilities: list[str] = []
        for name, enabled in features.items():
            if not isinstance(name, str) or not name.strip():
                raise ConfigError("feature name must be a non-empty string")
            if not isinstance(enabled, bool):
                raise ConfigError("feature values must be booleans")
            if enabled:
                if name.strip() == "host_admin_v1":
                    raise ConfigError("host administration requires a validated managed config")
                capabilities.append(name.strip())
        capabilities.sort()

        command_rules = cls._parse_command_rules(raw.get("allowed_commands", []))
        file_rules = cls._parse_file_rules(raw.get("file_ops", {}))
        service_rules = cls._parse_service_rules(raw.get("services", {}))
        limits = cls._parse_limits(raw.get("limits", {}))
        policy = LocalPolicy(
            capabilities=frozenset(capabilities),
            command_rules=tuple(command_rules),
            file_rules=tuple(file_rules),
            service_rules=tuple(service_rules),
            limits=limits,
        )
        return label, capabilities, policy

    @staticmethod
    def _parse_command_rules(raw: Any) -> list[CommandRule]:
        if raw is None:
            return []
        if not isinstance(raw, list):
            raise ConfigError("allowed_commands must be a list")
        rules: list[CommandRule] = []
        seen: set[str] = set()
        for item in raw:
            if isinstance(item, str):
                command = item.strip()
                allowed = None
                privileged = False
            elif isinstance(item, dict):
                unknown = set(item) - {"command", "allowed_subcommands", "privileged"}
                if unknown:
                    raise ConfigError("unknown command rule field")
                command = item.get("command")
                subcommands = item.get("allowed_subcommands")
                privileged = item.get("privileged", False)
                if not isinstance(privileged, bool):
                    raise ConfigError("command privileged must be boolean")
                if not isinstance(command, str) or not command.strip():
                    raise ConfigError("command rule requires command")
                if subcommands is None:
                    allowed = None
                else:
                    if not isinstance(subcommands, list) or not subcommands:
                        raise ConfigError("structured command rule requires allowed_subcommands")
                    if not all(isinstance(value, str) and value.strip() for value in subcommands):
                        raise ConfigError("allowed_subcommands must contain non-empty strings")
                    allowed = frozenset(value.strip() for value in subcommands)
                command = command.strip()
            else:
                raise ConfigError("invalid command rule")
            if not command:
                raise ConfigError("command must not be blank")
            command = Path(command).name
            if command in seen:
                raise ConfigError("duplicate command rule")
            seen.add(command)
            rules.append(
                CommandRule(
                    command=command,
                    allowed_subcommands=allowed,
                    privileged=privileged,
                )
            )
        return rules

    @staticmethod
    def _parse_file_rules(raw: Any) -> list[FileRule]:
        if raw is None:
            return []
        if not isinstance(raw, dict):
            raise ConfigError("file_ops must be a mapping")
        paths = raw.get("paths", [])
        if not isinstance(paths, list):
            raise ConfigError("file_ops.paths must be a list")
        rules: list[FileRule] = []
        for item in paths:
            if not isinstance(item, dict):
                raise ConfigError("file rule must be a mapping")
            path = item.get("path")
            access = item.get("access")
            if not isinstance(path, str) or not Path(path).is_absolute():
                raise ConfigError("file rule path must be absolute")
            if access not in {"r", "rw"}:
                raise ConfigError("file rule access must be r or rw")
            rules.append(FileRule(path=Path(normalize_posix_path(path)), access=access))
        return rules

    @classmethod
    def _parse_service_rules(cls, raw: Any) -> list[ServiceRule]:
        if raw is None:
            return []
        if not isinstance(raw, dict):
            raise ConfigError("services must be a mapping")
        rules: list[ServiceRule] = []
        for name, value in raw.items():
            if not isinstance(name, str) or not name.strip() or not isinstance(value, dict):
                raise ConfigError("invalid service rule")
            unknown = set(value) - {"unit", "actions", "privileged"}
            if unknown:
                raise ConfigError("unknown service rule field")
            unit = value.get("unit")
            actions = value.get("actions")
            privileged = value.get("privileged", False)
            if not isinstance(privileged, bool):
                raise ConfigError("service privileged must be boolean")
            if not isinstance(unit, str) or not unit.strip():
                raise ConfigError("service unit must be non-empty")
            if not isinstance(actions, list) or not actions:
                raise ConfigError("service actions must be a non-empty list")
            normalized = frozenset(actions)
            if not all(isinstance(action, str) for action in actions):
                raise ConfigError("service actions must be strings")
            if not normalized <= cls._ALLOWED_SERVICE_ACTIONS:
                raise ConfigError("unsupported service action")
            rules.append(
                ServiceRule(
                    name=name.strip(),
                    unit=unit.strip(),
                    actions=normalized,
                    privileged=privileged,
                )
            )
        return rules

    @staticmethod
    def _parse_limits(raw: Any) -> PolicyLimits:
        if raw is None:
            raw = {}
        if not isinstance(raw, dict):
            raise ConfigError("limits must be a mapping")
        defaults = PolicyLimits()
        values: dict[str, int] = {}
        for field_name in defaults.canonical():
            value = raw.get(field_name, getattr(defaults, field_name))
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise ConfigError(f"{field_name} must be a positive integer")
            values[field_name] = value
        unknown = set(raw) - set(values)
        if unknown:
            raise ConfigError("unknown policy limit")
        return PolicyLimits(**values)
