from __future__ import annotations

import yaml
from pydantic import ValidationError

from sentinel_bs_shared.config_yaml import render_command_rule_items, render_minimal_agent_config
from sentinel_bs_shared.policy_control import AgentConfigV1

_MAX_CONFIG_BYTES = 1024 * 1024


class ConfigEditorError(ValueError):
    def __init__(self, public_message: str, *, path: str | None = None) -> None:
        self.public_message = public_message
        self.path = path
        message = public_message if path is None else f"{public_message} ({path})"
        super().__init__(message)


class _UniqueKeySafeLoader(yaml.SafeLoader):
    pass


class _IndentedSafeDumper(yaml.SafeDumper):
    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)


def _construct_unique_mapping(loader, node, deep=False):
    loader.flatten_mapping(node)
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            if key in mapping:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"found duplicate key: {key!r}",
                    key_node.start_mark,
                )
        except TypeError as exc:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                "found unhashable mapping key",
                key_node.start_mark,
            ) from exc
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def _validation_path(exc: ValidationError) -> str | None:
    errors = exc.errors(include_url=False, include_context=False, include_input=False)
    if not errors:
        return None
    loc = errors[0].get("loc", ())
    if not loc:
        return None
    return ".".join(str(part) for part in loc)


def parse_config_yaml(raw: str) -> AgentConfigV1:
    try:
        raw_size = len(raw.encode("utf-8"))
    except (AttributeError, UnicodeError) as exc:
        raise ConfigEditorError("Invalid config") from exc
    if raw_size > _MAX_CONFIG_BYTES:
        raise ConfigEditorError("Config is too large")

    try:
        decoded = yaml.load(raw, Loader=_UniqueKeySafeLoader)
    except yaml.YAMLError as exc:
        raise ConfigEditorError("Invalid YAML") from exc

    try:
        return AgentConfigV1.model_validate({} if decoded is None else decoded)
    except ValidationError as exc:
        raise ConfigEditorError("Invalid config", path=_validation_path(exc)) from exc
    except (ValueError, TypeError) as exc:
        raise ConfigEditorError("Invalid config") from exc



def build_config_summary(config: AgentConfigV1) -> dict[str, object]:
    commands: list[str] = []
    for rule in config.allowed_commands:
        for item in render_command_rule_items(rule):
            if isinstance(item, str):
                commands.append(item)
                continue
            command = str(item.get("command") or "")
            subcommands = item.get("allowed_subcommands")
            if isinstance(subcommands, list) and subcommands:
                commands.extend(f"{command} {subcommand}" for subcommand in subcommands)
            elif command:
                commands.append(command)

    return {
        "commands": tuple(commands),
        "paths": tuple(
            {
                "path": rule.path,
                "access": "read / write" if rule.access == "rw" else "read",
            }
            for rule in config.file_ops.paths
        ),
        "services": tuple(
            {
                "name": name,
                "unit": rule.unit,
                "actions": tuple(rule.actions),
            }
            for name, rule in config.services.items()
        ),
        "playbooks": tuple(
            {
                "name": name,
                "description": playbook.description,
            }
            for name, playbook in config.playbooks.items()
        ),
    }


def render_annotated_config(config: AgentConfigV1) -> str:
    return yaml.dump(
        render_minimal_agent_config(config),
        Dumper=_IndentedSafeDumper,
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False,
    )
