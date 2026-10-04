from __future__ import annotations

from typing import Any

import yaml
from pydantic import ValidationError

from sentinel_bs_shared.policy_control import AgentConfigV1

_MAX_CONFIG_BYTES = 1024 * 1024
_SECTION_ORDER = (
    "agent",
    "allowed_commands",
    "file_ops",
    "services",
    "features",
    "limits",
    "playbooks",
    "security",
)
_SECTION_TITLES = {
    "agent": "AGENT",
    "allowed_commands": "COMMANDS",
    "file_ops": "FILE ACCESS",
    "services": "SERVICES",
    "features": "FEATURES",
    "limits": "LIMITS",
    "playbooks": "PLAYBOOKS",
    "security": "SECURITY",
}
_SECTION_EXAMPLES: dict[str, tuple[str, ...]] = {
    "allowed_commands": (
        "# Example - remove # to enable:",
        "#  - command: journalctl",
        "#    allowed_subcommands:",
        "#      - --version",
        "#    privileged: false",
    ),
    "file_ops": (
        "# Example - remove # to enable:",
        "#    - path: /var/log",
        "#      access: r",
    ),
    "services": (
        "# Example - remove # to enable:",
        "#  nginx:",
        "#    unit: nginx.service",
        "#    actions:",
        "#      - status",
        "#    privileged: false",
    ),
    "features": (
        "# Example: change an existing feature value above only when the host policy allows it.",
    ),
    "limits": (
        "# Example: adjust an existing numeric limit above; validation remains authoritative.",
    ),
    "playbooks": (
        "# Example - remove # to enable:",
        "#  inspect_logs:",
        "#    description: Inspect recent logs.",
        "#    when: Log diagnostics are requested.",
        "#    steps:",
        "#      - Run journalctl.",
        "#    requires: []",
        "#    notes: []",
    ),
    "security": (
        "# Example: edit trusted_fetch_hosts above to add only explicitly trusted hostnames.",
    ),
}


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


def _dump_section(name: str, value: Any) -> str:
    return yaml.dump(
        {name: value},
        Dumper=_IndentedSafeDumper,
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False,
    ).rstrip()


def _empty_collection_section(name: str, value: Any) -> tuple[str, ...] | None:
    if name == "allowed_commands" and not value:
        return (
            "allowed_commands: [",
            "# Example - remove # to enable:",
            "#  {command: journalctl, allowed_subcommands: [--version], privileged: false}",
            "]",
        )
    if name == "file_ops" and isinstance(value, dict) and not value.get("paths"):
        return (
            "file_ops:",
            "  paths: [",
            "# Example - remove # to enable:",
            "#    {path: /var/log, access: r}",
            "  ]",
        )
    if name == "services" and not value:
        return (
            "services: {",
            "# Example - remove # to enable:",
            "#  nginx: {unit: nginx.service, actions: [status], privileged: false}",
            "}",
        )
    if name == "playbooks" and not value:
        return (
            "playbooks: {",
            "# Example - remove # to enable:",
            "#  inspect_logs: {",
            '#    description: "Inspect recent logs.",',
            '#    when: "Log diagnostics are requested.",',
            '#    steps: ["Run journalctl."],',
            "#    requires: [],",
            "#    notes: []",
            "#  }",
            "}",
        )
    return None


def render_annotated_config(config: AgentConfigV1) -> str:
    payload = config.model_dump(mode="json", exclude_none=False)
    blocks: list[str] = []
    for name in _SECTION_ORDER:
        title = _SECTION_TITLES[name]
        block = [
            "# ============================================================",
            f"# {title}",
            "# ============================================================",
        ]
        empty_collection = _empty_collection_section(name, payload[name])
        if empty_collection is not None:
            block.extend(empty_collection)
        else:
            block.append(_dump_section(name, payload[name]))
            example = _SECTION_EXAMPLES.get(name)
            if example:
                block.extend(("", *example))
        blocks.append("\n".join(block))
    return "\n\n".join(blocks).rstrip() + "\n"
