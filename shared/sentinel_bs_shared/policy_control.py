from __future__ import annotations

import hashlib
import json
import shlex
import unicodedata
from typing import Annotated, Any, Literal

from pydantic import model_serializer
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    field_validator,
    model_validator,
)


_SERVICE_ACTIONS = frozenset({"status", "start", "stop", "restart", "reload", "is-active", "is-enabled"})


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _nfc_text(value: Any, *, field_name: str, max_codepoints: int, strip: bool = True) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    normalized = unicodedata.normalize("NFC", value)
    if strip:
        normalized = normalized.strip()
    if not normalized:
        raise ValueError(f"{field_name} must not be blank")
    if len(normalized) > max_codepoints:
        raise ValueError(f"{field_name} is too long")
    return normalized


def normalize_posix_path(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("path must be a string")
    normalized = unicodedata.normalize("NFC", value)
    if not normalized.startswith("/"):
        raise ValueError("path must be absolute")

    parts: list[str] = []
    for part in normalized.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            if not parts:
                raise ValueError("path escapes root")
            parts.pop()
            continue
        if "\x00" in part:
            raise ValueError("path contains NUL")
        if len(part.encode("utf-8")) > 255:
            raise ValueError("path component is too long")
        parts.append(part)

    result = "/" if not parts else "/" + "/".join(parts)
    if len(result.encode("utf-8")) > 4096:
        raise ValueError("path is too long")
    return result


def _command_basename(value: Any) -> str:
    command = _nfc_text(value, field_name="command", max_codepoints=4096)
    command = command.rsplit("/", 1)[-1]
    if command in {"", ".", ".."} or "/" in command:
        raise ValueError("invalid command")
    if len(command) > 128:
        raise ValueError("command is too long")
    return command


class AgentSectionV1(_StrictModel):
    label: str | None = None

    @field_validator("label", mode="before")
    @classmethod
    def normalize_label(cls, value: Any) -> str | None:
        if value is None:
            return None
        return _nfc_text(value, field_name="agent.label", max_codepoints=128)


class FeatureSetV1(_StrictModel):
    exec: StrictBool = False
    script_run: StrictBool = False
    files: StrictBool = False
    services: StrictBool = False
    git: StrictBool = False
    heartbeat: StrictBool = False
    lifecycle_update: StrictBool = False
    host_admin_v1: StrictBool = False

    @model_serializer(mode="wrap")
    def preserve_legacy_wire_format(self, handler):
        values = handler(self)
        if not self.host_admin_v1:
            values.pop("host_admin_v1", None)
        return values


class LimitsV1(_StrictModel):
    max_timeout_seconds: Annotated[StrictInt, Field(ge=1, le=3600)] = 120
    max_output_bytes: Annotated[StrictInt, Field(ge=1, le=16777216)] = 65536
    max_read_bytes: Annotated[StrictInt, Field(ge=1, le=16777216)] = 262144
    max_write_bytes: Annotated[StrictInt, Field(ge=1, le=16777216)] = 262144
    max_parallel_jobs: Annotated[StrictInt, Field(ge=1, le=64)] = 2
    job_cache_size: Annotated[StrictInt, Field(ge=1, le=4096)] = 128


class CommandRuleV1(_StrictModel):
    command: str
    allowed_subcommands: tuple[str, ...] | None = None
    privileged: StrictBool = False

    @model_validator(mode="before")
    @classmethod
    def accept_simple_string(cls, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        try:
            tokens = shlex.split(value)
        except ValueError as exc:
            raise ValueError("invalid command rule") from exc
        if not tokens:
            raise ValueError("command must not be blank")
        command = tokens[0]
        suffix = tokens[1:]
        privileged = command == "sudo"
        return {
            "command": command,
            "allowed_subcommands": [shlex.join(suffix)] if suffix else None,
            "privileged": privileged,
        }

    @field_validator("command", mode="before")
    @classmethod
    def normalize_command(cls, value: Any) -> str:
        return _command_basename(value)

    @field_validator("allowed_subcommands", mode="before")
    @classmethod
    def normalize_subcommands(cls, value: Any) -> tuple[str, ...] | None:
        if value is None:
            return None
        if not isinstance(value, (list, tuple)) or not 1 <= len(value) <= 128:
            raise ValueError("allowed_subcommands must contain 1..128 items")
        normalized = tuple(
            _nfc_text(item, field_name="allowed_subcommand", max_codepoints=128)
            for item in value
        )
        if len(set(normalized)) != len(normalized):
            raise ValueError("duplicate allowed_subcommand")
        return tuple(sorted(normalized))

    def argv_prefixes(self) -> tuple[tuple[str, ...], ...]:
        if self.allowed_subcommands is None:
            return ((self.command,),)
        prefixes: list[tuple[str, ...]] = []
        for suffix in self.allowed_subcommands:
            try:
                tokens = tuple(shlex.split(suffix))
            except ValueError as exc:
                raise ValueError("invalid allowed_subcommand") from exc
            if not tokens:
                raise ValueError("allowed_subcommand must not be blank")
            prefixes.append((self.command, *tokens))
        return tuple(prefixes)


class PathRuleV1(_StrictModel):
    path: str
    access: Literal["r", "rw"]

    @field_validator("path", mode="before")
    @classmethod
    def normalize_path(cls, value: Any) -> str:
        return normalize_posix_path(value)


class FileOpsV1(_StrictModel):
    paths: tuple[PathRuleV1, ...] = ()

    @field_validator("paths")
    @classmethod
    def validate_paths(cls, value: tuple[PathRuleV1, ...]) -> tuple[PathRuleV1, ...]:
        if len(value) > 256:
            raise ValueError("too many file paths")
        normalized = [rule.path for rule in value]
        if len(set(normalized)) != len(normalized):
            raise ValueError("duplicate normalized path")
        return tuple(sorted(value, key=lambda item: item.path))


class ServiceRuleV1(_StrictModel):
    unit: str
    actions: tuple[str, ...]
    privileged: StrictBool = False

    @field_validator("unit", mode="before")
    @classmethod
    def normalize_unit(cls, value: Any) -> str:
        return _nfc_text(value, field_name="service.unit", max_codepoints=256)

    @field_validator("actions", mode="before")
    @classmethod
    def normalize_actions(cls, value: Any) -> tuple[str, ...]:
        if not isinstance(value, (list, tuple)) or not 1 <= len(value) <= 6:
            raise ValueError("service actions must contain 1..6 items")
        normalized = tuple(
            _nfc_text(item, field_name="service.action", max_codepoints=32)
            for item in value
        )
        if len(set(normalized)) != len(normalized):
            raise ValueError("duplicate service action")
        if not set(normalized) <= _SERVICE_ACTIONS:
            raise ValueError("unsupported service action")
        return tuple(sorted(normalized))


class PlaybookV1(_StrictModel):
    description: str
    when: str
    steps: tuple[str, ...]
    requires: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    @field_validator("description", "when", mode="before")
    @classmethod
    def normalize_text(cls, value: Any, info) -> str:
        return _nfc_text(value, field_name=f"playbook.{info.field_name}", max_codepoints=4096)

    @field_validator("steps", "requires", "notes", mode="before")
    @classmethod
    def normalize_list(cls, value: Any, info) -> tuple[str, ...]:
        if value is None and info.field_name in {"requires", "notes"}:
            return ()
        if not isinstance(value, (list, tuple)):
            raise ValueError(f"playbook.{info.field_name} must be a list")
        if info.field_name == "steps" and not value:
            raise ValueError("playbook.steps must not be empty")
        if len(value) > 128:
            raise ValueError(f"playbook.{info.field_name} has too many items")
        normalized = tuple(
            _nfc_text(item, field_name=f"playbook.{info.field_name}", max_codepoints=4096)
            for item in value
        )
        return normalized


class SecurityV1(_StrictModel):
    trusted_fetch_hosts: tuple[str, ...] = ()
    file_url_timeout_seconds: Annotated[StrictInt, Field(ge=1, le=60)] = 15

    @field_validator("trusted_fetch_hosts", mode="before")
    @classmethod
    def normalize_fetch_hosts(cls, value: Any) -> tuple[str, ...]:
        if value is None:
            return ()
        if not isinstance(value, (list, tuple)) or len(value) > 128:
            raise ValueError("trusted_fetch_hosts must contain 0..128 items")
        normalized: list[str] = []
        for item in value:
            host = _nfc_text(item, field_name="trusted_fetch_host", max_codepoints=253).lower().rstrip(".")
            if not host or "/" in host or "://" in host or ":" in host or any(ch.isspace() for ch in host):
                raise ValueError("trusted_fetch_host must be a hostname")
            labels = host.split(".")
            if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") or not all(ch.isalnum() or ch == "-" for ch in label) for label in labels):
                raise ValueError("trusted_fetch_host must be a hostname")
            normalized.append(host)
        if len(set(normalized)) != len(normalized):
            raise ValueError("duplicate trusted_fetch_host")
        return tuple(sorted(normalized))


class PolicyDocumentV1(_StrictModel):
    allowed_commands: tuple[CommandRuleV1, ...] = ()
    file_ops: FileOpsV1 = Field(default_factory=FileOpsV1)
    services: dict[str, ServiceRuleV1] = Field(default_factory=dict)
    features: FeatureSetV1 = Field(default_factory=FeatureSetV1)
    limits: LimitsV1 = Field(default_factory=LimitsV1)

    @model_validator(mode="before")
    @classmethod
    def infer_missing_operational_features(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            return value
        payload = dict(value)
        raw_features = payload.get("features", {})
        if not isinstance(raw_features, dict):
            return payload
        features = dict(raw_features)
        file_ops = payload.get("file_ops", {})
        file_paths = file_ops.get("paths", []) if isinstance(file_ops, dict) else []
        services = payload.get("services", {})
        inferred = {
            "exec": bool(payload.get("allowed_commands", [])),
            "files": bool(file_paths),
            "services": bool(services) if isinstance(services, dict) else False,
            "heartbeat": True,
        }
        for name, enabled in inferred.items():
            features.setdefault(name, enabled)
        payload["features"] = features
        return payload

    @field_validator("allowed_commands")
    @classmethod
    def validate_commands(
        cls, value: tuple[CommandRuleV1, ...]
    ) -> tuple[CommandRuleV1, ...]:
        if len(value) > 256:
            raise ValueError("too many command rules")
        prefixes = [
            prefix
            for rule in value
            for prefix in rule.argv_prefixes()
        ]
        if len(set(prefixes)) != len(prefixes):
            raise ValueError("duplicate command rule")

        unrestricted: list[CommandRuleV1] = []
        restricted: dict[tuple[str, bool], set[str]] = {}
        for rule in value:
            if rule.allowed_subcommands is None:
                unrestricted.append(rule)
                continue
            key = (rule.command, bool(rule.privileged))
            restricted.setdefault(key, set()).update(rule.allowed_subcommands)

        normalized = list(unrestricted)
        normalized.extend(
            CommandRuleV1(
                command=command,
                allowed_subcommands=tuple(sorted(subcommands)),
                privileged=privileged,
            )
            for (command, privileged), subcommands in restricted.items()
        )
        return tuple(
            sorted(
                normalized,
                key=lambda item: (
                    item.argv_prefixes(),
                    item.privileged,
                    item.command,
                    item.allowed_subcommands or (),
                ),
            )
        )

    @field_validator("services", mode="before")
    @classmethod
    def normalize_services(cls, value: Any) -> dict[str, Any]:
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise ValueError("services must be a mapping")
        if len(value) > 256:
            raise ValueError("too many service rules")
        normalized: dict[str, Any] = {}
        for raw_name, rule in value.items():
            name = _nfc_text(raw_name, field_name="service.name", max_codepoints=128)
            if name in normalized:
                raise ValueError("duplicate service name")
            normalized[name] = rule
        return normalized


class AgentConfigV1(PolicyDocumentV1):
    agent: AgentSectionV1 = Field(default_factory=AgentSectionV1)
    playbooks: dict[str, PlaybookV1] = Field(default_factory=dict)
    security: SecurityV1 = Field(default_factory=SecurityV1)

    def policy_document(self) -> PolicyDocumentV1:
        return PolicyDocumentV1.model_validate(
            super().model_dump(mode="json", exclude={"agent", "playbooks", "security"})
        )

    @field_validator("playbooks", mode="before")
    @classmethod
    def normalize_playbooks(cls, value: Any) -> dict[str, Any]:
        if value is None:
            return {}
        if not isinstance(value, dict) or len(value) > 128:
            raise ValueError("playbooks must be a mapping with at most 128 entries")
        normalized: dict[str, Any] = {}
        for raw_name, playbook in value.items():
            name = _nfc_text(raw_name, field_name="playbook.name", max_codepoints=128)
            if not all(ch.islower() or ch.isdigit() or ch == "_" for ch in name) or not (
                name[0].islower() or name[0] == "_"
            ):
                raise ValueError("playbook name must use lowercase snake_case")
            if name in normalized:
                raise ValueError("duplicate playbook name")
            normalized[name] = playbook
        return normalized


def _normalize_json(value: Any) -> Any:
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, list):
        return [_normalize_json(item) for item in value]
    if isinstance(value, dict):
        return {
            unicodedata.normalize("NFC", str(key)): _normalize_json(item)
            for key, item in value.items()
        }
    return value


def canonical_bytes(model: BaseModel) -> bytes:
    payload = _normalize_json(model.model_dump(mode="json", exclude_none=False))
    if isinstance(model, AgentConfigV1):
        if not model.playbooks:
            payload.pop("playbooks", None)
        if model.security == SecurityV1():
            payload.pop("security", None)
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_digest(model: BaseModel) -> str:
    return hashlib.sha256(canonical_bytes(model)).hexdigest()
