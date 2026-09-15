from __future__ import annotations

import hashlib
import json
import unicodedata
from pathlib import PurePosixPath
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, field_validator, model_validator

class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

class AgentV1(StrictModel):
    label: str | None = None
    @field_validator("label")
    @classmethod
    def normalize_label(cls, value: str | None) -> str | None:
        if value is None: return None
        value = unicodedata.normalize("NFC", value.strip())
        if not value: raise ValueError("agent label must not be blank")
        return value

class FeatureSetV1(StrictModel):
    exec: StrictBool = False
    script_run: StrictBool = False
    files: StrictBool = False
    services: StrictBool = False
    git: StrictBool = False
    heartbeat: StrictBool = False

class LimitsV1(StrictModel):
    max_timeout_seconds: StrictInt = Field(default=120, ge=1)
    max_output_bytes: StrictInt = Field(default=65536, ge=1)
    max_read_bytes: StrictInt = Field(default=262144, ge=1)
    max_write_bytes: StrictInt = Field(default=262144, ge=1)
    max_parallel_jobs: StrictInt = Field(default=2, ge=1)
    job_cache_size: StrictInt = Field(default=128, ge=1)

def normalize_posix_path(value: str) -> str:
    if not isinstance(value, str): raise ValueError("path must be a string")
    normalized = unicodedata.normalize("NFC", value)
    if not normalized.startswith("/"): raise ValueError("path must be absolute")
    parts: list[str] = []
    for part in normalized.split("/"):
        if part in {"", "."}: continue
        if part == "..":
            if not parts: raise ValueError("path escapes root")
            parts.pop(); continue
        parts.append(part)
    return "/" if not parts else "/" + "/".join(parts)

class CommandRuleV1(StrictModel):
    command: str
    allowed_subcommands: tuple[str, ...] | None = None
    privileged: StrictBool = False
    @field_validator("command")
    @classmethod
    def normalize_command(cls, value: str) -> str:
        value = unicodedata.normalize("NFC", value.strip())
        if not value: raise ValueError("command must not be blank")
        return PurePosixPath(value).name
    @field_validator("allowed_subcommands")
    @classmethod
    def normalize_subcommands(cls, value: tuple[str, ...] | None) -> tuple[str, ...] | None:
        if value is None: return None
        normalized = tuple(sorted(unicodedata.normalize("NFC", item.strip()) for item in value))
        if not normalized or any(not item for item in normalized) or len(set(normalized)) != len(normalized):
            raise ValueError("allowed_subcommands must be unique non-empty values")
        return normalized

class PathRuleV1(StrictModel):
    path: str
    access: Literal["r", "rw"]
    @field_validator("path")
    @classmethod
    def normalize_path(cls, value: str) -> str: return normalize_posix_path(value)

_ALLOWED_SERVICE_ACTIONS = {"status", "start", "stop", "restart", "reload", "is-active"}
class ServiceRuleV1(StrictModel):
    unit: str
    actions: tuple[str, ...]
    privileged: StrictBool = False
    @field_validator("unit")
    @classmethod
    def normalize_unit(cls, value: str) -> str:
        value = unicodedata.normalize("NFC", value.strip())
        if not value: raise ValueError("service unit must not be blank")
        return value
    @field_validator("actions")
    @classmethod
    def validate_actions(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(unicodedata.normalize("NFC", item.strip()) for item in value)
        if not normalized or any(item not in _ALLOWED_SERVICE_ACTIONS for item in normalized): raise ValueError("unsupported service action")
        if len(set(normalized)) != len(normalized): raise ValueError("duplicate service action")
        return normalized

class FileOpsV1(StrictModel):
    paths: tuple[PathRuleV1, ...] = ()
    @model_validator(mode="after")
    def unique_paths(self) -> "FileOpsV1":
        names = [rule.path for rule in self.paths]
        if len(set(names)) != len(names): raise ValueError("duplicate path rule")
        return self

def _command_rule(value: Any) -> Any:
    return {"command": value} if isinstance(value, str) else value

class PolicyDocumentV1(StrictModel):
    allowed_commands: tuple[CommandRuleV1, ...] = ()
    file_ops: FileOpsV1 = Field(default_factory=FileOpsV1)
    services: dict[str, ServiceRuleV1] = Field(default_factory=dict)
    features: FeatureSetV1 = Field(default_factory=FeatureSetV1)
    limits: LimitsV1 = Field(default_factory=LimitsV1)
    @field_validator("allowed_commands", mode="before")
    @classmethod
    def expand_command_strings(cls, value: Any) -> Any:
        return [_command_rule(item) for item in value] if isinstance(value, (list, tuple)) else value
    @model_validator(mode="after")
    def unique_semantics(self) -> "PolicyDocumentV1":
        commands = [rule.command for rule in self.allowed_commands]
        if len(set(commands)) != len(commands): raise ValueError("duplicate command rule")
        return self

class AgentConfigV1(PolicyDocumentV1):
    agent: AgentV1 = Field(default_factory=AgentV1)

def _normalize_strings_nfc(value: Any) -> Any:
    if isinstance(value, str): return unicodedata.normalize("NFC", value)
    if isinstance(value, list): return [_normalize_strings_nfc(item) for item in value]
    if isinstance(value, tuple): return [_normalize_strings_nfc(item) for item in value]
    if isinstance(value, dict): return {unicodedata.normalize("NFC", str(key)): _normalize_strings_nfc(item) for key, item in value.items()}
    return value

def canonical_bytes(model: BaseModel) -> bytes:
    normalized = _normalize_strings_nfc(model.model_dump(mode="json"))
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")

def sha256_digest(model: BaseModel) -> str:
    return hashlib.sha256(canonical_bytes(model)).hexdigest()
