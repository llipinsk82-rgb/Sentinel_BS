"""Pure Windows managed configuration structure; the agent validates local trust.

No filesystem access or executable resolution belongs here. Path and command
strings are retained verbatim; only unordered grant collections are sorted.
"""
from __future__ import annotations

import hashlib
import ntpath
import re
from typing import Annotated, Literal

import yaml
from pydantic import model_serializer
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StrictBool, StrictInt, model_validator


def _nonblank(value: str) -> str:
    if not value.strip() or '\x00' in value:
        raise ValueError('must be nonblank and contain no NUL')
    return value


Text = Annotated[str, AfterValidator(_nonblank)]
PositiveInt = Annotated[StrictInt, Field(gt=0)]


class _Model(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)


class WindowsAgentSectionV1(_Model):
    label: Text | None = None


class WindowsFeaturesV1(_Model):
    ping: StrictBool = False
    heartbeat: StrictBool = False
    exec: StrictBool = False
    files: StrictBool = False
    services: StrictBool = False
    git: StrictBool = False
    script_run: StrictBool = False
    lifecycle_update: StrictBool = False
    host_admin_v1: StrictBool = False

    @model_serializer(mode="wrap")
    def preserve_legacy_wire_format(self, handler):
        values = handler(self)
        if not self.host_admin_v1:
            values.pop("host_admin_v1", None)
        return values


class WindowsLimitsV1(_Model):
    max_timeout_seconds: PositiveInt = 120
    max_output_bytes: PositiveInt = 65536
    max_read_bytes: PositiveInt = 262144
    max_write_bytes: PositiveInt = 262144
    max_parallel_jobs: PositiveInt = 2
    job_cache_size: PositiveInt = 128


def _drive_path(value: str) -> str:
    _nonblank(value)
    if not re.match(r'^[A-Za-z]:[\\/]', value):
        raise ValueError('must be an absolute Windows drive path')
    parts = re.split(r'[\\/]', value[3:])
    if any(p in {'.', '..'} or p.endswith((' ', '.')) or
           any(c in p for c in ':<>"|?*') or any(ord(c) < 32 for c in p)
           for p in parts):
        raise ValueError('ambiguous Windows path')
    return value


class WindowsPathRuleV1(_Model):
    path: Annotated[str, AfterValidator(_drive_path)]
    access: Literal['r', 'rw']


class WindowsFileOpsV1(_Model):
    paths: tuple[WindowsPathRuleV1, ...] = ()

    @model_validator(mode='after')
    def normalize(self):
        object.__setattr__(self, 'paths', tuple(sorted(set(self.paths), key=lambda r: (r.path, r.access))))
        return self


def _command(value: str) -> str:
    _nonblank(value)
    candidate = value.strip()
    absolute = bool(re.match(r'^[A-Za-z]:[\\/]', candidate))
    if absolute:
        _drive_path(candidate)
    elif any(c in candidate for c in '\\/:<>"|?*') or any(ord(c) < 32 for c in candidate):
        raise ValueError('invalid command name or relative command path')
    if absolute and not ntpath.splitext(candidate)[1]:
        raise ValueError('absolute command must name a native executable')
    if ntpath.splitext(candidate)[1].casefold() not in {'', '.exe', '.com'}:
        raise ValueError('command must name a native executable')
    return value


Command = Annotated[str, AfterValidator(_command)]


class WindowsCommandRuleV1(_Model):
    command: Command
    allowed_subcommands: tuple[Text, ...] | None = None
    # An empty vector authorizes no arguments, but blank argument strings are rejected.
    allowed_argv: tuple[tuple[Text, ...], ...] | None = None
    privileged: StrictBool = False

    @model_validator(mode='after')
    def normalize(self):
        if (self.allowed_subcommands is None) == (self.allowed_argv is None):
            raise ValueError('requires exactly one of allowed_subcommands or allowed_argv')
        for name in ('allowed_subcommands', 'allowed_argv'):
            values = getattr(self, name)
            if values is not None:
                if not values:
                    raise ValueError('command restrictions must not be empty')
                object.__setattr__(self, name, tuple(sorted(set(values))))
        return self


ServiceAction = Literal['status', 'start', 'stop', 'restart', 'reload', 'is-active']


class WindowsServiceRuleV1(_Model):
    unit: Text
    actions: tuple[ServiceAction, ...] = Field(min_length=1)
    privileged: StrictBool = False

    @model_validator(mode='after')
    def normalize(self):
        object.__setattr__(self, 'actions', tuple(sorted(set(self.actions))))
        return self


class WindowsManagedConfigV1(_Model):
    agent: WindowsAgentSectionV1 = Field(default_factory=WindowsAgentSectionV1)
    features: WindowsFeaturesV1 = Field(default_factory=WindowsFeaturesV1)
    allowed_commands: tuple[Command | WindowsCommandRuleV1, ...] = ()
    file_ops: WindowsFileOpsV1 = Field(default_factory=WindowsFileOpsV1)
    services: dict[Text, WindowsServiceRuleV1] = Field(default_factory=dict)
    limits: WindowsLimitsV1 = Field(default_factory=WindowsLimitsV1)

    @model_validator(mode='after')
    def normalize(self):
        def key(rule):
            command = rule if isinstance(rule, str) else rule.command
            normalized = ntpath.normpath(command.strip()).casefold()
            return normalized[:-4] if normalized.endswith('.exe') else normalized
        keys = [key(rule) for rule in self.allowed_commands]
        if len(set(keys)) != len(keys):
            raise ValueError('duplicate command rule')
        object.__setattr__(self, 'allowed_commands', tuple(sorted(self.allowed_commands, key=key)))
        return self


class _UniqueKeyLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        keys = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                if key in keys:
                    raise ValueError('duplicate YAML key')
                keys.add(key)
            except TypeError as exc:
                raise ValueError('YAML mapping keys must be scalar') from exc
        return super().construct_mapping(node, deep=deep)


def parse_windows_config_yaml(text: str) -> WindowsManagedConfigV1:
    raw = yaml.load(text, Loader=_UniqueKeyLoader)
    return WindowsManagedConfigV1.model_validate({} if raw is None else raw)


def render_windows_config_yaml(config: WindowsManagedConfigV1) -> str:
    return yaml.safe_dump(config.model_dump(mode='json', exclude_none=True),
                          sort_keys=True, allow_unicode=True, line_break='\n')


def windows_config_digest(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()
