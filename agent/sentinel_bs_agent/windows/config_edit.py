"""Owner runtime YAML editor for the fixed managed Windows config.

Only an existing LocalSystem installation may save; never change the account,
ACL policy or service privileges to make a write succeed.
"""
from __future__ import annotations

import shutil
import hashlib
import os
import tempfile
from pathlib import Path
from uuid import uuid4

import yaml

from sentinel_bs_shared.protocol import WindowsRuntimeConfigV1, WindowsManagedRuntimeConfigV1
from sentinel_bs_shared.windows_config import parse_windows_config_yaml, render_windows_config_yaml
from .config import ConfigError, ConfigManager
from .policy import validate_local_windows_path
from .windows_acl import is_local_system, copy_file_security, file_security


class ConfigConflict(Exception):
    pass


class _UniqueLoader(yaml.SafeLoader):
    pass


def _unique_mapping(loader, node):
    loader.flatten_mapping(node)
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node)
        if key in result:
            raise ConfigError("duplicate YAML key")
        result[key] = loader.construct_object(value_node)
    return result


_UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping)


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _validate(text: str) -> None:
    try:
        WindowsRuntimeConfigV1(yaml_text=text)
        raw = yaml.load(text, Loader=_UniqueLoader)
        if not isinstance(raw, dict):
            raise ConfigError("config must be a mapping")
        ConfigManager._validate(raw)
    except Exception as exc:
        raise ConfigError("invalid Windows YAML") from exc


def _read(path: Path) -> str:
    if os.name == "nt":
        validate_local_windows_path(path)
    if not path.is_file() or path.is_symlink():
        raise ConfigError("managed config unavailable")
    with path.open("rb") as stream:
        data = stream.read(131073)
    if len(data) > 131072:
        raise ConfigError("managed config too large")
    return data.decode("utf-8")


def read_config(manager: ConfigManager, *, typed: bool = False):
    text = _read(manager.path)
    _validate(text)
    if typed:
        return WindowsManagedRuntimeConfigV1(config=parse_windows_config_yaml(text), writable=is_local_system())
    return WindowsRuntimeConfigV1(yaml_text=text, writable=is_local_system())


def observe_config(manager: ConfigManager, *, typed: bool = False):
    before = _read(manager.path)
    document = read_config(manager, typed=typed)
    loaded = manager.load()
    if _read(manager.path) != before:
        raise ConfigError("config changed during observation")
    return document, digest(before), loaded.revision


def _replace_file(path: Path, candidate: Path, backup: Path | None) -> None:
    # ReplaceFileW merges ACEs instead of preserving the exact ACL. Stage
    # verified ACLs before a same-volume rename. Keep a complete backup.
    before = file_security(path)
    copy_file_security(path, candidate)
    if backup is not None:
        with backup.open("xb") as out, path.open("rb") as inp:
            shutil.copyfileobj(inp, out)
            out.flush()
            os.fsync(out.fileno())
        copy_file_security(path, backup)
        if _read(backup) != _read(path):
            raise ConfigConflict()
    if file_security(path) != before:
        raise ConfigConflict()
    os.replace(candidate, path)
    if file_security(path) != before:
        raise PermissionError("published config security differs")


def save_config(manager: ConfigManager, expected: str, desired: WindowsRuntimeConfigV1 | WindowsManagedRuntimeConfigV1):
    if not is_local_system():
        raise PermissionError("existing Administrator profile required")
    path = manager.path
    previous = _read(path)
    if digest(previous) != expected:
        raise ConfigConflict()
    text = render_windows_config_yaml(desired.config) if isinstance(desired, WindowsManagedRuntimeConfigV1) else desired.yaml_text
    _validate(text)
    if isinstance(desired, WindowsRuntimeConfigV1) and yaml.safe_load(text).get("features", {}).get("host_admin_v1"):
        raise ConfigError("host administration requires typed configuration")
    # Validate before touching the active file, then recheck for external edits.
    fd, name = tempfile.mkstemp(prefix=".config-candidate-", dir=path.parent)
    candidate = Path(name)
    backup = path.with_name(path.name + ".bak-" + uuid4().hex)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(text.encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
        if digest(_read(path)) != expected:
            raise ConfigConflict()
        try:
            _replace_file(path, candidate, backup)
            if _read(path) != text or _read(backup) != previous:
                raise ConfigError("post-write verification failed")
            return manager.load()
        except BaseException:
            # A failed native replacement may leave a verified backup.
            # Restore only our verified previous file; never clobber a concurrent edit.
            if backup.exists() and _read(backup) == previous:
                if not path.exists():
                    os.replace(backup, path)
                elif _read(path) == text:
                    _replace_file(path, backup, None)
                elif _read(path) != previous:
                    raise ConfigError("config changed during recovery")
                manager.load()
            raise
    finally:
        candidate.unlink(missing_ok=True)
