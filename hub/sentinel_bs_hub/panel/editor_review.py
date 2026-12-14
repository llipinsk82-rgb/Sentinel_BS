"""Pure helpers for the one-editor, preview-before-apply workflow."""
from __future__ import annotations

import difflib
import hashlib
import hmac
import json
import time

import yaml

from sentinel_bs_shared.policy_control import AgentConfigV1
from sentinel_bs_shared.windows_config import (
    parse_windows_config_yaml, render_windows_config_yaml,
)
from ..fleet_config import HostOverrides, WindowsHostOverrides, compile_config
from .config_editor import ConfigEditorError


def editor_token(secret: bytes, binding: list, *, now: int | None = None) -> str:
    expires = (int(time.time()) if now is None else now) + 600
    data = json.dumps(["config-editor-review-v1", expires, binding],
                      ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return f"{expires}.{hmac.new(secret, data, hashlib.sha256).hexdigest()}"


def verify_editor_token(secret: bytes, token: str, binding: list,
                        *, now: int | None = None) -> bool:
    try:
        expires_text, _ = token.split(".", 1)
        expires = int(expires_text)
        current = int(time.time()) if now is None else now
        if not current <= expires <= current + 600:
            return False
        expected = editor_token(secret, binding, now=expires - 600)
        return hmac.compare_digest(expected, token)
    except (ValueError, TypeError):
        return False


def editor_profile_templates(platform: str) -> list[dict[str, str]]:
    names = ["admin", "super-admin"]
    if platform == "linux":
        names += ["proxmox-admin", "proxmox-super-admin"]
    return [
        {"name": name, "yaml": render_editor_config(compile_config(name, platform))}
        for name in names
    ]


def render_editor_config(config) -> str:
    if isinstance(config, AgentConfigV1):
        return yaml.safe_dump(config.model_dump(mode="json"), sort_keys=True,
                              allow_unicode=True)
    return render_windows_config_yaml(config)


def complete_windows_draft(raw: str, active: str):
    """Require explicit removals, never turn omitted grants into silent defaults."""
    try:
        desired = parse_windows_config_yaml(raw)
        current = parse_windows_config_yaml(active)
        draft = yaml.safe_load(raw)
        previous = yaml.safe_load(active)
        required = {"features", "file_ops", "allowed_commands", "services", "limits"}
        if not isinstance(draft, dict) or not isinstance(previous, dict):
            raise ValueError("invalid document")
        if not required.intersection(previous).issubset(draft):
            raise ConfigEditorError("Full YAML required; a previously present configuration section is missing.")
        if not isinstance(draft.get("features", {}), dict):
            raise ValueError("invalid features")
        if not set(previous.get("features", {})).issubset(draft.get("features", {})):
            raise ConfigEditorError("Set existing features explicitly to true or false.")
        if current.file_ops.paths and "paths" not in draft.get("file_ops", {}):
            raise ConfigEditorError("Set file_ops.paths explicitly; use [] only to remove all paths.")
        return current, desired
    except ConfigEditorError:
        raise
    except (ValueError, TypeError, yaml.YAMLError, RecursionError) as exc:
        raise ConfigEditorError("Invalid Windows configuration") from exc


def editor_diff(before, after) -> str:
    return "\n".join(difflib.unified_diff(
        render_editor_config(before).splitlines(),
        render_editor_config(after).splitlines(),
        fromfile="Active", tofile="Proposed", lineterm="",
    ))


def full_config_overrides(config):
    kind = HostOverrides if isinstance(config, AgentConfigV1) else WindowsHostOverrides
    return kind.model_validate(config.model_dump(mode="json"))
