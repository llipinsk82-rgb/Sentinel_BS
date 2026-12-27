"""Pure helpers for the one-editor, preview-before-apply workflow."""
from __future__ import annotations

import difflib
import hashlib
import hmac
import json
from pathlib import PureWindowsPath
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


def editor_profile_key(name: str, platform: str, *, proxmox: bool = False) -> str:
    # Existing stored profile names remain valid for rollback/current configuration.
    if name == "admin":
        return "proxmox-routine-admin" if platform == "linux" and proxmox else "routine-admin"
    if name in ("superuser", "superadmin"):
        return "proxmox-super-admin" if platform == "linux" and proxmox else "super-admin"
    if name == "custom":
        return "custom"
    # Confirm posts the already reviewed internal key. Bind it to the actual host kind.
    if name in ("routine-admin", "proxmox-routine-admin"):
        if name != editor_profile_key("admin", platform, proxmox=proxmox):
            raise ValueError("profile does not match host kind")
        return name
    if name in ("super-admin", "proxmox-super-admin"):
        if name != editor_profile_key("superuser", platform, proxmox=proxmox):
            raise ValueError("profile does not match host kind")
        return name
    if name == "proxmox-admin" and platform == "linux" and proxmox:
        return name
    raise ValueError("unknown editor profile")


def editor_profile_label(name: str | None) -> str:
    if name in ("admin", "routine-admin", "proxmox-admin", "proxmox-routine-admin"):
        return "Admin"
    if name in ("super-admin", "proxmox-super-admin"):
        return "Superadmin"
    return "Custom" if name == "custom" else "Unassigned"


def editor_config(platform, elevated, current=None, *, proxmox=False):
    """Generate a reviewed document without reinterpreting stored V1 assignments."""
    key = editor_profile_key("admin", platform, proxmox=proxmox)
    base = compile_config(key, platform)
    data = base.model_dump(mode="json")
    previous = current.model_dump(mode="json") if current is not None else {}
    for section in ("agent", "limits", "security", "playbooks"):
        if section in previous:
            data[section] = previous[section]
    data["features"].update(git=True, script_run=True)
    if current is not None:
        # OTA follows host admission policy independently of the editor preset.
        data["features"]["lifecycle_update"] = current.features.lifecycle_update
    if platform == "windows":
        data["features"]["ping"] = True
    if elevated:
        data["features"]["host_admin_v1"] = True
    services = data["services"]
    paths = {r["path"]: r for r in data["file_ops"]["paths"]}
    if platform == "linux":
        commands = {r["command"]: r for r in data["allowed_commands"]}
        for name in (
            "cat head tail grep find sort wc cut awk sed du lsblk mountpoint "
            "df free top ps ss ping dig getent curl wget traceroute hostnamectl "
            "date timedatectl lscpu lsusb lspci vmstat iostat dmesg uptime "
            "git python3 sh cp mv mkdir touch chmod chown tar gzip rsync sha256sum "
            "readlink realpath which env printenv diff file apt-cache dpkg-query"
        ).split():
            commands[name] = name
        for name in ("apt", "apt-get", "dnf", "zypper"):
            commands[name] = dict(command=name, privileged=True,
                                  allowed_subcommands=["update", "install", "upgrade"])
        commands["systemctl"] = dict(command="systemctl", privileged=True,
                                     allowed_subcommands=["status", "start", "restart", "is-active", "list-units"])
        for path in ("/opt", "/var/tmp", "/etc", "/home"):
            paths[path] = dict(path=path, access="rw" if path in ("/opt", "/var/tmp") else "r")
        for name in ("ssh", "cron", "nginx", "systemd-timesyncd"):
            services[name] = dict(unit=name + ".service", privileged=True,
                                  actions=["status", "is-active", "is-enabled", "restart"])
        if elevated:
            for name in ("id bash sudo systemctl journalctl ip apt apt-get dnf zypper "
                         "dpkg mount umount fdisk parted blkid lsblk lvm nft sysctl "
                         "useradd usermod groupadd chown chmod cp mv mkdir rsync").split():
                commands[name] = dict(command=name, privileged=True)
            paths["/"] = dict(path="/", access="rw")
    else:
        commands = {name: name for name in (
            "hostname.exe whoami.exe systeminfo.exe tasklist.exe driverquery.exe "
            "netstat.exe ipconfig.exe ping.exe tracert.exe nslookup.exe git.exe "
            "powershell.exe msiexec.exe robocopy.exe sc.exe dism.exe sfc.exe "
            "netsh.exe wevtutil.exe w32tm.exe"
        ).split()}
        for name in ("Spooler", "W32Time", "wuauserv"):
            services[name] = dict(unit=name, actions=["status", "is-active", "restart"])
        if elevated:
            for name in [*compile_config("super-admin", platform).allowed_commands,
                         "diskpart.exe", "mountvol.exe", "bcdedit.exe", "chkdsk.exe"]:
                commands[name] = name
            for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
                path = letter + ":\\"
                paths[path] = dict(path=path, access="rw")
    if elevated:
        # Preserve host extensions. The existing service alias always owns its unit.
        if platform == "windows":
            # A pinned executable may be the same binary as a generated PATH
            # alias. Keep all explicit host paths and omit only the preset alias.
            previous_names = [
                item if isinstance(item, str) else item["command"]
                for item in previous.get("allowed_commands", [])
            ]
            pinned = {
                path.name.casefold().removesuffix(".exe")
                for path in map(PureWindowsPath, previous_names)
                if path.is_absolute() and path.suffix.casefold() in {"", ".exe"}
            }
            commands = {k: v for k, v in commands.items()
                        if k.casefold().removesuffix(".exe") not in pinned}
        for rule in previous.get("allowed_commands", []):
            name = rule if isinstance(rule, str) else rule["command"]
            if platform == "windows":
                alias = name.casefold().removesuffix(".exe")
                for key in tuple(commands):
                    if key.casefold().removesuffix(".exe") == alias:
                        del commands[key]
            commands[name] = rule
        for rule in previous.get("file_ops", {}).get("paths", []):
            paths[rule["path"]] = rule
        for rule in paths.values():
            rule["access"] = "rw"
        services.update(previous.get("services", {}))
        for rule in services.values():
            actions = set(rule["actions"]) | {"status", "start", "stop", "restart", "is-active"}
            if platform == "linux":
                rule["privileged"] = True
                if len(actions) > 6:
                    actions = set(rule["actions"])
            rule["actions"] = sorted(actions)
    data["allowed_commands"] = list(commands.values())
    data["file_ops"]["paths"] = list(paths.values())
    return type(base).model_validate(data)


def editor_profile_templates(platform: str, *, proxmox: bool = False, current=None):
    return [
        {"name": name, "label": label, "yaml": render_editor_config(
            editor_config(platform, name == "superadmin", current, proxmox=proxmox))}
        for name, label in [("admin", "Admin"), ("superadmin", "Superadmin")]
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
        # False is omitted on the wire for compatibility with previous agents.
        if not (set(previous.get("features", {})) - {"host_admin_v1"}).issubset(draft.get("features", {})):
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
