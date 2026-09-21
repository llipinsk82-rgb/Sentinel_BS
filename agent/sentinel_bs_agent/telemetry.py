from __future__ import annotations

import os
import platform
import shutil
from pathlib import Path
from typing import TYPE_CHECKING

from sentinel_bs_shared.protocol import HostConfigSummaryPayload, HostTelemetryPayload

if TYPE_CHECKING:
    from .config import AgentConfigSnapshot

_OS_RELEASE_MAX_BYTES = 8192
_PROC_MAX_BYTES = 32768


def _bounded_text(path: Path, limit: int) -> str:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            return handle.read(limit + 1)[:limit]
    except OSError:
        return ""


def _os_release() -> tuple[str, str]:
    values: dict[str, str] = {}
    for line in _bounded_text(Path("/etc/os-release"), _OS_RELEASE_MAX_BYTES).splitlines():
        if "=" not in line:
            continue
        key, raw = line.split("=", 1)
        if key not in {"NAME", "VERSION_ID"}:
            continue
        value = raw.strip().strip('"').strip("'")[:128]
        values[key] = value
    return values.get("NAME") or platform.system() or "unknown", values.get("VERSION_ID", "")


def _memory() -> tuple[int | None, int | None]:
    values: dict[str, int] = {}
    for line in _bounded_text(Path("/proc/meminfo"), _PROC_MAX_BYTES).splitlines():
        if ":" not in line:
            continue
        key, raw = line.split(":", 1)
        if key not in {"MemTotal", "MemAvailable"}:
            continue
        parts = raw.strip().split()
        if not parts:
            continue
        try:
            values[key] = int(parts[0]) * 1024
        except ValueError:
            continue
    return values.get("MemTotal"), values.get("MemAvailable")


def _uptime_seconds() -> int | None:
    raw = _bounded_text(Path("/proc/uptime"), 256).split()
    if not raw:
        return None
    try:
        return max(0, int(float(raw[0])))
    except ValueError:
        return None


def collect_host_telemetry(config: "AgentConfigSnapshot | None" = None) -> HostTelemetryPayload:
    os_name, os_version = _os_release()
    memory_total, memory_available = _memory()
    try:
        disk = shutil.disk_usage("/")
        storage_total = int(disk.total)
        storage_free = int(disk.free)
    except OSError:
        storage_total = None
        storage_free = None
    cpu_count = os.cpu_count()
    if cpu_count is not None:
        cpu_count = min(4096, max(1, cpu_count))
    config_summary = None
    if config is not None:
        config_summary = HostConfigSummaryPayload(
            config_digest=config.config_digest,
            allowed_command_count=len(config.policy.command_rules),
            allowed_path_count=len(config.policy.file_rules),
            allowed_service_count=len(config.policy.service_rules),
            policy_manager_compatible=config.policy_manager_compatible,
        )
    return HostTelemetryPayload(
        os_name=os_name[:128],
        os_version=os_version[:128],
        kernel_release=(platform.release() or "unknown")[:128],
        architecture=(platform.machine() or "unknown")[:64],
        cpu_count=cpu_count,
        memory_total_bytes=memory_total,
        memory_available_bytes=memory_available,
        storage_total_bytes=storage_total,
        storage_free_bytes=storage_free,
        uptime_seconds=_uptime_seconds(),
        config=config_summary,
    )
