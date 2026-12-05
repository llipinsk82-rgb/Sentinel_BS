"""Windows-native public telemetry using the existing Hub protocol."""
from __future__ import annotations

import ctypes
import json
import os
import platform
import re
import shutil
import sys
from ctypes import wintypes
from pathlib import Path

from sentinel_bs_shared.protocol import HostConfigSummaryPayload, HostTelemetryPayload


class _MemoryStatus(ctypes.Structure):
    _fields_ = [
        ("length", wintypes.DWORD),
        ("load", wintypes.DWORD),
        *[(name, ctypes.c_ulonglong) for name in (
            "total_phys", "avail_phys", "total_page", "avail_page",
            "total_virtual", "avail_virtual", "avail_extended_virtual",
        )],
    ]


def _memory_uptime():
    if os.name != "nt":
        return None, None, None
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(_MemoryStatus)]
    kernel.GlobalMemoryStatusEx.restype = wintypes.BOOL
    kernel.GetTickCount64.argtypes = []
    kernel.GetTickCount64.restype = ctypes.c_ulonglong
    memory = _MemoryStatus()
    memory.length = ctypes.sizeof(memory)
    if kernel.GlobalMemoryStatusEx(ctypes.byref(memory)):
        total, available = int(memory.total_phys), int(memory.avail_phys)
    else:
        total, available = None, None
    return total, available, int(kernel.GetTickCount64() // 1000)


def running_windows_release(executable: Path | None = None) -> str | None:
    try:
        runtime = Path(executable or sys.executable).resolve(strict=True)
        release = runtime.parent.parent
        if runtime.name.lower() != "python.exe" or runtime.parent.name != "runtime" or release.parent.name != "releases":
            return None
        if not re.fullmatch(r"[0-9a-f]{40}", release.name):
            return None
        manifest = release / "release.json"
        with manifest.open("rb") as handle:
            data = json.loads(handle.read(2_097_153))
        if data.get("platform") != "windows-x86_64" or data.get("release_id") != release.name:
            return None
        return release.name
    except (OSError, ValueError, TypeError, AttributeError):
        return None


def collect_host_telemetry(
    config=None, *, lifecycle_confirmed_release_id: str | None = None
) -> HostTelemetryPayload:
    total, available, uptime = _memory_uptime()
    try:
        drive = Path(os.environ.get("SystemRoot", str(Path(sys.executable).anchor))).anchor
        disk = shutil.disk_usage(drive or "/")
        disk_total, disk_free = disk.total, disk.free
    except OSError:
        disk_total, disk_free = None, None
    summary = None
    if config is not None:
        summary = HostConfigSummaryPayload(
            allowed_command_count=len(config.policy.command_rules),
            allowed_path_count=len(config.policy.file_rules),
            allowed_service_count=len(config.policy.service_rules),
            policy_manager_compatible=False,
        )
    count = os.cpu_count()
    return HostTelemetryPayload(
        os_name=(platform.system() or "unknown")[:128],
        os_version=(platform.version() or "")[:128],
        kernel_release=(platform.release() or "unknown")[:128],
        architecture=(platform.machine() or "unknown")[:64],
        cpu_count=min(4096, max(1, count)) if count is not None else None,
        memory_total_bytes=total,
        memory_available_bytes=available,
        storage_total_bytes=disk_total,
        storage_free_bytes=disk_free,
        uptime_seconds=uptime,
        release_id=running_windows_release(),
        lifecycle_confirmed_release_id=lifecycle_confirmed_release_id,
        config=summary,
    )
