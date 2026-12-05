from __future__ import annotations

import asyncio
import os
import platform
import shutil
from pathlib import Path
from typing import TYPE_CHECKING

from sentinel_bs_shared.protocol import (
    HostConfigSummaryPayload,
    HostServiceHealthPayload,
    HostServiceStatePayload,
    HostTelemetryPayload,
)
from sentinel_bs_shared.release_runtime import running_release_id

from .executor import OperationExecutor, OperationRequest, PrivilegedClient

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


_SERVICE_HEALTH_LIMIT = 16
_SERVICE_HEALTH_CONCURRENCY = 8
_SERVICE_HEALTH_STATES = frozenset(
    {
        "active",
        "inactive",
        "failed",
        "activating",
        "deactivating",
        "reloading",
        "maintenance",
        "refreshing",
    }
)


async def collect_service_health(
    config: "AgentConfigSnapshot",
    privileged_client: PrivilegedClient,
) -> HostServiceHealthPayload:
    if "services" not in config.policy.capabilities:
        return HostServiceHealthPayload()
    rules = sorted(
        (rule for rule in config.policy.service_rules if "is-active" in rule.actions),
        key=lambda rule: rule.name,
    )
    selected = rules[:_SERVICE_HEALTH_LIMIT]
    executor = OperationExecutor(config.policy, privileged_client=privileged_client)
    semaphore = asyncio.Semaphore(_SERVICE_HEALTH_CONCURRENCY)

    async def check(rule) -> HostServiceStatePayload:
        async with semaphore:
            result = await executor.execute(
                OperationRequest(
                    operation="service",
                    args={"service": rule.name, "action": "is-active"},
                    timeout_seconds=3,
                )
            )
        first_line = result.stdout.strip().splitlines()[:1]
        state = first_line[0].strip().lower() if first_line else "unknown"
        if state not in _SERVICE_HEALTH_STATES:
            state = "unknown"
        return HostServiceStatePayload(name=rule.name[:128], state=state)

    services = list(await asyncio.gather(*(check(rule) for rule in selected)))
    return HostServiceHealthPayload(
        services=services,
        truncated=len(rules) > len(selected),
    )


def collect_host_telemetry(
    config: "AgentConfigSnapshot | None" = None,
    *,
    service_health: HostServiceHealthPayload | None = None,
    lifecycle_confirmed_release_id: str | None = None,
) -> HostTelemetryPayload:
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
        release_id=running_release_id(),
        lifecycle_confirmed_release_id=lifecycle_confirmed_release_id,
        config=config_summary,
        service_health=service_health,
    )
