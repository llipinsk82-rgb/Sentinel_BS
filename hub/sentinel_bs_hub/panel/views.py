from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Mapping, Sequence

from .. import __version__ as HUB_VERSION
from ..audit import AuditEvent
from ..jobs import JobRecord
from sentinel_bs_shared.protocol import PROTOCOL_VERSION
from sentinel_bs_shared.release_runtime import running_release_id
from .agent_downloads import AgentPackage

HUB_RELEASE_ID = running_release_id()
MINIMUM_AGENT_VERSION = "0.1.0"

_STATUS_PRIORITY = {
    "offline": 0,
    "reconnecting": 1,
    "online": 2,
    "disabled": 3,
    "revoked": 4,
}
_STATUS_CLASS = {
    "online": "status-online",
    "reconnecting": "status-reconnecting",
    "offline": "status-offline",
    "disabled": "status-disabled",
    "revoked": "status-revoked",
    "queued": "status-queued",
    "dispatched": "status-dispatched",
    "running": "status-running",
    "success": "status-success",
    "failed": "status-failed",
    "timed_out": "status-timed-out",
    "cancelled": "status-cancelled",
}


@dataclass(frozen=True, slots=True)
class HostRowView:
    host_id: str
    display_name: str
    label: str | None
    hostname: str
    status: str
    status_class: str
    agent_version: str
    last_seen: str
    capability_count: int
    capabilities: tuple[str, ...]
    config_revision: int
    os_summary: str
    resource_summary: str
    release_short: str
    update_available: bool
    policy_digest: str
    policy_summary: str
    memory_used_percent: int | None
    storage_used_percent: int | None
    telemetry_state: str
    telemetry_label: str
    warning_count: int
    warning_summary: str


@dataclass(frozen=True, slots=True)
class HostTelemetryView:
    os_name: str
    kernel: str
    architecture: str
    cpu: str
    memory: str
    storage: str
    uptime: str
    updated_at: str


@dataclass(frozen=True, slots=True)
class HostControlView:
    config_digest: str
    policy_counts: str
    policy_manager: str
    release_state: str
    service_health: str


@dataclass(frozen=True, slots=True)
class HostServiceView:
    name: str
    state: str


@dataclass(frozen=True, slots=True)
class JobRowView:
    job_id: str
    host_id: str
    host_name: str
    operation: str
    status: str
    status_class: str
    created_at: str
    duration: str
    exit_code: int | None
    error_code: str | None
    correlation_id: str
    stdout: str
    stderr: str
    truncated: bool
    live_state: str
    stage: str
    percent: str
    eta: str
    speed: str
    bytes_progress: str
    queue_wait: str
    execution_time: str
    last_activity: str


@dataclass(frozen=True, slots=True)
class AuditRowView:
    timestamp: str
    actor: str
    host_id: str
    host_name: str
    operation: str
    result: str
    status_class: str
    duration: str
    job_id: str
    correlation_id: str
    args_summary: dict[str, Any]


@dataclass(frozen=True, slots=True)
class ActivityRowView:
    timestamp: str
    source: str
    actor: str
    host_id: str
    host_name: str
    operation: str
    status: str
    status_class: str
    duration: str
    job_id: str
    correlation_id: str
    args_summary: dict[str, Any]
    stdout: str
    stderr: str
    truncated: bool


@dataclass(frozen=True, slots=True)
class SettingsView:
    hub_version: str
    hub_release: str
    policy_manager_mode: str
    operations_state: str
    lifecycle_state: str
    panel_auth_mode: str


@dataclass(frozen=True, slots=True)
class DashboardView:
    total_hosts: int
    online_hosts: int
    attention_hosts: int
    running_jobs: int
    failed_jobs: int
    hosts: tuple[HostRowView, ...]
    revoked_hosts: tuple[HostRowView, ...] = ()


@dataclass(frozen=True, slots=True)
class HostDetailView:
    host: HostRowView
    telemetry: HostTelemetryView
    control: HostControlView
    services: tuple[HostServiceView, ...]
    warnings: tuple[str, ...]
    capabilities: tuple[str, ...]
    jobs: tuple[JobRowView, ...]
    audit_events: tuple[AuditRowView, ...]
    activity: tuple[ActivityRowView, ...]


def format_timestamp(value: datetime | str | None) -> str:
    if value is None:
        return "—"
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return value
    else:
        parsed = value
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%SZ")


def format_duration(duration_ms: int | None) -> str:
    if duration_ms is None:
        return "—"
    if duration_ms < 1000:
        return f"{duration_ms} ms"
    return f"{duration_ms / 1000:.1f} s"


def _status_class(status: str) -> str:
    return _STATUS_CLASS.get(status, "status-unknown")


def _telemetry_mapping(host: Mapping[str, object]) -> Mapping[str, object]:
    value = host.get("telemetry")
    return value if isinstance(value, Mapping) else {}


def _config_mapping(host: Mapping[str, object]) -> Mapping[str, object]:
    value = _telemetry_mapping(host).get("config")
    return value if isinstance(value, Mapping) else {}


def _as_utc_datetime(value: object) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _gib(value: object) -> str:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        return "—"
    return f"{value / 1024**3:.1f} GiB"


def _used_percent(total: object, available: object) -> int | None:
    if (
        not isinstance(total, int)
        or isinstance(total, bool)
        or total <= 0
        or not isinstance(available, int)
        or isinstance(available, bool)
        or available < 0
        or available > total
    ):
        return None
    return int(round((total - available) * 100 / total))


def _uptime(value: object) -> str:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        return "—"
    days, remainder = divmod(value, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes = remainder // 60
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"


def _service_views(host: Mapping[str, object]) -> tuple[HostServiceView, ...]:
    health = _telemetry_mapping(host).get("service_health")
    if not isinstance(health, Mapping):
        return ()
    raw_services = health.get("services")
    if not isinstance(raw_services, list):
        return ()
    services: list[HostServiceView] = []
    for item in raw_services[:16]:
        if not isinstance(item, Mapping):
            continue
        name = item.get("name")
        state = item.get("state")
        if isinstance(name, str) and name and isinstance(state, str) and state:
            services.append(HostServiceView(name=name, state=state))
    return tuple(services)


def _expected_inactive_service(host: Mapping[str, object], name: str) -> bool:
    """Only suppress explicitly configured inactive services on this host."""
    try:
        expectations = json.loads(os.environ.get("SENTINEL_BS_EXPECTED_INACTIVE_SERVICES", "{}"))
    except (ValueError, TypeError):
        return False
    if not isinstance(expectations, dict):
        return False
    services = expectations.get(str(host.get("host_id") or ""))
    return isinstance(services, list) and name in services


def _service_health_summary(host: Mapping[str, object]) -> str:
    services = _service_views(host)
    if not services:
        return "—"
    active = sum(item.state == "active" for item in services)
    attention = sum(
        item.state != "active" and not (
            item.state == "inactive" and _expected_inactive_service(host, item.name)
        ) for item in services
    )
    summary = f"{active}/{len(services)} active"
    if attention:
        summary += f" · {attention} attention"
    health = _telemetry_mapping(host).get("service_health")
    if isinstance(health, Mapping) and health.get("truncated") is True:
        summary += " · truncated"
    return summary


def _agent_release_state(
    host: Mapping[str, object], package: AgentPackage | None,
) -> tuple[str, str | None]:
    release = _telemetry_mapping(host).get("release_id")
    if host.get("status") == "online":
        # A live session has already passed Envelope's wire-version validation.
        state = f"protocol v{PROTOCOL_VERSION} compatible"
    else:
        state = "compatibility unverified"
    if package and release:
        if release == package.release_id:
            state = "current"
        elif release in package.upgrade_from:
            return "update available", "Agent release update available"
    # The package version is independent of the Hub build revision. Only a
    # known older version is actionable when release precedence is unavailable.
    version = host.get("agent_version")
    if isinstance(version, str) and re.fullmatch(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}", version):
        if tuple(map(int, version.split("."))) < tuple(map(int, MINIMUM_AGENT_VERSION.split("."))):
            return state, "Agent version is below the supported minimum"
    return state, None


def _agent_package(host, packages: Mapping[str, AgentPackage] | None) -> AgentPackage | None:
    os_name = str(_telemetry_mapping(host).get("os_name") or "").casefold()
    platform = "windows" if os_name.startswith("windows") else "linux"
    return packages.get(platform) if packages else None


def _control_view(
    host: Mapping[str, object],
    package: AgentPackage | None,
    windows_config_mode: str | None = None,
) -> HostControlView:
    config = _config_mapping(host)
    digest = config.get("config_digest")
    digest_short = str(digest)[:12] if isinstance(digest, str) and digest else "—"
    commands = config.get("allowed_command_count")
    paths = config.get("allowed_path_count")
    services = config.get("allowed_service_count")
    if all(isinstance(value, int) and not isinstance(value, bool) for value in (commands, paths, services)):
        policy_counts = f"{commands} commands · {paths} paths · {services} services"
    else:
        policy_counts = "—"
    compatible = config.get("policy_manager_compatible")
    policy_manager = "compatible" if compatible is True else ("incompatible" if compatible is False else "—")
    telemetry = _telemetry_mapping(host)
    if str(telemetry.get("os_name") or "").casefold() == "windows":
        # The Linux root-attested policy flag is not the Windows runtime
        # editor. Report negotiated support, not authorization to save.
        policy_manager = "Windows YAML unavailable"
        if host.get("status") == "online":
            if windows_config_mode == "write":
                policy_manager = "Windows YAML (write supported)"
            elif windows_config_mode == "read":
                policy_manager = "Windows YAML (read-only)"
    release = telemetry.get("release_id")
    agent = release[:12] if isinstance(release, str) else str(host.get("agent_version") or "—")
    state, _warning = _agent_release_state(host, package)
    target = f" · Published Agent {package.release_id[:12]}" if package else ""
    release_state = f"Agent {agent}{target} · {state}"
    return HostControlView(
        config_digest=digest_short,
        policy_counts=policy_counts,
        policy_manager=policy_manager,
        release_state=release_state,
        service_health=_service_health_summary(host),
    )


def _host_warnings(
    host: Mapping[str, object],
    *,
    now: datetime,
    package: AgentPackage | None,
) -> tuple[str, ...]:
    warnings: list[str] = []
    telemetry = _telemetry_mapping(host)
    updated_at = _as_utc_datetime(host.get("telemetry_updated_at"))
    if str(host.get("status") or "unknown") == "online":
        if updated_at is None:
            warnings.append("Telemetry is unavailable")
        elif (now - updated_at).total_seconds() > 30:
            warnings.append("Telemetry is stale")
    total_ram = telemetry.get("memory_total_bytes")
    free_ram = telemetry.get("memory_available_bytes")
    if (
        isinstance(total_ram, int)
        and not isinstance(total_ram, bool)
        and total_ram > 0
        and isinstance(free_ram, int)
        and not isinstance(free_ram, bool)
        and free_ram / total_ram < 0.10
    ):
        warnings.append("Low available RAM")
    total_storage = telemetry.get("storage_total_bytes")
    free_storage = telemetry.get("storage_free_bytes")
    if (
        isinstance(total_storage, int)
        and not isinstance(total_storage, bool)
        and total_storage > 0
        and isinstance(free_storage, int)
        and not isinstance(free_storage, bool)
        and free_storage / total_storage < 0.10
    ):
        warnings.append("Low free storage")
    _state, release_warning = _agent_release_state(host, package)
    if release_warning:
        warnings.append(release_warning)
    for service in _service_views(host):
        if service.state != "active" and not (
            service.state == "inactive" and _expected_inactive_service(host, service.name)
        ):
            warnings.append(f"Service {service.name} is {service.state}")
    return tuple(warnings)


def _telemetry_view(host: Mapping[str, object]) -> HostTelemetryView:
    telemetry = _telemetry_mapping(host)
    if not telemetry:
        return HostTelemetryView(
            os_name="—",
            kernel="—",
            architecture="—",
            cpu="—",
            memory="—",
            storage="—",
            uptime="—",
            updated_at="—",
        )
    os_name = str(telemetry.get("os_name") or "—")
    os_version = str(telemetry.get("os_version") or "")
    cpu_count = telemetry.get("cpu_count")
    return HostTelemetryView(
        os_name=(f"{os_name} {os_version}".strip() if os_name != "—" else "—"),
        kernel=str(telemetry.get("kernel_release") or "—"),
        architecture=str(telemetry.get("architecture") or "—"),
        cpu=(f"{cpu_count} CPU" if isinstance(cpu_count, int) and not isinstance(cpu_count, bool) else "—"),
        memory=f"{_gib(telemetry.get('memory_available_bytes'))} free / {_gib(telemetry.get('memory_total_bytes'))}",
        storage=f"{_gib(telemetry.get('storage_free_bytes'))} free / {_gib(telemetry.get('storage_total_bytes'))}",
        uptime=_uptime(telemetry.get("uptime_seconds")),
        updated_at=format_timestamp(host.get("telemetry_updated_at")),  # type: ignore[arg-type]
    )


def _telemetry_freshness(host: Mapping[str, object], *, now: datetime) -> tuple[str, str]:
    telemetry = _telemetry_mapping(host)
    if not telemetry:
        return "unavailable", "Telemetry unavailable"
    status = str(host.get("status") or "unknown")
    updated_at = _as_utc_datetime(host.get("telemetry_updated_at"))
    if status != "online":
        return "last-known", "Last known telemetry"
    if updated_at is None:
        return "unavailable", "Telemetry unavailable"
    if (now - updated_at).total_seconds() > 30:
        return "stale", "Telemetry stale"
    return "fresh", "Telemetry fresh"


def _host_row(
    host: Mapping[str, object],
    *,
    now: datetime,
    package: AgentPackage | None,
) -> HostRowView:
    label = host.get("label")
    label_text = str(label) if label not in {None, ""} else None
    hostname = str(host.get("hostname") or "—")
    status = str(host.get("status") or "unknown")
    raw_capabilities = host.get("capabilities")
    capabilities = tuple(sorted(str(item) for item in raw_capabilities if isinstance(item, str))) if isinstance(raw_capabilities, list) else ()
    capability_count = len(capabilities)
    config_revision = host.get("config_revision")
    telemetry = _telemetry_mapping(host)
    telemetry_state, telemetry_label = _telemetry_freshness(host, now=now)
    card_telemetry = telemetry if telemetry_state == "fresh" else {}
    os_name = str(card_telemetry.get("os_name") or "—")
    os_version = str(card_telemetry.get("os_version") or "")
    architecture = str(card_telemetry.get("architecture") or "—")
    cpu_count = card_telemetry.get("cpu_count")
    os_summary = (
        f"{os_name} {os_version} · {architecture}".replace("  ", " ").strip()
        if os_name != "—"
        else "—"
    )
    cpu_summary = (
        f"{cpu_count} CPU"
        if isinstance(cpu_count, int) and not isinstance(cpu_count, bool)
        else "— CPU"
    )
    resource_summary = (
        f"{cpu_summary} · {_gib(card_telemetry.get('memory_available_bytes'))} free RAM · "
        f"{_gib(card_telemetry.get('storage_free_bytes'))} free disk"
        if card_telemetry
        else "—"
    )
    config = _config_mapping(host) if telemetry_state == "fresh" else {}
    release_id = card_telemetry.get("release_id")
    release_short = release_id[:12] if isinstance(release_id, str) and release_id else "—"
    update_available = bool(card_telemetry and _agent_release_state(host, package)[0] == "update available")
    config_digest = config.get("config_digest")
    policy_digest = config_digest[:12] if isinstance(config_digest, str) and config_digest else "—"
    policy_values = (
        config.get("allowed_command_count"),
        config.get("allowed_path_count"),
        config.get("allowed_service_count"),
    )
    policy_summary = (
        f"{policy_values[0]} commands · {policy_values[1]} paths · {policy_values[2]} services"
        if all(isinstance(value, int) and not isinstance(value, bool) for value in policy_values)
        else "—"
    )
    warnings = _host_warnings(
        host,
        now=now,
        package=package,
    )
    return HostRowView(
        host_id=str(host.get("host_id") or ""),
        display_name=label_text or hostname,
        label=label_text,
        hostname=hostname,
        status=status,
        status_class=_status_class(status),
        agent_version=str(host.get("agent_version") or "—"),
        last_seen=format_timestamp(host.get("last_seen_at")),  # type: ignore[arg-type]
        capability_count=capability_count,
        capabilities=capabilities,
        config_revision=int(config_revision) if isinstance(config_revision, int) else 1,
        os_summary=os_summary,
        resource_summary=resource_summary,
        release_short=release_short,
        update_available=update_available,
        policy_digest=policy_digest,
        policy_summary=policy_summary,
        memory_used_percent=_used_percent(card_telemetry.get("memory_total_bytes"), card_telemetry.get("memory_available_bytes")),
        storage_used_percent=_used_percent(card_telemetry.get("storage_total_bytes"), card_telemetry.get("storage_free_bytes")),
        telemetry_state=telemetry_state,
        telemetry_label=telemetry_label,
        warning_count=len(warnings),
        warning_summary=("No warnings" if not warnings else ("1 warning" if len(warnings) == 1 else f"{len(warnings)} warnings")),
    )


def _host_sort_key(row: HostRowView) -> tuple[int, str, str]:
    return (
        _STATUS_PRIORITY.get(row.status, 99),
        row.display_name.casefold(),
        row.hostname.casefold(),
    )


def build_settings_view(
    *,
    policy_manager_mode: str,
    operations_enabled: bool,
    lifecycle_enabled: bool,
    panel_auth_mode: str,
) -> SettingsView:
    return SettingsView(
        hub_version=HUB_VERSION,
        hub_release=HUB_RELEASE_ID[:12] if HUB_RELEASE_ID else "—",
        policy_manager_mode=policy_manager_mode,
        operations_state="available" if operations_enabled else "unavailable",
        lifecycle_state="available" if lifecycle_enabled else "unavailable",
        panel_auth_mode=panel_auth_mode,
    )


def build_dashboard_view(
    hosts: Sequence[Mapping[str, object]],
    jobs: Sequence[JobRecord],
    *,
    now: datetime | None = None,
    packages: Mapping[str, AgentPackage] | None = None,
) -> DashboardView:
    current = now or datetime.now(UTC)
    rows = tuple(
        sorted(
            (
                _host_row(
                    host,
                    now=current,
                    package=_agent_package(host, packages),
                )
                for host in hosts
            ),
            key=_host_sort_key,
        )
    )
    active = tuple(row for row in rows if row.status != "revoked")
    return DashboardView(
        total_hosts=len(active),
        online_hosts=sum(row.status == "online" for row in rows),
        attention_hosts=sum(row.status in {"offline", "reconnecting"} for row in rows),
        running_jobs=sum(job.status.value == "running" for job in jobs),
        failed_jobs=sum(job.status.value == "failed" for job in jobs),
        hosts=active,
        revoked_hosts=tuple(row for row in rows if row.status == "revoked"),
    )


def _format_seconds(value: object) -> str:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0:
        return "—"
    seconds = float(value)
    if seconds < 60:
        return f"{seconds:.1f} s"
    minutes, secs = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes}m {secs:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes:02d}m"


def _format_bytes(value: object) -> str:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        return "—"
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    number = float(value)
    unit = units[0]
    for unit in units:
        if number < 1024 or unit == units[-1]:
            break
        number /= 1024
    return f"{number:.1f} {unit}"


def build_job_rows(
    jobs: Sequence[JobRecord],
    host_names: Mapping[str, str],
    *,
    progress_by_job: Mapping[str, Sequence[Mapping[str, object]]] | None = None,
    now: datetime | None = None,
) -> list[JobRowView]:
    current = now or datetime.now(UTC)
    rows: list[JobRowView] = []
    progress_map = progress_by_job or {}
    for job in jobs:
        history = list(progress_map.get(job.job_id, ()))
        progress = history[-1] if history else None
        started = _as_utc_datetime(history[0].get("recorded_at")) if history else None
        last_activity = (
            _as_utc_datetime(progress.get("recorded_at"))
            if progress is not None
            else job.updated_at
        )
        if job.status.value in {"success", "failed", "timed_out", "cancelled"}:
            live_state = "finished"
        elif (
            progress is not None
            and progress.get("suspended") is True
        ) or (
            job.status.value == "running"
            and last_activity is not None
            and (current - last_activity).total_seconds() > 10
        ):
            live_state = "suspended"
        elif job.status.value in {"queued", "dispatched"}:
            live_state = "waiting"
        else:
            live_state = "active"

        if started is not None:
            queue_ms = max(0, int((started - job.created_at).total_seconds() * 1000))
        elif job.status.value in {"queued", "dispatched"}:
            queue_ms = max(0, int((current - job.created_at).total_seconds() * 1000))
        else:
            queue_ms = None

        percent_value = progress.get("percent") if progress is not None else None
        percent = (
            f"{float(percent_value):.1f}%"
            if isinstance(percent_value, (int, float)) and not isinstance(percent_value, bool)
            else "—"
        )
        speed_value = progress.get("speed_bps") if progress is not None else None
        speed = (
            f"{_format_bytes(int(speed_value))}/s"
            if isinstance(speed_value, (int, float)) and not isinstance(speed_value, bool) and speed_value >= 0
            else "—"
        )
        done = progress.get("bytes_done") if progress is not None else None
        total = progress.get("bytes_total") if progress is not None else None
        bytes_progress = (
            f"{_format_bytes(done)} / {_format_bytes(total)}"
            if isinstance(done, int) and isinstance(total, int)
            else (_format_bytes(done) if isinstance(done, int) else "—")
        )
        execution_ms = (
            progress.get("execution_ms")
            if progress is not None
            else job.duration_ms
        )
        rows.append(
            JobRowView(
                job_id=job.job_id,
                host_id=job.host_id,
                host_name=host_names.get(job.host_id, job.host_id),
                operation=job.operation,
                status=job.status.value,
                status_class=_status_class(job.status.value),
                created_at=format_timestamp(job.created_at),
                duration=format_duration(job.duration_ms),
                exit_code=job.exit_code,
                error_code=job.error_code,
                correlation_id=job.correlation_id,
                stdout=(
                    str(progress.get("stdout_tail") or "")
                    if progress is not None and job.status.value not in {"success", "failed", "timed_out", "cancelled"}
                    else job.stdout
                ),
                stderr=(
                    str(progress.get("stderr_tail") or "")
                    if progress is not None and job.status.value not in {"success", "failed", "timed_out", "cancelled"}
                    else job.stderr
                ),
                truncated=job.truncated,
                live_state=live_state,
                stage=str(progress.get("stage") or "—") if progress is not None else "—",
                percent=percent,
                eta=_format_seconds(progress.get("eta_seconds") if progress is not None else None),
                speed=speed,
                bytes_progress=bytes_progress,
                queue_wait=format_duration(queue_ms),
                execution_time=format_duration(
                    int(execution_ms)
                    if isinstance(execution_ms, int) and not isinstance(execution_ms, bool)
                    else None
                ),
                last_activity=format_timestamp(last_activity),
            )
        )
    return rows

def build_audit_rows(
    events: Sequence[AuditEvent], host_names: Mapping[str, str]
) -> list[AuditRowView]:
    return [
        AuditRowView(
            timestamp=format_timestamp(event.timestamp),
            actor=event.actor,
            host_id=event.host_id,
            host_name=host_names.get(event.host_id, event.host_id),
            operation=event.operation,
            result=event.result,
            status_class=_status_class(event.result),
            duration=format_duration(event.duration_ms),
            job_id=event.job_id,
            correlation_id=event.correlation_id,
            args_summary=dict(event.args_summary),
        )
        for event in events
    ]


def build_activity_rows(
    jobs: Sequence[JobRecord],
    events: Sequence[AuditEvent],
    host_names: Mapping[str, str],
    *,
    failures_only: bool = False,
) -> list[ActivityRowView]:
    events_by_job: dict[str, list[AuditEvent]] = {}
    events_by_correlation: dict[str, list[AuditEvent]] = {}
    jobs_by_correlation: dict[tuple[str, str, str], list[JobRecord]] = {}
    for event in events:
        if event.job_id:
            events_by_job.setdefault(event.job_id, []).append(event)
        if event.correlation_id:
            events_by_correlation.setdefault(event.correlation_id, []).append(event)
    for job in jobs:
        if job.correlation_id:
            jobs_by_correlation.setdefault(
                (job.correlation_id, job.host_id, job.operation), []
            ).append(job)

    paired_event_ids: set[int] = set()
    rows: list[tuple[datetime, ActivityRowView]] = []

    for job in jobs:
        exact = [
            event
            for event in events_by_job.get(job.job_id, [])
            if id(event) not in paired_event_ids
            and event.host_id == job.host_id
            and event.operation == job.operation
        ]
        event = exact[0] if len(exact) == 1 else None

        if event is None and job.correlation_id:
            correlation_key = (job.correlation_id, job.host_id, job.operation)
            correlation_jobs = jobs_by_correlation.get(correlation_key, [])
            correlation_events = [
                candidate
                for candidate in events_by_correlation.get(job.correlation_id, [])
                if id(candidate) not in paired_event_ids
                and candidate.host_id == job.host_id
                and candidate.operation == job.operation
                and candidate.job_id in {"", job.job_id}
            ]
            if len(correlation_jobs) == 1 and len(correlation_events) == 1:
                event = correlation_events[0]

        if event is not None:
            paired_event_ids.add(id(event))
            event_time = _as_utc_datetime(event.timestamp) or job.created_at
            sort_time = max(job.created_at.astimezone(UTC), event_time)
            row = ActivityRowView(
                timestamp=format_timestamp(sort_time),
                source="job+audit",
                actor=job.actor,
                host_id=job.host_id,
                host_name=host_names.get(job.host_id, job.host_id),
                operation=job.operation,
                status=job.status.value,
                status_class=_status_class(job.status.value),
                duration=format_duration(job.duration_ms),
                job_id=job.job_id,
                correlation_id=job.correlation_id,
                args_summary=dict(event.args_summary),
                stdout=job.stdout,
                stderr=job.stderr,
                truncated=job.truncated,
            )
        else:
            sort_time = job.created_at.astimezone(UTC)
            row = ActivityRowView(
                timestamp=format_timestamp(sort_time),
                source="job",
                actor=job.actor,
                host_id=job.host_id,
                host_name=host_names.get(job.host_id, job.host_id),
                operation=job.operation,
                status=job.status.value,
                status_class=_status_class(job.status.value),
                duration=format_duration(job.duration_ms),
                job_id=job.job_id,
                correlation_id=job.correlation_id,
                args_summary=dict(job.args_summary),
                stdout=job.stdout,
                stderr=job.stderr,
                truncated=job.truncated,
            )
        rows.append((sort_time, row))

    for event in events:
        if id(event) in paired_event_ids:
            continue
        sort_time = _as_utc_datetime(event.timestamp) or datetime.min.replace(tzinfo=UTC)
        rows.append(
            (
                sort_time,
                ActivityRowView(
                    timestamp=format_timestamp(event.timestamp),
                    source="audit",
                    actor=event.actor,
                    host_id=event.host_id,
                    host_name=host_names.get(event.host_id, event.host_id),
                    operation=event.operation,
                    status=event.result,
                    status_class=_status_class(event.result),
                    duration=format_duration(event.duration_ms),
                    job_id=event.job_id,
                    correlation_id=event.correlation_id,
                    args_summary=dict(event.args_summary),
                    stdout="",
                    stderr="",
                    truncated=False,
                ),
            )
        )

    if failures_only:
        failure_states = {"failed", "timed_out", "cancelled", "error", "denied", "forbidden", "conflict"}
        rows = [(when, row) for when, row in rows if row.status in failure_states]

    rows.sort(key=lambda item: item[0], reverse=True)
    return [row for _, row in rows]


def build_host_view(
    host: Mapping[str, object],
    jobs: Sequence[JobRecord],
    audit_events: Sequence[AuditEvent],
    *,
    now: datetime | None = None,
    packages: Mapping[str, AgentPackage] | None = None,
    windows_config_mode: str | None = None,
) -> HostDetailView:
    current = now or datetime.now(UTC)
    package = _agent_package(host, packages)
    row = _host_row(
        host,
        now=current,
        package=package,
    )
    capabilities = host.get("capabilities")
    normalized_caps = tuple(sorted(str(item) for item in capabilities)) if isinstance(capabilities, list) else ()
    names = {row.host_id: row.display_name}
    return HostDetailView(
        host=row,
        telemetry=_telemetry_view(host),
        control=_control_view(host, package, windows_config_mode),
        services=_service_views(host),
        warnings=_host_warnings(
            host,
            now=current,
            package=package,
        ),
        capabilities=normalized_caps,
        jobs=tuple(build_job_rows(jobs, names)),
        audit_events=tuple(build_audit_rows(audit_events, names)),
        activity=tuple(build_activity_rows(jobs, audit_events, names)[:8]),
    )
