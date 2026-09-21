from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Mapping, Sequence

from ..audit import AuditEvent
from ..jobs import JobRecord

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
    config_revision: int
    os_summary: str
    resource_summary: str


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
class DashboardView:
    total_hosts: int
    online_hosts: int
    attention_hosts: int
    running_jobs: int
    failed_jobs: int
    hosts: tuple[HostRowView, ...]


@dataclass(frozen=True, slots=True)
class HostDetailView:
    host: HostRowView
    telemetry: HostTelemetryView
    capabilities: tuple[str, ...]
    jobs: tuple[JobRowView, ...]
    audit_events: tuple[AuditRowView, ...]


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


def _gib(value: object) -> str:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        return "—"
    return f"{value / 1024**3:.1f} GiB"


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


def _host_row(host: Mapping[str, object]) -> HostRowView:
    label = host.get("label")
    label_text = str(label) if label not in {None, ""} else None
    hostname = str(host.get("hostname") or "—")
    status = str(host.get("status") or "unknown")
    capabilities = host.get("capabilities")
    capability_count = len(capabilities) if isinstance(capabilities, list) else 0
    config_revision = host.get("config_revision")
    telemetry = _telemetry_mapping(host)
    os_name = str(telemetry.get("os_name") or "—")
    os_version = str(telemetry.get("os_version") or "")
    architecture = str(telemetry.get("architecture") or "—")
    cpu_count = telemetry.get("cpu_count")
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
        f"{cpu_summary} · {_gib(telemetry.get('memory_available_bytes'))} free RAM · "
        f"{_gib(telemetry.get('storage_free_bytes'))} free disk"
        if telemetry
        else "—"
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
        config_revision=int(config_revision) if isinstance(config_revision, int) else 1,
        os_summary=os_summary,
        resource_summary=resource_summary,
    )


def _host_sort_key(row: HostRowView) -> tuple[int, str, str]:
    return (
        _STATUS_PRIORITY.get(row.status, 99),
        row.display_name.casefold(),
        row.hostname.casefold(),
    )


def build_dashboard_view(
    hosts: Sequence[Mapping[str, object]], jobs: Sequence[JobRecord]
) -> DashboardView:
    rows = tuple(sorted((_host_row(host) for host in hosts), key=_host_sort_key))
    return DashboardView(
        total_hosts=len(rows),
        online_hosts=sum(row.status == "online" for row in rows),
        attention_hosts=sum(row.status in {"offline", "reconnecting"} for row in rows),
        running_jobs=sum(job.status.value == "running" for job in jobs),
        failed_jobs=sum(job.status.value == "failed" for job in jobs),
        hosts=rows,
    )


def build_job_rows(
    jobs: Sequence[JobRecord], host_names: Mapping[str, str]
) -> list[JobRowView]:
    return [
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
            stdout=job.stdout,
            stderr=job.stderr,
            truncated=job.truncated,
        )
        for job in jobs
    ]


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


def build_host_view(
    host: Mapping[str, object],
    jobs: Sequence[JobRecord],
    audit_events: Sequence[AuditEvent],
) -> HostDetailView:
    row = _host_row(host)
    capabilities = host.get("capabilities")
    normalized_caps = tuple(sorted(str(item) for item in capabilities)) if isinstance(capabilities, list) else ()
    names = {row.host_id: row.display_name}
    return HostDetailView(
        host=row,
        telemetry=_telemetry_view(host),
        capabilities=normalized_caps,
        jobs=tuple(build_job_rows(jobs, names)),
        audit_events=tuple(build_audit_rows(audit_events, names)),
    )
