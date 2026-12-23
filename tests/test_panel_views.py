from __future__ import annotations

import importlib
from pathlib import Path

from sentinel_bs_hub.panel.agent_downloads import AgentPackage
from datetime import UTC, datetime, timedelta

import sentinel_bs_hub.panel.views as panel_views
import sentinel_bs_shared.release_runtime as release_runtime
from sentinel_bs_hub.audit import AuditEvent
from sentinel_bs_hub.jobs import JobRecord, JobStatus
from sentinel_bs_hub.panel.views import (
    build_activity_rows,
    build_audit_rows,
    build_dashboard_view,
    build_host_view,
    build_job_rows,
    build_settings_view,
    format_duration,
    format_timestamp,
)


def host(
    host_id: str,
    hostname: str,
    status: str,
    *,
    label: str | None = None,
    capabilities: list[str] | None = None,
    last_seen_at: datetime | None = None,
    config_revision: int = 1,
):
    return {
        "host_id": host_id,
        "hostname": hostname,
        "label": label,
        "agent_version": "0.1.0",
        "status": status,
        "last_seen_at": last_seen_at,
        "capabilities": capabilities or [],
        "capabilities_hash": "hash",
        "config_revision": config_revision,
    }


def job(
    job_id: str,
    host_id: str,
    status: JobStatus,
    *,
    operation: str = "exec",
    duration_ms: int | None = None,
    stdout: str = "",
    stderr: str = "",
    exit_code: int | None = None,
    error_code: str | None = None,
):
    now = datetime(2026, 9, 14, 20, 0, tzinfo=UTC)
    return JobRecord(
        job_id=job_id,
        host_id=host_id,
        operation=operation,
        args_summary={"command": "hostname"},
        status=status,
        created_at=now,
        updated_at=now,
        timeout_seconds=30,
        actor="mcp:test",
        correlation_id=f"corr-{job_id}",
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        truncated=False,
        duration_ms=duration_ms,
        error_code=error_code,
    )


def audit(job_id: str, host_id: str, *, result: str = "success"):
    return AuditEvent(
        timestamp="2026-09-14T20:00:01+00:00",
        actor="mcp:test",
        host_id=host_id,
        operation="exec",
        args_summary={"command": "hostname", "value": "<script>x</script>"},
        job_id=job_id,
        result=result,
        duration_ms=42,
        correlation_id=f"corr-{job_id}",
    )


def test_format_timestamp_and_duration_are_stable():
    assert format_timestamp(datetime(2026, 9, 14, 20, 1, 2, tzinfo=UTC)) == "2026-09-14 20:01:02Z"
    assert format_timestamp("2026-09-14T20:01:02+00:00") == "2026-09-14 20:01:02Z"
    assert format_timestamp(None) == "—"
    assert format_duration(None) == "—"
    assert format_duration(42) == "42 ms"
    assert format_duration(999) == "999 ms"
    assert format_duration(1000) == "1.0 s"
    assert format_duration(1250) == "1.2 s"


def test_dashboard_sorts_status_then_display_name_and_counts_jobs():
    hosts = [
        host("online-z", "zeta", "online"),
        host("offline-b", "beta", "offline"),
        host("reconnect", "gamma", "reconnecting"),
        host("offline-a", "zzz", "offline", label="alpha", capabilities=["exec"]),
        host("disabled", "delta", "disabled"),
        host("revoked", "echo", "revoked"),
    ]
    jobs = [
        job("running", "online-z", JobStatus.RUNNING),
        job("failed", "offline-a", JobStatus.FAILED),
        job("success", "offline-b", JobStatus.SUCCESS),
    ]

    view = build_dashboard_view(hosts, jobs)

    assert [row.host_id for row in view.hosts] == [
        "offline-a",
        "offline-b",
        "reconnect",
        "online-z",
        "disabled",
    ]
    assert [row.host_id for row in view.revoked_hosts] == ["revoked"]
    assert view.total_hosts == 5
    assert view.online_hosts == 1
    assert view.attention_hosts == 3
    assert view.running_jobs == 1
    assert view.failed_jobs == 1
    assert view.hosts[0].display_name == "alpha"
    assert view.hosts[0].capability_count == 1
    assert view.hosts[0].capabilities == ("exec",)
    assert view.hosts[0].status_class == "status-offline"




def test_host_row_exposes_sorted_capabilities_for_native_overflow() -> None:
    h = host(
        "h1",
        "os1.blackserv.eu",
        "online",
        capabilities=["services", "exec", "git", "files", "script_run"],
    )
    row = build_dashboard_view([h], []).hosts[0]
    assert row.capabilities == ("exec", "files", "git", "script_run", "services")
    assert row.capability_count == 5

def test_unknown_status_is_safe_and_sorted_last():
    view = build_dashboard_view(
        [host("weird", "weird", "mystery"), host("online", "online", "online")],
        [],
    )
    assert [row.host_id for row in view.hosts] == ["online", "weird"]
    assert view.hosts[-1].status_class == "status-unknown"


def test_job_rows_use_host_names_and_keep_output_as_plain_text():
    malicious = "<script>alert(1)</script>"
    rows = build_job_rows(
        [job("j1", "h1", JobStatus.FAILED, duration_ms=1250, stdout=malicious, error_code="boom")],
        {"h1": "franek"},
    )
    assert len(rows) == 1
    row = rows[0]
    assert row.host_name == "franek"
    assert row.created_at == "2026-09-14 20:00:00Z"
    assert row.duration == "1.2 s"
    assert row.stdout == malicious
    assert row.error_code == "boom"
    assert row.status_class == "status-failed"


def test_audit_rows_keep_redacted_summary_as_plain_data():
    rows = build_audit_rows([audit("j1", "h1")], {"h1": "franek"})
    row = rows[0]
    assert row.host_name == "franek"
    assert row.timestamp == "2026-09-14 20:00:01Z"
    assert row.args_summary["value"] == "<script>x</script>"
    assert row.duration == "42 ms"


def test_host_detail_contains_capabilities_jobs_and_audit():
    h = host(
        "h1",
        "franek.blackserv.eu",
        "online",
        label="franek",
        capabilities=["git", "exec", "files"],
        last_seen_at=datetime(2026, 9, 14, 20, 5, tzinfo=UTC),
        config_revision=7,
    )
    view = build_host_view(
        h,
        [job("j1", "h1", JobStatus.SUCCESS, duration_ms=15)],
        [audit("j1", "h1")],
    )
    assert view.host.host_id == "h1"
    assert view.host.display_name == "franek"
    assert view.host.last_seen == "2026-09-14 20:05:00Z"
    assert view.host.config_revision == 7
    assert view.capabilities == ("exec", "files", "git")
    assert view.jobs[0].job_id == "j1"
    assert view.audit_events[0].job_id == "j1"
    assert view.activity[0].job_id == "j1"
    assert view.activity[0].source == "job+audit"


def test_host_telemetry_is_compact_and_operator_safe() -> None:
    telemetry = {
        "os_name": "Debian GNU/Linux",
        "os_version": "12",
        "kernel_release": "6.8.12-amd64",
        "architecture": "x86_64",
        "cpu_count": 8,
        "memory_total_bytes": 8 * 1024**3,
        "memory_available_bytes": 3 * 1024**3,
        "storage_total_bytes": 100 * 1024**3,
        "storage_free_bytes": 40 * 1024**3,
        "uptime_seconds": 12345,
    }
    updated = datetime(2026, 9, 21, 0, 45, tzinfo=UTC)
    h = host("h1", "os1.blackserv.eu", "online", label="os1")
    h["telemetry"] = telemetry
    h["telemetry_updated_at"] = updated

    dashboard = build_dashboard_view([h], [], now=updated)
    row = dashboard.hosts[0]
    assert row.os_summary == "Debian GNU/Linux 12 · x86_64"
    assert row.resource_summary == "8 CPU · 3.0 GiB free RAM · 40.0 GiB free disk"

    detail = build_host_view(h, [], [])
    assert detail.telemetry.os_name == "Debian GNU/Linux 12"
    assert detail.telemetry.kernel == "6.8.12-amd64"
    assert detail.telemetry.architecture == "x86_64"
    assert detail.telemetry.cpu == "8 CPU"
    assert detail.telemetry.memory == "3.0 GiB free / 8.0 GiB"
    assert detail.telemetry.storage == "40.0 GiB free / 100.0 GiB"
    assert detail.telemetry.uptime == "3h 25m"
    assert detail.telemetry.updated_at == "2026-09-21 00:45:00Z"
    assert "PATH" not in repr(detail.telemetry)


def test_missing_host_telemetry_uses_single_placeholders() -> None:
    h = host("legacy", "legacy.blackserv.eu", "online")
    dashboard = build_dashboard_view([h], [])
    assert dashboard.hosts[0].os_summary == "—"
    assert dashboard.hosts[0].resource_summary == "—"
    detail = build_host_view(h, [], [])
    assert detail.telemetry.os_name == "—"
    assert detail.telemetry.cpu == "—"
    assert detail.telemetry.memory == "—"
    assert detail.telemetry.storage == "—"
    assert detail.telemetry.uptime == "—"
    assert detail.telemetry.updated_at == "—"


def test_host_control_summary_and_actionable_warnings() -> None:
    now = datetime(2026, 9, 21, 1, 30, tzinfo=UTC)
    h = host("h1", "os1.blackserv.eu", "online", label="os1")
    h["agent_version"] = "0.0.9"
    h["telemetry"] = {
        "os_name": "Debian GNU/Linux",
        "os_version": "12",
        "kernel_release": "6.8.12-amd64",
        "architecture": "x86_64",
        "cpu_count": 8,
        "memory_total_bytes": 8 * 1024**3,
        "memory_available_bytes": 512 * 1024**2,
        "storage_total_bytes": 100 * 1024**3,
        "storage_free_bytes": 5 * 1024**3,
        "uptime_seconds": 12345,
        "config": {
            "config_digest": "ab" * 32,
            "allowed_command_count": 7,
            "allowed_path_count": 4,
            "allowed_service_count": 3,
            "policy_manager_compatible": True,
        },
    }
    h["telemetry_updated_at"] = now - timedelta(seconds=31)

    detail = build_host_view(h, [], [], now=now)
    assert detail.control.config_digest == "abababababab"
    assert detail.control.policy_counts == "7 commands · 4 paths · 3 services"
    assert detail.control.release_state == "Agent 0.0.9 · protocol v1 compatible"
    assert detail.control.policy_manager == "compatible"
    assert "Telemetry is stale" in detail.warnings
    assert "Low available RAM" in detail.warnings
    assert "Low free storage" in detail.warnings
    assert "Agent version is below the supported minimum" in detail.warnings

    dashboard = build_dashboard_view([h], [], now=now)
    assert dashboard.hosts[0].warning_count == 4
    assert dashboard.hosts[0].warning_summary == "4 warnings"


def test_aligned_fresh_host_has_no_warnings() -> None:
    now = datetime(2026, 9, 21, 1, 30, tzinfo=UTC)
    h = host("h1", "os1.blackserv.eu", "online", label="os1")
    h["agent_version"] = "0.1.0"
    h["telemetry"] = {
        "os_name": "Debian GNU/Linux",
        "os_version": "12",
        "kernel_release": "6.8.12-amd64",
        "architecture": "x86_64",
        "cpu_count": 8,
        "memory_total_bytes": 8 * 1024**3,
        "memory_available_bytes": 4 * 1024**3,
        "storage_total_bytes": 100 * 1024**3,
        "storage_free_bytes": 50 * 1024**3,
        "uptime_seconds": 12345,
        "config": {
            "config_digest": "cd" * 32,
            "allowed_command_count": 7,
            "allowed_path_count": 4,
            "allowed_service_count": 3,
            "policy_manager_compatible": True,
        },
    }
    h["telemetry_updated_at"] = now - timedelta(seconds=5)
    detail = build_host_view(h, [], [], now=now)
    assert detail.control.release_state.endswith("protocol v1 compatible")
    assert detail.warnings == ()


def test_service_health_summary_and_warning_are_compact() -> None:
    now = datetime(2026, 9, 21, 1, 30, tzinfo=UTC)
    h = host("h1", "os1.blackserv.eu", "online", label="os1")
    h["agent_version"] = "0.1.0"
    h["telemetry"] = {
        "os_name": "Debian GNU/Linux",
        "os_version": "12",
        "kernel_release": "6.8.12-amd64",
        "architecture": "x86_64",
        "cpu_count": 8,
        "memory_total_bytes": 8 * 1024**3,
        "memory_available_bytes": 4 * 1024**3,
        "storage_total_bytes": 100 * 1024**3,
        "storage_free_bytes": 50 * 1024**3,
        "uptime_seconds": 12345,
        "service_health": {
            "services": [
                {"name": "sentinel-agent", "state": "failed"},
                {"name": "nginx", "state": "active"},
            ],
            "truncated": False,
        },
    }
    h["telemetry_updated_at"] = now

    detail = build_host_view(h, [], [], now=now)
    assert detail.control.service_health == "1/2 active · 1 attention"
    assert [(item.name, item.state) for item in detail.services] == [
        ("sentinel-agent", "failed"),
        ("nginx", "active"),
    ]
    assert detail.warnings == ("Service sentinel-agent is failed",)

    dashboard = build_dashboard_view([h], [], now=now)
    assert dashboard.hosts[0].warning_count == 1


def test_release_sha_drives_update_state_and_warning() -> None:
    now = datetime(2026, 9, 21, 2, 30, tzinfo=UTC)
    h = host("h1", "os1.blackserv.eu", "online", label="os1")
    h["agent_version"] = "0.1.0"
    h["telemetry"] = {
        "os_name": "Debian GNU/Linux",
        "os_version": "12",
        "kernel_release": "6.8.12-amd64",
        "architecture": "x86_64",
        "cpu_count": 8,
        "memory_total_bytes": 8 * 1024**3,
        "memory_available_bytes": 4 * 1024**3,
        "storage_total_bytes": 100 * 1024**3,
        "storage_free_bytes": 50 * 1024**3,
        "uptime_seconds": 12345,
        "release_id": "a" * 40,
    }
    h["telemetry_updated_at"] = now

    detail = build_host_view(
        h,
        [],
        [],
        now=now,
        packages=_packages("b", upgrade_from=("a" * 40,)),
    )
    assert detail.control.release_state == "Agent aaaaaaaaaaaa · Published Agent bbbbbbbbbbbb · update available"
    assert detail.warnings == ("Agent release update available",)

    aligned = build_host_view(
        h,
        [],
        [],
        now=now,
        packages=_packages("a"),
    )
    assert aligned.control.release_state == "Agent aaaaaaaaaaaa · Published Agent aaaaaaaaaaaa · current"
    assert aligned.warnings == ()


def _packages(release, *, upgrade_from=()):
    return {"linux": AgentPackage("linux", Path("linux.tar.gz"), "c" * 64,
                                  "https://agents.example", release * 40,
                                  upgrade_from=upgrade_from)}


def test_hub_only_release_keeps_compatible_and_current_agents_clear(monkeypatch):
    monkeypatch.setattr(panel_views, "HUB_RELEASE_ID", "f" * 40)
    now = datetime.now(UTC)
    agent = host("h1", "active", "online")
    agent["telemetry_updated_at"] = now
    for release in ("a" * 40, "d" * 40):
        agent["telemetry"] = {"release_id": release}
        view = build_host_view(agent, [], [], now=now, packages=_packages("a"))
        assert view.warnings == ()
        assert not view.host.update_available


def test_revoked_hosts_are_only_in_dashboard_history():
    hosts = [host(str(i), f"online-{i}", "online") for i in range(7)]
    hosts.extend((host("offline", "offline", "offline"),
                  host("r1", "revoked-1", "revoked"), host("r2", "revoked-2", "revoked")))
    view = build_dashboard_view(hosts, [])
    assert (view.online_hosts, view.total_hosts, view.attention_hosts) == (7, 8, 1)
    assert {row.host_id for row in view.revoked_hosts} == {"r1", "r2"}
    assert all(row.status != "revoked" for row in view.hosts)


def test_hub_release_identity_uses_running_process_release(monkeypatch) -> None:
    try:
        with monkeypatch.context() as patch:
            patch.setattr(release_runtime, "current_release_id", lambda: "b" * 40)
            patch.setattr(release_runtime, "running_release_id", lambda: "a" * 40)
            reloaded = importlib.reload(panel_views)
            assert reloaded.HUB_RELEASE_ID == "a" * 40
    finally:
        importlib.reload(panel_views)


def test_host_card_view_exposes_truthful_release_policy_and_resource_usage() -> None:
    now = datetime(2026, 10, 3, 12, 0, tzinfo=UTC)
    h = host("h1", "os1.blackserv.eu", "online", label="os1")
    h["telemetry"] = {
        "os_name": "Debian GNU/Linux",
        "os_version": "12",
        "architecture": "x86_64",
        "cpu_count": 8,
        "memory_total_bytes": 8 * 1024**3,
        "memory_available_bytes": 2 * 1024**3,
        "storage_total_bytes": 100 * 1024**3,
        "storage_free_bytes": 40 * 1024**3,
        "release_id": "a" * 40,
        "config": {
            "config_digest": "ab" * 32,
            "allowed_command_count": 7,
            "allowed_path_count": 4,
            "allowed_service_count": 3,
            "policy_manager_compatible": True,
        },
    }
    h["telemetry_updated_at"] = now

    row = build_dashboard_view(
        [h], [], now=now, packages=_packages("a")
    ).hosts[0]

    assert row.release_short == "aaaaaaaaaaaa"
    assert row.update_available is False
    assert row.policy_digest == "abababababab"
    assert row.policy_summary == "7 commands · 4 paths · 3 services"
    assert row.memory_used_percent == 75
    assert row.storage_used_percent == 60
    assert not hasattr(row, "cpu_percent")


def test_host_card_marks_update_available_only_for_fresh_release_mismatch() -> None:
    now = datetime(2026, 10, 3, 12, 0, tzinfo=UTC)
    h = host(
        "h1",
        "os1.blackserv.eu",
        "online",
        label="os1",
        capabilities=["lifecycle_update"],
    )
    h["telemetry"] = {"release_id": "a" * 40}
    h["telemetry_updated_at"] = now

    mismatched = build_dashboard_view(
        [h], [], now=now, packages=_packages("b", upgrade_from=("a" * 40,))
    ).hosts[0]
    aligned = build_dashboard_view(
        [h], [], now=now, packages=_packages("a")
    ).hosts[0]

    assert mismatched.update_available is True
    assert aligned.update_available is False


def test_host_card_resource_usage_is_unknown_when_totals_are_missing_or_zero() -> None:
    h = host("legacy", "legacy.blackserv.eu", "online")
    h["telemetry"] = {
        "memory_total_bytes": 0,
        "memory_available_bytes": 0,
        "storage_free_bytes": 10,
        "config": {},
    }

    row = build_dashboard_view([h], []).hosts[0]

    assert row.release_short == "—"
    assert row.policy_digest == "—"
    assert row.policy_summary == "—"
    assert row.memory_used_percent is None
    assert row.storage_used_percent is None



def test_activity_pairs_job_and_audit_only_by_real_job_id_and_sorts_newest_first() -> None:
    older = job("j1", "h1", JobStatus.SUCCESS, duration_ms=15, stdout="ok")
    newer_time = datetime(2026, 9, 14, 20, 2, tzinfo=UTC)
    newer = JobRecord(
        job_id="j2",
        host_id="h1",
        operation="exec",
        args_summary={"command": "hostname"},
        status=JobStatus.FAILED,
        created_at=newer_time,
        updated_at=newer_time,
        timeout_seconds=30,
        actor="mcp:test",
        correlation_id="corr-j2",
        stderr="boom",
        duration_ms=25,
        error_code="failed",
    )
    paired_audit = audit("j1", "h1")
    unpaired_audit = AuditEvent(
        timestamp="2026-09-14T20:03:00+00:00",
        actor="panel:owner",
        host_id="h1",
        operation="policy_apply",
        args_summary={"risk": "high_risk"},
        job_id="policy-1",
        result="success",
        duration_ms=50,
        correlation_id="corr-policy-1",
    )

    rows = build_activity_rows(
        [older, newer],
        [paired_audit, unpaired_audit],
        {"h1": "os1"},
    )

    assert [row.job_id for row in rows] == ["policy-1", "j2", "j1"]
    assert rows[0].source == "audit"
    assert rows[1].source == "job"
    assert rows[2].source == "job+audit"
    assert rows[2].actor == "mcp:test"
    assert rows[2].stdout == "ok"
    assert rows[2].args_summary["command"] == "hostname"


def test_activity_failures_only_filters_success_without_fabricating_unpaired_links() -> None:
    failed = job("j-fail", "h1", JobStatus.FAILED, error_code="boom")
    success_audit = audit("audit-only", "h1", result="success")
    failed_audit = AuditEvent(
        timestamp="2026-09-14T20:04:00+00:00",
        actor="panel:owner",
        host_id="h1",
        operation="service",
        args_summary={"service": "nginx"},
        job_id="audit-fail",
        result="failed",
        duration_ms=10,
        correlation_id="different-correlation",
    )

    rows = build_activity_rows(
        [failed],
        [success_audit, failed_audit],
        {"h1": "os1"},
        failures_only=True,
    )

    assert [row.job_id for row in rows] == ["audit-fail", "j-fail"]
    assert all(row.status in {"failed", "timed_out", "cancelled"} for row in rows)
    assert all(row.source != "job+audit" for row in rows)


def test_settings_view_contains_only_safe_runtime_modes() -> None:
    view = build_settings_view(
        policy_manager_mode="enabled",
        operations_enabled=True,
        lifecycle_enabled=True,
        panel_auth_mode="cloudflare-access",
    )
    assert view.hub_version == panel_views.HUB_VERSION
    assert view.hub_release == (panel_views.HUB_RELEASE_ID[:12] if panel_views.HUB_RELEASE_ID else "—")
    assert view.policy_manager_mode == "enabled"
    assert view.operations_state == "available"
    assert view.lifecycle_state == "available"
    assert view.panel_auth_mode == "cloudflare-access"
    assert "aud" not in repr(view).lower()
    assert "secret" not in repr(view).lower()


def test_host_card_marks_fresh_stale_and_last_known_telemetry() -> None:
    now = datetime(2026, 10, 3, 12, 0, tzinfo=UTC)
    fresh = host("fresh", "fresh", "online")
    fresh["telemetry"] = {"cpu_count": 2}
    fresh["telemetry_updated_at"] = now
    stale = host("stale", "stale", "online")
    stale["telemetry"] = {"cpu_count": 2}
    stale["telemetry_updated_at"] = now - timedelta(seconds=45)
    offline = host("offline", "offline", "offline")
    offline["telemetry"] = {"cpu_count": 2}
    offline["telemetry_updated_at"] = now - timedelta(minutes=5)
    missing = host("missing", "missing", "online")

    rows = {row.host_id: row for row in build_dashboard_view([fresh, stale, offline, missing], [], now=now).hosts}

    assert rows["fresh"].telemetry_state == "fresh"
    assert rows["fresh"].telemetry_label == "Telemetry fresh"
    assert rows["stale"].telemetry_state == "stale"
    assert rows["stale"].telemetry_label == "Telemetry stale"
    assert rows["offline"].telemetry_state == "last-known"
    assert rows["offline"].telemetry_label == "Last known telemetry"
    assert rows["missing"].telemetry_state == "unavailable"
    assert rows["missing"].telemetry_label == "Telemetry unavailable"


def test_stale_and_offline_host_cards_hide_telemetry_derived_values() -> None:
    now = datetime(2026, 10, 3, 12, 0, tzinfo=UTC)
    rich = {
        "os_name": "Debian GNU/Linux",
        "os_version": "12",
        "architecture": "x86_64",
        "cpu_count": 8,
        "memory_total_bytes": 8 * 1024**3,
        "memory_available_bytes": 2 * 1024**3,
        "storage_total_bytes": 100 * 1024**3,
        "storage_free_bytes": 40 * 1024**3,
        "release_id": "a" * 40,
        "config": {
            "config_digest": "b" * 64,
            "allowed_command_count": 7,
            "allowed_path_count": 4,
            "allowed_service_count": 3,
        },
    }
    stale = host("stale-rich", "stale-rich", "online")
    stale["telemetry"] = rich
    stale["telemetry_updated_at"] = now - timedelta(seconds=45)
    offline = host("offline-rich", "offline-rich", "offline")
    offline["telemetry"] = rich
    offline["telemetry_updated_at"] = now - timedelta(seconds=5)

    rows = {row.host_id: row for row in build_dashboard_view([stale, offline], [], now=now).hosts}
    for row in rows.values():
        assert row.os_summary == "—"
        assert row.resource_summary == "—"
        assert row.release_short == "—"
        assert row.policy_digest == "—"
        assert row.policy_summary == "—"
        assert row.memory_used_percent is None
        assert row.storage_used_percent is None


def test_activity_pairs_unique_correlation_without_job_id_or_actor_match() -> None:
    j = job("job-corr", "h1", JobStatus.SUCCESS, stdout="ok")
    event = AuditEvent(
        timestamp="2026-09-14T20:00:01+00:00",
        actor="panel:owner",
        host_id="h1",
        operation="exec",
        args_summary={"command": "hostname"},
        job_id="",
        result="success",
        duration_ms=42,
        correlation_id=j.correlation_id,
    )
    rows = build_activity_rows([j], [event], {"h1": "os1"})
    assert len(rows) == 1
    assert rows[0].source == "job+audit"
    assert rows[0].job_id == "job-corr"
    assert rows[0].correlation_id == j.correlation_id


def test_activity_does_not_pair_ambiguous_correlation_only_evidence() -> None:
    j = job("job-ambiguous", "h1", JobStatus.SUCCESS)
    events = [
        AuditEvent(
            timestamp=f"2026-09-14T20:00:0{index}+00:00",
            actor=f"panel:{index}",
            host_id="h1",
            operation="exec",
            args_summary={"index": index},
            job_id="",
            result="success",
            duration_ms=index,
            correlation_id=j.correlation_id,
        )
        for index in (1, 2)
    ]
    rows = build_activity_rows([j], events, {"h1": "os1"})
    assert len(rows) == 3
    assert sum(row.source == "job" for row in rows) == 1
    assert sum(row.source == "audit" for row in rows) == 2


def test_windows_config_status_distinguishes_runtime_editor_from_linux_policy():
    h = host("h1", "DELL", "online")
    h["telemetry"] = {
        "os_name": "Windows",
        "config": {"policy_manager_compatible": False},
    }
    assert build_host_view(h, [], []).control.policy_manager == "Windows YAML unavailable"
    assert build_host_view(h, [], [], windows_config_mode="read").control.policy_manager == "Windows YAML (read-only)"
    assert build_host_view(h, [], [], windows_config_mode="write").control.policy_manager == "Windows YAML (write supported)"
    h["status"] = "offline"
    assert build_host_view(h, [], [], windows_config_mode="write").control.policy_manager == "Windows YAML unavailable"


def test_non_windows_policy_status_unchanged():
    h = host("h1", "linux", "online")
    h["telemetry"] = {"os_name": "Linux", "config": {"policy_manager_compatible": True}}
    assert build_host_view(h, [], []).control.policy_manager == "compatible"
    assert build_host_view(h, [], [], windows_config_mode="write").control.policy_manager == "compatible"
    h["telemetry"]["config"]["policy_manager_compatible"] = False
    assert build_host_view(h, [], []).control.policy_manager == "incompatible"


def test_windows_config_mode_requires_negotiated_windows_read_and_save():
    from types import SimpleNamespace
    from sentinel_bs_hub.panel.routes import _windows_config_mode
    class Sessions:
        features = set()
        def supports(self, host_id, feature):
            return host_id == "h1" and feature in self.features
    sessions = Sessions()
    backend = SimpleNamespace(service=SimpleNamespace(sessions=sessions))
    assert _windows_config_mode(None, "h1") is None
    assert _windows_config_mode(backend, "h1") is None
    sessions.features = {"runtime_config_save_v1"}
    assert _windows_config_mode(backend, "h1") is None
    sessions.features = {"windows_runtime_config_v1"}
    assert _windows_config_mode(backend, "h1") == "read"
    sessions.features.add("runtime_config_save_v1")
    assert _windows_config_mode(backend, "h1") == "write"
    assert _windows_config_mode(backend, "another-host") is None
