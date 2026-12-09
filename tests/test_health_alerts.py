from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.audit import AuditEvent, AuditLog
from sentinel_bs_hub.health_alerts import HealthMonitor
from sentinel_bs_hub.storage import SQLiteStorage


class Registry:
    def __init__(self, hosts):
        self.hosts = hosts

    def public_hosts(self):
        return self.hosts


def test_health_alerts_persist_deduplicate_and_resolve(tmp_path):
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    now = datetime(2026, 12, 2, 10, tzinfo=UTC)
    host = {"host_id": "h1", "status": "online", "last_seen_at": now,
            "telemetry_updated_at": now, "telemetry": {
                "storage_total_bytes": 1000, "storage_free_bytes": 50,
                "service_health": {"services": [{"name": "app", "state": "failed"}]}
            }}
    registry = Registry([host])
    monitor = HealthMonitor(storage, audit, registry, now_fn=lambda: now)
    monitor.check()
    assert {a["alert_key"] for a in monitor.active()} == {"disk", "service:app"}
    monitor.check()
    # Restarting the monitor must not duplicate a persistent active alert.
    monitor = HealthMonitor(storage, audit, registry, now_fn=lambda: now)
    monitor.check()
    assert len(audit.recent(operation="health_alert")) == 2
    host["telemetry"]["storage_free_bytes"] = 120
    host["telemetry"]["service_health"] = {"services": [], "truncated": True}
    monitor.check()
    assert len(monitor.active()) == 2
    host["status"] = "reconnecting"
    host["last_seen_at"] = now - timedelta(seconds=61)
    monitor.check()
    assert len(monitor.active()) == 2
    host["status"] = "offline"
    monitor.check()
    assert {a["alert_key"] for a in monitor.active()} == {"disk", "service:app", "unreachable"}
    host["status"] = "online"
    host["last_seen_at"] = now
    host["telemetry_updated_at"] = now - timedelta(seconds=61)
    host["telemetry"]["storage_free_bytes"] = 200
    monitor.check()
    assert {a["alert_key"] for a in monitor.active()} == {"disk", "service:app"}
    host["telemetry_updated_at"] = now
    host["telemetry"]["service_health"] = {"services": [{"name": "app", "state": "active"}]}
    monitor.check()
    assert monitor.active() == []
    events = audit.recent(operation="health_alert")
    assert len(events) == 6
    assert sum(e.result == "raised" for e in events) == 3
    assert sum(e.result == "resolved" for e in events) == 3


def test_disabled_and_missing_telemetry_do_not_fabricate_alerts(tmp_path):
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    now = datetime(2026,12,2,tzinfo=UTC)
    hosts = [{"host_id": "h1", "status": "offline", "last_seen_at": None},
             {"host_id": "h2", "status": "disabled", "last_seen_at": now-timedelta(days=1)},
             {"host_id": "h3", "status": "online", "last_seen_at": now,
              "telemetry_updated_at": now, "telemetry": {"storage_total_bytes": 0, "storage_free_bytes": 0}}]
    monitor = HealthMonitor(storage,audit,Registry(hosts),now_fn=lambda: now)
    monitor.check()
    assert monitor.active() == []
    hosts[0]["last_seen_at"] = now-timedelta(seconds=61)
    monitor.check()
    assert len(monitor.active()) == 1
    hosts[0]["status"] = "revoked"
    monitor.check()
    assert monitor.active() == []
    assert [e.result for e in audit.recent(operation="health_alert")] == ["resolved","raised"]


def test_alerts_panel_uses_existing_hub_app(tmp_path):
    app = create_app(storage=SQLiteStorage(tmp_path / "hub.db"))
    monitor = app.state.health_monitor
    monitor.audit.append(AuditEvent(
        timestamp="2026-12-02T10:00:00+00:00", actor="fixture",
        host_id="fixture-host", operation="lifecycle_update", args_summary={},
        job_id="fixture-job", result="failed", duration_ms=0, correlation_id="fixture-correlation",
    ))
    with TestClient(app) as client:
        response = client.get("/panel/alerts")
        assert response.status_code == 200
        assert "No active alerts recorded" in response.text
        assert "/panel/alerts" in response.text
        assert "Recent unsuccessful agent updates" in response.text
        assert "fixture-job" in response.text

def test_monitor_reconciles_jobs_without_suppressing_health_alerts(tmp_path, monkeypatch):
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    now = datetime(2026, 12, 9, tzinfo=UTC)
    seen = []
    def reconcile(*, now):
        seen.append(now)
        raise OSError("fixture failure")
    monitor = HealthMonitor(
        storage, audit, Registry([{
            "host_id": "fixture", "status": "offline",
            "last_seen_at": now - timedelta(minutes=2)
        }]), now_fn=lambda: now, reconcile_jobs=reconcile,
    )
    monitor.check()
    assert seen == [now]
    assert [a["alert_key"] for a in monitor.active()] == ["unreachable"]
