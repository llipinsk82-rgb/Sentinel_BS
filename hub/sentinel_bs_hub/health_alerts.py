"""Persistent, deduplicated health alerts using the existing Hub database."""
from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
import logging
from uuid import uuid4

from .audit import AuditEvent
from .project_memory import ProjectMemory
from .update_verification import verify_update

_LOG = logging.getLogger(__name__)
_STALE = timedelta(seconds=60)


class HealthMonitor:
    def __init__(self, storage, audit, registry, *, jobs=None, now_fn=None, reconcile_jobs=None, project_retention_days=0):
        self.storage = storage
        self.audit = audit
        self.registry = registry
        self.jobs = jobs
        self._reconcile_jobs = reconcile_jobs
        if type(project_retention_days) is not int or not 0 <= project_retention_days <= 3650:
            raise ValueError("project retention must be 0..3650 days")
        self._project_retention_days = project_retention_days
        self._next_project_retention = None
        self._now = now_fn or (lambda: datetime.now(UTC))
        with storage.connect() as connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS health_alerts (
                    host_id TEXT NOT NULL,
                    alert_key TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    PRIMARY KEY (host_id, alert_key)
                )
            """)

    def active(self):
        with self.storage.connect() as connection:
            rows = connection.execute(
                "SELECT host_id, alert_key, kind, detail, first_seen FROM health_alerts ORDER BY first_seen DESC, host_id, alert_key"
            ).fetchall()
        return [dict(row) for row in rows]

    def check(self):
        now = self._now()
        if self._project_retention_days and (
            self._next_project_retention is None or now >= self._next_project_retention
        ):
            try:
                retired = ProjectMemory(self.storage).retire_details(self._project_retention_days, now=now)
                self._next_project_retention = now + (timedelta(minutes=5) if retired == 1000 else timedelta(days=1))
            except Exception as exc:
                self._next_project_retention = now + timedelta(minutes=5)
                _LOG.warning("Project detail retention failed: %s", type(exc).__name__)
        if self._reconcile_jobs is not None:
            try:
                self._reconcile_jobs(now=now)
            except Exception as exc:
                _LOG.warning("Job reconciliation failed: %s", type(exc).__name__)
        verification_hosts = getattr(self.registry, "verification_hosts", None)
        hosts = (
            verification_hosts()
            if callable(verification_hosts)
            else self.registry.public_hosts()
        )
        updates = {} if self.jobs is None else {
            host["host_id"]: self.jobs.latest_lifecycle_update(host["host_id"])
            for host in hosts
        }
        with self.storage.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            active = {(r["host_id"], r["alert_key"]): dict(r)
                      for r in connection.execute("SELECT * FROM health_alerts")}

            def event(host_id, key, kind, detail, result):
                self.audit.append_in_transaction(connection, AuditEvent(
                    timestamp=now.isoformat(), actor="hub:health", host_id=host_id,
                    operation="health_alert", args_summary={"key": key, "kind": kind, "detail": detail},
                    job_id="", result=result, duration_ms=0, correlation_id=str(uuid4()),
                ))

            def observe(host_id, key, kind, detail):
                prior = active.get((host_id, key))
                if detail is None:
                    if prior is not None:
                        connection.execute("DELETE FROM health_alerts WHERE host_id=? AND alert_key=?", (host_id,key))
                        event(host_id,key,prior["kind"],prior["detail"],"resolved")
                    return
                if prior is None:
                    connection.execute("INSERT INTO health_alerts VALUES (?, ?, ?, ?, ?)",
                                       (host_id,key,kind,detail,now.isoformat()))
                    event(host_id,key,kind,detail,"raised")
                elif prior["detail"] != detail:
                    connection.execute("UPDATE health_alerts SET detail=? WHERE host_id=? AND alert_key=?",
                                       (detail,host_id,key))

            for host in hosts:
                host_id = host["host_id"]
                status = host["status"]
                if status in {"disabled","revoked"}:
                    for (hid,key), row in active.items():
                        if hid == host_id:
                            observe(hid,key,row["kind"],None)
                    continue
                if self.jobs is not None:
                    verification = verify_update(host, updates.get(host_id), now=now)
                    if verification.state in {"unconfirmed", "mismatch"}:
                        observe(host_id, "update-verification", "update", verification.detail)
                    elif verification.state == "verified":
                        observe(host_id, "update-verification", "update", None)
                    # A pending/retried update and missing data cannot resolve a prior alert.
                last_seen = host.get("last_seen_at")
                if status != "reconnecting" and isinstance(last_seen, datetime):
                    stale = now-last_seen >= _STALE
                    if stale:
                        observe(host_id,"unreachable","connectivity",
                                "Host offline" if status == "offline" else "Heartbeat stale")
                    elif status == "online":
                        observe(host_id,"unreachable","connectivity",None)
                updated = host.get("telemetry_updated_at")
                if (status != "online" or not isinstance(updated,datetime) or
                        now-updated >= _STALE):
                    continue
                telemetry = host.get("telemetry")
                if not isinstance(telemetry,dict):
                    continue
                total = telemetry.get("storage_total_bytes")
                free = telemetry.get("storage_free_bytes")
                if type(total) is int and type(free) is int and 0 <= free <= total and total > 0:
                    threshold = 15 if (host_id,"disk") in active else 10
                    detail = "Root/primary disk space low" if 100*free < threshold*total else None
                    observe(host_id,"disk","storage",detail)
                services = telemetry.get("service_health")
                if not isinstance(services,dict) or not isinstance(services.get("services"),list):
                    continue
                seen = set()
                for service in services["services"]:
                    if not isinstance(service,dict):
                        continue
                    name, state = service.get("name"), service.get("state")
                    if not isinstance(name,str) or not name or len(name)>128:
                        continue
                    key = "service:"+name
                    if key in seen:
                        continue
                    seen.add(key)
                    if isinstance(state,str) and state in {"inactive","failed"}:
                        observe(host_id,key,"service",f"{name}: {state}")
                    elif state == "active":
                        observe(host_id,key,"service",None)
                # Missing/truncated telemetry is not evidence of recovery.

    async def run(self):
        # Hub restarts reset transient host statuses; allow agents to reconnect.
        await asyncio.sleep(60)
        while True:
            try:
                self.check()
            except Exception as exc:
                _LOG.warning("Health monitor check failed: %s",type(exc).__name__)
            await asyncio.sleep(30)
