from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from sentinel_bs_hub.jobs import JobRecord, JobStatus, JobStore
from sentinel_bs_hub.update_verification import verify_update
from sentinel_bs_hub.storage import SQLiteStorage
from sentinel_bs_hub.audit import AuditLog
from sentinel_bs_hub.health_alerts import HealthMonitor

NOW = datetime(2026, 12, 3, 12, tzinfo=UTC)
TARGET = "a" * 40
OLD = "b" * 40


def fixture_job(**changes):
    job = JobRecord(job_id="fixture", host_id="h1", operation="lifecycle_update",
                    args_summary={"release_id": TARGET}, status=JobStatus.SUCCESS,
                    created_at=NOW-timedelta(seconds=300), updated_at=NOW-timedelta(seconds=150),
                    timeout_seconds=420, actor="owner", correlation_id="fixture")
    return replace(job, **changes)


@pytest.mark.parametrize("status,release,offset,expected", [
    ("online", TARGET, 5, "verified"),
    ("online", TARGET, 90, "not_current"),
    ("offline", TARGET, 5, "not_current"),
    ("online", TARGET, 160, "unconfirmed"),
    ("online", TARGET, -5, "unconfirmed"),
    ("online", OLD, 5, "mismatch"),
    ("online", OLD, 90, "unconfirmed"),
    ("reconnecting", OLD, 5, "unconfirmed"),
    ("online", None, 5, "unconfirmed"),
])
def test_verification_requires_post_install_current_telemetry(status,release,offset,expected):
    host={"host_id":"h1","status":status,"telemetry":{"release_id":release},
          "telemetry_updated_at":NOW-timedelta(seconds=offset)}
    assert verify_update(host,fixture_job(),now=NOW).state == expected


def test_pending_and_failed_never_verify_even_if_version_matches():
    host={"host_id":"h1","status":"online","telemetry":{"release_id":TARGET},
          "telemetry_updated_at":NOW-timedelta(seconds=1)}
    for state in (JobStatus.QUEUED, JobStatus.DISPATCHED, JobStatus.RUNNING):
        assert verify_update(host,fixture_job(status=state),now=NOW).state=="pending"
    for state in (JobStatus.FAILED, JobStatus.TIMED_OUT, JobStatus.CANCELLED):
        assert verify_update(host,fixture_job(status=state),now=NOW).state=="failed"
    assert verify_update(host,fixture_job(host_id="other"),now=NOW).state=="unknown"
    assert verify_update(host,fixture_job(args_summary={}),now=NOW).state=="unknown"
    assert verify_update(host,None,now=NOW).state=="none"


def test_grace_does_not_report_premature_failure():
    host={"host_id":"h1","status":"reconnecting"}
    assert verify_update(host,fixture_job(updated_at=NOW-timedelta(seconds=119)),now=NOW).state=="awaiting"
    assert verify_update(host,fixture_job(updated_at=NOW-timedelta(seconds=120)),now=NOW).state=="unconfirmed"


def test_monitor_persistent_update_alert_clears_only_on_fresh_confirmation(tmp_path):
    store=SQLiteStorage(tmp_path/"hub.db")
    store.initialize()
    jobs=JobStore(store)
    jobs.initialize()
    job=jobs.create(host_id="h1",operation="lifecycle_update",args_summary={"release_id":TARGET},
                    actor="owner",timeout_seconds=420)
    jobs.transition(job.job_id,JobStatus.DISPATCHED)
    done=jobs.transition(job.job_id,JobStatus.SUCCESS)
    # More than one page of unrelated operations must not hide the update.
    for i in range(25):
        jobs.create(host_id="h1",operation="read",args_summary={},actor="owner",timeout_seconds=10)
    assert jobs.latest_lifecycle_update("h1").job_id == job.job_id
    now=done.updated_at+timedelta(seconds=150)
    host={"host_id":"h1","status":"online","telemetry":{"release_id":OLD},
          "last_seen_at":now,"telemetry_updated_at":now}
    class Registry:
        def public_hosts(self): return [host]
    audit=AuditLog(store)
    audit.initialize()
    monitor=HealthMonitor(store,audit,Registry(),jobs=jobs,now_fn=lambda:now)
    monitor.check()
    assert [a["alert_key"] for a in monitor.active()]==["update-verification"]
    monitor.check()
    assert len(audit.recent(operation="health_alert"))==1
    host["telemetry"]={"release_id":TARGET}
    host["telemetry_updated_at"]=done.updated_at-timedelta(seconds=1)
    monitor.check()
    assert len(monitor.active())==1
    host["telemetry_updated_at"]=now
    monitor.check()
    assert not monitor.active()
    assert {e.result for e in audit.recent(operation="health_alert")}=={"raised","resolved"}


def test_local_confirmation_mode_requires_exact_guard_confirmation():
    job = fixture_job(
        args_summary={
            "release_id": TARGET,
            "verification_mode": "local-v1",
        }
    )
    fresh = NOW - timedelta(seconds=5)
    host = {
        "host_id": "h1",
        "status": "online",
        "telemetry": {"release_id": TARGET},
        "telemetry_updated_at": fresh,
    }
    assert verify_update(host, job, now=NOW).state == "unconfirmed"

    awaiting_job = replace(job, updated_at=NOW - timedelta(seconds=30))
    assert verify_update(host, awaiting_job, now=NOW).state == "awaiting"

    host["telemetry"] = {
        "release_id": TARGET,
        "_lifecycle_confirmed_release_id": TARGET,
    }
    assert verify_update(host, job, now=NOW).state == "verified"


def test_legacy_update_verification_remains_backwards_compatible():
    host = {
        "host_id": "h1",
        "status": "online",
        "telemetry": {"release_id": TARGET},
        "telemetry_updated_at": NOW - timedelta(seconds=5),
    }
    assert verify_update(host, fixture_job(), now=NOW).state == "verified"
