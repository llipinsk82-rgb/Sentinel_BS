from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from sentinel_bs_hub.audit import AuditLog
from sentinel_bs_hub.enrollment import EnrollmentService, secret_hash
from sentinel_bs_hub.lifecycle import HostLifecycleService
from sentinel_bs_hub.models import HostStatus
from sentinel_bs_hub.sessions import AgentSessionRegistry
from sentinel_bs_hub.storage import SQLiteStorage


class _WebSocket:
    def __init__(self) -> None:
        self.closed: list[int] = []

    async def close(self, code: int = 1000) -> None:
        self.closed.append(code)


@pytest.mark.asyncio
async def test_revoke_host_tombstones_credential_closes_session_and_audits(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    enrollment = EnrollmentService(storage)
    identity = enrollment.enroll(enrollment.create_token(), "os1", "0.1.0")
    sessions = AgentSessionRegistry()
    websocket = _WebSocket()
    sessions.connect(identity.host_id, websocket)
    now = datetime(2026, 9, 21, 2, 10, tzinfo=UTC)
    service = HostLifecycleService(storage, sessions, audit, now_fn=lambda: now)

    changed = await service.revoke_host(identity.host_id, actor="cf-access:owner-sub")

    assert changed is True
    host = storage.get_host(identity.host_id)
    assert host is not None
    assert host.status is HostStatus.REVOKED
    assert host.credential_hash != secret_hash(identity.credential)
    assert sessions.is_connected(identity.host_id) is False
    assert websocket.closed == [1008]

    events = audit.recent(host_id=identity.host_id, operation="host_revoke", limit=10)
    assert len(events) == 1
    assert events[0].actor == "cf-access:owner-sub"
    assert events[0].result == "success"
    assert events[0].args_summary == {"status": "revoked"}

    assert await service.revoke_host(identity.host_id, actor="cf-access:owner-sub") is False
    assert storage.get_host(identity.host_id).status is HostStatus.REVOKED


@pytest.mark.asyncio
async def test_revoke_unknown_host_is_rejected_without_audit(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    service = HostLifecycleService(storage, AgentSessionRegistry(), audit)

    with pytest.raises(KeyError):
        await service.revoke_host("missing", actor="cf-access:owner-sub")
    assert audit.recent(host_id="missing", operation="host_revoke", limit=10) == []


@pytest.mark.asyncio
async def test_create_app_wires_lifecycle_to_live_hub_components(tmp_path) -> None:
    from sentinel_bs_hub.app import create_app

    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(storage=storage)
    identity = app.state.enrollment.enroll(
        app.state.enrollment.create_token(), "os1", "0.1.0"
    )
    websocket = _WebSocket()
    app.state.sessions.connect(identity.host_id, websocket)

    assert app.state.lifecycle.storage is app.state.storage
    assert app.state.lifecycle.sessions is app.state.sessions
    assert app.state.lifecycle.audit is app.state.jobs.audit

    assert await app.state.lifecycle.revoke_host(
        identity.host_id, actor="cf-access:owner-sub"
    ) is True
    assert storage.get_host(identity.host_id).status is HostStatus.REVOKED
    assert websocket.closed == [1008]


@pytest.mark.asyncio
async def test_update_host_submits_idempotent_lifecycle_job(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub-update.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    identity = EnrollmentService(storage).enroll(
        EnrollmentService(storage).create_token(), "os1", "0.1.0"
    )
    calls: list[dict[str, object]] = []

    class _Jobs:
        async def submit(self, host_id, operation, args, **kwargs):
            calls.append(
                {
                    "host_id": host_id,
                    "operation": operation,
                    "args": args,
                    **kwargs,
                }
            )
            return SimpleNamespace(job_id="job-update-1")

    jobs = _Jobs()
    service = HostLifecycleService(
        storage,
        AgentSessionRegistry(),
        audit,
        jobs=jobs,
    )
    release_id = "a" * 40
    archive_sha256 = "b" * 64

    result = await service.update_host(
        identity.host_id,
        release_id=release_id,
        archive_sha256=archive_sha256,
        actor="cf-access:owner-sub",
    )

    assert result.job_id == "job-update-1"
    assert len(calls) == 1
    call = calls[0]
    assert call["host_id"] == identity.host_id
    assert call["operation"] == "lifecycle_update"
    assert call["args"] == {
        "release_id": release_id,
        "archive_sha256": archive_sha256,
    }
    assert call["actor"] == "cf-access:owner-sub"
    assert call["timeout_seconds"] > 300
    assert isinstance(call["idempotency_key"], str)
    assert str(call["idempotency_key"]).startswith("lifecycle-update-")
    assert call["retry_terminal_failures"] is True


@pytest.mark.asyncio
async def test_revoke_host_rolls_back_terminal_transition_when_audit_persistence_fails(tmp_path) -> None:
    import sqlite3

    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    enrollment = EnrollmentService(storage)
    identity = enrollment.enroll(enrollment.create_token(), "os1", "0.1.0")
    before = storage.get_host(identity.host_id)
    assert before is not None
    sessions = AgentSessionRegistry()
    websocket = _WebSocket()
    sessions.connect(identity.host_id, websocket)
    now = datetime(2026, 9, 22, 9, 58, tzinfo=UTC)
    service = HostLifecycleService(storage, sessions, audit, now_fn=lambda: now)

    with storage.connect() as connection:
        connection.execute("DROP TABLE audit_events")

    with pytest.raises(sqlite3.OperationalError):
        await service.revoke_host(identity.host_id, actor="cf-access:owner-sub")

    after = storage.get_host(identity.host_id)
    assert after is not None
    assert after.status is before.status
    assert after.credential_hash == before.credential_hash
    assert sessions.is_connected(identity.host_id) is True
    assert websocket.closed == []


@pytest.mark.asyncio
async def test_explicit_retry_after_rollback_and_repeated_failure(tmp_path):
    from datetime import timedelta
    from sentinel_bs_hub.jobs import JobStore, JobStatus
    from sentinel_bs_hub.models import HostStatus
    storage=SQLiteStorage(tmp_path/"retry.db")
    storage.initialize()
    audit=AuditLog(storage)
    audit.initialize()
    enrollment=EnrollmentService(storage)
    identity=enrollment.enroll(enrollment.create_token(),"fixture","0.1.0")
    storage.set_host_status(identity.host_id,HostStatus.ONLINE)
    store=JobStore(storage)
    store.initialize()
    target="a"*40
    raw="b"*64
    old="c"*40
    calls=[]
    class Jobs:
        def latest_lifecycle_update(self,hid):
            return store.latest_lifecycle_update(hid)
        async def submit(self,hid,operation,args,**kwargs):
            calls.append(kwargs["idempotency_key"])
            job,_=store.create_idempotent(host_id=hid,operation=operation,args_summary=args,
               actor=kwargs["actor"],timeout_seconds=kwargs["timeout_seconds"],
               idempotency_key=kwargs["idempotency_key"],request_digest="fixture")
            return store.transition(job.job_id,JobStatus.DISPATCHED)
    now=[datetime.now(UTC)]
    service=HostLifecycleService(storage,AgentSessionRegistry(),audit,jobs=Jobs(),now_fn=lambda:now[0])
    async def update():
        return await service.update_host(identity.host_id,release_id=target,archive_sha256=raw,actor="owner")
    first=await update()
    done=store.transition(first.job_id,JobStatus.SUCCESS)
    now[0]=done.updated_at+timedelta(seconds=121)
    storage.update_host_telemetry(identity.host_id,telemetry={"release_id":old},updated_at=now[0])
    second=await update()
    assert second.job_id!=first.job_id and calls[-1].endswith(first.job_id)
    assert (await update()).job_id==second.job_id and len(calls)==2
    store.transition(second.job_id,JobStatus.FAILED)
    third=await update()
    assert third.job_id not in {first.job_id,second.job_id} and calls[-1].endswith(second.job_id)
    assert (await update()).job_id==third.job_id and len(calls)==3
