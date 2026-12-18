import asyncio
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from sentinel_bs_hub.audit import AuditLog
from sentinel_bs_hub.broker import JobBroker, JobDispatchError
from sentinel_bs_hub.jobs import JobStatus
from sentinel_bs_hub.models import HostStatus
from sentinel_bs_hub.registry import HostRegistry
from sentinel_bs_hub.sessions import AgentSessionRegistry, SessionUnavailable
from sentinel_bs_hub.storage import SQLiteStorage
from sentinel_bs_shared.protocol import (
    Envelope,
    JobAckPayload,
    JobResultPayload,
    MessageType,
)


class _BlockingFailingWebSocket:
    def __init__(self) -> None:
        self.started = asyncio.Event()
        self.release = asyncio.Event()

    async def send_text(self, value: str) -> None:
        self.started.set()
        await self.release.wait()
        raise RuntimeError("old socket gone")


class _RecordingWebSocket:
    def __init__(self) -> None:
        self.sent: list[str] = []

    async def send_text(self, value: str) -> None:
        self.sent.append(value)


class _BlockingSuccessfulWebSocket:
    def __init__(self) -> None:
        self.started = asyncio.Event()
        self.release = asyncio.Event()
        self.sent: list[str] = []

    async def send_text(self, value: str) -> None:
        self.started.set()
        await self.release.wait()
        self.sent.append(value)


class FakeSessions:
    def __init__(self) -> None:
        self.connected = set()
        self.sent = []

    def is_connected(self, host_id: str) -> bool:
        return host_id in self.connected

    def invalidate(self, host_id: str) -> bool:
        if host_id not in self.connected:
            return False
        self.connected.remove(host_id)
        return True

    async def send(self, host_id: str, message: Envelope) -> None:
        if host_id not in self.connected:
            raise RuntimeError("offline")
        self.sent.append((host_id, message))


def _setup(tmp_path):
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    from sentinel_bs_hub.enrollment import EnrollmentService

    enrollment = EnrollmentService(storage)
    token = enrollment.create_token()
    identity = enrollment.enroll(token, "os1.blackserv.eu", "0.1.0")
    sessions = FakeSessions()
    registry = HostRegistry(storage)
    broker = JobBroker(storage, sessions, registry=registry)
    return storage, identity, sessions, broker


@pytest.mark.asyncio
async def test_wait_terminal_completion_timeout_cancel_restart_and_disconnect(tmp_path):
    storage, identity, sessions, broker = _setup(tmp_path)
    job = broker.store.create(host_id=identity.host_id, operation="exec", args_summary={},
                              actor="test", timeout_seconds=30)
    # A queued job has no agent side effects and can be cancelled locally.
    pending = asyncio.create_task(broker.wait_terminal(job.job_id, 2))
    await asyncio.sleep(0)
    cancelled = await broker.cancel(job.job_id)
    assert cancelled.status is JobStatus.CANCELLED
    assert (await pending).status is JobStatus.CANCELLED
    assert not broker._job_waiters
    assert (await JobBroker(storage, sessions).wait_terminal(job.job_id, 0.1)).status is JobStatus.CANCELLED

    job = broker.store.create(host_id=identity.host_id, operation="exec", args_summary={},
                              actor="test", timeout_seconds=30)
    assert (await broker.wait_terminal(job.job_id, 0.01)).status is JobStatus.QUEUED
    pending = asyncio.create_task(broker.wait_terminal(job.job_id, 10))
    await asyncio.sleep(0)
    pending.cancel()
    with pytest.raises(asyncio.CancelledError):
        await pending
    assert not broker._job_waiters

    broker.store.transition(job.job_id, JobStatus.DISPATCHED)
    pending = asyncio.create_task(broker.wait_terminal(job.job_id, 2))
    await asyncio.sleep(0)
    broker.handle_result(Envelope.new(
        MessageType.JOB_RESULT, host_id=identity.host_id, job_id=job.job_id,
        payload=JobResultPayload(status="success", exit_code=0, stdout="done", stderr="",
                                 truncated=False, duration_ms=1).model_dump(),
    ))
    assert (await pending).status is JobStatus.SUCCESS
    assert (await broker.wait_terminal(job.job_id, 2)).status is JobStatus.SUCCESS


@pytest.mark.asyncio
async def test_submit_rejects_offline_host(tmp_path) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    with pytest.raises(JobDispatchError):
        await broker.submit(
            identity.host_id,
            "exec",
            {"argv": ["echo", "ok"]},
            actor="operator:test",
            timeout_seconds=10,
        )
    assert broker.list_recent() == []


@pytest.mark.asyncio
async def test_job_dispatch_ack_result_and_audit_lifecycle(tmp_path) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)

    job = await broker.submit(
        identity.host_id,
        "exec",
        {"argv": ["echo", "Authorization: Bearer supersecret"]},
        actor="operator:test",
        timeout_seconds=10,
        correlation_id="corr-1",
    )
    assert job.status is JobStatus.DISPATCHED
    assert len(sessions.sent) == 1
    dispatch = sessions.sent[0][1]
    assert dispatch.message_type is MessageType.JOB_DISPATCH
    assert dispatch.job_id == job.job_id

    ack = Envelope.new(
        MessageType.JOB_ACK,
        host_id=identity.host_id,
        job_id=job.job_id,
        payload=JobAckPayload().model_dump(),
    )
    running = broker.handle_ack(ack)
    assert running.status is JobStatus.RUNNING

    result_message = Envelope.new(
        MessageType.JOB_RESULT,
        host_id=identity.host_id,
        job_id=job.job_id,
        payload=JobResultPayload(
            status="success",
            exit_code=0,
            stdout="token=output-secret\nok\n",
            stderr="",
            truncated=False,
            duration_ms=9,
        ).model_dump(),
    )
    done = broker.handle_result(result_message)
    assert done.status is JobStatus.SUCCESS
    assert "output-secret" not in done.stdout
    assert "supersecret" not in str(done.args_summary)

    events = broker.audit.recent(host_id=identity.host_id)
    assert len(events) == 1
    assert events[0].job_id == job.job_id
    assert events[0].result == "success"
    assert events[0].correlation_id == "corr-1"

    duplicate = broker.handle_result(result_message)
    assert duplicate == done
    assert len(broker.audit.recent(host_id=identity.host_id)) == 1


@pytest.mark.asyncio
async def test_timed_out_result_is_persisted_and_audited(tmp_path) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)
    job = await broker.submit(
        identity.host_id,
        "script_run",
        {"interpreter": "python3", "content": "import time; time.sleep(9)"},
        actor="operator:test",
        timeout_seconds=1,
    )
    broker.handle_ack(
        Envelope.new(
            MessageType.JOB_ACK,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobAckPayload().model_dump(),
        )
    )
    timed = broker.handle_result(
        Envelope.new(
            MessageType.JOB_RESULT,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobResultPayload(
                status="timed_out",
                exit_code=None,
                stdout="",
                stderr="",
                truncated=False,
                duration_ms=1000,
                error_code="timeout",
            ).model_dump(),
        )
    )
    assert timed.status is JobStatus.TIMED_OUT
    assert timed.error_code == "timeout"
    assert broker.audit.recent()[0].result == "timed_out"


@pytest.mark.asyncio
async def test_reconnecting_host_fails_fast_without_creating_job(tmp_path) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.RECONNECTING)

    with pytest.raises(JobDispatchError) as exc_info:
        await broker.submit(
            identity.host_id,
            "exec",
            {"argv": ["echo", "ok"]},
            actor="operator:test",
            timeout_seconds=10,
        )

    assert exc_info.value.code == "host_reconnecting"
    assert exc_info.value.retryable is True
    assert broker.list_recent(host_id=identity.host_id) == []


@pytest.mark.asyncio
async def test_offline_host_fails_fast_without_creating_job(tmp_path) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.OFFLINE)

    with pytest.raises(JobDispatchError) as exc_info:
        await broker.submit(
            identity.host_id,
            "exec",
            {"argv": ["echo", "ok"]},
            actor="operator:test",
            timeout_seconds=10,
        )

    assert exc_info.value.code == "host_offline"
    assert exc_info.value.retryable is False
    assert broker.list_recent(host_id=identity.host_id) == []


@pytest.mark.asyncio
async def test_send_failure_is_terminal_and_not_replayable(tmp_path) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)

    async def fail_send(host_id: str, message: Envelope) -> None:
        sessions.connected.discard(host_id)
        raise SessionUnavailable(host_id, invalidated_current=True)

    sessions.send = fail_send

    with pytest.raises(JobDispatchError) as exc_info:
        await broker.submit(
            identity.host_id,
            "exec",
            {"argv": ["echo", "ok"]},
            actor="operator:test",
            timeout_seconds=10,
        )

    assert exc_info.value.code == "dispatch_failed"
    assert exc_info.value.retryable is False
    jobs = broker.list_recent(host_id=identity.host_id)
    assert len(jobs) == 1
    assert jobs[0].status is JobStatus.FAILED
    assert jobs[0].error_code == "dispatch_failed"
    assert broker.audit.recent(host_id=identity.host_id)[0].result == "failed"
    assert storage.get_host(identity.host_id).status is HostStatus.RECONNECTING
    assert not sessions.is_connected(identity.host_id)

    with pytest.raises(JobDispatchError) as second_exc:
        await broker.submit(
            identity.host_id,
            "exec",
            {"argv": ["echo", "again"]},
            actor="operator:test",
            timeout_seconds=10,
        )
    assert second_exc.value.code == "host_reconnecting"
    assert len(broker.list_recent(host_id=identity.host_id)) == 1



@pytest.mark.asyncio
async def test_stale_send_failure_does_not_invalidate_replacement_session(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    from sentinel_bs_hub.enrollment import EnrollmentService

    enrollment = EnrollmentService(storage)
    identity = enrollment.enroll(enrollment.create_token(), "os1.blackserv.eu", "0.1.0")
    registry = HostRegistry(storage)
    sessions = AgentSessionRegistry()
    broker = JobBroker(storage, sessions, registry=registry)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)

    old_ws = _BlockingFailingWebSocket()
    new_ws = _RecordingWebSocket()
    old_handle = sessions.connect(identity.host_id, old_ws)
    submit = asyncio.create_task(
        broker.submit(
            identity.host_id,
            "exec",
            {"argv": ["echo", "ok"]},
            actor="operator:test",
            timeout_seconds=10,
        )
    )
    await old_ws.started.wait()

    assert sessions.disconnect(identity.host_id, old_handle) is True
    sessions.connect(identity.host_id, new_ws)
    old_ws.release.set()

    with pytest.raises(JobDispatchError) as exc_info:
        await submit
    assert exc_info.value.code == "dispatch_failed"
    assert sessions.is_connected(identity.host_id)
    assert storage.get_host(identity.host_id).status is HostStatus.ONLINE
    jobs = broker.list_recent(host_id=identity.host_id)
    assert len(jobs) == 1
    assert jobs[0].status is JobStatus.FAILED
    assert new_ws.sent == []

@pytest.mark.asyncio
async def test_idempotent_send_success_after_session_replacement_is_terminal_unknown(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    from sentinel_bs_hub.enrollment import EnrollmentService

    enrollment = EnrollmentService(storage)
    identity = enrollment.enroll(enrollment.create_token(), "os1.blackserv.eu", "0.1.0")
    registry = HostRegistry(storage)
    sessions = AgentSessionRegistry()
    broker = JobBroker(storage, sessions, registry=registry)

    def on_remove(host_id, _handle) -> None:
        registry.mark_reconnecting(host_id)
        job_ids = broker.active_disconnect_sensitive_job_ids(host_id)
        if job_ids:
            broker.fail_disconnect_sensitive_jobs(host_id, job_ids=job_ids)

    sessions.set_on_remove(on_remove)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    old_ws = _BlockingSuccessfulWebSocket()
    new_ws = _RecordingWebSocket()
    old_handle = sessions.connect(identity.host_id, old_ws)

    submit = asyncio.create_task(
        broker.submit(
            identity.host_id,
            "edit",
            {"path": "/tmp/example", "operation": "write", "content": "new"},
            actor="mcp:oauth:user:chatgpt",
            timeout_seconds=10,
            idempotency_key="queued-send-race-1",
        )
    )
    await old_ws.started.wait()
    queued = broker.list_recent(host_id=identity.host_id)
    assert len(queued) == 1
    assert queued[0].status is JobStatus.DISPATCHED

    assert sessions.disconnect(identity.host_id, old_handle) is True
    replacement = sessions.connect(identity.host_id, new_ws)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    old_ws.release.set()

    result = await submit
    assert result.status is JobStatus.FAILED
    assert result.error_code == "agent_disconnected_outcome_unknown"

    failed = broker.get(queued[0].job_id)
    assert failed is not None
    assert failed.status is JobStatus.FAILED
    assert failed.error_code == "agent_disconnected_outcome_unknown"
    assert sessions.is_current(identity.host_id, replacement) is True
    assert storage.get_host(identity.host_id).status is HostStatus.ONLINE
    assert len(old_ws.sent) == 1
    assert new_ws.sent == []

    duplicate = await broker.submit(
        identity.host_id,
        "edit",
        {"path": "/tmp/example", "operation": "write", "content": "new"},
        actor="mcp:oauth:user:chatgpt",
        timeout_seconds=10,
        idempotency_key="queued-send-race-1",
    )
    assert duplicate.job_id == failed.job_id
    assert duplicate.status is JobStatus.FAILED
    assert duplicate.error_code == "agent_disconnected_outcome_unknown"
    assert len(old_ws.sent) == 1
    assert new_ws.sent == []


def test_broker_startup_resolves_nonfinal_jobs_only_when_explicitly_requested(tmp_path) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)

    first = broker.store.create(
        host_id=identity.host_id,
        operation="exec",
        args_summary={"command": "echo", "argc": 1, "sha256": "a"},
        actor="operator:test",
        timeout_seconds=10,
        correlation_id="corr-a",
    )
    second = broker.store.create(
        host_id=identity.host_id,
        operation="exec",
        args_summary={"command": "printf", "argc": 1, "sha256": "b"},
        actor="operator:test",
        timeout_seconds=10,
        correlation_id="corr-b",
    )
    broker.store.transition(second.job_id, JobStatus.DISPATCHED)
    third = broker.store.create(
        host_id=identity.host_id,
        operation="exec",
        args_summary={"command": "true", "argc": 1, "sha256": "c"},
        actor="operator:test",
        timeout_seconds=10,
        correlation_id="corr-c",
    )
    broker.store.transition(third.job_id, JobStatus.DISPATCHED)
    broker.store.transition(third.job_id, JobStatus.RUNNING)

    fresh = JobBroker(storage, sessions)
    expected = {first.job_id, second.job_id, third.job_id}
    assert fresh.get(first.job_id).status is JobStatus.QUEUED
    assert fresh.get(second.job_id).status is JobStatus.DISPATCHED
    assert fresh.get(third.job_id).status is JobStatus.RUNNING
    assert sessions.sent == []

    assert fresh.recover_nonfinal_after_restart() == 3
    for job_id in expected:
        job = fresh.get(job_id)
        assert job is not None
        assert job.status is JobStatus.FAILED
        assert job.error_code == "hub_restart_outcome_unknown"

    events = [
        event
        for event in fresh.audit.recent(host_id=identity.host_id, limit=20)
        if event.job_id in expected
    ]
    assert {event.job_id for event in events} == expected
    assert all(event.result == "failed" for event in events)
    assert sessions.sent == []

    fresh_again = JobBroker(storage, sessions)
    assert fresh_again.recover_nonfinal_after_restart() == 0
    events_again = [
        event
        for event in fresh_again.audit.recent(host_id=identity.host_id, limit=20)
        if event.job_id in expected
    ]
    assert len(events_again) == 3


def test_recovery_rolls_back_job_state_when_audit_insert_fails(tmp_path) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    job = broker.store.create(
        host_id=identity.host_id,
        operation="exec",
        args_summary={"command": "echo", "argc": 1, "sha256": "atomic"},
        actor="operator:test",
        timeout_seconds=10,
        correlation_id="corr-atomic",
    )
    with storage.connect() as connection:
        connection.execute(
            """
            CREATE TRIGGER fail_recovery_audit
            BEFORE INSERT ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'forced audit failure');
            END
            """
        )

    fresh = JobBroker(storage, sessions)
    with pytest.raises(sqlite3.IntegrityError, match="forced audit failure"):
        fresh.recover_nonfinal_after_restart()

    unchanged = fresh.get(job.job_id)
    assert unchanged is not None
    assert unchanged.status is JobStatus.QUEUED
    assert unchanged.error_code is None
    assert fresh.audit.recent(host_id=identity.host_id) == []


@pytest.mark.asyncio
async def test_mutation_idempotency_key_returns_existing_job_without_redispatch(tmp_path) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)

    first = await broker.submit(
        identity.host_id,
        "exec",
        {"argv": ["echo", "ok"]},
        actor="mcp:oauth:user:chatgpt",
        timeout_seconds=10,
        idempotency_key="chat-turn-123",
    )
    second = await broker.submit(
        identity.host_id,
        "exec",
        {"argv": ["echo", "ok"]},
        actor="mcp:oauth:user:chatgpt",
        timeout_seconds=10,
        idempotency_key="chat-turn-123",
    )

    assert second.job_id == first.job_id
    assert len(sessions.sent) == 1
    assert len(broker.list_recent(host_id=identity.host_id)) == 1


@pytest.mark.parametrize("terminal_status", [JobStatus.FAILED, JobStatus.TIMED_OUT])
@pytest.mark.asyncio
async def test_retryable_idempotency_reissues_after_terminal_failure(tmp_path, terminal_status) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)
    kwargs = {
        "actor": "cf-access:owner-sub",
        "timeout_seconds": 420,
        "idempotency_key": "lifecycle-update-release-archive",
        "retry_terminal_failures": True,
    }

    first = await broker.submit(
        identity.host_id,
        "lifecycle_update",
        {"release_id": "a" * 40, "archive_sha256": "b" * 64},
        **kwargs,
    )
    broker.store.transition(first.job_id, terminal_status, error_code="transient_failure")
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)

    retry = await broker.submit(
        identity.host_id,
        "lifecycle_update",
        {"release_id": "a" * 40, "archive_sha256": "b" * 64},
        **kwargs,
    )
    duplicate = await broker.submit(
        identity.host_id,
        "lifecycle_update",
        {"release_id": "a" * 40, "archive_sha256": "b" * 64},
        **kwargs,
    )

    assert retry.job_id != first.job_id
    assert duplicate.job_id == retry.job_id
    assert len(sessions.sent) == 2
    records = broker.list_recent(host_id=identity.host_id)
    assert {record.job_id for record in records} == {first.job_id, retry.job_id}


@pytest.mark.asyncio
async def test_mutation_idempotency_key_rejects_payload_mismatch(tmp_path) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)

    await broker.submit(
        identity.host_id,
        "exec",
        {"argv": ["echo", "one"]},
        actor="mcp:oauth:user:chatgpt",
        timeout_seconds=10,
        idempotency_key="chat-turn-123",
    )
    with pytest.raises(JobDispatchError) as exc_info:
        await broker.submit(
            identity.host_id,
            "exec",
            {"argv": ["echo", "two"]},
            actor="mcp:oauth:user:chatgpt",
            timeout_seconds=10,
            idempotency_key="chat-turn-123",
        )

    assert exc_info.value.code == "idempotency_conflict"
    assert exc_info.value.retryable is False
    assert len(sessions.sent) == 1


@pytest.mark.asyncio
async def test_idempotency_ledger_survives_new_broker_instance(tmp_path) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)

    first = await broker.submit(
        identity.host_id,
        "service",
        {"service": "app", "action": "restart"},
        actor="mcp:oauth:user:chatgpt",
        timeout_seconds=10,
        idempotency_key="restart-456",
    )
    sent_before = len(sessions.sent)

    fresh = JobBroker(storage, sessions, registry=HostRegistry(storage))
    resumed = await fresh.submit(
        identity.host_id,
        "service",
        {"service": "app", "action": "restart"},
        actor="mcp:oauth:user:chatgpt",
        timeout_seconds=10,
        idempotency_key="restart-456",
    )

    assert resumed.job_id == first.job_id
    assert fresh.get(first.job_id) is not None
    assert len(sessions.sent) == sent_before


@pytest.mark.asyncio
async def test_lifecycle_disconnect_finalizes_active_attempt_and_retry_redispatches(tmp_path) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)
    kwargs = {
        "actor": "cf-access:owner-sub",
        "timeout_seconds": 420,
        "idempotency_key": "lifecycle-update-disconnect-release-archive",
        "retry_terminal_failures": True,
    }
    first = await broker.submit(
        identity.host_id,
        "lifecycle_update",
        {"release_id": "c" * 40, "archive_sha256": "d" * 64},
        **kwargs,
    )
    broker.store.transition(first.job_id, JobStatus.RUNNING)

    assert broker.fail_lifecycle_jobs_for_disconnect(identity.host_id) == 1
    failed = broker.get(first.job_id)
    assert failed is not None
    assert failed.status is JobStatus.FAILED
    assert failed.error_code == "agent_disconnected_outcome_unknown"
    events = [event for event in broker.audit.recent(host_id=identity.host_id) if event.job_id == first.job_id]
    assert len(events) == 1
    assert events[0].result == JobStatus.FAILED.value
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)

    retry = await broker.submit(
        identity.host_id,
        "lifecycle_update",
        {"release_id": "c" * 40, "archive_sha256": "d" * 64},
        **kwargs,
    )
    assert retry.job_id != first.job_id
    assert retry.status is JobStatus.DISPATCHED
    assert len(sessions.sent) == 2


def test_lifecycle_disconnect_cutoff_does_not_finalize_later_job(tmp_path) -> None:
    storage, identity, _sessions, broker = _setup(tmp_path)
    old = broker.store.create(
        host_id=identity.host_id,
        operation="lifecycle_update",
        args_summary={"release_id": "1" * 40, "archive_sha256": "2" * 64},
        actor="cf-access:owner-sub",
        timeout_seconds=420,
        correlation_id="disconnect-cutoff-old",
    )
    broker.store.transition(old.job_id, JobStatus.DISPATCHED)
    broker.store.transition(old.job_id, JobStatus.RUNNING)

    cutoff = datetime.now(UTC)
    later = broker.store.create(
        host_id=identity.host_id,
        operation="lifecycle_update",
        args_summary={"release_id": "3" * 40, "archive_sha256": "4" * 64},
        actor="cf-access:owner-sub",
        timeout_seconds=420,
        correlation_id="disconnect-cutoff-later",
    )
    broker.store.transition(later.job_id, JobStatus.DISPATCHED)
    broker.store.transition(later.job_id, JobStatus.RUNNING)
    with storage.connect() as connection:
        connection.execute(
            "UPDATE jobs SET created_at = ? WHERE job_id = ?",
            ((cutoff + timedelta(seconds=1)).isoformat(), later.job_id),
        )

    assert broker.fail_lifecycle_jobs_for_disconnect(
        identity.host_id, created_before=cutoff
    ) == 1
    failed = broker.get(old.job_id)
    untouched = broker.get(later.job_id)
    assert failed is not None and failed.status is JobStatus.FAILED
    assert untouched is not None and untouched.status is JobStatus.RUNNING


@pytest.mark.asyncio
async def test_job_result_audit_failure_retries_live_without_stranding_job(tmp_path, monkeypatch) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)
    job = await broker.submit(
        identity.host_id,
        "exec",
        {"argv": ["echo", "ok"]},
        actor="operator:test",
        timeout_seconds=10,
        correlation_id="result-audit-live-retry",
    )
    broker.handle_ack(
        Envelope.new(
            MessageType.JOB_ACK,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobAckPayload().model_dump(),
        )
    )
    result = Envelope.new(
        MessageType.JOB_RESULT,
        host_id=identity.host_id,
        job_id=job.job_id,
        payload=JobResultPayload(
            status="success",
            exit_code=0,
            stdout="ok",
            stderr="",
            truncated=False,
            duration_ms=1,
        ).model_dump(),
    )
    original_append = broker.audit.append_in_transaction
    calls = 0

    def flaky_audit(connection, event):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise sqlite3.OperationalError("simulated audit failure")
        return original_append(connection, event)

    monkeypatch.setattr(broker.audit, "append_in_transaction", flaky_audit)
    returned = broker.handle_result(result)
    assert returned.status is JobStatus.RUNNING

    for _ in range(100):
        current = broker.get(job.job_id)
        if current is not None and current.status is JobStatus.SUCCESS:
            break
        await asyncio.sleep(0.01)

    done = broker.get(job.job_id)
    assert done is not None and done.status is JobStatus.SUCCESS
    assert done.stdout == "ok"
    assert calls >= 2
    events = broker.audit.recent(host_id=identity.host_id)
    assert len(events) == 1
    assert events[0].job_id == job.job_id


@pytest.mark.asyncio
async def test_terminal_intent_insert_failure_retries_without_losing_lifecycle_result(
    tmp_path, monkeypatch
) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)
    job = await broker.submit(
        identity.host_id,
        "lifecycle_update",
        {"release_id": "1" * 40, "archive_sha256": "2" * 64},
        actor="operator:test",
        timeout_seconds=420,
        correlation_id="terminal-intent-insert-retry",
    )
    broker.handle_ack(
        Envelope.new(
            MessageType.JOB_ACK,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobAckPayload().model_dump(),
        )
    )
    result = Envelope.new(
        MessageType.JOB_RESULT,
        host_id=identity.host_id,
        job_id=job.job_id,
        payload=JobResultPayload(
            status="success",
            exit_code=0,
            stdout="updated",
            stderr="",
            truncated=False,
            duration_ms=9,
        ).model_dump(),
    )
    original_persist = broker._persist_terminal_intent
    persist_calls = 0

    def flaky_persist(*args, **kwargs):
        nonlocal persist_calls
        persist_calls += 1
        if persist_calls == 1:
            raise sqlite3.OperationalError("simulated terminal-intent insert failure")
        return original_persist(*args, **kwargs)

    monkeypatch.setattr(broker, "_persist_terminal_intent", flaky_persist)

    pending = broker.handle_result(result)
    assert pending.status is JobStatus.RUNNING
    assert job.job_id in broker._terminal_retry_tasks

    # A disconnect after the result was accepted must not replace it with the
    # synthetic lifecycle disconnect failure while intent persistence retries.
    assert broker.fail_lifecycle_jobs_for_disconnect(identity.host_id) == 0

    for _ in range(100):
        current = broker.get(job.job_id)
        if current is not None and current.status is JobStatus.SUCCESS:
            break
        await asyncio.sleep(0.01)

    done = broker.get(job.job_id)
    assert done is not None and done.status is JobStatus.SUCCESS
    assert done.stdout == "updated"
    assert done.error_code is None
    assert persist_calls >= 2
    events = [
        event
        for event in broker.audit.recent(host_id=identity.host_id)
        if event.job_id == job.job_id
    ]
    assert len(events) == 1
    assert events[0].result == JobStatus.SUCCESS.value


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("operation", "args", "timeout_seconds"),
    [
        ("exec", {"argv": ["echo", "ok"]}, 10),
        (
            "lifecycle_update",
            {"release_id": "a" * 40, "archive_sha256": "b" * 64},
            420,
        ),
    ],
)
async def test_pre_send_transition_failure_finalizes_idempotent_job(
    tmp_path, monkeypatch, operation, args, timeout_seconds
) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)
    original_transition = broker.store.transition_in_transaction

    def fail_predispatch(connection, job_id, status, **kwargs):
        if status is JobStatus.DISPATCHED:
            raise sqlite3.OperationalError("simulated pre-send transition failure")
        return original_transition(connection, job_id, status, **kwargs)

    monkeypatch.setattr(broker.store, "transition_in_transaction", fail_predispatch)
    with pytest.raises(JobDispatchError) as exc_info:
        await broker.submit(
            identity.host_id,
            operation,
            args,
            actor="operator:test",
            timeout_seconds=timeout_seconds,
            idempotency_key="pre-send-transition-failure",
        )

    assert exc_info.value.code == "dispatch_failed"
    assert sessions.sent == []
    jobs = broker.list_recent(host_id=identity.host_id)
    assert len(jobs) == 1
    assert jobs[0].status is JobStatus.FAILED
    assert jobs[0].error_code == "dispatch_not_sent"
    assert storage.get_host(identity.host_id).status is HostStatus.ONLINE

    retry = await broker.submit(
        identity.host_id,
        operation,
        args,
        actor="operator:test",
        timeout_seconds=timeout_seconds,
        idempotency_key="pre-send-transition-failure",
    )
    assert retry.job_id == jobs[0].job_id
    assert retry.status is JobStatus.FAILED
    assert sessions.sent == []


@pytest.mark.asyncio
async def test_dispatch_failure_audit_failure_retries_live_without_stranding_job(tmp_path, monkeypatch) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)

    async def fail_send(host_id, message):
        raise RuntimeError("simulated send failure")

    monkeypatch.setattr(sessions, "send", fail_send)
    original_append = broker.audit.append_in_transaction
    calls = 0

    def flaky_audit(connection, event):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise sqlite3.OperationalError("simulated audit failure")
        return original_append(connection, event)

    monkeypatch.setattr(broker.audit, "append_in_transaction", flaky_audit)
    with pytest.raises(JobDispatchError) as exc_info:
        await broker.submit(
            identity.host_id,
            "exec",
            {"argv": ["echo", "ok"]},
            actor="operator:test",
            timeout_seconds=10,
            correlation_id="dispatch-audit-live-retry",
        )
    assert exc_info.value.code == "dispatch_failed"

    for _ in range(100):
        current = broker.list_recent(host_id=identity.host_id)
        if current and current[0].status is JobStatus.FAILED:
            break
        await asyncio.sleep(0.01)

    jobs = broker.list_recent(host_id=identity.host_id)
    assert len(jobs) == 1
    assert jobs[0].status is JobStatus.FAILED
    assert jobs[0].error_code == "dispatch_failed"
    assert calls >= 2
    events = broker.audit.recent(host_id=identity.host_id)
    assert len(events) == 1
    assert events[0].job_id == jobs[0].job_id


@pytest.mark.asyncio
async def test_job_result_retry_survives_transient_post_schedule_read_failure(tmp_path, monkeypatch) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)
    job = await broker.submit(
        identity.host_id,
        "exec",
        {"argv": ["echo", "ok"]},
        actor="operator:test",
        timeout_seconds=10,
        correlation_id="result-post-schedule-read-retry",
    )
    broker.handle_ack(
        Envelope.new(
            MessageType.JOB_ACK,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobAckPayload().model_dump(),
        )
    )
    result = Envelope.new(
        MessageType.JOB_RESULT,
        host_id=identity.host_id,
        job_id=job.job_id,
        payload=JobResultPayload(
            status="success",
            exit_code=0,
            stdout="ok",
            stderr="",
            truncated=False,
            duration_ms=1,
        ).model_dump(),
    )
    original_append = broker.audit.append_in_transaction
    append_calls = 0

    def flaky_audit(connection, event):
        nonlocal append_calls
        append_calls += 1
        if append_calls == 1:
            raise sqlite3.OperationalError("simulated audit failure")
        return original_append(connection, event)

    original_get = broker.store.get
    get_calls = 0

    def flaky_get(job_id):
        nonlocal get_calls
        get_calls += 1
        if get_calls == 2:
            raise sqlite3.OperationalError("simulated post-schedule read failure")
        return original_get(job_id)

    monkeypatch.setattr(broker.audit, "append_in_transaction", flaky_audit)
    monkeypatch.setattr(broker.store, "get", flaky_get)

    returned = broker.handle_result(result)
    assert returned.status is JobStatus.RUNNING

    for _ in range(100):
        current = original_get(job.job_id)
        if current is not None and current.status is JobStatus.SUCCESS:
            break
        await asyncio.sleep(0.01)

    done = original_get(job.job_id)
    assert done is not None and done.status is JobStatus.SUCCESS
    assert append_calls >= 2


@pytest.mark.asyncio
async def test_terminal_retry_survives_transient_preflight_read_failure(tmp_path, monkeypatch) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)

    async def fail_send(host_id, message):
        raise RuntimeError("simulated send failure")

    monkeypatch.setattr(sessions, "send", fail_send)
    original_append = broker.audit.append_in_transaction
    append_calls = 0

    def flaky_audit(connection, event):
        nonlocal append_calls
        append_calls += 1
        if append_calls == 1:
            raise sqlite3.OperationalError("simulated audit failure")
        return original_append(connection, event)

    original_get = broker.store.get
    get_calls = 0

    def flaky_get(job_id):
        nonlocal get_calls
        get_calls += 1
        if get_calls == 1:
            raise sqlite3.OperationalError("simulated retry preflight read failure")
        return original_get(job_id)

    monkeypatch.setattr(broker.audit, "append_in_transaction", flaky_audit)
    monkeypatch.setattr(broker.store, "get", flaky_get)

    with pytest.raises(JobDispatchError) as exc_info:
        await broker.submit(
            identity.host_id,
            "exec",
            {"argv": ["echo", "ok"]},
            actor="operator:test",
            timeout_seconds=10,
            correlation_id="dispatch-preflight-read-retry",
        )
    assert exc_info.value.code == "dispatch_failed"

    await asyncio.sleep(0.15)
    jobs = broker.list_recent(host_id=identity.host_id)
    assert len(jobs) == 1
    assert jobs[0].status is JobStatus.FAILED
    assert jobs[0].error_code == "dispatch_failed"
    assert append_calls >= 2


@pytest.mark.asyncio
async def test_pending_terminal_retry_preserves_first_result_against_conflicting_duplicate(tmp_path, monkeypatch) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)
    job = await broker.submit(
        identity.host_id,
        "exec",
        {"argv": ["echo", "ok"]},
        actor="operator:test",
        timeout_seconds=10,
        correlation_id="first-terminal-result-wins",
    )
    broker.handle_ack(
        Envelope.new(
            MessageType.JOB_ACK,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobAckPayload().model_dump(),
        )
    )
    success_result = Envelope.new(
        MessageType.JOB_RESULT,
        host_id=identity.host_id,
        job_id=job.job_id,
        payload=JobResultPayload(
            status="success",
            exit_code=0,
            stdout="first",
            stderr="",
            truncated=False,
            duration_ms=1,
        ).model_dump(),
    )
    conflicting_result = Envelope.new(
        MessageType.JOB_RESULT,
        host_id=identity.host_id,
        job_id=job.job_id,
        payload=JobResultPayload(
            status="failed",
            exit_code=1,
            stdout="second",
            stderr="conflicting duplicate",
            truncated=False,
            duration_ms=2,
            error_code="duplicate_conflict",
        ).model_dump(),
    )
    original_append = broker.audit.append_in_transaction
    append_calls = 0

    def flaky_audit(connection, event):
        nonlocal append_calls
        append_calls += 1
        if append_calls == 1:
            raise sqlite3.OperationalError("simulated audit failure")
        return original_append(connection, event)

    monkeypatch.setattr(broker.audit, "append_in_transaction", flaky_audit)

    first = broker.handle_result(success_result)
    assert first.status is JobStatus.RUNNING
    second = broker.handle_result(conflicting_result)
    assert second.status is JobStatus.RUNNING

    for _ in range(100):
        current = broker.get(job.job_id)
        if current is not None and current.status is JobStatus.SUCCESS:
            break
        await asyncio.sleep(0.01)

    done = broker.get(job.job_id)
    assert done is not None
    assert done.status is JobStatus.SUCCESS
    assert done.stdout == "first"
    assert done.error_code is None
    events = broker.audit.recent(host_id=identity.host_id)
    assert len(events) == 1
    assert events[0].result == JobStatus.SUCCESS.value


@pytest.mark.asyncio
async def test_pending_lifecycle_result_wins_over_disconnect_finalization(tmp_path, monkeypatch) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)
    job = await broker.submit(
        identity.host_id,
        "lifecycle_update",
        {"release_id": "e" * 40, "archive_sha256": "f" * 64},
        actor="cf-access:owner-sub",
        timeout_seconds=420,
        correlation_id="lifecycle-result-before-disconnect",
    )
    broker.handle_ack(
        Envelope.new(
            MessageType.JOB_ACK,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobAckPayload().model_dump(),
        )
    )
    result = Envelope.new(
        MessageType.JOB_RESULT,
        host_id=identity.host_id,
        job_id=job.job_id,
        payload=JobResultPayload(
            status="success",
            exit_code=0,
            stdout="updated",
            stderr="",
            truncated=False,
            duration_ms=10,
        ).model_dump(),
    )
    original_append = broker.audit.append_in_transaction
    append_calls = 0

    def flaky_audit(connection, event):
        nonlocal append_calls
        append_calls += 1
        if append_calls == 1:
            raise sqlite3.OperationalError("simulated terminal audit failure")
        return original_append(connection, event)

    monkeypatch.setattr(broker.audit, "append_in_transaction", flaky_audit)

    pending = broker.handle_result(result)
    assert pending.status is JobStatus.RUNNING
    assert job.job_id in broker._terminal_retry_tasks

    assert broker.fail_lifecycle_jobs_for_disconnect(identity.host_id) == 0

    for _ in range(100):
        current = broker.get(job.job_id)
        if current is not None and current.status is JobStatus.SUCCESS:
            break
        await asyncio.sleep(0.01)

    done = broker.get(job.job_id)
    assert done is not None
    assert done.status is JobStatus.SUCCESS
    assert done.stdout == "updated"
    assert done.error_code is None
    events = [
        event for event in broker.audit.recent(host_id=identity.host_id)
        if event.job_id == job.job_id
    ]
    assert len(events) == 1
    assert events[0].result == JobStatus.SUCCESS.value


@pytest.mark.asyncio
async def test_new_jobs_are_rejected_once_lifecycle_dispatch_is_queued(tmp_path, monkeypatch) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)
    lifecycle_send_started = asyncio.Event()
    release_lifecycle_send = asyncio.Event()
    original_send = sessions.send

    async def controlled_send(host_id: str, message: Envelope) -> None:
        operation = str(message.payload.get("operation"))
        if operation == "lifecycle_update":
            sessions.sent.append((host_id, message))
            lifecycle_send_started.set()
            await release_lifecycle_send.wait()
            return
        await original_send(host_id, message)

    monkeypatch.setattr(sessions, "send", controlled_send)
    lifecycle_task = asyncio.create_task(
        broker.submit(
            identity.host_id,
            "lifecycle_update",
            {"release_id": "a" * 40, "archive_sha256": "b" * 64},
            actor="operator:test",
            timeout_seconds=420,
        )
    )
    await lifecycle_send_started.wait()

    try:
        with pytest.raises(JobDispatchError) as exc_info:
            await broker.submit(
                identity.host_id,
                "exec",
                {"argv": ["echo", "later"]},
                actor="operator:test",
                timeout_seconds=10,
            )
        assert exc_info.value.code == "host_reconnecting"
        assert exc_info.value.retryable is True
        assert len(sessions.sent) == 1
    finally:
        release_lifecycle_send.set()
        await lifecycle_task


@pytest.mark.asyncio
@pytest.mark.parametrize("error_code", ["archive_hash_mismatch", "installer_failed_restored"])
async def test_definitive_preinstall_lifecycle_failure_restores_online(tmp_path, error_code) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)

    job = await broker.submit(
        identity.host_id,
        "lifecycle_update",
        {"release_id": "c" * 40, "archive_sha256": "d" * 64},
        actor="operator:test",
        timeout_seconds=420,
    )
    assert storage.get_host(identity.host_id).status is HostStatus.RECONNECTING

    broker.handle_ack(
        Envelope.new(
            MessageType.JOB_ACK,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobAckPayload().model_dump(),
        )
    )
    failed = broker.handle_result(
        Envelope.new(
            MessageType.JOB_RESULT,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobResultPayload(
                status="failed",
                exit_code=None,
                stdout="",
                stderr="pre-install validation failed",
                truncated=False,
                duration_ms=10,
                error_code=error_code,
            ).model_dump(),
        )
    )

    assert failed.status is JobStatus.FAILED
    assert storage.get_host(identity.host_id).status is HostStatus.ONLINE


@pytest.mark.asyncio
async def test_successful_lifecycle_keeps_host_reconnecting_until_new_session(tmp_path) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)

    job = await broker.submit(
        identity.host_id,
        "lifecycle_update",
        {"release_id": "e" * 40, "archive_sha256": "f" * 64},
        actor="operator:test",
        timeout_seconds=420,
    )
    broker.handle_ack(
        Envelope.new(
            MessageType.JOB_ACK,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobAckPayload().model_dump(),
        )
    )
    done = broker.handle_result(
        Envelope.new(
            MessageType.JOB_RESULT,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobResultPayload(
                status="success",
                exit_code=0,
                stdout="updated",
                stderr="",
                truncated=False,
                duration_ms=10,
            ).model_dump(),
        )
    )

    assert done.status is JobStatus.SUCCESS
    assert storage.get_host(identity.host_id).status is HostStatus.RECONNECTING


@pytest.mark.asyncio
async def test_lifecycle_dispatch_failure_keeps_host_reconnecting_when_delivery_is_ambiguous(tmp_path) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)

    async def fail_send(_host_id: str, _message: Envelope) -> None:
        raise RuntimeError("send failed")

    sessions.send = fail_send

    with pytest.raises(JobDispatchError) as exc_info:
        await broker.submit(
            identity.host_id,
            "lifecycle_update",
            {"release_id": "9" * 40, "archive_sha256": "8" * 64},
            actor="operator:test",
            timeout_seconds=420,
        )

    assert exc_info.value.code == "dispatch_failed"
    assert sessions.is_connected(identity.host_id)
    assert storage.get_host(identity.host_id).status is HostStatus.RECONNECTING
    jobs = broker.list_recent(host_id=identity.host_id)
    assert len(jobs) == 1
    assert jobs[0].status is JobStatus.FAILED


@pytest.mark.asyncio
async def test_timed_out_lifecycle_keeps_host_reconnecting_until_new_session(tmp_path) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)

    job = await broker.submit(
        identity.host_id,
        "lifecycle_update",
        {"release_id": "7" * 40, "archive_sha256": "6" * 64},
        actor="operator:test",
        timeout_seconds=420,
    )
    broker.handle_ack(
        Envelope.new(
            MessageType.JOB_ACK,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobAckPayload().model_dump(),
        )
    )
    timed_out = broker.handle_result(
        Envelope.new(
            MessageType.JOB_RESULT,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobResultPayload(
                status="timed_out",
                exit_code=None,
                stdout="",
                stderr="timeout",
                truncated=False,
                duration_ms=420000,
                error_code="timeout",
            ).model_dump(),
        )
    )

    assert timed_out.status is JobStatus.TIMED_OUT
    assert storage.get_host(identity.host_id).status is HostStatus.RECONNECTING


@pytest.mark.asyncio
async def test_lifecycle_reservation_failure_finalizes_job_without_dispatch(tmp_path, monkeypatch) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)
    original_set_status = storage.set_host_status

    def fail_reconnecting(host_id: str, status: HostStatus) -> None:
        if status is HostStatus.RECONNECTING:
            raise sqlite3.OperationalError("injected lifecycle reservation failure")
        original_set_status(host_id, status)

    monkeypatch.setattr(storage, "set_host_status", fail_reconnecting)

    with pytest.raises(JobDispatchError) as exc_info:
        await broker.submit(
            identity.host_id,
            "lifecycle_update",
            {"release_id": "5" * 40, "archive_sha256": "4" * 64},
            actor="operator:test",
            timeout_seconds=420,
        )

    assert exc_info.value.code == "dispatch_failed"
    assert sessions.sent == []
    assert storage.get_host(identity.host_id).status is HostStatus.ONLINE
    jobs = broker.list_recent(host_id=identity.host_id)
    assert len(jobs) == 1
    assert jobs[0].status is JobStatus.FAILED
    assert jobs[0].error_code == "dispatch_failed"
    events = [event for event in broker.audit.recent(host_id=identity.host_id) if event.job_id == jobs[0].job_id]
    assert len(events) == 1
    assert events[0].result == JobStatus.FAILED.value


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error_code",
    [
        "invalid_helper_response",
        "installer_failed",
        "installer_result_unknown",
        "installer_result_mismatch",
        "lifecycle_update_failed",
    ],
)
async def test_ambiguous_lifecycle_failure_keeps_host_reconnecting(tmp_path, error_code) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)

    job = await broker.submit(
        identity.host_id,
        "lifecycle_update",
        {"release_id": "3" * 40, "archive_sha256": "2" * 64},
        actor="operator:test",
        timeout_seconds=420,
    )
    broker.handle_ack(
        Envelope.new(
            MessageType.JOB_ACK,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobAckPayload().model_dump(),
        )
    )
    failed = broker.handle_result(
        Envelope.new(
            MessageType.JOB_RESULT,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobResultPayload(
                status="failed",
                exit_code=None,
                stdout="",
                stderr="ambiguous lifecycle failure",
                truncated=False,
                duration_ms=10,
                error_code=error_code,
            ).model_dump(),
        )
    )

    assert failed.status is JobStatus.FAILED
    assert storage.get_host(identity.host_id).status is HostStatus.RECONNECTING


@pytest.mark.asyncio
async def test_definitive_lifecycle_failure_retries_online_restore_after_transient_storage_error(
    tmp_path, monkeypatch
) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)
    job = await broker.submit(
        identity.host_id,
        "lifecycle_update",
        {"release_id": "1" * 40, "archive_sha256": "2" * 64},
        actor="operator:test",
        timeout_seconds=420,
    )
    broker.handle_ack(
        Envelope.new(
            MessageType.JOB_ACK,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobAckPayload().model_dump(),
        )
    )
    original_restore = storage.restore_host_online_after_lifecycle_failure
    online_attempts = 0

    def flaky_restore(host_id: str, completed_job_id: str) -> bool:
        nonlocal online_attempts
        online_attempts += 1
        if online_attempts == 1:
            raise sqlite3.OperationalError("simulated online restore failure")
        return original_restore(host_id, completed_job_id)

    monkeypatch.setattr(
        storage, "restore_host_online_after_lifecycle_failure", flaky_restore
    )
    failed = broker.handle_result(
        Envelope.new(
            MessageType.JOB_RESULT,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobResultPayload(
                status="failed",
                exit_code=None,
                stdout="",
                stderr="bad archive",
                truncated=False,
                duration_ms=10,
                error_code="archive_hash_mismatch",
            ).model_dump(),
        )
    )
    assert failed.status is JobStatus.FAILED
    assert storage.get_host(identity.host_id).status is HostStatus.RECONNECTING

    for _ in range(100):
        if storage.get_host(identity.host_id).status is HostStatus.ONLINE:
            break
        await asyncio.sleep(0.01)

    assert storage.get_host(identity.host_id).status is HostStatus.ONLINE
    assert online_attempts >= 2


@pytest.mark.asyncio
async def test_terminal_intent_insert_retry_survives_immediate_shutdown(
    tmp_path, monkeypatch
) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)
    job = await broker.submit(
        identity.host_id,
        "exec",
        {"argv": ["echo", "shutdown"]},
        actor="operator:test",
        timeout_seconds=10,
        correlation_id="terminal-intent-insert-shutdown",
    )
    broker.handle_ack(
        Envelope.new(
            MessageType.JOB_ACK,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobAckPayload().model_dump(),
        )
    )
    original_persist = broker._persist_terminal_intent
    persist_calls = 0

    def fail_first_persist(*args, **kwargs):
        nonlocal persist_calls
        persist_calls += 1
        if persist_calls <= 3:
            raise sqlite3.OperationalError("simulated terminal-intent insert failure")
        return original_persist(*args, **kwargs)

    monkeypatch.setattr(broker, "_persist_terminal_intent", fail_first_persist)
    pending = broker.handle_result(
        Envelope.new(
            MessageType.JOB_RESULT,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobResultPayload(
                status="success",
                exit_code=0,
                stdout="shutdown-result",
                stderr="",
                truncated=False,
                duration_ms=4,
            ).model_dump(),
        )
    )
    assert pending.status is JobStatus.RUNNING
    assert job.job_id in broker._terminal_retry_tasks

    # Simulate shutdown before the event loop gives the newly scheduled retry
    # its first normal turn. The accepted first result must still be durable.
    await broker.cancel_terminal_retries()

    fresh = JobBroker(storage, sessions)
    fresh.recover_nonfinal_after_restart()
    recovered = fresh.get(job.job_id)
    assert recovered is not None
    assert recovered.status is JobStatus.SUCCESS
    assert recovered.stdout == "shutdown-result"
    assert recovered.error_code is None


@pytest.mark.asyncio
async def test_pending_terminal_result_survives_shutdown_and_wins_restart_recovery(
    tmp_path, monkeypatch
) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)
    job = await broker.submit(
        identity.host_id,
        "exec",
        {"argv": ["echo", "durable"]},
        actor="operator:test",
        timeout_seconds=10,
        correlation_id="durable-terminal-intent",
    )
    broker.handle_ack(
        Envelope.new(
            MessageType.JOB_ACK,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobAckPayload().model_dump(),
        )
    )

    def unavailable_audit(_connection, _event):
        raise sqlite3.OperationalError("simulated persistent audit outage")

    monkeypatch.setattr(broker.audit, "append_in_transaction", unavailable_audit)
    pending = broker.handle_result(
        Envelope.new(
            MessageType.JOB_RESULT,
            host_id=identity.host_id,
            job_id=job.job_id,
            payload=JobResultPayload(
                status="success",
                exit_code=0,
                stdout="durable-result",
                stderr="",
                truncated=False,
                duration_ms=7,
            ).model_dump(),
        )
    )
    assert pending.status is JobStatus.RUNNING
    await broker.cancel_terminal_retries()

    fresh = JobBroker(storage, sessions)
    fresh.recover_nonfinal_after_restart()
    recovered = fresh.get(job.job_id)
    assert recovered is not None
    assert recovered.status is JobStatus.SUCCESS
    assert recovered.stdout == "durable-result"
    assert recovered.error_code is None
    events = [event for event in fresh.audit.recent(host_id=identity.host_id) if event.job_id == job.job_id]
    assert len(events) == 1
    assert events[0].result == JobStatus.SUCCESS.value


@pytest.mark.asyncio
async def test_stale_lifecycle_restore_retry_does_not_clear_newer_reservation(tmp_path, monkeypatch) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)
    first = await broker.submit(
        identity.host_id,
        "lifecycle_update",
        {"release_id": "a" * 40, "archive_sha256": "b" * 64},
        actor="operator:test",
        timeout_seconds=420,
    )
    broker.handle_ack(
        Envelope.new(
            MessageType.JOB_ACK,
            host_id=identity.host_id,
            job_id=first.job_id,
            payload=JobAckPayload().model_dump(),
        )
    )
    original_restore = storage.restore_host_online_after_lifecycle_failure
    restore_attempts = 0

    def flaky_restore(host_id: str, completed_job_id: str) -> bool:
        nonlocal restore_attempts
        if restore_attempts < 2:
            restore_attempts += 1
            raise sqlite3.OperationalError("simulated restore outage")
        return original_restore(host_id, completed_job_id)

    monkeypatch.setattr(
        storage, "restore_host_online_after_lifecycle_failure", flaky_restore
    )
    broker.handle_result(
        Envelope.new(
            MessageType.JOB_RESULT,
            host_id=identity.host_id,
            job_id=first.job_id,
            payload=JobResultPayload(
                status="failed",
                exit_code=None,
                stdout="",
                stderr="bad archive",
                truncated=False,
                duration_ms=10,
                error_code="archive_hash_mismatch",
            ).model_dump(),
        )
    )
    await asyncio.sleep(0.01)

    # A fresh Agent session can legitimately return the host ONLINE while the old
    # restore retry is sleeping. A newer lifecycle reservation must then win.
    monkeypatch.setattr(
        storage, "restore_host_online_after_lifecycle_failure", original_restore
    )
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    newer = await broker.submit(
        identity.host_id,
        "lifecycle_update",
        {"release_id": "c" * 40, "archive_sha256": "d" * 64},
        actor="operator:test",
        timeout_seconds=420,
    )
    assert newer.job_id != first.job_id
    assert storage.get_host(identity.host_id).status is HostStatus.RECONNECTING

    await asyncio.sleep(0.12)
    assert storage.get_host(identity.host_id).status is HostStatus.RECONNECTING
    await broker.cancel_terminal_retries()


@pytest.mark.asyncio
async def test_download_ticket_refresh_keeps_update_identity_and_redacts_audit(tmp_path):
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)
    args = {"release_id":"a"*40, "archive_sha256":"b"*64,
        "download":{"origin":"https://agents.example","package_sha256":"c"*64,"ticket":"123."+ "d"*64}}
    kwargs = {"actor":"owner","timeout_seconds":420,"idempotency_key":"ota-fixture","retry_terminal_failures":True}
    first = await broker.submit(identity.host_id,"lifecycle_update",args,**kwargs)
    args["download"]["ticket"] = "124."+ "e"*64
    again = await broker.submit(identity.host_id,"lifecycle_update",args,**kwargs)
    assert again.job_id == first.job_id and len(sessions.sent)==1
    assert "download" not in first.args_summary
    broker.store.transition(first.job_id,JobStatus.FAILED,error_code="download_failed")
    storage.set_host_status(identity.host_id,HostStatus.ONLINE)
    retry = await broker.submit(identity.host_id,"lifecycle_update",args,**kwargs)
    assert retry.job_id != first.job_id and len(sessions.sent)==2
    assert "download" not in retry.args_summary
    args["download"]["package_sha256"] = "f"*64
    with pytest.raises(JobDispatchError,match="idempotency_conflict"):
        await broker.submit(identity.host_id,"lifecycle_update",args,**kwargs)


@pytest.mark.asyncio
async def test_lifecycle_verification_metadata_stays_hub_only(tmp_path) -> None:
    storage, identity, sessions, broker = _setup(tmp_path)
    storage.set_host_status(identity.host_id, HostStatus.ONLINE)
    sessions.connected.add(identity.host_id)

    job = await broker.submit(
        identity.host_id,
        "lifecycle_update",
        {
            "release_id": "a" * 40,
            "archive_sha256": "b" * 64,
            "verification_mode": "local-v1",
            "download": {
                "origin": "https://agents.example",
                "package_sha256": "c" * 64,
                "ticket": "123." + "d" * 64,
            },
        },
        actor="owner",
        timeout_seconds=420,
    )

    assert job.args_summary["verification_mode"] == "local-v1"
    assert "download" not in job.args_summary
    dispatch = sessions.sent[0][1]
    args = dispatch.payload["args"]
    assert "verification_mode" not in args
    assert args["download"]["ticket"].startswith("123.")


@pytest.mark.asyncio
async def test_ota_owner_retry_after_success_then_confirmed_rollback(tmp_path):
    from sentinel_bs_hub.lifecycle import HostLifecycleService
    storage, identity, sessions, broker = _setup(tmp_path)
    host_id = identity.host_id
    storage.set_host_status(host_id, HostStatus.ONLINE)
    sessions.connected.add(host_id)
    now = datetime.now(UTC)
    service = HostLifecycleService(storage, sessions, broker.audit, jobs=broker,
                                   now_fn=lambda: now)
    kwargs = dict(release_id="a"*40, archive_sha256="b"*64, actor="owner")
    first = await service.update_host(host_id, **kwargs)
    broker.store.transition(first.job_id, JobStatus.SUCCESS)
    finished = broker.store.get(first.job_id)
    now = finished.updated_at + timedelta(seconds=130)
    storage.update_host_telemetry(host_id, telemetry={"release_id":"c"*40},
                                  updated_at=now)
    storage.set_host_status(host_id, HostStatus.ONLINE)
    second = await service.update_host(host_id, **kwargs)
    assert second.job_id != first.job_id
    assert len(sessions.sent) == 2
    again = await service.update_host(host_id, **kwargs)
    assert again.job_id == second.job_id and len(sessions.sent) == 2
    broker.store.transition(second.job_id, JobStatus.FAILED, error_code="download_failed")
    storage.set_host_status(host_id, HostStatus.ONLINE)
    third = await service.update_host(host_id, **kwargs)
    assert third.job_id not in {first.job_id, second.job_id}
    assert len(sessions.sent) == 3
    assert (await service.update_host(host_id, **kwargs)).job_id == third.job_id
    assert len(sessions.sent) == 3


@pytest.mark.asyncio
async def test_ota_success_not_retried_without_fresh_post_grace_mismatch(tmp_path):
    from sentinel_bs_hub.lifecycle import HostLifecycleService
    storage, identity, sessions, broker = _setup(tmp_path)
    host_id = identity.host_id
    storage.set_host_status(host_id, HostStatus.ONLINE)
    sessions.connected.add(host_id)
    now = datetime.now(UTC)
    service = HostLifecycleService(storage, sessions, broker.audit, jobs=broker,
                                   now_fn=lambda: now)
    kwargs = dict(release_id="a"*40, archive_sha256="b"*64, actor="owner")
    first = await service.update_host(host_id, **kwargs)
    broker.store.transition(first.job_id, JobStatus.SUCCESS)
    finished = broker.store.get(first.job_id)
    storage.set_host_status(host_id, HostStatus.ONLINE)
    for offset, observed, age in [(30,"c"*40,0), (130,"c"*40,70),
                                  (130,"a"*40,0)]:
        now = finished.updated_at + timedelta(seconds=offset)
        storage.update_host_telemetry(host_id, telemetry={"release_id":observed},
                                      updated_at=now-timedelta(seconds=age))
        assert (await service.update_host(host_id, **kwargs)).job_id == first.job_id
        assert len(sessions.sent) == 1


@pytest.mark.asyncio
async def test_ota_rollback_retry_keeps_exact_pinned_digest_and_rejects_stale_success(tmp_path):
    from sentinel_bs_hub.lifecycle import HostLifecycleService
    from sentinel_bs_shared.lifecycle import LifecycleDownloadV1
    storage, identity, sessions, broker = _setup(tmp_path)
    host_id = identity.host_id
    sessions.supports = lambda h,f: True
    storage.set_host_status(host_id, HostStatus.ONLINE)
    sessions.connected.add(host_id)
    now = datetime.now(UTC)
    service = HostLifecycleService(storage, sessions, broker.audit, jobs=broker,
                                   now_fn=lambda: now)
    download = LifecycleDownloadV1(origin="https://agents.example",package_sha256="c"*64,
                                   ticket="123."+"d"*64)
    kwargs = dict(release_id="a"*40, archive_sha256="b"*64, actor="owner", download=download)
    first = await service.update_host(host_id, **kwargs)
    broker.store.transition(first.job_id, JobStatus.SUCCESS)
    finished = broker.store.get(first.job_id)
    now = finished.updated_at + timedelta(seconds=130)
    storage.update_host_telemetry(host_id, telemetry={"release_id":"e"*40},updated_at=now)
    storage.set_host_status(host_id, HostStatus.ONLINE)
    changed = download.model_copy(update={"origin":"https://different.example"})
    with pytest.raises(JobDispatchError,match="idempotency_conflict"):
        await service.update_host(host_id, **{**kwargs,"download":changed})
    second = await service.update_host(host_id, **kwargs)
    assert second.job_id != first.job_id
    broker.store.transition(second.job_id, JobStatus.SUCCESS)
    key="lifecycle-update-"+"a"*12+"-"+"b"*12+"-local-v1-download-"+"c"*12
    repeated = await broker.submit(host_id,"lifecycle_update",
        {"release_id":"a"*40,"archive_sha256":"b"*64,"verification_mode":"local-v1",
         "download":download.model_dump()},actor="owner",timeout_seconds=420,
        idempotency_key=key,retry_terminal_failures=True,retry_success_job_id=first.job_id)
    assert repeated.job_id == second.job_id
    assert len(sessions.sent) == 2

def test_reconcile_orphaned_jobs_preserves_queue_progress_and_terminal_intents(tmp_path):
    storage, identity, sessions, broker = _setup(tmp_path)
    now = datetime.now(UTC)
    old = (now - timedelta(hours=3)).isoformat()

    def create(status, operation="exec", key=None, stale=True):
        job = broker.store.create(
            host_id=identity.host_id, operation=operation,
            args_summary={}, actor="operator:test", timeout_seconds=30,
        )
        with storage.connect() as connection:
            connection.execute(
                "UPDATE jobs SET status=?,created_at=?,updated_at=?,idempotency_key=? WHERE job_id=?",
                (status.value, old if stale else now.isoformat(),
                 old if stale else now.isoformat(), key, job.job_id),
            )
        return job.job_id

    lost = create(JobStatus.RUNNING)
    queued = create(JobStatus.DISPATCHED)
    progress = create(JobStatus.RUNNING)
    broker.store.append_progress(progress, sequence=1, payload={"stage":"running"}, recorded_at=now)
    recent = create(JobStatus.RUNNING, stale=False)
    pending = create(JobStatus.RUNNING)
    broker._persist_terminal_intent(pending, JobStatus.SUCCESS, exit_code=0)
    lifecycle = create(JobStatus.RUNNING, operation="lifecycle_update")
    idempotent = create(JobStatus.RUNNING, key="stable-key")
    assert broker.reconcile_orphaned_jobs(now=now) == 1
    assert broker.get(lost).status is JobStatus.FAILED
    assert broker.get(lost).error_code == "job_result_missing_outcome_unknown"
    for jid in (queued, progress, recent, pending, lifecycle, idempotent):
        assert broker.get(jid).status not in {JobStatus.FAILED, JobStatus.TIMED_OUT}
    assert broker.reconcile_orphaned_jobs(now=now) == 0
    assert len([e for e in broker.audit.recent() if e.job_id == lost]) == 1
    assert sessions.sent == []
    # Once the credible admission blockers complete, the old dispatched
    # job is reconciled too. No automatic retry or cancellation is sent.
    broker._apply_terminal_intent(pending)
    for jid in (progress, recent, lifecycle, idempotent):
        broker.store.transition(jid, JobStatus.SUCCESS)
    assert broker.reconcile_orphaned_jobs(now=now) == 1
    assert broker.get(queued).error_code == "job_result_missing_outcome_unknown"
    assert sessions.sent == []


def test_reconcile_orphaned_jobs_atomic_audit_and_late_result(tmp_path, monkeypatch):
    storage, identity, sessions, broker = _setup(tmp_path)
    now = datetime.now(UTC)
    job = broker.store.create(
        host_id=identity.host_id, operation="exec",
        args_summary={}, actor="operator:test", timeout_seconds=10,
    )
    broker.store.transition(job.job_id, JobStatus.DISPATCHED)
    broker.store.transition(job.job_id, JobStatus.RUNNING)
    with storage.connect() as connection:
        connection.execute("UPDATE jobs SET updated_at=? WHERE job_id=?",
                           ((now-timedelta(hours=1)).isoformat(),job.job_id))
    original = broker.audit.append_in_transaction
    def broken(*args):
        raise sqlite3.OperationalError("fixture audit failure")
    monkeypatch.setattr(broker.audit,"append_in_transaction",broken)
    with pytest.raises(sqlite3.OperationalError):
        broker.reconcile_orphaned_jobs(now=now)
    assert broker.get(job.job_id).status is JobStatus.RUNNING
    monkeypatch.setattr(broker.audit,"append_in_transaction",original)
    assert broker.reconcile_orphaned_jobs(now=now)==1
    result=Envelope.new(MessageType.JOB_RESULT,host_id=identity.host_id,job_id=job.job_id,
        payload=JobResultPayload(status="success",exit_code=0,stdout="late",stderr="",
                                 truncated=False,duration_ms=10).model_dump())
    assert broker.handle_result(result).status is JobStatus.FAILED
    assert len([e for e in broker.audit.recent() if e.job_id==job.job_id])==1

@pytest.mark.asyncio
@pytest.mark.parametrize("operation,args",[("lifecycle_update",{"release_id":"a"*40,"archive_sha256":"b"*64}),
    ("service",{"service":"sentinelbs","action":"restart"}),("service",{"service":"sentinel-agent","action":"restart"})])
async def test_busy_agent_refuses_disruptive_jobs(tmp_path, operation, args):
    storage, identity, sessions, broker = _setup(tmp_path)
    host_id=identity.host_id
    storage.set_host_status(host_id,HostStatus.ONLINE)
    sessions.connected.add(host_id)
    running=await broker.submit(host_id,"exec",{"argv":["hostname"]},actor="test",timeout_seconds=30)
    assert broker.host_has_active_jobs(host_id)
    with pytest.raises(JobDispatchError) as e:
        await broker.submit(host_id,operation,args,actor="test",timeout_seconds=30)
    assert e.value.code=="host_busy"
    assert e.value.retryable
    assert len(sessions.sent)==1
    assert broker.get(running.job_id).status==JobStatus.DISPATCHED
    assert len(broker.list_recent(host_id=host_id))==1
