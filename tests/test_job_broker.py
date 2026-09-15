from datetime import UTC, datetime

import pytest

from sentinel_bs_hub.audit import AuditLog
from sentinel_bs_hub.broker import JobBroker, JobDispatchError
from sentinel_bs_hub.jobs import JobStatus
from sentinel_bs_hub.models import HostStatus
from sentinel_bs_hub.storage import SQLiteStorage
from sentinel_bs_shared.protocol import (
    Envelope,
    JobAckPayload,
    JobResultPayload,
    MessageType,
)


class FakeSessions:
    def __init__(self) -> None:
        self.connected = set()
        self.sent = []

    def is_connected(self, host_id: str) -> bool:
        return host_id in self.connected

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
    broker = JobBroker(storage, sessions)
    return storage, identity, sessions, broker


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
        raise RuntimeError("socket gone")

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


def test_broker_startup_resolves_nonfinal_jobs_once(tmp_path) -> None:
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

    fresh_again = JobBroker(storage, sessions)
    events_again = [
        event
        for event in fresh_again.audit.recent(host_id=identity.host_id, limit=20)
        if event.job_id in expected
    ]
    assert len(events_again) == 3
