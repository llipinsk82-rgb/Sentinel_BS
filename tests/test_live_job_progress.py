from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from sentinel_bs_agent.progress import LiveJobProgress
from sentinel_bs_hub.broker import JobBroker
from sentinel_bs_hub.jobs import JobStatus, JobStore
from sentinel_bs_hub.mcp_tools import MCPToolService
from sentinel_bs_hub.storage import SQLiteStorage
from sentinel_bs_shared.protocol import (
    Envelope,
    JobAckPayload,
    JobProgressPayload,
    JobResultPayload,
    MessageType,
)


def test_structured_progress_derives_real_percent_speed_and_eta():
    state = LiveJobProgress()
    state.feed(
        "stdout",
        b'@@SENTINEL_PROGRESS {"stage":"copy","bytes_done":100,"bytes_total":1000}\n',
        now=10.0,
    )
    state.feed(
        "stdout",
        b'@@SENTINEL_PROGRESS {"stage":"copy","bytes_done":300,"bytes_total":1000}\n',
        now=12.0,
    )
    snapshot = state.snapshot(execution_ms=2000)
    assert snapshot["stage"] == "copy"
    assert snapshot["percent"] == pytest.approx(30.0)
    assert snapshot["speed_bps"] == pytest.approx(100.0)
    assert snapshot["eta_seconds"] == pytest.approx(7.0)
    assert snapshot["bytes_done"] == 300
    assert snapshot["bytes_total"] == 1000


def test_unmeasured_progress_never_invents_percent_or_eta():
    state = LiveJobProgress()
    state.feed("stdout", b"still working\n", now=10.0)
    snapshot = state.snapshot(execution_ms=5000)
    assert snapshot["percent"] is None
    assert snapshot["eta_seconds"] is None
    assert snapshot["speed_bps"] is None
    assert "still working" in snapshot["stdout_tail"]


def test_progress_payload_rejects_impossible_byte_counts():
    with pytest.raises(ValueError):
        JobProgressPayload(
            sequence=1,
            bytes_done=11,
            bytes_total=10,
            execution_ms=1,
        )


def test_job_store_progress_history_is_bounded_and_idempotent(tmp_path):
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    store = JobStore(storage)
    store.initialize()
    job = store.create(
        host_id="h1",
        operation="exec",
        args_summary={},
        actor="owner",
        timeout_seconds=30,
    )
    for sequence in range(1, 8):
        store.append_progress(
            job.job_id,
            sequence=sequence,
            payload={
                "stage": "copy",
                "percent": sequence * 10.0,
                "eta_seconds": None,
                "speed_bps": None,
                "bytes_done": sequence,
                "bytes_total": 10,
                "stdout_tail": "",
                "stderr_tail": "",
                "execution_ms": sequence * 100,
                "suspended": False,
            },
            history_limit=4,
        )
    history = store.progress_history(job.job_id, limit=32)
    assert [item["sequence"] for item in history] == [4, 5, 6, 7]
    replay = store.append_progress(
        job.job_id,
        sequence=7,
        payload={
            "stage": "copy",
            "percent": 70.0,
            "eta_seconds": None,
            "speed_bps": None,
            "bytes_done": 7,
            "bytes_total": 10,
            "stdout_tail": "",
            "stderr_tail": "",
            "execution_ms": 700,
            "suspended": False,
        },
        history_limit=4,
    )
    assert replay["sequence"] == 7


class _Sessions:
    def __init__(self):
        self.sent = []

    def is_connected(self, _host_id):
        return True

    async def send(self, _host_id, message):
        self.sent.append(message)


class _Registry:
    def public_hosts(self):
        return []


@pytest.mark.asyncio
async def test_broker_progress_job_get_and_cancel_flow(tmp_path):
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    sessions = _Sessions()
    broker = JobBroker(storage, sessions)
    job = broker.store.create(
        host_id="h1",
        operation="exec",
        args_summary={"argc": 1},
        actor="owner",
        timeout_seconds=30,
    )
    broker.store.transition(job.job_id, JobStatus.DISPATCHED)

    broker.handle_ack(
        Envelope.new(
            MessageType.JOB_ACK,
            host_id="h1",
            job_id=job.job_id,
            payload=JobAckPayload().model_dump(),
        )
    )
    broker.handle_progress(
        Envelope.new(
            MessageType.JOB_PROGRESS,
            host_id="h1",
            job_id=job.job_id,
            payload=JobProgressPayload(
                sequence=1,
                stage="download",
                percent=25.0,
                bytes_done=25,
                bytes_total=100,
                speed_bps=10.0,
                eta_seconds=7.5,
                stdout_tail="hello",
                execution_ms=2500,
            ).model_dump(),
        )
    )

    service = MCPToolService(storage, _Registry(), broker)
    current = service.job_get(job.job_id)
    assert current["live_state"] == "active"
    assert current["progress"]["stage"] == "download"
    assert current["progress"]["bytes_done"] == 25
    assert current["execution_ms"] == 2500
    assert current["queue_wait_ms"] is not None

    cancelled = await service.job_cancel(job.job_id)
    assert cancelled["cancel_requested"] is True
    assert sessions.sent[-1].message_type is MessageType.JOB_CANCEL

    broker.handle_result(
        Envelope.new(
            MessageType.JOB_RESULT,
            host_id="h1",
            job_id=job.job_id,
            payload=JobResultPayload(
                status="cancelled",
                duration_ms=2600,
                error_code="operator_cancelled",
            ).model_dump(),
        )
    )
    final = service.job_get(job.job_id)
    assert final["status"] == "cancelled"
    assert final["live_state"] == "finished"
