from __future__ import annotations

from datetime import UTC, datetime, timedelta

import asyncio
import html
import os
import re

import pytest
from fastapi.testclient import TestClient

from sentinel_bs_agent.progress import LiveJobProgress
from sentinel_bs_agent.windows.job_runner import AgentJobRunner as WindowsJobRunner
from sentinel_bs_agent.windows.executor import (
    ExecutionResult as WindowsExecutionResult,
    ExecutionStatus as WindowsExecutionStatus,
)

RUNNER_TYPES = [WindowsJobRunner]
RUNNER_CASES = [(WindowsJobRunner, WindowsExecutionResult, WindowsExecutionStatus)]
if os.name != "nt":
    from sentinel_bs_agent.job_runner import AgentJobRunner as LinuxJobRunner
    from sentinel_bs_agent.executor import (
        ExecutionResult as LinuxExecutionResult,
        ExecutionStatus as LinuxExecutionStatus,
    )
    RUNNER_TYPES.append(LinuxJobRunner)
    RUNNER_CASES.append((LinuxJobRunner, LinuxExecutionResult, LinuxExecutionStatus))
from sentinel_bs_hub.broker import JobBroker
from sentinel_bs_hub.jobs import JobRecord, JobStatus, JobStore
from sentinel_bs_hub.panel.policy_security import PolicyManagerSecuritySettings
from sentinel_bs_hub.panel.routes import build_panel_app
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


def test_job_store_batches_progress_histories(tmp_path):
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    store = JobStore(storage)
    store.initialize()
    ids = []
    for host_id in ("h1", "h2"):
        job = store.create(
            host_id=host_id,
            operation="exec",
            args_summary={},
            actor="owner",
            timeout_seconds=30,
        )
        ids.append(job.job_id)
        for sequence in range(1, 4):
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
            )
    histories = store.progress_histories(ids, limit_per_job=2)
    assert set(histories) == set(ids)
    assert all([row["sequence"] for row in rows] == [2, 3] for rows in histories.values())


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


@pytest.mark.asyncio
@pytest.mark.parametrize("runner_type", RUNNER_TYPES)
async def test_runner_streams_progress_and_cancels_active_job(runner_type):
    class Executor:
        async def execute(self, request):
            assert request.progress is not None
            await request.progress(
                "stdout",
                b'@@SENTINEL_PROGRESS {"stage":"copy","bytes_done":5,"bytes_total":10}\n',
            )
            await asyncio.sleep(30)

        def with_policy(self, _policy):
            return self

    sent = []

    async def send(message):
        sent.append(message)

    runner = runner_type(Executor(), max_parallel=1, cache_size=8)
    runner.set_progress_enabled(True)
    dispatch = Envelope.new(
        MessageType.JOB_DISPATCH,
        host_id="h1",
        job_id="job-1",
        payload={
            "operation": "exec",
            "args": {"argv": ["fixture"]},
            "timeout_seconds": 60,
        },
    )
    task = asyncio.create_task(runner.handle_dispatch(dispatch, send))
    progress = []
    for _ in range(300):
        progress = [
            JobProgressPayload.model_validate(item.payload)
            for item in sent
            if item.message_type is MessageType.JOB_PROGRESS
        ]
        if any(item.percent == pytest.approx(50.0) for item in progress):
            break
        await asyncio.sleep(0.01)
    assert any(item.message_type is MessageType.JOB_ACK for item in sent)
    assert any(item.percent == pytest.approx(50.0) for item in progress)
    measured = next(item for item in reversed(progress) if item.percent is not None)
    assert measured.percent == pytest.approx(50.0)
    assert measured.bytes_done == 5

    accepted = await runner.handle_cancel(
        Envelope.new(
            MessageType.JOB_CANCEL,
            host_id="h1",
            job_id="job-1",
            payload={"reason": "operator_cancelled"},
        )
    )
    assert accepted is True
    await asyncio.wait_for(task, timeout=2)
    result = [
        JobResultPayload.model_validate(item.payload)
        for item in sent
        if item.message_type is MessageType.JOB_RESULT
    ][-1]
    assert result.status == "cancelled"
    assert result.error_code == "operator_cancelled"


@pytest.mark.asyncio
@pytest.mark.parametrize("runner_type,result_type,status_type", RUNNER_CASES)
async def test_active_job_survives_transport_loss_and_replays_after_reconnect(
    runner_type, result_type, status_type
):
    started = asyncio.Event()
    finish = asyncio.Event()

    class Executor:
        async def execute(self, request):
            assert request.progress is not None
            await request.progress(
                "stdout",
                b'@@SENTINEL_PROGRESS {"stage":"copy","bytes_done":5,"bytes_total":10}\n',
            )
            started.set()
            await finish.wait()
            return result_type(
                status=status_type.SUCCESS,
                exit_code=0,
                stdout="done\n",
                stderr="",
                truncated=False,
                duration_ms=2500,
                error_code=None,
            )

        def with_policy(self, _policy):
            return self

    runner = runner_type(Executor(), max_parallel=1, cache_size=8)
    runner.set_progress_enabled(True)
    first_session = []

    async def broken_send(message):
        first_session.append(message)
        if message.message_type is MessageType.JOB_PROGRESS:
            raise ConnectionError("fixture transport loss")
        if message.message_type is MessageType.JOB_RESULT:
            raise ConnectionError("fixture transport loss")

    dispatch = Envelope.new(
        MessageType.JOB_DISPATCH,
        host_id="h1",
        job_id="job-reconnect",
        payload={
            "operation": "exec",
            "args": {"argv": ["fixture"]},
            "timeout_seconds": 60,
        },
    )
    task = asyncio.create_task(runner.handle_dispatch(dispatch, broken_send))
    await asyncio.wait_for(started.wait(), timeout=2)
    assert not task.done(), "transport loss must not cancel host execution"
    finish.set()
    await asyncio.wait_for(task, timeout=2)

    replayed = []

    async def reconnected_send(message):
        replayed.append(message)

    await runner.replay_pending("h1", reconnected_send)
    assert any(item.message_type is MessageType.JOB_PROGRESS for item in replayed)
    results = [
        JobResultPayload.model_validate(item.payload)
        for item in replayed
        if item.message_type is MessageType.JOB_RESULT
    ]
    assert len(results) == 1
    assert results[0].status == "success"
    assert results[0].stdout == "done\n"

    replayed.clear()
    await runner.replay_pending("h1", reconnected_send)
    assert not any(item.message_type is MessageType.JOB_RESULT for item in replayed)



def test_job_get_waiting_job_reports_queue_time_without_fake_progress(tmp_path):
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    sessions = _Sessions()
    broker = JobBroker(storage, sessions)
    job = broker.store.create(
        host_id="h1",
        operation="exec",
        args_summary={},
        actor="owner",
        timeout_seconds=30,
    )
    broker.store.transition(job.job_id, JobStatus.DISPATCHED)
    current = MCPToolService(storage, _Registry(), broker).job_get(job.job_id)
    assert current["live_state"] == "waiting"
    assert current["queue_wait_ms"] is not None
    assert current["queue_wait_ms"] >= 0
    assert current["progress"] is None
    assert current["execution_ms"] is None


def test_failed_job_keeps_progress_history_and_final_diagnostics(tmp_path):
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    sessions = _Sessions()
    broker = JobBroker(storage, sessions)
    job = broker.store.create(
        host_id="h1",
        operation="exec",
        args_summary={},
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
                stage="install",
                stdout_tail="installing",
                execution_ms=1000,
            ).model_dump(),
        )
    )
    broker.handle_result(
        Envelope.new(
            MessageType.JOB_RESULT,
            host_id="h1",
            job_id=job.job_id,
            payload=JobResultPayload(
                status="failed",
                exit_code=17,
                stdout="installing\n",
                stderr="fixture failure\n",
                duration_ms=1200,
                error_code="exit_nonzero",
            ).model_dump(),
        )
    )
    current = MCPToolService(storage, _Registry(), broker).job_get(job.job_id)
    assert current["live_state"] == "finished"
    assert current["status"] == "failed"
    assert current["exit_code"] == 17
    assert current["error_code"] == "exit_nonzero"
    assert current["progress_history"][-1]["stage"] == "install"


@pytest.mark.asyncio
@pytest.mark.parametrize("runner_type,result_type,status_type", RUNNER_CASES)
async def test_parallel_jobs_keep_independent_progress_streams(
    runner_type, result_type, status_type
):
    gates = {"a": asyncio.Event(), "b": asyncio.Event()}

    class Executor:
        async def execute(self, request):
            tag = request.args["tag"]
            assert request.progress is not None
            done = 25 if tag == "a" else 75
            await request.progress(
                "stdout",
                (
                    "@@SENTINEL_PROGRESS "
                    + '{"stage":"copy-' + tag + '","bytes_done":' + str(done)
                    + ',"bytes_total":100}\n'
                ).encode(),
            )
            await gates[tag].wait()
            return result_type(
                status=status_type.SUCCESS,
                exit_code=0,
                stdout=tag + "\n",
                stderr="",
                truncated=False,
                duration_ms=1000,
                error_code=None,
            )

        def with_policy(self, _policy):
            return self

    runner = runner_type(Executor(), max_parallel=2, cache_size=8)
    runner.set_progress_enabled(True)
    sent = []

    async def send(message):
        sent.append(message)

    def dispatch(job_id, tag):
        return Envelope.new(
            MessageType.JOB_DISPATCH,
            host_id="h1",
            job_id=job_id,
            payload={
                "operation": "exec",
                "args": {"tag": tag},
                "timeout_seconds": 30,
            },
        )

    first = asyncio.create_task(runner.handle_dispatch(dispatch("job-a", "a"), send))
    second = asyncio.create_task(runner.handle_dispatch(dispatch("job-b", "b"), send))
    for _ in range(300):
        progress = [
            item for item in sent if item.message_type is MessageType.JOB_PROGRESS
        ]
        if {
            item.job_id
            for item in progress
            if JobProgressPayload.model_validate(item.payload).percent is not None
        } == {"job-a", "job-b"}:
            break
        await asyncio.sleep(0.01)

    latest = {}
    for item in sent:
        if item.message_type is MessageType.JOB_PROGRESS:
            payload = JobProgressPayload.model_validate(item.payload)
            if payload.percent is not None:
                latest[item.job_id] = payload
    assert latest["job-a"].percent == pytest.approx(25.0)
    assert latest["job-a"].stage == "copy-a"
    assert latest["job-b"].percent == pytest.approx(75.0)
    assert latest["job-b"].stage == "copy-b"

    gates["a"].set()
    gates["b"].set()
    await asyncio.gather(first, second)


class _PanelSubjectMiddleware:
    def __init__(self, app, subject):
        self.app = app
        self.subject = subject

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and self.subject is not None:
            scope = dict(scope)
            scope["sentinel_bs.panel_subject"] = self.subject
        await self.app(scope, receive, send)


class _PanelProgressJobs:
    def __init__(self):
        now = datetime.now(UTC)
        self.record = JobRecord(
            job_id="job-live",
            host_id="h1",
            operation="exec",
            args_summary={},
            status=JobStatus.RUNNING,
            created_at=now - timedelta(seconds=3),
            updated_at=now,
            timeout_seconds=60,
            actor="owner",
            correlation_id="corr-live",
        )
        self.cancelled = []

    def list_recent(self, *, host_id=None, limit=50):
        if host_id not in {None, "h1"}:
            return []
        return [self.record][:limit]

    def progress_histories(self, job_ids, *, limit_per_job=32):
        assert limit_per_job <= 32
        return {
            job_id: [
                {
                    "sequence": 1,
                    "recorded_at": datetime.now(UTC).isoformat(),
                    "stage": "copy",
                    "percent": 50.0,
                    "eta_seconds": 8.0,
                    "speed_bps": 1024.0,
                    "bytes_done": 1024,
                    "bytes_total": 2048,
                    "stdout_tail": "live-output",
                    "stderr_tail": "",
                    "execution_ms": 2500,
                    "suspended": False,
                }
            ]
            for job_id in job_ids
        }

    async def cancel(self, job_id):
        if job_id != self.record.job_id:
            raise KeyError(job_id)
        self.cancelled.append(job_id)
        return self.record


class _PanelProgressRegistry:
    def public_hosts(self):
        return [
            {
                "host_id": "h1",
                "hostname": "fixture-host",
                "label": "Fixture",
                "agent_version": "0.1.0",
                "status": "online",
                "last_seen_at": datetime.now(UTC),
                "capabilities": ["exec"],
                "capabilities_hash": "caps",
                "config_revision": 1,
                "telemetry": {},
                "telemetry_updated_at": None,
            }
        ]


class _PanelProgressAudit:
    def recent(self, *, host_id=None, operation=None, limit=100):
        return []


def _progress_panel_client(*, subject="owner-sub", origin=True, jobs=None):
    jobs = jobs or _PanelProgressJobs()
    security = PolicyManagerSecuritySettings(
        mode="enabled",
        public_origin="https://hub.example",
        owner_subjects=frozenset({"owner-sub"}),
        csrf_secret=b"c" * 32,
        signing_key_file=None,
    )
    app = build_panel_app(
        registry=_PanelProgressRegistry(),
        jobs=jobs,
        audit=_PanelProgressAudit(),
        storage=None,
        policy_security=security,
        operations_service=object(),
    )
    client = TestClient(
        _PanelSubjectMiddleware(app, subject),
        headers={"Origin": "https://hub.example"} if origin else {},
    )
    return client, jobs


def test_jobs_panel_renders_live_progress_and_owner_safe_cancel():
    client, jobs = _progress_panel_client()
    page = client.get("/jobs")
    assert page.status_code == 200
    assert "active" in page.text
    assert "copy" in page.text
    assert "50.0%" in page.text
    assert "1.0 KiB / 2.0 KiB" in page.text
    assert "1.0 KiB/s" in page.text
    assert "live-output" in page.text
    match = re.search(r'name="cancel_csrf_token" value="([^"]+)"', page.text)
    assert match is not None
    token = html.unescape(match.group(1))

    bad = client.post(
        "/jobs/job-live/cancel",
        data={"cancel_csrf_token": "bad"},
        follow_redirects=False,
    )
    assert bad.status_code == 403
    assert jobs.cancelled == []

    response = client.post(
        "/jobs/job-live/cancel",
        data={"cancel_csrf_token": token},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"].endswith("/jobs")
    assert jobs.cancelled == ["job-live"]


def test_jobs_panel_cancel_requires_owner_and_origin():
    owner, _ = _progress_panel_client()
    page = owner.get("/jobs")
    token = html.unescape(
        re.search(r'name="cancel_csrf_token" value="([^"]+)"', page.text).group(1)
    )

    no_origin, no_origin_jobs = _progress_panel_client(origin=False)
    rejected = no_origin.post(
        "/jobs/job-live/cancel",
        data={"cancel_csrf_token": token},
        follow_redirects=False,
    )
    assert rejected.status_code == 403
    assert no_origin_jobs.cancelled == []

    reader, reader_jobs = _progress_panel_client(subject="reader-sub")
    blocked = reader.post(
        "/jobs/job-live/cancel",
        data={"cancel_csrf_token": token},
        follow_redirects=False,
    )
    assert blocked.status_code == 403
    assert reader_jobs.cancelled == []


def test_live_progress_redacts_secrets_before_mcp_exposure(tmp_path):
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    broker = JobBroker(storage, _Sessions())
    job = broker.store.create(
        host_id="h1",
        operation="exec",
        args_summary={},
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
                stdout_tail="Authorization: Bearer topsecret token=abc123",
                stderr_tail="password=hunter2 api_key=keyvalue",
                execution_ms=500,
            ).model_dump(),
        )
    )
    current = MCPToolService(storage, _Registry(), broker).job_get(job.job_id)
    progress = current["progress"]
    combined = progress["stdout_tail"] + progress["stderr_tail"]
    assert "topsecret" not in combined
    assert "abc123" not in combined
    assert "hunter2" not in combined
    assert "keyvalue" not in combined
    assert combined.count("<redacted>") >= 4


def test_native_dism_progress_bar_sets_real_percent_without_fake_eta():
    state = LiveJobProgress()
    state.feed("stdout", b"[=================          31.0%                          ] \r", now=10.0)
    snapshot = state.snapshot(execution_ms=1000)
    assert snapshot["percent"] == pytest.approx(31.0)
    assert snapshot["bytes_done"] is None
    assert snapshot["bytes_total"] is None
    assert snapshot["speed_bps"] is None
    assert snapshot["eta_seconds"] is None


def test_native_robocopy_single_file_derives_bytes_speed_and_eta():
    state = LiveJobProgress()
    state.feed(
        "stdout",
        (
            "-------------------------------------------------------------------------------\r\n"
            "   ROBOCOPY     ::     Robust File Copy for Windows\r\n"
            "-------------------------------------------------------------------------------\r\n"
            "    Files : recovery.pup\r\n"
            "    New File              1000000000    D:\\\\source\\\\recovery.pup\r\n"
            "  10.0%\r"
        ).encode(),
        now=10.0,
    )
    first = state.snapshot(execution_ms=1000)
    assert first["stage"].endswith("recovery.pup")
    assert first["percent"] == pytest.approx(10.0)
    assert first["bytes_done"] == 100_000_000
    assert first["bytes_total"] == 1_000_000_000
    assert first["speed_bps"] is None
    assert first["eta_seconds"] is None

    state.feed("stdout", b"  30.0%\r", now=12.0)
    second = state.snapshot(execution_ms=3000)
    assert second["percent"] == pytest.approx(30.0)
    assert second["bytes_done"] == 300_000_000
    assert second["speed_bps"] == pytest.approx(100_000_000.0)
    assert second["eta_seconds"] == pytest.approx(7.0)


def test_native_robocopy_multifile_does_not_fake_job_percent():
    state = LiveJobProgress()
    state.feed(
        "stdout",
        (
            "   ROBOCOPY     ::     Robust File Copy for Windows\r\n"
            "    Files : *.*\r\n"
            "    New File              1000000    D:\\\\source\\\\one.bin\r\n"
            "  50.0%\r"
        ).encode(),
        now=10.0,
    )
    snapshot = state.snapshot(execution_ms=1000)
    assert snapshot["stage"].endswith("one.bin")
    assert snapshot["percent"] is None
    assert snapshot["bytes_done"] is None
    assert snapshot["bytes_total"] is None
    assert snapshot["speed_bps"] is None
    assert snapshot["eta_seconds"] is None


def test_native_robocopy_multiple_file_specs_never_become_single_file_progress():
    state = LiveJobProgress()
    state.feed(
        "stdout",
        (
            "   ROBOCOPY     ::     Robust File Copy for Windows\r\n"
            "    Files : recovery.pup\r\n"
            "            second.bin\r\n"
            "  Options : /BYTES /ETA /TEE\r\n"
            "    New File              1000000000    D:\\\\source\\\\recovery.pup\r\n"
            "  50.0%\r"
        ).encode(),
        now=10.0,
    )
    snapshot = state.snapshot(execution_ms=1000)
    assert snapshot["stage"].endswith("recovery.pup")
    assert snapshot["percent"] is None
    assert snapshot["bytes_done"] is None
    assert snapshot["bytes_total"] is None

def test_native_rsync_progress2_reports_real_speed_eta_and_bytes_from_split_carriage_returns():
    state = LiveJobProgress.for_dispatch(
        "exec", {"argv": ["sudo", "-n", "/usr/bin/rsync", "--info=progress2", "--bwlimit=1024", "/a", "/b"]}
    )
    state.feed("stdout", b"\r     1,081,344   8% 1024.00kB/s    0:00:11  \r", now=10.0)
    snap = state.snapshot(execution_ms=1000)
    assert snap["stage"] == "copy"
    assert snap["bytes_done"] == 1_081_344
    assert snap["bytes_total"] is None
    assert snap["percent"] == pytest.approx(8.0)
    assert snap["speed_bps"] == pytest.approx(1024 * 1024)
    assert snap["eta_seconds"] == pytest.approx(11.0)

    state.feed("stdout", b"     6,324", now=11.0)
    state.feed("stdout", b",224  50%    1.00MB/s    0:00:06 \r", now=12.0)
    snap = state.snapshot(execution_ms=3000)
    assert snap["bytes_done"] == 6_324_224
    assert snap["percent"] == pytest.approx(50.0)
    assert snap["speed_bps"] == pytest.approx(1024 * 1024)
    assert snap["eta_seconds"] == pytest.approx(6.0)

    state.feed("stdout", b"  12,582,912 100%    1.01MB/s    0:00:11 (xfr#1, to-chk=0/1)\r", now=20.0)
    snap = state.snapshot(execution_ms=11000)
    assert snap["bytes_done"] == snap["bytes_total"] == 12_582_912
    assert snap["percent"] == pytest.approx(100.0)
    assert snap["eta_seconds"] == pytest.approx(0.0)


def test_rsync_per_file_progress_is_not_mistaken_for_total():
    line = b"     1,081,344   8% 1024.00kB/s    0:00:11  \r"
    for args in (
        {"argv": ["rsync", "--progress", "/a", "/b"]},
        {"argv": ["rsync", "-P", "/a", "/b"]},
        {"argv": ["rsync", "--progress", "--info=progress2", "/a", "/b"]},
        {"argv": ["rsync", "-avP", "--info=progress2", "/a", "/b"]},
        {"argv": ["bash", "-lc", "rsync --info=progress2 /a /b"]},
    ):
        state = LiveJobProgress.for_dispatch("exec", args)
        state.feed("stdout", line)
        snap = state.snapshot(execution_ms=1000)
        assert snap["percent"] is None
        assert snap["bytes_done"] is None
        assert snap["speed_bps"] is None
    state = LiveJobProgress.for_dispatch(
        "exec", {"argv": ["rsync", "--info=progress2,name0", "/a", "/b"]}
    )
    state.feed("stdout", line)
    assert state.snapshot(execution_ms=1000)["percent"] == pytest.approx(8.0)


def test_native_rsync_invalid_metric_cannot_corrupt_progress():
    state = LiveJobProgress.for_dispatch("exec", {"argv": ["rsync", "--info=progress2"]})
    state.feed("stdout", b" 1,000 50% 1.00MB/s 0:00:60\r")
    state.feed("stdout", b" 1,000 50% 1.00MB/s 0:00:02\r")
    snap = state.snapshot(execution_ms=1000)
    assert snap["bytes_done"] == 1000
    assert snap["eta_seconds"] == pytest.approx(2.0)
