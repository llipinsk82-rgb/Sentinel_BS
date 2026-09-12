from uuid import UUID

import pytest

from sentinel_bs_hub.jobs import JobStatus, JobStore, JobTransitionError
from sentinel_bs_hub.storage import SQLiteStorage
from sentinel_bs_shared.protocol import (
    Envelope,
    JobAckPayload,
    JobDispatchPayload,
    JobResultPayload,
    MessageType,
)


def _store(tmp_path) -> JobStore:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    store = JobStore(storage)
    store.initialize()
    return store


def test_job_persists_and_follows_legal_transition_chain(tmp_path) -> None:
    store = _store(tmp_path)
    job = store.create(
        host_id="host-1",
        operation="exec",
        args_summary={"command": "echo", "argc": 2},
        actor="operator:test",
        timeout_seconds=30,
    )
    UUID(job.job_id)
    UUID(job.correlation_id)
    assert job.status is JobStatus.QUEUED

    store.transition(job.job_id, JobStatus.DISPATCHED)
    store.transition(job.job_id, JobStatus.RUNNING)
    done = store.transition(
        job.job_id,
        JobStatus.SUCCESS,
        exit_code=0,
        stdout="ok\n",
        stderr="",
        truncated=False,
        duration_ms=12,
        error_code=None,
    )
    loaded = store.get(job.job_id)
    assert loaded == done
    assert loaded.status is JobStatus.SUCCESS
    assert loaded.stdout == "ok\n"
    assert store.list_recent(host_id="host-1") == [loaded]


def test_illegal_job_transition_is_rejected(tmp_path) -> None:
    store = _store(tmp_path)
    job = store.create(
        host_id="host-1",
        operation="read",
        args_summary={"path": "/safe/file"},
        actor="operator:test",
        timeout_seconds=10,
    )
    with pytest.raises(JobTransitionError):
        store.transition(job.job_id, JobStatus.SUCCESS)


def test_job_store_never_requires_raw_script_or_edit_content(tmp_path) -> None:
    store = _store(tmp_path)
    secret = "TOP-SECRET-CONTENT"
    job = store.create(
        host_id="host-1",
        operation="script_run",
        args_summary={"interpreter": "python", "bytes": len(secret), "sha256": "abc"},
        actor="operator:test",
        timeout_seconds=10,
    )
    assert secret not in (tmp_path / "hub.db").read_bytes().decode("utf-8", errors="ignore")
    assert secret not in str(store.get(job.job_id))


def test_job_protocol_payload_roundtrip() -> None:
    dispatch = JobDispatchPayload(
        operation="exec",
        args={"argv": ["echo", "ok"]},
        timeout_seconds=20,
    )
    message = Envelope.new(
        MessageType.JOB_DISPATCH,
        host_id="host-1",
        job_id="job-1",
        payload=dispatch.model_dump(),
    )
    decoded = Envelope.model_validate_json(message.model_dump_json())
    assert JobDispatchPayload.model_validate(decoded.payload).operation == "exec"
    assert JobAckPayload(status="running").status == "running"
    result = JobResultPayload(
        status="success",
        exit_code=0,
        stdout="ok\n",
        stderr="",
        truncated=False,
        duration_ms=1,
    )
    assert JobResultPayload.model_validate_json(result.model_dump_json()).status == "success"
