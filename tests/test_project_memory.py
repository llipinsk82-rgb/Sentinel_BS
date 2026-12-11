from datetime import UTC, datetime
import json
import sqlite3

import pytest

from sentinel_bs_hub.project_memory import ProjectMemory, normalize_context
from sentinel_bs_hub.jobs import JobStore, JobStatus
from sentinel_bs_hub.storage import SQLiteStorage


@pytest.fixture
def store(tmp_path):
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    jobs = JobStore(storage)
    jobs.initialize()
    return jobs


def add(store, project=None, stage=None, status=JobStatus.SUCCESS, error=None):
    summary = {"command": "pytest"}
    if project is not None:
        summary["project_context"] = normalize_context(
            {"project_id": project, "stage_id": stage or "UNKNOWN", "task_id": "T-1"}
        )
    job = store.create(host_id="host-test", operation="exec",
                       args_summary=summary, actor="test", timeout_seconds=30)
    store.transition(job.job_id, JobStatus.DISPATCHED)
    if status is not JobStatus.DISPATCHED:
        store.transition(job.job_id, status, exit_code=0 if status is JobStatus.SUCCESS else 1,
                         error_code=error, stdout="synthetic output")
    return job.job_id


def test_explicit_context_and_unknown():
    assert normalize_context(None) is None
    assert normalize_context({"stage_id": "FR-120"}) == {
        "project_id": "UNKNOWN", "stage_id": "UNKNOWN", "task_id": "UNKNOWN"
    }
    assert normalize_context({"project_id": "FRANEK"})["stage_id"] == "UNKNOWN"
    with pytest.raises(ValueError):
        normalize_context({"project_id": "FRANEK", "secret": "x"})
    with pytest.raises(ValueError):
        normalize_context({"project_id": "FRANEK\nbad"})


def test_history_checkpoint_and_legacy_after_restart(store):
    failed = add(store, "FRANEK", "FR-120", JobStatus.FAILED, "policy_denied")
    succeeded = add(store, "FRANEK", "FR-120")
    old = add(store)
    add(store, "WINDOWS_USB", "USB-1")
    reopened = SQLiteStorage(store.storage.path)
    memory = ProjectMemory(reopened)
    first = memory.history("FRANEK", limit=1)
    assert first["operations"][0]["operation_id"] == succeeded
    assert first["next_cursor"] is not None
    second = memory.history("FRANEK", cursor=first["next_cursor"], limit=1)
    assert second["operations"][0]["operation_id"] == failed
    assert second["next_cursor"] is None
    assert memory.history("UNKNOWN")["operations"][0]["job_id"] == old
    assert memory.history("FRANEK", stage_id="FR-121")["operations"] == []
    assert len(memory.history("FRANEK", task_id="T-1", host_id="host-test")["operations"]) == 2
    assert memory.history("FRANEK", since="2099-01-01T00:00:00+00:00")["operations"] == []
    checkpoint = memory.checkpoint("FRANEK")
    assert checkpoint["latest_operation"]["job_id"] == succeeded
    assert checkpoint["latest_operation"]["operation_outcome"] == "PASS"
    assert checkpoint["stage_status"] == "UNKNOWN"
    assert checkpoint["last_verified_stage"] is None
    assert checkpoint["recent_failed_attempts"][0]["job_id"] == failed
    assert checkpoint["recent_failed_attempts"][0]["operation_outcome"] == "FAIL"
    assert "stdout" not in json.dumps(checkpoint)
    assert memory.operation(succeeded)["detail_source"] == "job_get"


def test_unknown_outcome_and_filter_validation(store):
    job_id = add(store, "FRANEK", "FR-120", JobStatus.FAILED, "hub_restart_outcome_unknown")
    memory = ProjectMemory(store.storage)
    assert memory.operation(job_id)["operation_outcome"] == "UNKNOWN"
    assert memory.operation("missing")["found"] is False
    assert memory.history("FRANEK", execution_status="success")["operations"] == []
    with pytest.raises(ValueError):
        memory.history("FRANEK", limit=0)
    with pytest.raises(ValueError):
        memory.history("FRANEK", since="2026-12-11")
    with pytest.raises(ValueError):
        memory.history("FRANEK", cursor=True)
