from datetime import UTC, datetime, timedelta
import json
import sqlite3

import pytest

from sentinel_bs_hub.project_memory import ProjectMemory, normalize_context, capture_project_payload
from sentinel_bs_hub.jobs import JobStore, JobStatus
from sentinel_bs_hub.audit import AuditLog
from sentinel_bs_hub.storage import SQLiteStorage


@pytest.fixture
def store(tmp_path):
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    jobs = JobStore(storage)
    jobs.initialize()
    AuditLog(storage).initialize()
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


def test_stage_verification_requires_explicit_complete_evidence(store):
    memory = ProjectMemory(store.storage)
    ok = add(store, "FRANEK", "FR-120")
    fail = add(store, "FRANEK", "FR-120", JobStatus.FAILED, "policy_denied")
    other = add(store, "OTHER", "FR-120")
    def review(results):
        return memory.record_verification(
            project_id="FRANEK", stage_id="FR-120", plan_revision="a" * 40,
            expected_criteria=["TEST-1", "TEST-2"], results=results, actor="test-verifier"
        )
    one = {"criterion_id": "TEST-1", "outcome": "PASS", "operation_ids": [ok]}
    assert review([one])["stage_status"] == "UNKNOWN"
    with pytest.raises(ValueError, match="different project"):
        review([{"criterion_id": "TEST-1", "outcome": "PASS", "operation_ids": [other]}])
    with pytest.raises(ValueError, match="unknown evidence"):
        review([{"criterion_id": "TEST-1", "outcome": "PASS", "operation_ids": ["not-found"]}])
    bad = {"criterion_id": "TEST-2", "outcome": "PASS", "operation_ids": [fail]}
    assert review([one, bad])["stage_status"] == "UNKNOWN"
    confirmed_fail = {**bad, "outcome": "FAIL"}
    assert review([one, confirmed_fail])["stage_status"] == "FAIL"
    second = add(store, "FRANEK", "FR-120")
    verified = review([one, {"criterion_id": "TEST-2", "outcome": "PASS", "operation_ids": [second]}])
    assert verified["stage_status"] == "PASS"
    cp = ProjectMemory(SQLiteStorage(store.storage.path)).checkpoint("FRANEK")
    assert cp["last_verified_stage"] == "FR-120"
    assert cp["stage_status"] == "PASS"
    assert cp["last_verified_stage_record"]["verification_id"] == verified["verification_id"]
    assert len(memory.verifications("FRANEK", stage_id="FR-120")["verifications"]) == 4
    add(store, "FRANEK", "FR-120")
    assert memory.checkpoint("FRANEK")["stage_status"] == "UNKNOWN"
    assert memory.checkpoint("FRANEK")["last_verified_stage"] == "FR-120"


def test_payload_previews_do_not_copy_unclassified_operands_or_scripts():
    secret = "a-synthetic-value-with-no-secret-marker"
    preview = capture_project_payload("exec", {"argv": ["git", "status", secret]})
    assert preview["argv"] == ["git", "status", "<withheld>"]
    assert secret not in json.dumps(preview)
    preview = capture_project_payload("script_run", {"content": f"print('{secret}')"})
    assert preview["capture_state"] == "SOURCE_WITHHELD"
    assert secret not in json.dumps(preview)


def test_rejected_attempt_survives_restart_and_cannot_pass_stage(store):
    memory = ProjectMemory(store.storage)
    add(store, "FRANEK", "FR-120")
    oid = memory.record_rejection(
        actor="test", host_id="host-test", operation="exec", code="host_offline",
        context=normalize_context({"project_id": "FRANEK", "stage_id": "FR-120"}),
    )
    reopened = ProjectMemory(SQLiteStorage(store.storage.path))
    cp = reopened.checkpoint("FRANEK")
    assert cp["latest_operation"]["operation_id"] == oid
    assert cp["latest_operation"]["execution_status"] == "rejected"
    assert cp["stage_status"] == "UNKNOWN"
    assert reopened.rejections("FRANEK", stage_id="FR-120")["operations"][0]["operation_id"] == oid
    assert not reopened.rejections("OTHER")["operations"]


def test_retention_preserves_evidence_and_legacy_jobs(store):
    memory = ProjectMemory(store.storage)
    evidence = add(store, "FRANEK", "FR-120")
    expired = add(store, "FRANEK", "FR-121")
    legacy = add(store)
    review = memory.record_verification(
        project_id="FRANEK", stage_id="FR-120", plan_revision="a" * 40,
        expected_criteria=["T1"], results=[
            {"criterion_id": "T1", "outcome": "PASS", "operation_ids": [evidence]}
        ], actor="test",
    )
    assert review["stage_status"] == "PASS"
    now = datetime.now(UTC) + timedelta(days=100)
    assert memory.retire_details(90, now=now) == 1
    assert memory.retire_details(90, now=now) == 0
    assert store.get(expired).stdout == ""
    assert memory.operation(expired)["details_retired_at"] is not None
    assert store.get(evidence).stdout == "synthetic output"
    assert store.get(legacy).stdout == "synthetic output"
    assert len(memory.history("FRANEK", outcome="PASS")["operations"]) == 2
    assert memory.checkpoint("FRANEK")["last_verified_stage"] == "FR-120"


def test_pending_stage_cannot_be_accepted_and_historical_pass_survives(store):
    memory = ProjectMemory(store.storage)
    ok = add(store, "FRANEK", "FR-120")
    result = {"criterion_id": "T1", "outcome": "PASS", "operation_ids": [ok]}
    def review(item):
        return memory.record_verification(
            project_id="FRANEK", stage_id="FR-120", plan_revision="a" * 40,
            expected_criteria=["T1"], results=[item], actor="test"
        )
    assert review(result)["stage_status"] == "PASS"
    pending = store.create(
        host_id="host-test", operation="exec", actor="test", timeout_seconds=30,
        args_summary={"project_context": normalize_context(
            {"project_id": "FRANEK", "stage_id": "FR-120"})},
    )
    assert review(result)["stage_status"] == "UNKNOWN"
    assert memory.checkpoint("FRANEK")["stage_status"] == "UNKNOWN"
    assert memory.checkpoint("FRANEK")["last_verified_stage"] == "FR-120"
    store.transition(pending.job_id, JobStatus.FAILED, error_code="policy_denied")
    bad = {"criterion_id": "T1", "outcome": "FAIL", "operation_ids": [pending.job_id]}
    assert review(bad)["stage_status"] == "FAIL"
    checkpoint = memory.checkpoint("FRANEK")
    assert checkpoint["stage_status"] == "FAIL"
    assert checkpoint["last_verified_stage"] == "FR-120"
