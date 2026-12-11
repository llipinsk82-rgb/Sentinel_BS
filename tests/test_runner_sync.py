from __future__ import annotations

import asyncio
import copy
import json
import os
import sys
from pathlib import Path

import pytest

from sentinel_bs_hub.audit import AuditLog
from sentinel_bs_hub.jobs import JobStore, JobStatus
from sentinel_bs_hub.project_memory import ProjectMemory, normalize_context
from sentinel_bs_hub.runner_sync import collect_snapshot, record_snapshot, runner_history, RunnerSync, validate_source
from sentinel_bs_hub.storage import SQLiteStorage

SECRET = "DO-NOT-STORE-THIS-SYNTHETIC-SECRET"
TASK1 = "FR-121-LOCAL-DECISION"
TASK2 = "FR-122-SOURCE-PRIORITY"
TRACE = "trace-" + "1" * 32


@pytest.fixture
def memory(tmp_path):
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    JobStore(storage).initialize()
    AuditLog(storage).initialize()
    return ProjectMemory(storage)


@pytest.fixture
def source(tmp_path):
    result = {"project_id": "FRANEK", "runner_id": "STAGE-G", "host_id": "host-franek",
              "path": str(tmp_path.resolve() / "state.json"), "plan_sha256": "a"*64,
              "tasks": {TASK1: "FR-121", TASK2: "FR-122"}, "adapter": "franek_state_v1"}
    if os.name == "nt":
        result["collector_python"] = sys.executable
    return result


def write_state(source):
    p = Path(source["path"])
    p.write_text(json.dumps({"version": 1, "plan_sha256": source["plan_sha256"],
                             "next_index": 1, "status": "blocked", "paused": False,
                             "active_task": TASK2, "reason": "coding_failed:model_replacement_transport_error:"+SECRET,
                             "retry_count": 1, "history": [{"task_id": TASK1,
                                 "result": "committed_and_remembered", "commit_sha": "b"*40,
                                 "checks": ["python.ruff","python.compileall","python.pytest.selfdev",SECRET],
                                 "session_id": SECRET}]}))
    d = p.parent / "diagnostics"
    d.mkdir(exist_ok=True)
    f = d / (TRACE + ".jsonl")
    f.write_text("\n".join(json.dumps(x) for x in [
        {"event":"task","task_id":{"text":TASK1,"redacted":False,"truncated":False},"task":SECRET},
        {"event":"model_request","system_prompt":SECRET},
        {"event":"validation","profile":{"text":"python.ruff","redacted":False,"truncated":False},"returncode":1,"stdout":SECRET},
        {"event":"validation","profile":{"text":"python.ruff","redacted":False,"truncated":False},"returncode":0,"stderr":SECRET},
        {"event":"acceptance","profile":{"text":"python.pytest.node","redacted":False,"truncated":False},"returncode":0},
    ])+"\n"+'{"event":') # Simulate an unfinished append.
    return p


def capture(source):
    return collect_snapshot(*(source[k] for k in ("path","plan_sha256","tasks","adapter")))


def test_real_format_snapshot_history_restart_and_secrets(memory,source):
    p=write_state(source)
    original=p.read_bytes()
    v=capture(source)
    assert len(v["rows"])==2 and len(v["events"])==3
    assert v["rows"][0]["commit_sha"]=="b"*40
    assert v["rows"][1]["runner_status"]=="blocked"
    assert v["rows"][1]["error_code"]=="model_replacement_transport_error"
    assert SECRET not in json.dumps(v)
    assert record_snapshot(memory.storage,source,v)==5
    assert record_snapshot(memory.storage,source,v)==0
    assert p.read_bytes()==original
    reopened=ProjectMemory(SQLiteStorage(memory.storage.path))
    cp=reopened.checkpoint("FRANEK")
    assert cp["current_stage_id"]=="FR-122"
    assert cp["latest_runner_observation"]["runner_status"]=="blocked"
    assert cp["runner_checkpoints"][0]["runner_head"]["runner_status"]=="blocked"
    assert cp["recent_runner_observations"][1]["runner_status"]=="completed"
    assert cp["stage_status"]=="UNKNOWN" and cp["last_verified_stage"] is None
    assert cp["latest_operation"] is None
    h=runner_history(reopened.storage,"FRANEK",limit=2)
    assert h["next_cursor"]
    more=runner_history(reopened.storage,"FRANEK",cursor=h["next_cursor"])
    assert len(more["runner_operations"])==3
    assert reopened.operation(h["runner_operations"][0]["operation_id"])["found"]
    assert len(runner_history(reopened.storage,"FRANEK",stage_id="FR-121")["runner_operations"])==4
    assert SECRET not in json.dumps(cp)
    with reopened.storage.connect() as c:
        assert all(SECRET not in r[0] for r in c.execute("SELECT args_summary_json FROM audit_events"))


def test_independent_verification_and_invalidation(memory,source):
    write_state(source)
    snap=capture(source)
    record_snapshot(memory.storage,source,snap)
    runner_id=runner_history(memory.storage,"FRANEK",stage_id="FR-121")["runner_operations"][0]["operation_id"]
    def verify(evidence):
        return memory.record_verification(project_id="FRANEK",stage_id="FR-121",plan_revision="c"*40,
            expected_criteria=["TEST"],results=[{"criterion_id":"TEST","outcome":"PASS","operation_ids":[evidence]}],actor="cto")
    with pytest.raises(ValueError,match="unknown evidence"):
        verify(runner_id)
    jobs=JobStore(memory.storage)
    job=jobs.create(host_id="host-franek",operation="exec",args_summary={"project_context":normalize_context(
        {"project_id":"FRANEK","stage_id":"FR-121","task_id":TASK1})},actor="cto",timeout_seconds=30)
    jobs.transition(job.job_id,JobStatus.DISPATCHED)
    jobs.transition(job.job_id,JobStatus.SUCCESS,exit_code=0,stdout="verified")
    assert verify(job.job_id)["stage_status"]=="PASS"
    assert memory.checkpoint("FRANEK")["last_verified_stage"]=="FR-121"
    snap["rows"][0]["commit_sha"]="d"*40
    assert record_snapshot(memory.storage,source,snap)==1
    cp=memory.checkpoint("FRANEK")
    assert cp["current_stage_id"]=="FR-122"
    assert cp["runner_checkpoints"][0]["runner_head"]["runner_status"]=="blocked"
    assert cp["stage_status"]=="UNKNOWN" and cp["last_verified_stage"]=="FR-121"


def test_conflicting_trace_is_atomic(memory,source):
    write_state(source)
    snap=capture(source)
    record_snapshot(memory.storage,source,snap)
    broken=copy.deepcopy(snap)
    broken["events"][0]["returncode"]=0
    broken["rows"][1]["runner_status"]="running"
    with pytest.raises(ValueError,match="trace event changed"):
        record_snapshot(memory.storage,source,broken)
    assert len(runner_history(memory.storage,"FRANEK")["runner_operations"])==5


def test_invalid_source_plan_and_untrusted_rows(memory,source):
    p=write_state(source)
    bad={**source,"plan_sha256":"c"*64}
    with pytest.raises(ValueError):
        capture(bad)
    v=capture(source)
    v["rows"][0]["stage_id"]="FR-122"
    with pytest.raises(ValueError):
        record_snapshot(memory.storage,source,v)
    assert runner_history(memory.storage,"FRANEK")["runner_operations"]==[]
    p.unlink()
    target=p.with_name("target")
    target.write_text("{}")
    try:
        p.symlink_to(target)
    except OSError:
        if os.name != "nt":
            raise
        import subprocess
        original_dir = p.parent / "real-directory"
        original_dir.mkdir()
        (original_dir / "state.json").write_text("{}")
        junction = p.parent / "junction"
        subprocess.run(["cmd.exe", "/c", "mklink", "/J", str(junction), str(original_dir)],
                       capture_output=True, check=True)
        with pytest.raises(OSError):
            capture({**source, "path": str(junction / "state.json")})
    else:
        with pytest.raises(OSError):
            capture(source)
    with pytest.raises(ValueError):
        validate_source({**source,"path":"/tmp/../secret"})


def test_generic_project_and_poll_integration(memory,source):
    p=Path(source["path"])
    generic={**source,"project_id":"RESCUE","runner_id":"BACKUP","adapter":"snapshot_v1","tasks":{"capture":"USB-01"}}
    p.write_text(json.dumps({"version":1,"plan_sha256":source["plan_sha256"],"operations":[{"task_id":"capture","runner_status":"completed","checks":["test"],"reason":SECRET}]}))
    class FakeTool:
        async def host_exec(self,host_id,argv,timeout_seconds):
            assert host_id==generic["host_id"]
            if os.name == "nt":
                assert argv[:4]==[generic["collector_python"],"-I","-B","-c"]
            else:
                assert argv[:5]==["sudo","-n","python3","-B","-c"]
            import subprocess
            import sys
            result=subprocess.run([sys.executable,"-B","-c",argv[-1]],capture_output=True,text=True,check=True)
            self.result={"job_id":"job","status":"success","exit_code":0,"stdout":result.stdout,"truncated":False}
            return self.result
        def job_get(self,job_id):
            return self.result
    tools=FakeTool()
    sync=RunnerSync(memory.storage,tools,[generic])
    assert asyncio.run(sync.poll_source(generic))==1
    assert asyncio.run(sync.poll_source(generic))==0
    assert memory.checkpoint("RESCUE")["latest_runner_observation"]["runner_status"]=="completed"
    assert memory.checkpoint("FRANEK")["latest_runner_observation"] is None
    assert SECRET not in tools.result["stdout"]


def test_paged_source_and_unchanged_poll(memory,source):
    from sentinel_bs_hub.runner_sync import collect_page
    p=write_state(source)
    d=p.parent/"diagnostics"
    f=d/(TRACE+".jsonl")
    lines=[{"event":"task","task_id":{"text":TASK1,"redacted":False,"truncated":False}}]
    lines += [{"event":"validation","profile":"python.ruff","returncode":i%2,"stdout":SECRET} for i in range(100)]
    f.write_text("\n".join(json.dumps(x) for x in lines)+"\n")
    args=[source[k] for k in ("path","plan_sha256","tasks","adapter")]
    page=collect_page(*args,None,0,None)
    assert len(page["items"])==48 and page["next_offset"]==48
    digest=page["digest"]
    assert collect_page(*args,digest,0,None)=={"digest":digest,"unchanged":True}
    assert len(collect_page(*args,None,48,digest)["items"])==48
    assert collect_page(*args,None,96,digest)["next_offset"] is None
    class Tool:
        calls=0
        async def host_exec(self,host_id,argv,timeout_seconds):
            import subprocess,sys
            self.calls+=1
            r=subprocess.run([sys.executable,"-B","-c",argv[-1]],capture_output=True,text=True,check=True)
            self.result={"job_id":"job-"+str(self.calls),"status":"success","exit_code":0,"stdout":r.stdout,"truncated":False}
            assert SECRET not in r.stdout
            return self.result
        def job_get(self,job_id):
            return self.result
    tools=Tool()
    sync=RunnerSync(memory.storage,tools,[source])
    assert asyncio.run(sync.poll_source(source))==102
    assert tools.calls==3
    assert asyncio.run(sync.poll_source(source))==0
    assert tools.calls==4 and len(tools.result["stdout"])<150
    cp=memory.checkpoint("FRANEK")
    assert cp["runner_sources"][0]["sync_status"]=="success"
    assert cp["runner_checkpoints"][0]["sync_status"]=="success"
    assert len(runner_history(memory.storage,"FRANEK",limit=100)["runner_operations"])==100
    # A mutation between pages is rejected instead of ingesting mixed data.
    s=json.loads(p.read_text());s["reason"]="coding_failed:budget_exhausted";p.write_text(json.dumps(s))
    assert collect_page(*args,None,48,digest)["changed"] is True
    assert asyncio.run(sync.poll_source(source))==1
    assert memory.checkpoint("FRANEK")["runner_checkpoints"][0]["runner_head"]["error_code"]=="budget_exhausted"


def test_poll_failure_is_explicit_without_fabricated_checkpoint(memory,source):
    class Failed:
        async def host_exec(self,host_id,argv,timeout_seconds):
            raise RuntimeError(SECRET)
    asyncio.run(RunnerSync(memory.storage,Failed(),[source]).poll())
    cp=memory.checkpoint("FRANEK")
    assert cp["runner_checkpoints"]==[]
    assert cp["runner_sources"][0]["sync_status"]=="unavailable"
    assert cp["stage_status"]=="UNKNOWN"
    assert SECRET not in json.dumps(cp)


def test_unregistered_task_with_null_stage_rejected(memory,source):
    write_state(source)
    snap=capture(source)
    snap["rows"][0]["task_id"]="INJECTED"
    snap["rows"][0]["stage_id"]=None
    with pytest.raises(ValueError):
        record_snapshot(memory.storage,source,snap)
    assert runner_history(memory.storage,"FRANEK")["runner_operations"]==[]


def test_windows_source_validation():
    source = {"project_id":"RESCUE", "runner_id":"WIN-RUNNER", "host_id":"DELL",
              "path":r"D:\BlackServ Rescue\state.json", "collector_python":r"C:\Program Files\SentinelBS\runtime\python.exe",
              "plan_sha256":"a"*64,"tasks":{"task":"USB-01"},"adapter":"snapshot_v1"}
    assert validate_source(source) == source
    assert validate_source({**source,"path":r"C:\Windows\TEMP\pytest-of-DELL$\state.json"})["project_id"] == "RESCUE"
    for path in (r"\\server\share\state.json", r"D:\..\secret", r"D:\state.json:stream",
                 r"D:\NUL", r"D:\folder.\file.json", r"D:relative.json"):
        with pytest.raises(ValueError):
            validate_source({**source,"path":path})
    with pytest.raises(ValueError):
        validate_source({**source,"collector_python":r"D:\cmd.exe"})


def test_read_runner_file_rejects_parent_link_and_oversize(tmp_path):
    from sentinel_bs_hub.runner_sync import _read_runner_file
    directory=tmp_path.resolve()/"real"
    directory.mkdir()
    data=directory/"state.json"
    data.write_bytes(b"{}")
    assert _read_runner_file(data, 2)==b"{}"
    with pytest.raises(ValueError):
        _read_runner_file(data, 1)
    link=tmp_path.resolve()/"linked"
    if os.name == "nt":
        import subprocess
        subprocess.run(["cmd.exe","/c","mklink","/J",str(link),str(directory)],check=True,capture_output=True)
    else:
        link.symlink_to(directory,target_is_directory=True)
    with pytest.raises(OSError):
        _read_runner_file(link/"state.json", 100)
