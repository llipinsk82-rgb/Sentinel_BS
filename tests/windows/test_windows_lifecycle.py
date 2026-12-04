import hashlib
import io
import json
import shutil
import zipfile

import pytest

from sentinel_bs_agent.windows import lifecycle as ota
from sentinel_bs_agent.windows.config import ConfigManager
from sentinel_bs_agent.windows.executor import OperationExecutor, OperationRequest, ExecutionStatus

TARGET="b"*40
ORIGIN="https://agents.example"


@pytest.fixture
def context(tmp_path,monkeypatch):
    raw=io.BytesIO()
    with zipfile.ZipFile(raw,"w") as z:
        z.writestr("release.json",json.dumps({"release_id":TARGET,"platform":"windows-x86_64"}))
    bundle=raw.getvalue()
    outer=tmp_path/"published.zip"
    with zipfile.ZipFile(outer,"w") as z:
        z.writestr("agent.zip",bundle)
        z.writestr("install_windows.ps1","# fixture installer")
    root=tmp_path/"data"
    root.mkdir()
    calls=[]
    monkeypatch.setattr(ota,"_context",lambda config,ws:(root,ORIGIN,"a"*40))
    monkeypatch.setattr(ota,"validate_local_windows_path",lambda path:None)
    def fetch(grant,destination,*,platform):
        assert platform=="windows" and grant.origin==ORIGIN
        shutil.copyfile(outer,destination)
    monkeypatch.setattr(ota,"fetch_package",fetch)
    monkeypatch.setattr(ota,"_queue_task",lambda worker,name:calls.append((worker,name)))
    args={"release_id":TARGET,"archive_sha256":hashlib.sha256(bundle).hexdigest(),
          "download":{"origin":ORIGIN,"package_sha256":hashlib.sha256(outer.read_bytes()).hexdigest(),
                      "ticket":"123."+"d"*64}}
    return root,args,calls


def stage(root,args):
    return ota.stage_update(args,config_path=root/"config.yaml",ws="wss://agents.example/agent/ws")


def test_windows_stage_pins_both_hashes_and_queues_exact_worker(context):
    root,args,calls=context
    assert stage(root,args)==TARGET
    assert len(calls)==1
    worker,name=calls[0]
    assert worker.parent.parent==root
    assert name=="SentinelBS-OTA-"+(root/".ota-active").read_text()
    text=worker.read_text()
    assert "-RequireReconnect" in text and TARGET in text
    assert args["archive_sha256"] in text
    assert hashlib.sha256(b"# fixture installer").hexdigest() in text
    assert args["download"]["ticket"] not in text
    assert not (worker.parent/"package.zip").exists()
    with pytest.raises(ota.WindowsOTAError,match="rollback_guard_pending"):
        stage(root,args)


@pytest.mark.parametrize("mutation,error",[
    ("origin","download_origin_denied"),
    ("raw","archive_hash_mismatch"),
    ("target","release_id_mismatch"),
    ("outer","download_layout_invalid"),
])
def test_windows_stage_denies_mismatches_without_task(context,mutation,error):
    root,args,calls=context
    if mutation=="origin": args["download"]["origin"]="https://other.example"
    elif mutation=="raw": args["archive_sha256"]="0"*64
    elif mutation=="target": args["release_id"]="c"*40
    else: args["download"]["package_sha256"]="0"*64
    with pytest.raises(ota.WindowsOTAError,match=error):
        stage(root,args)
    assert not calls and not list(root.iterdir())


def test_unknown_task_start_retains_evidence_and_blocks_retry(context,monkeypatch):
    root,args,calls=context
    def unknown(worker,name):
        raise ota.WindowsOTAError("windows_handoff_unknown")
    monkeypatch.setattr(ota,"_queue_task",unknown)
    with pytest.raises(ota.WindowsOTAError,match="windows_handoff_unknown"):
        stage(root,args)
    assert (root/".ota-active").exists()
    assert len(list(root.glob(".ota-stage-*")))==1
    with pytest.raises(ota.WindowsOTAError,match="rollback_guard_pending"):
        stage(root,args)


@pytest.mark.asyncio
async def test_windows_update_requires_explicit_capability_and_managed_executor(tmp_path):
    config=tmp_path/"config.yaml"
    config.write_text("features: {heartbeat: true}")
    manager=ConfigManager(config)
    calls=[]
    callback=lambda args:(calls.append(args) or TARGET)
    executor=OperationExecutor(manager.load().policy,lifecycle_update=callback)
    denied=await executor.execute(OperationRequest("lifecycle_update",{}))
    assert denied.error_code=="policy_denied" and not calls
    config.write_text("features: {lifecycle_update: true}")
    policy=manager.load().policy
    assert (await OperationExecutor(policy).execute(OperationRequest("lifecycle_update",{}))).error_code=="windows_handoff_unavailable"
    result=await executor.with_policy(policy).execute(OperationRequest("lifecycle_update",{"fixture":True}))
    assert result.status is ExecutionStatus.SUCCESS and calls==[{"fixture":True}]
    assert json.loads(result.stdout)["handoff_scheduled"]


def test_standard_account_cannot_schedule_windows_ota(tmp_path,monkeypatch):
    from sentinel_bs_agent.windows import reconnect_guard
    monkeypatch.setattr(reconnect_guard,"is_local_system",lambda:False)
    calls=[]
    monkeypatch.setattr(ota,"_queue_task",lambda *args:calls.append(args))
    config=tmp_path/"config.yaml"
    config.write_text("features: {lifecycle_update: true}")
    args={"release_id":TARGET,"archive_sha256":"a"*64,
          "download":{"origin":ORIGIN,"package_sha256":"c"*64,"ticket":"123."+"d"*64}}
    assert not ota.available(config,"wss://agents.example/agent/ws")
    with pytest.raises(ota.WindowsOTAError,match="windows_handoff_unavailable"):
        ota.stage_update(args,config_path=config,ws="wss://agents.example/agent/ws")
    assert not calls and list(tmp_path.iterdir())==[config]
