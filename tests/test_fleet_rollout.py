from datetime import UTC, datetime, timedelta
import hashlib
import io
import tarfile

import pytest

from sentinel_bs_hub.fleet_rollout import FleetRollout, RolloutError
from sentinel_bs_hub.jobs import JobStore, JobStatus
from sentinel_bs_hub.panel.agent_downloads import AgentPackage, DownloadTickets
from sentinel_bs_hub.storage import SQLiteStorage

TARGET="b"*40
OLD="a"*40


@pytest.fixture
def context(tmp_path):
    storage=SQLiteStorage(tmp_path/"hub.db")
    storage.initialize()
    store=JobStore(storage)
    store.initialize()
    now=[datetime.now(UTC)]
    hosts=[{"host_id":name,"label":name,"status":"online","capabilities":["lifecycle_update"],
            "telemetry":{"release_id":OLD,"os_name":"Linux"},"telemetry_updated_at":now[0]}
           for name in ("one","two","three")]
    hosts[2]["status"]="offline"
    class Registry:
        def public_hosts(self): return hosts
    class Jobs:
        def __init__(self): self.store=store
        def get(self,jid): return store.get(jid)
        def latest_lifecycle_update(self,hid): return store.latest_lifecycle_update(hid)
    calls=[]
    class Lifecycle:
        def download_platform(self,hid): return "linux"
        async def update_host(self,hid,*,release_id,archive_sha256,actor,download,attempt_key):
            calls.append(hid)
            job,_=store.create_idempotent(host_id=hid,operation="lifecycle_update",
              args_summary={"release_id":release_id,"archive_sha256":archive_sha256},actor=actor,
              timeout_seconds=420,idempotency_key=attempt_key,request_digest="fixture")
            return store.transition(job.job_id,JobStatus.DISPATCHED)
    path=tmp_path/"package.tar.gz"
    with tarfile.open(path,"w:gz") as tar:
        raw=b"fixture bundle"
        member=tarfile.TarInfo("agent.tar.gz")
        member.size=len(raw)
        tar.addfile(member,io.BytesIO(raw))
    packages={"linux":AgentPackage("linux",path,hashlib.sha256(path.read_bytes()).hexdigest(),
                                    "https://agents.example",TARGET)}
    release=[TARGET]
    def create():
        return FleetRollout(storage,Registry(),Jobs(),Lifecycle(),DownloadTickets(),
            package_loader=lambda:packages,release_fn=lambda:release[0],now_fn=lambda:now[0])
    return create,store,hosts,now,calls,packages,release


def start(service,**kwargs):
    return service.start(target=TARGET,selected=["one","two"],canary="two",actor="owner",**kwargs)


@pytest.mark.asyncio
async def test_rollout_waits_for_canary_fresh_dwell_and_resumes_without_duplicate(context):
    create,store,hosts,now,calls,_,_=context
    service=create()
    assert [h["host_id"] for h in service.eligible()]==["one","two"]
    plan_id=start(service)
    with pytest.raises(RolloutError,match="active"):
        start(service)
    await service.step()
    assert calls==["two"]
    job=store.latest_lifecycle_update("two")
    # Persisted plan survives Hub reconstruction and does not re-dispatch.
    service=create()
    await service.step()
    assert calls==["two"] and service.active()["plan_id"]==plan_id
    done=store.transition(job.job_id,JobStatus.SUCCESS)
    now[0]=done.updated_at+timedelta(seconds=1)
    for host in hosts: host["telemetry_updated_at"]=now[0]
    hosts[1]["telemetry"]["release_id"]=TARGET
    await service.step()
    assert calls==["two"] and service.active()["hosts"][0]["phase"]=="updating"
    now[0]+=timedelta(seconds=31)
    for host in hosts: host["telemetry_updated_at"]=now[0]
    await service.step()
    assert service.active()["hosts"][0]["phase"]=="verified"
    await service.step()
    assert calls==["two","one"]
    second=store.latest_lifecycle_update("one")
    done=store.transition(second.job_id,JobStatus.SUCCESS)
    now[0]=max(now[0],done.updated_at)+timedelta(seconds=1)
    for host in hosts: host["telemetry_updated_at"]=now[0]
    hosts[0]["telemetry"]["release_id"]=TARGET
    await service.step()
    now[0]+=timedelta(seconds=31)
    for host in hosts: host["telemetry_updated_at"]=now[0]
    await service.step()
    assert service.active() is None and service.latest()["status"]=="completed"


@pytest.mark.asyncio
async def test_failed_canary_stops_before_second_host(context):
    create,store,hosts,now,calls,_,_=context
    service=create()
    start(service)
    await service.step()
    job=store.latest_lifecycle_update("two")
    done=store.transition(job.job_id,JobStatus.SUCCESS)
    now[0]=done.updated_at+timedelta(seconds=121)
    hosts[1]["telemetry_updated_at"]=now[0]
    await service.step()
    assert service.latest()["status"]=="stopped"
    await service.step()
    assert calls==["two"]


@pytest.mark.asyncio
async def test_stop_and_catalog_replacement_prevent_dispatch(context):
    create,store,hosts,now,calls,packages,release=context
    service=create()
    pid=start(service,all_eligible=True)
    assert service.stop(pid)
    await service.step()
    assert not calls
    start(service)
    release[0]="c"*40
    await service.step()
    assert service.latest()["status"]=="stopped" and not calls


def test_rollout_rejects_offline_duplicate_or_unselected_canary(context):
    create,*_=context
    service=create()
    for selected,canary in [(["one","three"],"one"),(["one","one"],"one"),(["one"],"two")]:
        with pytest.raises(RolloutError):
            service.start(target=TARGET,selected=selected,canary=canary,actor="owner")
    assert service.latest() is None


@pytest.mark.asyncio
async def test_same_release_catalog_replacement_is_refused(context):
    from dataclasses import replace
    create,store,hosts,now,calls,packages,release=context
    service=create()
    start(service)
    packages["linux"]=replace(packages["linux"],sha256="0"*64)
    await service.step()
    assert service.latest()["status"]=="stopped" and not calls


@pytest.mark.asyncio
async def test_previously_verified_canary_offline_blocks_next_host(context):
    create,store,hosts,now,calls,packages,release=context
    service=create()
    start(service)
    await service.step()
    done=store.transition(store.latest_lifecycle_update("two").job_id,JobStatus.SUCCESS)
    now[0]=done.updated_at+timedelta(seconds=1)
    hosts[1]["telemetry"]["release_id"]=TARGET
    for host in hosts: host["telemetry_updated_at"]=now[0]
    await service.step()
    now[0]+=timedelta(seconds=31)
    for host in hosts: host["telemetry_updated_at"]=now[0]
    await service.step()
    hosts[1]["status"]="offline"
    await service.step()
    assert service.latest()["status"]=="stopped" and calls==["two"]
