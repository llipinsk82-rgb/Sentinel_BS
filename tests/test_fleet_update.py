from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from sentinel_bs_hub.fleet_update import (
    FleetUpdateCoordinator, FleetUpdateError, FleetUpdateItem,
)
from sentinel_bs_hub.jobs import JobRecord, JobStatus
from sentinel_bs_hub.models import HostRecord, HostStatus

NOW = datetime(2026, 12, 5, tzinfo=UTC)
TARGET = "a" * 40
HASH = "b" * 64


def host(host_id, *, release="c"*40, status=HostStatus.ONLINE):
    return HostRecord(
        host_id=host_id, hostname=host_id, label=None, agent_version="0.1.0",
        credential_hash="x", status=status, capabilities=["lifecycle_update"],
        telemetry={"release_id": release}, telemetry_updated_at=NOW,
    )


def job(host_id, status=JobStatus.DISPATCHED):
    return JobRecord(
        job_id="job-"+host_id, host_id=host_id, operation="lifecycle_update",
        args_summary={
            "release_id": TARGET,
            "verification_mode": "local-v1",
        }, status=status,
        created_at=NOW, updated_at=NOW, timeout_seconds=420,
        actor="owner", correlation_id="corr",
    )


@pytest.mark.asyncio
async def test_rollout_never_touches_second_host_before_first_verifies():
    hosts={"h1":host("h1"),"h2":host("h2")}
    jobs={"job-h1":job("h1"),"job-h2":job("h2")}
    submitted=[]

    class Storage:
        def get_host(self, host_id): return hosts.get(host_id)
    class Jobs:
        def get(self, job_id): return jobs.get(job_id)
    class Lifecycle:
        async def update_host(self, host_id, **kwargs):
            submitted.append(host_id)
            return jobs["job-"+host_id]

    ticks=0
    async def sleep(_seconds):
        nonlocal ticks
        ticks += 1
        first=submitted[-1]
        current=jobs["job-"+first]
        jobs[current.job_id]=replace(
            current, status=JobStatus.SUCCESS, updated_at=NOW+timedelta(seconds=ticks)
        )
        hosts[first]=replace(
            hosts[first],
            telemetry={
                "release_id": TARGET,
                "_lifecycle_confirmed_release_id": TARGET,
            },
            telemetry_updated_at=NOW+timedelta(seconds=ticks+1),
        )

    clock=[NOW]
    def now():
        clock[0]+=timedelta(seconds=1)
        return clock[0]

    result=await FleetUpdateCoordinator(
        Lifecycle(),Storage(),Jobs(),now_fn=now,sleep_fn=sleep
    ).rollout(
        [FleetUpdateItem("h1",TARGET,HASH),FleetUpdateItem("h2",TARGET,HASH)],
        actor="owner",poll_seconds=0.1,
    )
    assert submitted == ["h1","h2"]
    assert result.updated == ("h1","h2")


@pytest.mark.asyncio
async def test_rollout_stops_after_first_failed_verification():
    hosts={"h1":host("h1"),"h2":host("h2")}
    failed=job("h1",JobStatus.FAILED)
    failed=replace(failed,error_code="installer_failed")
    submitted=[]

    class Storage:
        def get_host(self, host_id): return hosts.get(host_id)
    class Jobs:
        def get(self, job_id): return failed
    class Lifecycle:
        async def update_host(self, host_id, **kwargs):
            submitted.append(host_id)
            return failed

    coordinator=FleetUpdateCoordinator(Lifecycle(),Storage(),Jobs(),now_fn=lambda:NOW)
    with pytest.raises(FleetUpdateError) as exc:
        await coordinator.rollout([
            FleetUpdateItem("h1",TARGET,HASH),
            FleetUpdateItem("h2",TARGET,HASH),
        ],actor="owner")
    assert exc.value.host_id == "h1"
    assert exc.value.code == "installer_failed"
    assert submitted == ["h1"]


@pytest.mark.asyncio
async def test_already_target_is_skipped_without_dispatch():
    current=host("h1",release=TARGET)
    class Storage:
        def get_host(self,_host_id): return current
    class Lifecycle:
        async def update_host(self,*args,**kwargs): pytest.fail("must not dispatch")
    class Jobs:
        def get(self,_job_id): return None
        def latest_lifecycle_update(self,_host_id): return None
    result=await FleetUpdateCoordinator(
        Lifecycle(),Storage(),Jobs(),now_fn=lambda:NOW
    ).rollout([FleetUpdateItem("h1",TARGET,HASH)],actor="owner")
    assert result.updated == ()
    assert result.skipped == ("h1",)


def test_fleet_rejects_duplicates_and_invalid_targets():
    with pytest.raises(ValueError):
        FleetUpdateItem("h1","bad",HASH)


@pytest.mark.asyncio
async def test_download_provider_is_called_only_for_host_about_to_dispatch():
    hosts={"h1":host("h1"),"h2":host("h2")}
    failed=replace(job("h1",JobStatus.FAILED),error_code="installer_failed")
    issued=[]
    submitted=[]

    class Storage:
        def get_host(self, host_id): return hosts.get(host_id)
    class Jobs:
        def get(self, _job_id): return failed
    class Lifecycle:
        async def update_host(self, host_id, **kwargs):
            submitted.append((host_id, kwargs.get("download")))
            return failed

    def provider(item):
        issued.append(item.host_id)
        return None

    with pytest.raises(FleetUpdateError):
        await FleetUpdateCoordinator(
            Lifecycle(),Storage(),Jobs(),now_fn=lambda:NOW
        ).rollout(
            [FleetUpdateItem("h1",TARGET,HASH),FleetUpdateItem("h2",TARGET,HASH)],
            actor="owner",
            download_provider=provider,
        )
    assert issued == ["h1"]
    assert [host_id for host_id,_download in submitted] == ["h1"]


@pytest.mark.asyncio
async def test_already_target_from_unverified_local_ota_stops_fleet():
    current=host("h1",release=TARGET)
    latest=replace(
        job("h1",JobStatus.SUCCESS),
        args_summary={
            "release_id": TARGET,
            "verification_mode": "local-v1",
        },
        updated_at=NOW-timedelta(seconds=150),
    )

    class Storage:
        def get_host(self,_host_id): return current
    class Lifecycle:
        async def update_host(self,*args,**kwargs): pytest.fail("must not dispatch")
    class Jobs:
        def get(self,_job_id): return None
        def latest_lifecycle_update(self,_host_id): return latest

    with pytest.raises(FleetUpdateError) as exc:
        await FleetUpdateCoordinator(
            Lifecycle(),Storage(),Jobs(),now_fn=lambda:NOW
        ).rollout([FleetUpdateItem("h1",TARGET,HASH)],actor="owner")
    assert exc.value.code == "target_unverified"
