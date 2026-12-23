from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace
from uuid import UUID

import pytest

from sentinel_bs_hub import auto_fleet_update
from sentinel_bs_hub.audit import AuditLog
from sentinel_bs_hub.auto_fleet_update import AutoFleetSettings, AutomaticFleetUpdate
from sentinel_bs_hub.fleet_update import FleetUpdateCoordinator
from sentinel_bs_hub.jobs import JobStatus
from sentinel_bs_hub.models import HostStatus
from sentinel_bs_hub.panel.agent_downloads import AgentPackage, DownloadTickets
from sentinel_bs_hub.registry import HostRegistry
from sentinel_bs_hub.storage import SQLiteStorage

from test_fleet_update import NOW, TARGET, host, job

OLD = "c" * 40
CANARY = str(UUID(int=2))
WINDOWS = str(UUID(int=1))


@pytest.fixture
def campaign(tmp_path, monkeypatch):
    clock = [NOW]
    hosts = {}
    packages = {}
    jobs = {}
    calls = []
    busy = set()
    policy_busy = set()
    missing_download = set()
    outcome = ["success"]

    def heartbeat(host_id, release=OLD, platform="Linux", status=HostStatus.ONLINE,
                  capabilities=("lifecycle_update",), confirmed=True, architecture="AMD64"):
        telemetry = {"os_name": platform, "architecture": architecture, "release_id": release}
        if confirmed:
            telemetry["_lifecycle_confirmed_release_id"] = release
        hosts[host_id] = replace(
            host(host_id, release=release, status=status), capabilities=list(capabilities),
            telemetry=telemetry, telemetry_updated_at=clock[0],
        )

    for platform, digest in (("linux", "b"), ("windows", "f")):
        packages[platform] = AgentPackage(
            platform, tmp_path / platform, digest * 64, "https://agents.example",
            TARGET, upgrade_from=(OLD,),
        )
    monkeypatch.setattr(auto_fleet_update, "load_packages", lambda _: dict(packages))

    def digest(package):
        if outcome[0] == "bad-artifact":
            raise ValueError("invalid checksum")
        return package.sha256

    monkeypatch.setattr(auto_fleet_update, "staged_linux_archive_sha256", digest)
    monkeypatch.setattr(auto_fleet_update, "staged_windows_bundle_sha256", digest)

    async def dispatch(host_id, **kwargs):
        calls.append((host_id, kwargs))
        jobs[host_id] = replace(
            job(host_id), actor=kwargs["actor"], created_at=clock[0],
            args_summary={"release_id": TARGET, "verification_mode": "local-v1",
                          "archive_sha256": kwargs["archive_sha256"]},
        )
        return jobs[host_id]

    async def sleep(seconds):
        clock[0] += timedelta(seconds=seconds)
        host_id, _ = calls[-1]
        if outcome[0] == "interrupted":
            raise RuntimeError("interrupted during verification")
        if outcome[0] == "failed":
            jobs[host_id] = replace(jobs[host_id], status=JobStatus.FAILED,
                                    error_code="installer_failed")
        elif jobs[host_id].status is not JobStatus.SUCCESS:
            jobs[host_id] = replace(jobs[host_id], status=JobStatus.SUCCESS, updated_at=clock[0])
        else:
            platform = hosts[host_id].telemetry["os_name"]
            heartbeat(host_id, TARGET if outcome[0] == "success" else OLD, platform)

    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    coordinator = FleetUpdateCoordinator(
        SimpleNamespace(update_host=dispatch, supports_download=lambda h: h not in missing_download),
        SimpleNamespace(get_host=hosts.get, get_active_policy_apply_for_host=lambda h: h in policy_busy),
        SimpleNamespace(get=lambda job_id: next(j for j in jobs.values() if j.job_id == job_id),
                        latest_lifecycle_update=jobs.get, host_has_active_jobs=lambda h: h in busy),
        now_fn=lambda: clock[0], sleep_fn=sleep,
    )
    registry = SimpleNamespace(verification_hosts=lambda: [
        HostRegistry._verification_host(record) for record in hosts.values()
    ])
    heartbeat(CANARY)
    heartbeat(WINDOWS, platform="Windows")

    def scheduler(excluded=(), authorized=(CANARY, WINDOWS)):
        return AutomaticFleetUpdate(
            AutoFleetSettings(TARGET, CANARY, frozenset(authorized), frozenset(excluded)), coordinator, registry,
            audit, DownloadTickets(), tmp_path, now_fn=lambda: clock[0],
        )

    return SimpleNamespace(
        scheduler=scheduler, clock=clock, heartbeat=heartbeat, calls=calls, jobs=jobs,
        packages=packages, hosts=hosts, audit=audit, outcome=outcome, busy=busy,
        policy_busy=policy_busy, missing_download=missing_download,
    )


async def test_canary_first_then_fresh_soak_and_sequential_windows_update(campaign):
    runner = campaign.scheduler()
    assert await runner.step() == "progress"
    assert [host_id for host_id, _ in campaign.calls] == [CANARY]
    assert await runner.step() == "wait"
    campaign.clock[0] += timedelta(seconds=20)
    campaign.heartbeat(CANARY, TARGET)
    campaign.heartbeat(WINDOWS, platform="Windows")
    assert await campaign.scheduler().step() == "progress"
    assert [host_id for host_id, _ in campaign.calls] == [CANARY, WINDOWS]
    assert [args["archive_sha256"] for _, args in campaign.calls] == ["b" * 64, "f" * 64]
    assert all(state.result == "verified" for state in campaign.audit.fleet_update_states(TARGET).values())


@pytest.mark.parametrize("reason", [
    "offline", "revoked", "operator_excluded", "busy", "policy_busy",
    "ota_capability_missing", "verified_download_unavailable", "heartbeat_unconfirmed",
    "unsupported_platform", "unapproved_source_release",
])
async def test_ineligible_canary_is_audited_and_blocks_fleet(campaign, reason):
    exclusions = ()
    if reason in {"offline", "revoked"}:
        campaign.heartbeat(CANARY, status=HostStatus(reason))
    elif reason == "operator_excluded":
        # The configured canary cannot be excluded. Verify a non-canary exclusion.
        exclusions = (WINDOWS,)
        campaign.heartbeat(CANARY, status=HostStatus.OFFLINE)
    elif reason == "busy":
        campaign.busy.add(CANARY)
    elif reason == "policy_busy":
        campaign.policy_busy.add(CANARY)
    elif reason == "ota_capability_missing":
        campaign.heartbeat(CANARY, capabilities=())
    elif reason == "verified_download_unavailable":
        campaign.missing_download.add(CANARY)
    elif reason == "heartbeat_unconfirmed":
        campaign.heartbeat(CANARY, confirmed=False)
    elif reason == "unsupported_platform":
        campaign.heartbeat(CANARY, architecture="ARM64")
    elif reason == "unapproved_source_release":
        campaign.heartbeat(CANARY, "d" * 40, confirmed=True)
    runner = campaign.scheduler(exclusions)
    assert await runner.step() == "wait"
    assert await runner.step() == "wait"
    assert campaign.calls == []
    audited_host = WINDOWS if exclusions else CANARY
    audit = campaign.audit.recent(host_id=audited_host, operation="fleet_auto_update")
    assert len(audit) == 1
    assert audit[0].args_summary["reason"] == ("busy" if reason == "policy_busy" else reason)


async def test_offline_canary_and_follower_can_return_without_resubmitting_prior_hosts(campaign):
    campaign.heartbeat(CANARY, status=HostStatus.OFFLINE)
    campaign.heartbeat(WINDOWS, platform="Windows", status=HostStatus.OFFLINE)
    runner = campaign.scheduler()
    assert await runner.step() == "wait"
    campaign.heartbeat(CANARY)
    assert await runner.step() == "progress"
    assert await runner.step() == "wait"
    campaign.clock[0] += timedelta(seconds=20)
    campaign.heartbeat(CANARY, TARGET)
    campaign.heartbeat(WINDOWS, platform="Windows")
    assert await runner.step() == "progress"
    assert [host_id for host_id, _ in campaign.calls] == [CANARY, WINDOWS]


@pytest.mark.parametrize("failure", ["failed", "rolled-back"])
async def test_failed_canary_stops_campaign_and_records_verified_previous_release(campaign, failure):
    campaign.outcome[0] = failure
    assert await campaign.scheduler().step() == "wait"
    campaign.clock[0] += timedelta(seconds=10)
    campaign.heartbeat(CANARY)
    assert await campaign.scheduler().step() == "stopped"
    assert [host_id for host_id, _ in campaign.calls] == [CANARY]
    failed = campaign.audit.fleet_update_states(TARGET)[CANARY]
    assert failed.result == "failed"
    assert failed.args_summary["reason"] == (
        "installer_failed" if failure == "failed" else "verification_mismatch"
    )
    assert failed.args_summary["previous_release_healthy"] is True


async def test_interrupted_update_recovers_only_from_same_job_and_fresh_heartbeat(campaign):
    campaign.outcome[0] = "interrupted"
    with pytest.raises(RuntimeError, match="interrupted"):
        await campaign.scheduler().step()
    assert await campaign.scheduler().step() == "wait"
    campaign.jobs[CANARY] = replace(campaign.jobs[CANARY], status=JobStatus.SUCCESS,
                                    updated_at=campaign.clock[0])
    campaign.clock[0] += timedelta(seconds=5)
    campaign.heartbeat(CANARY, TARGET, confirmed=False)
    assert await campaign.scheduler().step() == "wait"
    campaign.heartbeat(CANARY, TARGET)
    assert await campaign.scheduler().step() == "progress"
    assert [host_id for host_id, _ in campaign.calls] == [CANARY]


async def test_both_artifacts_must_verify_and_failed_target_cannot_repeat(campaign):
    campaign.outcome[0] = "bad-artifact"
    assert await campaign.scheduler().step() == "wait"
    campaign.outcome[0] = "success"
    assert await campaign.scheduler().step() == "stopped"
    assert campaign.calls == []
    assert campaign.audit.fleet_update_states(TARGET)[CANARY].args_summary["reason"] == (
        "published_release_integrity_failure"
    )


async def test_republished_artifacts_require_a_new_canary(campaign):
    runner = campaign.scheduler()
    assert await runner.step() == "progress"
    campaign.packages["windows"] = replace(campaign.packages["windows"], sha256="d" * 64)
    assert await runner.step() == "stopped"
    assert [host_id for host_id, _ in campaign.calls] == [CANARY]


def test_campaign_file_requires_trusted_owner_and_exact_settings(monkeypatch, tmp_path):
    import json

    path = tmp_path / "rollout.json"
    assert auto_fleet_update.load_auto_fleet_settings(path) is None
    monkeypatch.setattr(auto_fleet_update, "trusted_publication_path", lambda _: True)
    payload = {"release_id": TARGET, "canary_host_id": CANARY,
               "authorized_hosts": [CANARY], "excluded_hosts": [WINDOWS]}
    path.write_text(json.dumps(payload), encoding="utf-8")
    assert auto_fleet_update.load_auto_fleet_settings(path) == (
        AutoFleetSettings(TARGET, CANARY, frozenset({CANARY}), frozenset({WINDOWS}))
    )
    path.write_text(json.dumps(payload | {"excluded_hosts": [CANARY]}), encoding="utf-8")
    assert auto_fleet_update.load_auto_fleet_settings(path) is None
    path.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr(auto_fleet_update, "trusted_publication_path", lambda _: False)
    assert auto_fleet_update.load_auto_fleet_settings(path) is None


async def test_removing_campaign_approval_prevents_update(campaign):
    runner = campaign.scheduler()
    runner._is_authorized = lambda: False
    assert await runner.step() == "wait"
    assert campaign.calls == []
    assert campaign.audit.fleet_update_states(TARGET) == {}


async def test_canary_only_approval_never_updates_other_capable_hosts(campaign):
    runner = campaign.scheduler(authorized=(CANARY,))
    assert await runner.step() == "progress"
    campaign.clock[0] += timedelta(seconds=20)
    campaign.heartbeat(CANARY, TARGET)
    campaign.heartbeat(WINDOWS, platform="Windows")
    assert await runner.step() == "wait"
    assert [host_id for host_id, _ in campaign.calls] == [CANARY]
    assert campaign.audit.fleet_update_states(TARGET)[WINDOWS].args_summary["reason"] == "outside_campaign"
