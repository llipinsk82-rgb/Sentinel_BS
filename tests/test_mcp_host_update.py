from datetime import UTC, datetime

import hashlib
import io
import json
import tarfile
from dataclasses import replace

import pytest

from sentinel_bs_hub import mcp_tools
from sentinel_bs_hub.lifecycle import HostLifecycleService
from sentinel_bs_hub.mcp_tools import MCPToolError, MCPToolService
from sentinel_bs_hub.models import HostStatus
from sentinel_bs_hub.panel.agent_downloads import AgentPackage, DownloadTickets
from test_job_broker import _setup
from test_mcp_tools import OAuthContext

RELEASE = "a" * 40


@pytest.fixture
def update_service(tmp_path, monkeypatch):
    storage, identity, sessions, jobs = _setup(tmp_path)
    host_id = identity.host_id
    storage.set_host_status(host_id, HostStatus.ONLINE)
    storage.update_host_capabilities(host_id, capabilities=["lifecycle_update"], capabilities_hash="test", label=None, config_revision=1, last_seen_at=datetime.now(UTC))
    sessions.connected.add(host_id)
    sessions.supports = lambda *_: True
    path = tmp_path / "package.tar.gz"
    with tarfile.open(path, "w:gz") as archive:
        member = tarfile.TarInfo("agent.tar.gz")
        member.size = 3
        archive.addfile(member, io.BytesIO(b"raw"))
    package = AgentPackage("linux", path, hashlib.sha256(path.read_bytes()).hexdigest(),
                           "https://agents.example", RELEASE)
    monkeypatch.setattr(mcp_tools, "load_packages", lambda _: {"linux": package})
    lifecycle = HostLifecycleService(storage, sessions, jobs.audit, jobs=jobs)
    service = MCPToolService(storage, jobs.registry, jobs, lifecycle=lifecycle,
                             download_tickets=DownloadTickets())
    return service, host_id, sessions, package


async def test_current_release_dispatch_and_no_ticket_in_result_job_or_audit(update_service):
    service, host_id, sessions, package = update_service
    service = service.with_actor("owner:test")
    context = {"project_id": "SENTINEL_BS", "stage_id": "S4", "task_id": "CANARY"}
    result = await service.host_update(host_id, project_context=context)
    assert result == {"job_id": service.jobs.list_recent()[0].job_id,
                      "status": "dispatched", "release_id": RELEASE}
    job = service.jobs.get(result["job_id"])
    assert job.actor == "owner:test"
    assert job.operation == "lifecycle_update"
    assert job.args_summary["archive_sha256"] == hashlib.sha256(b"raw").hexdigest()
    assert job.args_summary["project_context"] == context
    wire = sessions.sent[0][1].model_dump(mode="json")
    download = wire["payload"]["args"]["download"]
    assert service.download_tickets.accepts(package, download["ticket"])
    public = json.dumps([result, service.job_get(job.job_id), service.audit_recent()])
    assert download["ticket"] not in public
    assert '"ticket"' not in public


@pytest.mark.parametrize("case,code", [
    ("unknown", "unknown_host"), ("offline", "host_offline"),
    ("capability", "lifecycle_update_unsupported"),
    ("missing", "published_release_unavailable"),
    ("current", "host_already_current"),
    ("corrupt", "published_release_integrity_failure"),
    ("busy", "host_busy"),
    ("unavailable", "lifecycle_update_unavailable"),
])
async def test_safe_preflight_failures(update_service, monkeypatch, case, code):
    service, host_id, sessions, package = update_service
    if case == "unknown":
        host_id = "missing"
    elif case == "offline":
        service.storage.set_host_status(host_id, HostStatus.OFFLINE)
    elif case == "capability":
        service.storage.update_host_capabilities(host_id, capabilities=[], capabilities_hash="empty", label=None, config_revision=1, last_seen_at=datetime.now(UTC))
    elif case == "current":
        service.storage.update_host_telemetry(
            host_id, telemetry={"release_id": RELEASE}, updated_at=datetime.now(UTC),
        )
    elif case == "missing":
        monkeypatch.setattr(mcp_tools, "load_packages", lambda _: {})
    elif case == "corrupt":
        package.path.write_bytes(b"corrupt")
    elif case == "busy":
        monkeypatch.setattr(service.jobs, "host_has_active_jobs", lambda _: True)
    elif case == "unavailable":
        service.lifecycle = None
    with pytest.raises(MCPToolError, match=f"^{code}$"):
        await service.host_update(host_id)
    assert not sessions.sent




async def test_legacy_linux_without_download_uses_existing_staged_lifecycle(update_service):
    service, host_id, sessions, _ = update_service
    sessions.supports = lambda *_: False
    result = await service.with_actor("owner:test").host_update(
        host_id,
        project_context={"project_id": "SENTINEL_BS", "stage_id": "S4", "task_id": "LEGACY-LINUX"},
    )
    job = service.jobs.get(result["job_id"])
    assert job.operation == "lifecycle_update"
    wire = sessions.sent[0][1].model_dump(mode="json")
    assert "download" not in wire["payload"]["args"]
    assert wire["payload"]["args"]["release_id"] == RELEASE


async def test_legacy_windows_without_download_stays_fail_closed(update_service, monkeypatch):
    service, host_id, sessions, package = update_service
    sessions.supports = lambda *_: False
    monkeypatch.setattr(
        service.registry,
        "public_hosts",
        lambda: [{
            "host_id": host_id,
            "status": "online",
            "capabilities": ["lifecycle_update"],
            "telemetry": {"os_name": "Windows"},
        }],
    )
    monkeypatch.setattr(
        mcp_tools,
        "load_packages",
        lambda _: {"windows": replace(package, platform="windows")},
    )
    with pytest.raises(MCPToolError, match="^host_download_unavailable$"):
        await service.host_update(host_id)
    assert not sessions.sent


async def test_scope_denial_precedes_dispatch(update_service):
    service, host_id, sessions, _ = update_service
    with OAuthContext(subject="reader", scopes={"sentinel:read"}):
        with pytest.raises(MCPToolError, match="^insufficient_scope$"):
            await service.host_update(host_id)
    assert not sessions.sent


async def test_unexpected_error_is_safe(update_service, monkeypatch):
    service, host_id, _, _ = update_service
    async def broken(*args, **kwargs):
        raise RuntimeError("secret-ticket traceback detail")
    monkeypatch.setattr(service.lifecycle, "update_host", broken)
    with pytest.raises(MCPToolError, match="^lifecycle_update_unavailable$"):
        await service.host_update(host_id)


@pytest.mark.parametrize(("os_name", "expected"), [
    ("Ubuntu", "linux"),
    ("Debian GNU/Linux", "linux"),
    ("Windows", "windows"),
    ("FreeBSD", None),
    ("", None),
    (None, None),
])
def test_reported_platform_preserves_known_distribution_and_unknown_boundary(os_name, expected):
    from sentinel_bs_hub.host_update import reported_host_platform

    assert reported_host_platform({"telemetry": {"os_name": os_name}}) == expected
