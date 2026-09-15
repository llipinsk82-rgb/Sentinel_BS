from datetime import UTC, datetime

import pytest

from sentinel_bs_hub.audit import AuditEvent
from sentinel_bs_hub.jobs import JobRecord, JobStatus
from sentinel_bs_hub.mcp_tools import MCPToolService, MCPToolError
from sentinel_bs_hub.models import HostRecord, HostStatus


class FakeStorage:
    def __init__(self) -> None:
        self.host = HostRecord(
            host_id="host-1",
            hostname="os1.blackserv.eu",
            label="os1",
            agent_version="0.1.0",
            credential_hash="must-never-leak",
            status=HostStatus.ONLINE,
            last_seen_at=datetime(2026, 9, 12, 22, 0, tzinfo=UTC),
            capabilities=["exec", "files", "git"],
            capabilities_hash="caps-hash",
            config_revision=3,
        )

    def get_host(self, host_id: str):
        return self.host if host_id == self.host.host_id else None


class FakeRegistry:
    def __init__(self, storage: FakeStorage) -> None:
        self.storage = storage

    def public_hosts(self):
        host = self.storage.host
        return [
            {
                "host_id": host.host_id,
                "hostname": host.hostname,
                "label": host.label,
                "agent_version": host.agent_version,
                "status": host.status.value,
                "last_seen_at": host.last_seen_at,
                "capabilities": host.capabilities,
                "capabilities_hash": host.capabilities_hash,
                "config_revision": host.config_revision,
            }
        ]


class FakeAudit:
    def recent(self, *, host_id=None, operation=None, limit=100):
        return [
            AuditEvent(
                timestamp="2026-09-12T22:00:00+00:00",
                actor="mcp:internal",
                host_id=host_id or "host-1",
                operation=operation or "exec",
                args_summary={"command": "echo", "argc": 2, "sha256": "abc"},
                job_id="job-1",
                result="success",
                duration_ms=5,
                correlation_id="corr-1",
            )
        ][:limit]


class FakeJobs:
    def __init__(self) -> None:
        self.calls = []
        self.audit = FakeAudit()
        self.record = JobRecord(
            job_id="job-1",
            host_id="host-1",
            operation="exec",
            args_summary={"command": "echo", "argc": 2, "sha256": "abc"},
            status=JobStatus.DISPATCHED,
            created_at=datetime(2026, 9, 12, 22, 0, tzinfo=UTC),
            updated_at=datetime(2026, 9, 12, 22, 0, tzinfo=UTC),
            timeout_seconds=30,
            actor="mcp:internal",
            correlation_id="corr-1",
        )

    async def submit(self, host_id, operation, args, *, actor, timeout_seconds, correlation_id=None):
        self.calls.append((host_id, operation, args, actor, timeout_seconds, correlation_id))
        return self.record

    def get(self, job_id):
        return self.record if job_id == "job-1" else None


def _service():
    storage = FakeStorage()
    jobs = FakeJobs()
    return MCPToolService(storage, FakeRegistry(storage), jobs), jobs


def test_hosts_and_capabilities_are_public_only() -> None:
    service, _ = _service()
    hosts = service.hosts_list()
    caps = service.host_capabilities("host-1")

    assert hosts[0]["host_id"] == "host-1"
    assert caps["capabilities"] == ["exec", "files", "git"]
    assert "credential" not in str(hosts).lower()
    assert "must-never-leak" not in str(hosts)
    assert "must-never-leak" not in str(caps)


def test_unknown_host_is_rejected() -> None:
    service, _ = _service()
    with pytest.raises(MCPToolError, match="unknown host"):
        service.host_capabilities("missing")


@pytest.mark.asyncio
async def test_submit_tools_map_to_job_broker_without_shell_strings() -> None:
    service, jobs = _service()

    result = await service.host_exec("host-1", ["echo", "ok"], timeout_seconds=12)
    await service.host_script_run("host-1", "python3", "print('x')", timeout_seconds=13)
    await service.host_read("host-1", "/tmp/a", max_bytes=123, timeout_seconds=14)
    await service.host_edit("host-1", "/tmp/a", "replace", "new", old="old", timeout_seconds=15)
    await service.host_service("host-1", "app", "restart", timeout_seconds=16)
    await service.host_git(
        "host-1",
        "status",
        "/opt/repo",
        staged=True,
        limit=7,
        ref="HEAD",
        timeout_seconds=17,
    )

    assert result["job_id"] == "job-1"
    assert result["status"] == "dispatched"
    assert jobs.calls[0][0:2] == ("host-1", "exec")
    assert jobs.calls[0][2] == {"argv": ["echo", "ok"]}
    assert jobs.calls[0][3] == "mcp:internal"
    assert jobs.calls[0][4] == 12
    assert jobs.calls[1][2] == {"interpreter": "python3", "content": "print('x')"}
    assert jobs.calls[2][2] == {"path": "/tmp/a", "max_bytes": 123}
    assert jobs.calls[3][2] == {"path": "/tmp/a", "mode": "replace", "content": "new", "old": "old"}
    assert jobs.calls[4][2] == {"service": "app", "action": "restart"}
    assert jobs.calls[5][2]["repo_path"] == "/opt/repo"
    assert jobs.calls[5][2]["action"] == "status"


def test_job_get_and_audit_are_safely_serialized() -> None:
    service, _ = _service()
    job = service.job_get("job-1")
    missing = service.job_get("missing")
    audit = service.audit_recent(host_id="host-1", operation="exec", limit=5)

    assert job["found"] is True
    assert job["job_id"] == "job-1"
    assert "args_summary" in job
    assert "raw_args" not in job
    assert missing == {"found": False, "job_id": "missing"}
    assert audit[0]["operation"] == "exec"
    assert audit[0]["job_id"] == "job-1"


@pytest.mark.asyncio
async def test_dispatch_error_is_mapped_to_stable_mcp_error() -> None:
    from sentinel_bs_hub.broker import JobDispatchError

    service, jobs = _service()

    async def fail_submit(*args, **kwargs):
        raise JobDispatchError("host_reconnecting", retryable=True)

    jobs.submit = fail_submit

    with pytest.raises(MCPToolError, match="host_reconnecting"):
        await service.host_exec("host-1", ["echo", "ok"])


@pytest.mark.asyncio
async def test_submit_unknown_host_uses_stable_error_code() -> None:
    service, _ = _service()

    with pytest.raises(MCPToolError, match="^unknown_host$"):
        await service.host_exec("missing", ["echo", "ok"])
