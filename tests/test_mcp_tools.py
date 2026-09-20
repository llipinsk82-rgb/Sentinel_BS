import base64
from datetime import UTC, datetime
import hashlib

import pytest

from sentinel_bs_hub.audit import AuditEvent
from sentinel_bs_hub.jobs import JobRecord, JobStatus
from sentinel_bs_hub.mcp_tools import MCPToolService, MCPToolError
from sentinel_bs_hub.mcp_oauth import OAuthPrincipal, reset_oauth_principal, set_oauth_principal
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

    async def submit(self, host_id, operation, args, *, actor, timeout_seconds, correlation_id=None, idempotency_key=None):
        self.calls.append((host_id, operation, args, actor, timeout_seconds, correlation_id, idempotency_key))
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
    await service.host_read(
        "host-1",
        "/tmp/a",
        operation="search",
        pattern="*.log",
        max_depth=3,
        max_entries=7,
        timeout_seconds=14,
    )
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
    assert jobs.calls[2][2] == {
        "path": "/tmp/a",
        "mode": "search",
        "pattern": "*.log",
        "max_depth": 3,
        "max_entries": 7,
    }
    assert jobs.calls[3][2] == {"path": "/tmp/a", "mode": "replace", "content": "new", "old": "old"}
    assert jobs.calls[4][2] == {"service": "app", "action": "restart"}
    assert jobs.calls[5][2]["repo_path"] == "/opt/repo"
    assert jobs.calls[5][2]["action"] == "status"


@pytest.mark.asyncio
async def test_host_read_project_snapshot_uses_bounded_typed_contract() -> None:
    service, jobs = _service()

    await service.host_read(
        "host-1",
        "/opt/project",
        operation="project_snapshot",
        max_depth=4,
        max_entries=50,
        timeout_seconds=12,
    )

    assert jobs.calls[-1][0:2] == ("host-1", "read")
    assert jobs.calls[-1][2] == {
        "path": "/opt/project",
        "mode": "project_snapshot",
        "max_depth": 4,
        "max_entries": 50,
    }
    assert jobs.calls[-1][4] == 12


@pytest.mark.asyncio
async def test_inline_upload_download_contract_is_binary_safe_and_bounded() -> None:
    service, jobs = _service()
    payload = b"\x00\xffhello"
    encoded = base64.b64encode(payload).decode("ascii")
    digest = hashlib.sha256(payload).hexdigest()

    await service.host_edit(
        "host-1",
        "/tmp/payload.bin",
        "upload",
        content_base64=encoded,
        sha256=digest,
        overwrite=False,
        operation_key="upload-1",
    )
    assert jobs.calls[-1][2] == {
        "path": "/tmp/payload.bin",
        "mode": "upload",
        "content_base64": encoded,
        "sha256": digest,
        "overwrite": False,
    }

    await service.host_edit(
        "host-1",
        "/tmp/empty.bin",
        "upload",
        content_base64="",
        sha256=hashlib.sha256(b"").hexdigest(),
        overwrite=False,
        operation_key="upload-empty-1",
    )
    assert jobs.calls[-1][2]["content_base64"] == ""
    assert jobs.calls[-1][2]["sha256"] == hashlib.sha256(b"").hexdigest()

    await service.host_read(
        "host-1",
        "/tmp/payload.bin",
        operation="download",
        max_bytes=4096,
    )
    assert jobs.calls[-1][2] == {
        "path": "/tmp/payload.bin",
        "mode": "download",
        "max_bytes": 4096,
    }

    with pytest.raises(MCPToolError, match="base64"):
        await service.host_edit(
            "host-1",
            "/tmp/bad.bin",
            "upload",
            content_base64="not base64!",
        )

    too_large = base64.b64encode(b"x" * (512 * 1024 + 1)).decode("ascii")
    before = len(jobs.calls)
    with pytest.raises(MCPToolError, match="512 KiB"):
        await service.host_edit(
            "host-1",
            "/tmp/large.bin",
            "upload",
            content_base64=too_large,
        )
    assert len(jobs.calls) == before


@pytest.mark.asyncio
async def test_host_git_apply_patch_uses_bounded_typed_contract() -> None:
    service, jobs = _service()
    patch = "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n"

    await service.host_git(
        "host-1",
        "apply-patch",
        "/opt/repo",
        patch=patch,
        timeout_seconds=12,
        operation_key="patch-1",
    )
    assert jobs.calls[-1][0:2] == ("host-1", "git")
    assert jobs.calls[-1][2] == {
        "repo_path": "/opt/repo",
        "action": "apply-patch",
        "patch": patch,
    }
    assert jobs.calls[-1][4] == 12
    assert jobs.calls[-1][6] == "patch-1"

    before = len(jobs.calls)
    with pytest.raises(MCPToolError, match="512 KiB"):
        await service.host_git(
            "host-1",
            "apply-patch",
            "/opt/repo",
            patch="x" * (512 * 1024 + 1),
        )
    assert len(jobs.calls) == before


@pytest.mark.asyncio
async def test_host_edit_copy_and_move_use_typed_destination_contract() -> None:
    service, jobs = _service()

    await service.host_edit(
        "host-1",
        "/tmp/source",
        "copy",
        destination="/tmp/copied",
        overwrite=False,
        operation_key="copy-1",
    )
    await service.host_edit(
        "host-1",
        "/tmp/source",
        "move",
        destination="/tmp/moved",
        overwrite=False,
        operation_key="move-1",
    )

    assert jobs.calls[-2][2] == {
        "path": "/tmp/source",
        "mode": "copy",
        "destination": "/tmp/copied",
        "overwrite": False,
    }
    assert jobs.calls[-1][2] == {
        "path": "/tmp/source",
        "mode": "move",
        "destination": "/tmp/moved",
        "overwrite": False,
    }

    with pytest.raises(MCPToolError, match="destination"):
        await service.host_edit("host-1", "/tmp/source", "copy")
    with pytest.raises(MCPToolError, match="overwrite"):
        await service.host_edit(
            "host-1",
            "/tmp/source",
            "move",
            destination="/tmp/moved",
            overwrite=True,
        )


@pytest.mark.asyncio
async def test_host_edit_delete_requires_explicit_recovery_backup() -> None:
    service, jobs = _service()

    await service.host_edit(
        "host-1",
        "/tmp/delete-me",
        "delete",
        backup_path="/tmp/recovery/delete-me.bak",
        operation_key="delete-1",
    )
    assert jobs.calls[-1][2] == {
        "path": "/tmp/delete-me",
        "mode": "delete",
        "backup_path": "/tmp/recovery/delete-me.bak",
    }

    with pytest.raises(MCPToolError, match="backup"):
        await service.host_edit("host-1", "/tmp/delete-me", "delete")


@pytest.mark.asyncio
async def test_host_edit_chmod_and_chown_use_typed_metadata_contract() -> None:
    service, jobs = _service()

    await service.host_edit(
        "host-1",
        "/tmp/metadata",
        "chmod",
        file_mode="0600",
        operation_key="chmod-1",
    )
    await service.host_edit(
        "host-1",
        "/tmp/metadata",
        "chown",
        uid=1234,
        gid=2345,
        operation_key="chown-1",
    )

    assert jobs.calls[-2][2] == {
        "path": "/tmp/metadata",
        "mode": "chmod",
        "file_mode": "0600",
    }
    assert jobs.calls[-1][2] == {
        "path": "/tmp/metadata",
        "mode": "chown",
        "uid": 1234,
        "gid": 2345,
    }

    with pytest.raises(MCPToolError, match="file_mode"):
        await service.host_edit("host-1", "/tmp/metadata", "chmod", file_mode="4755")
    with pytest.raises(MCPToolError, match="uid or gid"):
        await service.host_edit("host-1", "/tmp/metadata", "chown")
    with pytest.raises(MCPToolError, match="uid"):
        await service.host_edit("host-1", "/tmp/metadata", "chown", uid=True)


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


class OAuthContext:
    def __init__(self, *, subject: str, scopes: set[str], client_id: str | None = "chatgpt") -> None:
        self.principal = OAuthPrincipal(
            subject=subject,
            client_id=client_id,
            issuer="https://auth.example.test/",
            scopes=frozenset(scopes),
        )
        self.token = None

    def __enter__(self):
        self.token = set_oauth_principal(self.principal)
        return self.principal

    def __exit__(self, exc_type, exc, tb):
        assert self.token is not None
        reset_oauth_principal(self.token)


def test_read_scope_allows_read_surfaces_and_denies_no_read_scope() -> None:
    service, _ = _service()
    with OAuthContext(subject="user-123", scopes={"sentinel:read"}):
        assert service.hosts_list()[0]["host_id"] == "host-1"
        assert service.host_capabilities("host-1")["host_id"] == "host-1"
        assert service.job_get("job-1")["found"] is True
        assert service.audit_recent(limit=1)[0]["job_id"] == "job-1"

    with OAuthContext(subject="user-123", scopes={"sentinel:write"}):
        with pytest.raises(MCPToolError, match="^insufficient_scope$"):
            service.hosts_list()
        with pytest.raises(MCPToolError, match="^insufficient_scope$"):
            service.audit_recent(limit=1)


@pytest.mark.asyncio
async def test_read_scope_allows_host_read_but_denies_mutation_tools() -> None:
    service, _ = _service()
    with OAuthContext(subject="user-123", scopes={"sentinel:read"}):
        assert (await service.host_read("host-1", "/tmp/a"))["job_id"] == "job-1"
        for action in ("status", "is-active", "is-enabled"):
            assert (await service.host_service("host-1", "app", action))["job_id"] == "job-1"
        await service.host_service(
            "host-1", "app", "is-active", operation_key="read-check-1"
        )
        assert service.jobs.calls[-1][6] == "read-check-1"
        for action in ("status", "diff", "log", "rev-parse"):
            assert (await service.host_git("host-1", action, "/opt/repo"))["job_id"] == "job-1"
        await service.host_git(
            "host-1", "status", "/opt/repo", operation_key="git-read-1"
        )
        assert service.jobs.calls[-1][6] == "git-read-1"
        for call in (
            lambda: service.host_exec("host-1", ["echo", "ok"]),
            lambda: service.host_script_run("host-1", "bash", "true"),
            lambda: service.host_edit("host-1", "/tmp/a", "write", "x"),
            lambda: service.host_service("host-1", "app", "restart"),
            lambda: service.host_git("host-1", "add", "/opt/repo", paths=["a.txt"]),
            lambda: service.host_git("host-1", "apply-patch", "/opt/repo", patch="diff"),
        ):
            with pytest.raises(MCPToolError, match="^insufficient_scope$"):
                await call()


@pytest.mark.asyncio
async def test_write_scope_allows_mutation_and_uses_bounded_verified_actor() -> None:
    service, jobs = _service()
    secret_token_material = "secret-bearer-must-never-leak"
    subject = "owner@example.test"
    with OAuthContext(subject=subject, scopes={"sentinel:write"}, client_id="chatgpt-client"):
        await service.host_exec("host-1", ["echo", secret_token_material])

    actor = jobs.calls[-1][3]
    assert actor.startswith("mcp:oauth:")
    assert subject in actor
    assert "chatgpt-client" in actor
    assert secret_token_material not in actor
    assert len(actor) <= 160


@pytest.mark.asyncio
async def test_long_oauth_identity_is_bounded_without_losing_stability() -> None:
    service, jobs = _service()
    long_subject = "user-" + ("x" * 500)
    with OAuthContext(subject=long_subject, scopes={"sentinel:write"}, client_id="client-" + ("y" * 500)):
        await service.host_exec("host-1", ["true"])
        await service.host_exec("host-1", ["true"])

    first = jobs.calls[-2][3]
    second = jobs.calls[-1][3]
    assert first == second
    assert len(first) <= 160
    assert "x" * 100 not in first
    assert "y" * 100 not in first


@pytest.mark.asyncio
async def test_mutation_operation_key_is_validated_and_forwarded() -> None:
    service, jobs = _service()
    await service.host_exec(
        "host-1", ["echo", "ok"], operation_key="chat-turn_123:exec"
    )
    assert jobs.calls[-1][6] == "chat-turn_123:exec"

    for bad in ("", "contains space", "x" * 129, "slash/not/allowed"):
        with pytest.raises(MCPToolError, match="^invalid_operation_key$"):
            await service.host_exec("host-1", ["echo", "ok"], operation_key=bad)
