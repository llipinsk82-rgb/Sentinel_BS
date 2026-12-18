import asyncio
import socket
from datetime import UTC, datetime

import httpx
import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from sentinel_bs_agent.config import ConfigManager
from sentinel_bs_agent.runtime import AgentRuntime, enroll_once
from sentinel_bs_agent.privileged import UnixPrivilegedClient, serve_privileged_socket
from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.audit import AuditEvent
from sentinel_bs_hub.jobs import JobRecord, JobStatus
from sentinel_bs_hub.models import HostRecord, HostStatus
from sentinel_bs_hub.public_auth import PublicAuthSettings
from sentinel_bs_hub.storage import SQLiteStorage

EXPECTED_TOOLS = {
    "hosts_list",
    "host_capabilities", "host_update",
    "host_exec",
    "host_script_run",
    "host_read",
    "host_edit",
    "host_service",
    "host_git",
    "job_get",
    "audit_recent",
    "project_memory",
    "project_verify_stage",
}


class StaticOAuthVerifier:
    async def verify(self, token: str):
        if token != "m6-test-token":
            return None
        return {
            "iss": "https://issuer.example.test/",
            "sub": "owner-m6",
            "client_id": "chatgpt-m6",
            "scope": "sentinel:read sentinel:write",
            "exp": 4102444800,
            "aud": "https://mcp.example.test/mcp",
        }


class AcceptanceAudit:
    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def recent(self, *, host_id=None, operation=None, limit=100):
        rows = self.events
        if host_id is not None:
            rows = [e for e in rows if e.host_id == host_id]
        if operation is not None:
            rows = [e for e in rows if e.operation == operation]
        return list(reversed(rows[-limit:]))


class AcceptanceJobs:
    def __init__(self) -> None:
        self.audit = AcceptanceAudit()
        self.records: dict[str, JobRecord] = {}
        self.calls: list[dict[str, object]] = []
        self._counter = 0

    async def submit(
        self,
        host_id,
        operation,
        args,
        *,
        actor,
        timeout_seconds,
        correlation_id=None,
        idempotency_key=None,
    ):
        self._counter += 1
        now = datetime.now(UTC)
        job_id = f"m6-job-{self._counter}"
        record = JobRecord(
            job_id=job_id,
            host_id=host_id,
            operation=operation,
            args_summary={"kind": operation, "keys": sorted(args)},
            status=JobStatus.SUCCESS,
            created_at=now,
            updated_at=now,
            timeout_seconds=float(timeout_seconds),
            actor=actor,
            correlation_id=correlation_id or f"corr-{self._counter}",
            exit_code=0,
            stdout="m6-ok\n",
            stderr="",
            truncated=False,
            duration_ms=1,
        )
        self.records[job_id] = record
        self.calls.append(
            {
                "host_id": host_id,
                "operation": operation,
                "args": args,
                "actor": actor,
                "idempotency_key": idempotency_key,
            }
        )
        self.audit.events.append(
            AuditEvent(
                timestamp=now.isoformat(),
                actor=actor,
                host_id=host_id,
                operation=operation,
                args_summary=record.args_summary,
                job_id=job_id,
                result="success",
                duration_ms=1,
                correlation_id=record.correlation_id,
            )
        )
        return record

    def get(self, job_id):
        return self.records.get(job_id)


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _oauth_settings() -> PublicAuthSettings:
    return PublicAuthSettings.from_values(
        mode="oauth",
        trusted_internal_cidrs="",
        trusted_proxy_cidrs="127.0.0.0/8,::1/128",
        oauth_issuer_url="https://issuer.example.test/",
        oauth_resource_url="https://mcp.example.test/mcp",
        oauth_jwks_uri="https://issuer.example.test/jwks.json",
        oauth_scopes="sentinel:read,sentinel:write",
    )


def _seed_host(storage: SQLiteStorage) -> str:
    host_id = "00000000-0000-0000-0000-00000000m601"
    storage.create_host(
        HostRecord(
            host_id=host_id,
            hostname="m6-host.example.test",
            label="m6-host",
            agent_version="m6-test",
            credential_hash="never-expose",
            status=HostStatus.ONLINE,
            last_seen_at=datetime.now(UTC),
            capabilities=["exec", "script_run", "files", "services", "git"],
            capabilities_hash="m6-caps",
            config_revision=1,
        )
    )
    return host_id


@pytest.mark.asyncio
async def test_m6_openai_compatible_daily_control_plane_exercises_public_tools(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    host_id = _seed_host(storage)
    app = create_app(
        storage=storage,
        public_auth_settings=_oauth_settings(),
        oauth_verifier=StaticOAuthVerifier(),
    )
    jobs = AcceptanceJobs()
    app.state.mcp_tools.jobs = jobs

    port = _free_tcp_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    server_task = asyncio.create_task(server.serve())
    try:
        for _ in range(200):
            if server.started:
                break
            await asyncio.sleep(0.01)
        assert server.started

        async with httpx.AsyncClient(headers={"Authorization": "Bearer m6-test-token"}) as http_client:
            async with streamable_http_client(
                f"http://127.0.0.1:{port}/mcp",
                http_client=http_client,
            ) as streams:
                async with ClientSession(streams[0], streams[1]) as session:
                    await session.initialize()
                    tools = await session.list_tools()
                    assert {tool.name for tool in tools.tools} == EXPECTED_TOOLS

                    hosts = await session.call_tool("hosts_list", {})
                    assert not hosts.isError
                    assert hosts.structuredContent["result"][0]["host_id"] == host_id

                    caps = await session.call_tool("host_capabilities", {"host_id": host_id})
                    assert not caps.isError
                    assert caps.structuredContent["host_id"] == host_id

                    read = await session.call_tool(
                        "host_read", {"host_id": host_id, "path": "/etc/hostname", "max_bytes": 512}
                    )
                    assert not read.isError

                    exec_job = await session.call_tool(
                        "host_exec",
                        {
                            "host_id": host_id,
                            "argv": ["true"],
                            "operation_key": "m6-exec-1",
                        },
                    )
                    assert not exec_job.isError

                    script = await session.call_tool(
                        "host_script_run",
                        {
                            "host_id": host_id,
                            "interpreter": "bash",
                            "content": "true",
                            "operation_key": "m6-script-1",
                        },
                    )
                    assert not script.isError

                    edit = await session.call_tool(
                        "host_edit",
                        {
                            "host_id": host_id,
                            "path": "/tmp/m6.txt",
                            "operation": "write",
                            "content": "m6",
                            "operation_key": "m6-edit-1",
                        },
                    )
                    assert not edit.isError

                    service = await session.call_tool(
                        "host_service",
                        {
                            "host_id": host_id,
                            "service": "sentinel-bs-agent.service",
                            "action": "status",
                            "operation_key": "m6-service-1",
                        },
                    )
                    assert not service.isError

                    git = await session.call_tool(
                        "host_git",
                        {
                            "host_id": host_id,
                            "operation": "status",
                            "path": "/opt/repo",
                            "operation_key": "m6-git-1",
                        },
                    )
                    assert not git.isError

                    job_id = exec_job.structuredContent["job_id"]
                    job = await session.call_tool("job_get", {"job_id": job_id})
                    assert not job.isError
                    assert job.structuredContent["found"] is True

                    audit = await session.call_tool(
                        "audit_recent", {"host_id": host_id, "limit": 20}
                    )
                    assert not audit.isError
                    assert len(audit.structuredContent["result"]) >= 6

        assert {call["operation"] for call in jobs.calls} == {
            "read", "exec", "script_run", "edit", "service", "git"
        }
        assert all(str(call["actor"]).startswith("mcp:oauth:") for call in jobs.calls)
        assert all("m6-test-token" not in str(call) for call in jobs.calls)
        keyed = {call["operation"]: call["idempotency_key"] for call in jobs.calls}
        assert keyed["read"] is None
        assert keyed["exec"] == "m6-exec-1"
        assert keyed["script_run"] == "m6-script-1"
        assert keyed["edit"] == "m6-edit-1"
        assert keyed["service"] == "m6-service-1"
        assert keyed["git"] == "m6-git-1"
    finally:
        server.should_exit = True
        await server_task


@pytest.mark.asyncio
async def test_m6_oauth_resource_boundary_challenges_missing_bearer(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub-auth.db")
    storage.initialize()
    app = create_app(
        storage=storage,
        public_auth_settings=_oauth_settings(),
        oauth_verifier=StaticOAuthVerifier(),
    )
    port = _free_tcp_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    server_task = asyncio.create_task(server.serve())
    try:
        for _ in range(200):
            if server.started:
                break
            await asyncio.sleep(0.01)
        assert server.started
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"http://127.0.0.1:{port}/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            )
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == (
            'Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/mcp"'
        )
    finally:
        server.should_exit = True
        await server_task


async def _wait_for_tool_value(session, tool_name: str, args: dict, predicate, timeout: float = 3.0):
    deadline = asyncio.get_running_loop().time() + timeout
    last = None
    while asyncio.get_running_loop().time() < deadline:
        result = await session.call_tool(tool_name, args)
        assert not result.isError
        last = result.structuredContent
        if predicate(last):
            return last
        await asyncio.sleep(0.02)
    raise AssertionError(f"{tool_name} did not reach expected state; last={last!r}")


@pytest.mark.asyncio
async def test_m6_server_ready_real_agent_read_write_and_oauth_audit(tmp_path) -> None:
    managed = tmp_path / "managed"
    managed.mkdir()
    target = managed / "m6.txt"
    target.write_text("before\n", encoding="utf-8")
    config_path = tmp_path / "agent.yaml"
    config_path.write_text(
        f"""
agent:
  label: m6-real-agent
file_ops:
  paths:
    - path: {managed}
      access: rw
features:
  files: true
  heartbeat: true
limits:
  max_timeout_seconds: 2
  max_output_bytes: 4096
  max_read_bytes: 4096
  max_write_bytes: 4096
  max_parallel_jobs: 2
  job_cache_size: 32
""",
        encoding="utf-8",
    )

    storage = SQLiteStorage(tmp_path / "real-agent-hub.db")
    storage.initialize()
    app = create_app(
        storage=storage,
        public_auth_settings=_oauth_settings(),
        oauth_verifier=StaticOAuthVerifier(),
    )
    token = app.state.enrollment.create_token()
    port = _free_tcp_port()
    http_url = f"http://127.0.0.1:{port}"
    ws_url = f"ws://127.0.0.1:{port}/agent/ws"
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    server_task = asyncio.create_task(server.serve())
    helper_socket = tmp_path / "privileged.sock"
    helper_server = await serve_privileged_socket(
        socket_path=helper_socket, config_path=config_path
    )
    stop = asyncio.Event()
    agent_task = None
    try:
        for _ in range(200):
            if server.started:
                break
            await asyncio.sleep(0.01)
        assert server.started

        identity = await enroll_once(
            http_url,
            token,
            "m6-real-agent.example.test",
            "m6-test",
        )
        runtime = AgentRuntime(
            identity=identity,
            hostname="m6-real-agent.example.test",
            hub_ws_url=ws_url,
            config_manager=ConfigManager(config_path),
            heartbeat_interval=0.03,
            config_poll_interval=0.05,
            jitter_fn=lambda: 0.0,
            privileged_client=UnixPrivilegedClient(helper_socket),
        )
        agent_task = asyncio.create_task(runtime.run(stop))

        async with httpx.AsyncClient(headers={"Authorization": "Bearer m6-test-token"}) as http_client:
            async with streamable_http_client(f"{http_url}/mcp", http_client=http_client) as streams:
                async with ClientSession(streams[0], streams[1]) as session:
                    await session.initialize()
                    await _wait_for_tool_value(
                        session,
                        "hosts_list",
                        {},
                        lambda value: any(
                            item["host_id"] == identity.host_id and item["status"] == "online"
                            for item in value["result"]
                        ),
                    )

                    read_submit = await session.call_tool(
                        "host_read",
                        {"host_id": identity.host_id, "path": str(target), "max_bytes": 256},
                    )
                    assert not read_submit.isError
                    read_job = await _wait_for_tool_value(
                        session,
                        "job_get",
                        {"job_id": read_submit.structuredContent["job_id"]},
                        lambda value: value["found"] and value["status"] == "success",
                    )
                    assert "before" in read_job["stdout"]

                    edit_submit = await session.call_tool(
                        "host_edit",
                        {
                            "host_id": identity.host_id,
                            "path": str(target),
                            "operation": "write",
                            "content": "after\n",
                            "operation_key": "m6-real-edit-1",
                        },
                    )
                    assert not edit_submit.isError
                    edit_job = await _wait_for_tool_value(
                        session,
                        "job_get",
                        {"job_id": edit_submit.structuredContent["job_id"]},
                        lambda value: value["found"] and value["status"] == "success",
                    )
                    assert edit_job["operation"] == "edit"
                    assert target.read_text(encoding="utf-8") == "after\n"

                    audit = await _wait_for_tool_value(
                        session,
                        "audit_recent",
                        {"host_id": identity.host_id, "limit": 20, "verbose": True},
                        lambda value: len(value["result"]) >= 2,
                    )
                    actors = {row["actor"] for row in audit["result"]}
                    assert len(actors) == 1
                    actor = next(iter(actors))
                    assert actor.startswith("mcp:oauth:")
                    assert "m6-test-token" not in str(audit)
    finally:
        stop.set()
        if agent_task is not None:
            try:
                await asyncio.wait_for(agent_task, timeout=2)
            except Exception:
                agent_task.cancel()
                await asyncio.gather(agent_task, return_exceptions=True)
        helper_server.close()
        await helper_server.wait_closed()
        server.should_exit = True
        await server_task
