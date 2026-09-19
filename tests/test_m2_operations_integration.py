import asyncio
import socket
import sys
from pathlib import Path

import httpx
import pytest
import uvicorn

from sentinel_bs_agent.config import ConfigManager
from sentinel_bs_agent.runtime import AgentRuntime, enroll_once
from sentinel_bs_agent.privileged import UnixPrivilegedClient, serve_privileged_socket
from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.jobs import FINAL_JOB_STATUSES, JobStatus
from sentinel_bs_hub.storage import SQLiteStorage
from sentinel_bs_shared.protocol import Envelope, JobDispatchPayload, MessageType


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def _wait_host_online(base_url: str, host_id: str, timeout: float = 3.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    async with httpx.AsyncClient(timeout=1.0) as client:
        while asyncio.get_running_loop().time() < deadline:
            items = (await client.get(f"{base_url}/api/hosts")).json()
            if any(item["host_id"] == host_id and item["status"] == "online" for item in items):
                return
            await asyncio.sleep(0.02)
    raise AssertionError("host did not become online")


async def _wait_job(app, job_id: str, timeout: float = 3.0):
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        job = app.state.jobs.get(job_id)
        if job is not None and job.status in FINAL_JOB_STATUSES:
            return job
        await asyncio.sleep(0.01)
    raise AssertionError(f"job {job_id} did not finish")


@pytest.mark.asyncio
async def test_real_m2_operations_policy_replay_and_audit(tmp_path) -> None:
    root = tmp_path / "managed"
    root.mkdir()
    repo = root / "repo"
    repo.mkdir()
    proc = await asyncio.create_subprocess_exec("git", "-C", str(repo), "init", "-q")
    assert await proc.wait() == 0
    (repo / "untracked.txt").write_text("x", encoding="utf-8")

    config = tmp_path / "agent.yaml"
    config.write_text(
        f"""
agent:
  label: integration
allowed_commands:
  - {Path(sys.executable).name}
file_ops:
  paths:
    - path: {root}
      access: rw
features:
  exec: true
  files: true
  git: true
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

    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(storage=storage)
    token = app.state.enrollment.create_token()
    port = _free_tcp_port()
    http_url = f"http://127.0.0.1:{port}"
    ws_url = f"ws://127.0.0.1:{port}/agent/ws"
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="off")
    )
    server_task = asyncio.create_task(server.serve())
    helper_socket = tmp_path / "privileged.sock"
    helper_server = await serve_privileged_socket(
        socket_path=helper_socket, config_path=config
    )
    stop = asyncio.Event()
    agent_task = None

    try:
        for _ in range(200):
            if server.started:
                break
            await asyncio.sleep(0.01)
        assert server.started

        identity = await enroll_once(http_url, token, "integration.blackserv.local", "0.1.0")
        runtime = AgentRuntime(
            identity=identity,
            hostname="integration.blackserv.local",
            hub_ws_url=ws_url,
            config_manager=ConfigManager(config),
            heartbeat_interval=0.03,
            config_poll_interval=0.01,
            jitter_fn=lambda: 0.0,
            privileged_client=UnixPrivilegedClient(helper_socket),
        )
        agent_task = asyncio.create_task(runtime.run(stop))
        await _wait_host_online(http_url, identity.host_id)

        target = root / "config.txt"
        secret_content = "token=integration-supersecret\nvalue=1\n"
        edit = await app.state.jobs.submit(
            identity.host_id,
            "edit",
            {"path": str(target), "mode": "write", "content": secret_content},
            actor="test:m2",
            timeout_seconds=1,
        )
        edit_done = await _wait_job(app, edit.job_id)
        assert edit_done.status is JobStatus.SUCCESS
        assert target.read_text() == secret_content

        read = await app.state.jobs.submit(
            identity.host_id,
            "read",
            {"path": str(target)},
            actor="test:m2",
            timeout_seconds=1,
        )
        read_done = await _wait_job(app, read.job_id)
        assert read_done.status is JobStatus.SUCCESS
        assert "value=1" in read_done.stdout
        assert "integration-supersecret" not in read_done.stdout

        git_job = await app.state.jobs.submit(
            identity.host_id,
            "git",
            {"repo_path": str(repo), "action": "status"},
            actor="test:m2",
            timeout_seconds=1,
        )
        git_done = await _wait_job(app, git_job.job_id)
        assert git_done.status is JobStatus.SUCCESS
        assert "untracked.txt" in git_done.stdout

        denied = await app.state.jobs.submit(
            identity.host_id,
            "exec",
            {"argv": ["/bin/sh", "-c", "echo forbidden"]},
            actor="test:m2",
            timeout_seconds=1,
        )
        denied_done = await _wait_job(app, denied.job_id)
        assert denied_done.status is JobStatus.FAILED
        assert denied_done.error_code == "policy_denied"

        counter = root / "counter.txt"
        code = (
            "from pathlib import Path; "
            f"p=Path({str(counter)!r}); "
            "n=int(p.read_text()) if p.exists() else 0; p.write_text(str(n+1))"
        )
        once = await app.state.jobs.submit(
            identity.host_id,
            "exec",
            {"argv": [sys.executable, "-c", code]},
            actor="test:m2",
            timeout_seconds=1,
        )
        once_done = await _wait_job(app, once.job_id)
        assert once_done.status is JobStatus.SUCCESS
        assert counter.read_text() == "1"

        replay = Envelope.new(
            MessageType.JOB_DISPATCH,
            host_id=identity.host_id,
            job_id=once.job_id,
            payload=JobDispatchPayload(
                operation="exec",
                args={"argv": [sys.executable, "-c", code]},
                timeout_seconds=1,
            ).model_dump(),
        )
        await app.state.sessions.send(identity.host_id, replay)
        await asyncio.sleep(0.08)
        assert counter.read_text() == "1"
        assert len([e for e in app.state.jobs.audit.recent(limit=100) if e.job_id == once.job_id]) == 1

        audit_text = str(app.state.jobs.audit.recent(limit=100))
        assert "integration-supersecret" not in audit_text
        assert secret_content not in audit_text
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
