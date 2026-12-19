import asyncio
import base64
import hashlib
import json
import os
import socket
import sys
from pathlib import Path

import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from sentinel_bs_agent.config import ConfigManager
from sentinel_bs_agent.privileged import UnixPrivilegedClient, serve_privileged_socket
from sentinel_bs_agent.runtime import AgentRuntime, enroll_once
from sentinel_bs_hub.app import create_app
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


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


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


async def _stop_agent(stop: asyncio.Event, task: asyncio.Task | None) -> None:
    stop.set()
    if task is None:
        return
    try:
        await asyncio.wait_for(task, timeout=2)
    except Exception:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_real_mcp_control_plane_survives_capability_reload_and_agent_restart(tmp_path) -> None:
    managed = tmp_path / "managed"
    managed.mkdir()
    (managed / "logs").mkdir()
    (managed / "logs" / "alpha.log").write_text("alpha", encoding="utf-8")
    (managed / "logs" / "ignore.txt").write_text("ignore", encoding="utf-8")
    json_file = managed / "plain.json"
    search_like_text = '{"operation":"search","matches":[{"path":"plain.txt"}]}'
    json_file.write_text(search_like_text, encoding="utf-8")
    git_target = managed / "git.txt"
    git_target.write_text("before\n", encoding="utf-8")

    async def setup_git(*args: str) -> None:
        process = await asyncio.create_subprocess_exec(
            "git",
            "-C",
            str(managed),
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await process.communicate()
        assert process.returncode == 0, (stdout, stderr)

    await setup_git("init", "-q", "-b", "main")
    await setup_git("config", "user.email", "integration@example.test")
    await setup_git("config", "user.name", "Integration Test")
    await setup_git("add", "git.txt")
    await setup_git("commit", "-q", "-m", "initial")
    config_path = tmp_path / "agent.yaml"
    config_path.write_text(
        f"""
agent:
  label: mcp-host
allowed_commands:
  - python3
file_ops:
  paths:
    - path: {managed}
      access: rw
features:
  exec: true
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
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    )
    server_task = asyncio.create_task(server.serve())
    helper_socket = tmp_path / "privileged.sock"
    helper_server = await serve_privileged_socket(
        socket_path=helper_socket, config_path=config_path
    )
    stop1 = asyncio.Event()
    stop2 = asyncio.Event()
    agent1 = agent2 = None

    try:
        for _ in range(200):
            if server.started:
                break
            await asyncio.sleep(0.01)
        assert server.started

        identity = await enroll_once(
            http_url,
            token,
            "mcp-integration.blackserv.local",
            "0.1.0",
        )
        config_manager = ConfigManager(config_path)
        runtime1 = AgentRuntime(
            identity=identity,
            hostname="mcp-integration.blackserv.local",
            hub_ws_url=ws_url,
            config_manager=config_manager,
            heartbeat_interval=0.03,
            config_poll_interval=0.01,
            jitter_fn=lambda: 0.0,
            privileged_client=UnixPrivilegedClient(helper_socket),
        )
        agent1 = asyncio.create_task(runtime1.run(stop1))

        async with streamable_http_client(f"{http_url}/mcp") as streams:
            async with ClientSession(streams[0], streams[1]) as session:
                await session.initialize()

                tools_before = await session.list_tools()
                assert {tool.name for tool in tools_before.tools} == EXPECTED_TOOLS

                hosts = await _wait_for_tool_value(
                    session,
                    "hosts_list",
                    {},
                    lambda value: bool(value)
                    and any(
                        item["host_id"] == identity.host_id
                        and item["status"] == "online"
                        for item in value["result"]
                    ),
                )
                assert len(hosts["result"]) == 1

                secret_arg = "mcp-supersecret-token"
                submitted = await session.call_tool(
                    "host_exec",
                    {
                        "host_id": identity.host_id,
                        "argv": [
                            "python3",
                            "-c",
                            "print('mcp-ok')",
                            secret_arg,
                        ],
                        "timeout_seconds": 1,
                        "project_context": {"project_id": "FRANEK", "stage_id": "FR-120", "task_id": "integration"},
                    },
                )
                assert not submitted.isError
                job_id = submitted.structuredContent["job_id"]

                waited = await session.call_tool(
                    "job_get", {"verbose": True, "job_id": job_id, "wait_seconds": 3},
                )
                assert not waited.isError
                job = waited.structuredContent
                assert job["found"] and job["status"] == "success"
                assert "mcp-ok" in job["stdout"]

                audit = await _wait_for_tool_value(
                    session,
                    "audit_recent",
                    {"host_id": identity.host_id, "operation": "exec", "limit": 20, "verbose": True},
                    lambda value: bool(value["result"]),
                )
                assert audit["result"][0]["job_id"] == job_id
                assert secret_arg not in str(audit)

                checkpoint = await session.call_tool("project_memory", {"project_id": "FRANEK"})
                assert not checkpoint.isError
                state = checkpoint.structuredContent
                assert state["latest_operation"]["job_id"] == job_id
                assert state["stage_status"] == "UNKNOWN"
                assert secret_arg not in str(state)
                assert audit["result"][0]["args_summary"]["project_context"]["stage_id"] == "FR-120"
                reviewed = await session.call_tool("project_verify_stage", {
                    "project_id": "FRANEK", "stage_id": "FR-120",
                    "plan_revision": "a" * 40, "expected_criteria": ["MCP-TEST"],
                    "results": [{"criterion_id": "MCP-TEST", "outcome": "PASS", "operation_ids": [job_id]}],
                })
                assert not reviewed.isError
                assert reviewed.structuredContent["stage_status"] == "PASS"
                checkpoint = await session.call_tool("project_memory", {"project_id": "FRANEK"})
                assert checkpoint.structuredContent["last_verified_stage"] == "FR-120"
                assert checkpoint.structuredContent["stage_status"] == "PASS"

                config_path.write_text(
                    f"""
agent:
  label: mcp-host-reloaded
allowed_commands:
  - python3
file_ops:
  paths:
    - path: {managed}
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
                caps = await _wait_for_tool_value(
                    session,
                    "host_capabilities",
                    {"host_id": identity.host_id},
                    lambda value: value["config_revision"] == 2
                    and value["label"] == "mcp-host-reloaded"
                    and "files" in value["capabilities"]
                    and "git" in value["capabilities"],
                )
                assert caps["status"] == "online"
                tools_after_reload = await session.list_tools()
                assert {tool.name for tool in tools_after_reload.tools} == EXPECTED_TOOLS

                discovery = await session.call_tool(
                    "host_read",
                    {
                        "host_id": identity.host_id,
                        "path": str(managed),
                        "operation": "search",
                        "pattern": "*.log",
                        "max_depth": 2,
                        "max_entries": 10,
                    },
                )
                assert not discovery.isError
                discovery_job_id = discovery.structuredContent["job_id"]
                discovery_job = await _wait_for_tool_value(
                    session,
                    "job_get",
                    {"verbose": True, "job_id": discovery_job_id},
                    lambda value: value["found"] and value["status"] == "success",
                )
                discovery_payload = json.loads(discovery_job["stdout"])
                assert discovery_payload["operation"] == "search"
                assert [row["path"] for row in discovery_payload["matches"]] == ["logs/alpha.log"]
                assert discovery_payload["truncated"] is False
                assert discovery_job["args_summary"]["mode"] == "search"
                short_search = await session.call_tool("job_get", {"job_id": discovery_job_id})
                assert not short_search.isError
                if "progress_history" not in short_search.structuredContent:
                    assert short_search.structuredContent["stdout"] == "logs/alpha.log"
                else:
                    assert short_search.structuredContent["stdout"] == discovery_job["stdout"]

                plain = await session.call_tool("host_read", {
                    "host_id": identity.host_id, "path": str(json_file),
                })
                assert not plain.isError
                plain_job = await _wait_for_tool_value(
                    session, "job_get", {"job_id": plain.structuredContent["job_id"]},
                    lambda value: value["found"] and value["status"] == "success",
                )
                assert plain_job["stdout"] == search_like_text

                ranged = await session.call_tool("host_read", {
                    "host_id": identity.host_id, "path": str(managed / "logs" / "alpha.log"),
                    "byte_offset": 0, "max_bytes": 2,
                })
                assert not ranged.isError
                ranged_job = await _wait_for_tool_value(
                    session, "job_get", {"verbose": True, "job_id": ranged.structuredContent["job_id"]},
                    lambda value: value["found"] and value["status"] == "success",
                )
                first_page = json.loads(ranged_job["stdout"])
                assert first_page["content"] == "al" and first_page["next_offset"] == 2
                continued = await session.call_tool("host_read", {
                    "host_id": identity.host_id, "path": str(managed / "logs" / "alpha.log"),
                    "byte_offset": first_page["next_offset"], "max_bytes": 8,
                    "file_version": first_page["file_version"],
                })
                final_page_job = await _wait_for_tool_value(
                    session, "job_get", {"verbose": True, "job_id": continued.structuredContent["job_id"]},
                    lambda value: value["found"] and value["status"] == "success",
                )
                final_page = json.loads(final_page_job["stdout"])
                assert final_page["content"] == "pha" and final_page["next_offset"] is None

                snapshot = await session.call_tool(
                    "host_read",
                    {
                        "host_id": identity.host_id,
                        "path": str(managed),
                        "operation": "project_snapshot",
                        "max_depth": 3,
                        "max_entries": 25,
                    },
                )
                assert not snapshot.isError
                snapshot_job = await _wait_for_tool_value(
                    session,
                    "job_get",
                    {"verbose": True, "job_id": snapshot.structuredContent["job_id"]},
                    lambda value: value["found"] and value["status"] == "success",
                )
                snapshot_payload = json.loads(snapshot_job["stdout"])
                assert snapshot_payload["operation"] == "project_snapshot"
                assert snapshot_payload["path"] == str(managed.resolve())
                assert snapshot_payload["kind"] == "git"
                assert snapshot_payload["git"]["branch"] == "main"
                assert snapshot_payload["top_level_dirs"] == ["logs"]
                assert snapshot_payload["extensions"][".log"] == 1

                git_patch = """diff --git a/git.txt b/git.txt
--- a/git.txt
+++ b/git.txt
@@ -1 +1 @@
-before
+after
"""
                patch_submit = await session.call_tool(
                    "host_git",
                    {
                        "host_id": identity.host_id,
                        "operation": "apply-patch",
                        "path": str(managed),
                        "patch": git_patch,
                        "operation_key": "integration-patch-1",
                    },
                )
                assert not patch_submit.isError
                patch_job = await _wait_for_tool_value(
                    session,
                    "job_get",
                    {"verbose": True, "job_id": patch_submit.structuredContent["job_id"]},
                    lambda value: value["found"] and value["status"] == "success",
                )
                assert git_target.read_text(encoding="utf-8") == "after\n"
                assert patch_job["args_summary"]["action"] == "apply-patch"
                assert patch_job["args_summary"]["extra_keys"] == ["patch"]
                assert git_patch not in str(patch_job["args_summary"])

                diff_submit = await session.call_tool(
                    "host_git",
                    {
                        "host_id": identity.host_id,
                        "operation": "diff",
                        "path": str(managed),
                    },
                )
                assert not diff_submit.isError
                diff_job = await _wait_for_tool_value(
                    session,
                    "job_get",
                    {"verbose": True, "job_id": diff_submit.structuredContent["job_id"]},
                    lambda value: value["found"] and value["status"] == "success",
                )
                assert "-before" in diff_job["stdout"]
                assert "+after" in diff_job["stdout"]

                binary_payload = b"\x00\xffsentinel-binary"
                binary_b64 = base64.b64encode(binary_payload).decode("ascii")
                binary_sha = hashlib.sha256(binary_payload).hexdigest()
                binary_path = managed / "logs" / "payload.bin"
                upload_submit = await session.call_tool(
                    "host_edit",
                    {
                        "host_id": identity.host_id,
                        "path": str(binary_path),
                        "operation": "upload",
                        "content_base64": binary_b64,
                        "sha256": binary_sha,
                        "overwrite": False,
                        "operation_key": "integration-upload-1",
                    },
                )
                assert not upload_submit.isError
                upload_job = await _wait_for_tool_value(
                    session,
                    "job_get",
                    {"verbose": True, "job_id": upload_submit.structuredContent["job_id"]},
                    lambda value: value["found"] and value["status"] == "success",
                )
                assert binary_path.read_bytes() == binary_payload
                assert upload_job["args_summary"] == {
                    "path": str(binary_path),
                    "mode": "upload",
                    "bytes": len(binary_payload),
                    "sha256": binary_sha,
                    "overwrite": False,
                }

                download_submit = await session.call_tool(
                    "host_read",
                    {
                        "host_id": identity.host_id,
                        "path": str(binary_path),
                        "operation": "download",
                        "max_bytes": 4096,
                    },
                )
                assert not download_submit.isError
                download_job = await _wait_for_tool_value(
                    session,
                    "job_get",
                    {"verbose": True, "job_id": download_submit.structuredContent["job_id"]},
                    lambda value: value["found"] and value["status"] == "success",
                )
                download_payload = json.loads(download_job["stdout"])
                assert download_payload["sha256"] == binary_sha
                assert base64.b64decode(download_payload["content_base64"]) == binary_payload

                copied_path = managed / "logs" / "alpha.copy"
                moved_path = managed / "logs" / "alpha.moved"
                copy_submit = await session.call_tool(
                    "host_edit",
                    {
                        "host_id": identity.host_id,
                        "path": str(managed / "logs" / "alpha.log"),
                        "operation": "copy",
                        "destination": str(copied_path),
                        "overwrite": False,
                        "operation_key": "integration-copy-1",
                    },
                )
                assert not copy_submit.isError
                copy_job = await _wait_for_tool_value(
                    session,
                    "job_get",
                    {"verbose": True, "job_id": copy_submit.structuredContent["job_id"]},
                    lambda value: value["found"] and value["status"] == "success",
                )
                assert copy_job["host_id"] == identity.host_id
                assert copy_job["args_summary"] == {
                    "path": str(managed / "logs" / "alpha.log"),
                    "mode": "copy",
                    "destination": str(copied_path),
                    "overwrite": False,
                }
                assert copied_path.read_text(encoding="utf-8") == "alpha"

                move_submit = await session.call_tool(
                    "host_edit",
                    {
                        "host_id": identity.host_id,
                        "path": str(copied_path),
                        "operation": "move",
                        "destination": str(moved_path),
                        "overwrite": False,
                        "operation_key": "integration-move-1",
                    },
                )
                assert not move_submit.isError
                move_job = await _wait_for_tool_value(
                    session,
                    "job_get",
                    {"verbose": True, "job_id": move_submit.structuredContent["job_id"]},
                    lambda value: value["found"] and value["status"] == "success",
                )
                assert move_job["host_id"] == identity.host_id
                assert move_job["args_summary"] == {
                    "path": str(copied_path),
                    "mode": "move",
                    "destination": str(moved_path),
                    "overwrite": False,
                }
                assert not copied_path.exists()
                assert moved_path.read_text(encoding="utf-8") == "alpha"

                recovery_path = managed / "logs" / "alpha.recovery"
                delete_submit = await session.call_tool(
                    "host_edit",
                    {
                        "host_id": identity.host_id,
                        "path": str(moved_path),
                        "operation": "delete",
                        "backup_path": str(recovery_path),
                        "operation_key": "integration-delete-1",
                    },
                )
                assert not delete_submit.isError
                delete_job = await _wait_for_tool_value(
                    session,
                    "job_get",
                    {"verbose": True, "job_id": delete_submit.structuredContent["job_id"]},
                    lambda value: value["found"] and value["status"] == "success",
                )
                assert delete_job["args_summary"] == {
                    "path": str(moved_path),
                    "mode": "delete",
                    "backup_path": str(recovery_path),
                }
                assert not moved_path.exists()
                assert recovery_path.read_text(encoding="utf-8") == "alpha"

                chmod_submit = await session.call_tool(
                    "host_edit",
                    {
                        "host_id": identity.host_id,
                        "path": str(recovery_path),
                        "operation": "chmod",
                        "file_mode": "0600",
                        "operation_key": "integration-chmod-1",
                    },
                )
                assert not chmod_submit.isError
                chmod_job = await _wait_for_tool_value(
                    session,
                    "job_get",
                    {"verbose": True, "job_id": chmod_submit.structuredContent["job_id"]},
                    lambda value: value["found"] and value["status"] == "success",
                )
                assert chmod_job["args_summary"] == {
                    "path": str(recovery_path),
                    "mode": "chmod",
                    "file_mode": "0600",
                }
                assert (recovery_path.stat().st_mode & 0o777) == 0o600

                chown_submit = await session.call_tool(
                    "host_edit",
                    {
                        "host_id": identity.host_id,
                        "path": str(recovery_path),
                        "operation": "chown",
                        "uid": os.getuid(),
                        "gid": os.getgid(),
                        "operation_key": "integration-chown-1",
                    },
                )
                assert not chown_submit.isError
                chown_job = await _wait_for_tool_value(
                    session,
                    "job_get",
                    {"verbose": True, "job_id": chown_submit.structuredContent["job_id"]},
                    lambda value: value["found"] and value["status"] == "success",
                )
                assert chown_job["args_summary"] == {
                    "path": str(recovery_path),
                    "mode": "chown",
                    "uid": os.getuid(),
                    "gid": os.getgid(),
                }

                await _stop_agent(stop1, agent1)
                agent1 = None

                runtime2 = AgentRuntime(
                    identity=identity,
                    hostname="mcp-integration.blackserv.local",
                    hub_ws_url=ws_url,
                    config_manager=config_manager,
                    heartbeat_interval=0.03,
                    config_poll_interval=0.01,
                    jitter_fn=lambda: 0.0,
                    privileged_client=UnixPrivilegedClient(helper_socket),
                )
                agent2 = asyncio.create_task(runtime2.run(stop2))

                restarted = await _wait_for_tool_value(
                    session,
                    "host_capabilities",
                    {"host_id": identity.host_id},
                    lambda value: value["status"] == "online",
                )
                assert restarted["config_revision"] == 2
                assert restarted["label"] == "mcp-host-reloaded"

                tools_after_restart = await session.list_tools()
                assert {tool.name for tool in tools_after_restart.tools} == EXPECTED_TOOLS

                submitted_after_restart = await session.call_tool(
                    "host_exec",
                    {
                        "host_id": identity.host_id,
                        "argv": ["python3", "-c", "print('mcp-after-restart')"],
                        "timeout_seconds": 1,
                    },
                )
                assert not submitted_after_restart.isError
                restarted_job_id = submitted_after_restart.structuredContent["job_id"]
                restarted_job = await _wait_for_tool_value(
                    session,
                    "job_get",
                    {"verbose": True, "job_id": restarted_job_id},
                    lambda value: value["found"] and value["status"] == "success",
                )
                assert restarted_job["host_id"] == identity.host_id
                assert "mcp-after-restart" in restarted_job["stdout"]
    finally:
        await _stop_agent(stop1, agent1)
        await _stop_agent(stop2, agent2)
        helper_server.close()
        await helper_server.wait_closed()
        server.should_exit = True
        await server_task
