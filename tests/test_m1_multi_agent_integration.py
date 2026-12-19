import asyncio
import socket

import httpx
import pytest
import uvicorn

from sentinel_bs_agent.config import ConfigManager
from sentinel_bs_agent.runtime import AgentRuntime, enroll_once
from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.storage import SQLiteStorage


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def _wait_for_hosts(base_url: str, predicate, timeout: float = 3.0):
    deadline = asyncio.get_running_loop().time() + timeout
    async with httpx.AsyncClient(timeout=1.0) as client:
        while asyncio.get_running_loop().time() < deadline:
            response = await client.get(f"{base_url}/api/hosts")
            response.raise_for_status()
            hosts = response.json()
            if predicate(hosts):
                return hosts
            await asyncio.sleep(0.02)
    raise AssertionError("host registry did not reach expected state")


@pytest.mark.asyncio
async def test_two_agents_restart_and_capability_change_without_hub_restart(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(storage=storage, enable_local_inventory=True)
    token1 = app.state.enrollment.create_token()
    token2 = app.state.enrollment.create_token()

    port = _free_tcp_port()
    base_http = f"http://127.0.0.1:{port}"
    base_ws = f"ws://127.0.0.1:{port}/agent/ws"
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="warning",
            lifespan="off",
        )
    )
    server_task = asyncio.create_task(server.serve())

    stop1 = asyncio.Event()
    stop2 = asyncio.Event()
    stop1_restart = asyncio.Event()
    task1 = task2 = task1_restart = None

    try:
        for _ in range(200):
            if server.started:
                break
            await asyncio.sleep(0.01)
        assert server.started

        identity1 = await enroll_once(base_http, token1, "os1.blackserv.eu", "0.1.0")
        identity2 = await enroll_once(base_http, token2, "os2.blackserv.eu", "0.1.0")

        config1_path = tmp_path / "os1.yaml"
        config2_path = tmp_path / "os2.yaml"
        config1_path.write_text("agent:\n  label: os1\nfeatures:\n  ping: true\n")
        config2_path.write_text("agent:\n  label: os2\nfeatures:\n  ping: true\n")
        config1 = ConfigManager(config1_path)
        config2 = ConfigManager(config2_path)

        runtime1 = AgentRuntime(
            identity=identity1,
            hostname="os1.blackserv.eu",
            hub_ws_url=base_ws,
            config_manager=config1,
            heartbeat_interval=0.05,
            config_poll_interval=0.02,
            jitter_fn=lambda: 0.0,
        )
        runtime2 = AgentRuntime(
            identity=identity2,
            hostname="os2.blackserv.eu",
            hub_ws_url=base_ws,
            config_manager=config2,
            heartbeat_interval=0.05,
            config_poll_interval=0.02,
            jitter_fn=lambda: 0.0,
        )
        task1 = asyncio.create_task(runtime1.run(stop1))
        task2 = asyncio.create_task(runtime2.run(stop2))

        hosts = await _wait_for_hosts(
            base_http,
            lambda items: len(items) == 2
            and all(item["status"] == "online" for item in items)
            and {item["label"] for item in items} == {"os1", "os2"},
        )
        hub_process_id = id(app)
        assert {item["label"] for item in hosts} == {"os1", "os2"}

        config1_path.write_text(
            "agent:\n  label: os1-new\nfeatures:\n  heartbeat: true\n  ping: true\n"
        )
        hosts = await _wait_for_hosts(
            base_http,
            lambda items: any(
                item["host_id"] == identity1.host_id
                and item["config_revision"] == 2
                and item["label"] == "os1-new"
                and item["capabilities"] == ["heartbeat", "ping"]
                for item in items
            ),
        )
        assert id(app) == hub_process_id
        assert next(
            item for item in hosts if item["host_id"] == identity2.host_id
        )["status"] == "online"

        stop1.set()
        await asyncio.wait_for(task1, timeout=2)
        hosts = await _wait_for_hosts(
            base_http,
            lambda items: next(
                item for item in items if item["host_id"] == identity1.host_id
            )["status"]
            == "reconnecting",
        )
        assert next(
            item for item in hosts if item["host_id"] == identity2.host_id
        )["status"] == "online"

        runtime1_restart = AgentRuntime(
            identity=identity1,
            hostname="os1.blackserv.eu",
            hub_ws_url=base_ws,
            config_manager=config1,
            heartbeat_interval=0.05,
            config_poll_interval=0.02,
            jitter_fn=lambda: 0.0,
        )
        task1_restart = asyncio.create_task(runtime1_restart.run(stop1_restart))
        hosts = await _wait_for_hosts(
            base_http,
            lambda items: all(item["status"] == "online" for item in items),
        )
        assert id(app) == hub_process_id
        assert len(hosts) == 2
    finally:
        stop1.set()
        stop2.set()
        stop1_restart.set()
        for task in (task1, task2, task1_restart):
            if task is not None and not task.done():
                try:
                    await asyncio.wait_for(task, timeout=2)
                except Exception:
                    task.cancel()
        server.should_exit = True
        await server_task
