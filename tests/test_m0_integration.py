import asyncio
import socket

import pytest
import uvicorn

from sentinel_bs_agent.client import AgentClient, AgentIdentity
from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.storage import SQLiteStorage
from sentinel_bs_shared.protocol import MessageType


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.mark.asyncio
async def test_real_hub_agent_hello_roundtrip(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(storage=storage)
    token = app.state.enrollment.create_token()
    enrolled = app.state.enrollment.enroll(token, "integration.blackserv.local", "0.1.0")
    port = _free_tcp_port()
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="off")
    )
    server_task = asyncio.create_task(server.serve())

    try:
        for _ in range(100):
            if server.started:
                break
            await asyncio.sleep(0.01)
        assert server.started

        client = AgentClient(
            AgentIdentity(
                enrolled.host_id,
                "integration.blackserv.local",
                credential=enrolled.credential,
            ),
            f"ws://127.0.0.1:{port}/agent/ws",
        )
        reply = await client.run_once()

        assert reply.message_type is MessageType.PONG
        assert reply.host_id == enrolled.host_id
    finally:
        server.should_exit = True
        await server_task
