import asyncio
import socket

import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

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


@pytest.mark.asyncio
async def test_streamable_http_is_exactly_mounted_at_mcp(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(storage=storage)
    port = _free_tcp_port()
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    )
    server_task = asyncio.create_task(server.serve())

    try:
        for _ in range(200):
            if server.started:
                break
            await asyncio.sleep(0.01)
        assert server.started

        async with streamable_http_client(f"http://127.0.0.1:{port}/mcp") as streams:
            read_stream, write_stream = streams[:2]
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                tools = await session.list_tools()

        assert {tool.name for tool in tools.tools} == EXPECTED_TOOLS
    finally:
        server.should_exit = True
        await server_task


def test_mcp_transport_security_accepts_explicit_private_host(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub-private.db")
    storage.initialize()
    app = create_app(
        storage=storage,
        mcp_allowed_hosts=["192.168.1.200:8780"],
        mcp_allowed_origins=[],
    )

    security = app.state.mcp_server.settings.transport_security
    assert security is not None
    assert security.enable_dns_rebinding_protection is True
    assert security.allowed_hosts == ["192.168.1.200:8780"]
    assert security.allowed_origins == []
