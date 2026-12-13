from __future__ import annotations

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from sentinel_bs_hub.app import create_app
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


class AcceptingVerifier:
    async def verify(self, token: str) -> dict[str, object]:
        assert token == "fixture-jwt"
        return {"sub": "fixture"}


def _settings() -> PublicAuthSettings:
    return PublicAuthSettings.from_values(
        mode="cloudflare-access",
        trusted_internal_cidrs="127.0.0.0/8,::1/128,192.168.1.254/32",
        trusted_proxy_cidrs="192.168.1.100/32",
        team_domain="https://long-star-c310.cloudflareaccess.com",
        audience="fixture-aud",
    )


async def _tool_names(app, peer: str, headers: dict[str, str] | None = None) -> set[str]:
    transport = httpx.ASGITransport(app=app, client=(peer, 50000))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://192.168.1.200:8780",
            headers=headers,
        ) as http_client:
            async with streamable_http_client(
                "http://192.168.1.200:8780/mcp",
                http_client=http_client,
            ) as streams:
                async with ClientSession(streams[0], streams[1]) as session:
                    await session.initialize()
                    tools = await session.list_tools()
                    return {tool.name for tool in tools.tools}


@pytest.mark.asyncio
async def test_trusted_internal_peer_keeps_exact_public_tool_schema(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(
        storage=storage,
        mcp_allowed_hosts=["192.168.1.200:8780"],
        mcp_allowed_origins=[],
        public_auth_settings=_settings(),
        access_verifier=AcceptingVerifier(),
    )

    assert await _tool_names(app, "192.168.1.254") == EXPECTED_TOOLS


@pytest.mark.asyncio
async def test_proxy_peer_without_access_assertion_is_denied(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(
        storage=storage,
        mcp_allowed_hosts=["192.168.1.200:8780"],
        mcp_allowed_origins=[],
        public_auth_settings=_settings(),
        access_verifier=AcceptingVerifier(),
    )
    transport = httpx.ASGITransport(app=app, client=("192.168.1.100", 50000))

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://192.168.1.200:8780") as client:
            response = await client.post(
                "/mcp",
                headers={
                    "accept": "application/json, text/event-stream",
                    "content-type": "application/json",
                },
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )

    assert response.status_code == 403
    assert response.json() == {"detail": "forbidden"}


@pytest.mark.asyncio
async def test_proxy_peer_with_access_assertion_reaches_exact_public_tools(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(
        storage=storage,
        mcp_allowed_hosts=["192.168.1.200:8780"],
        mcp_allowed_origins=[],
        public_auth_settings=_settings(),
        access_verifier=AcceptingVerifier(),
    )

    assert await _tool_names(
        app,
        "192.168.1.100",
        headers={"cf-access-jwt-assertion": "fixture-jwt"},
    ) == EXPECTED_TOOLS


@pytest.mark.asyncio
async def test_healthz_is_not_wrapped_by_mcp_public_auth(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(
        storage=storage,
        public_auth_settings=_settings(),
        access_verifier=AcceptingVerifier(),
    )
    transport = httpx.ASGITransport(app=app, client=("203.0.113.9", 50000))

    async with httpx.AsyncClient(transport=transport, base_url="http://hub") as client:
        response = await client.get("/healthz")

    assert response.status_code == 200
    assert response.json()["ok"] is True
