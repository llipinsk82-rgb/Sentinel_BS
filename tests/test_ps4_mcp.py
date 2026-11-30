import hashlib
import secrets
import time

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.enrollment import EnrollmentService
from sentinel_bs_hub.models import HostStatus
from sentinel_bs_hub.ps4_mcp import PS4MCPSettings
from sentinel_bs_hub.public_auth import PublicAuthSettings
from sentinel_bs_hub.storage import SQLiteStorage

ACCEPT = {"accept": "application/json, text/event-stream",
          "content-type": "application/json"}


@pytest.fixture
def staged(tmp_path):
    storage = SQLiteStorage(tmp_path / "fixture.db")
    storage.initialize()
    enrollment = EnrollmentService(storage)
    allowed = enrollment.enroll(enrollment.create_token(), "fixture-allowed", "0.1")
    hidden = enrollment.enroll(enrollment.create_token(), "fixture-hidden", "0.1")
    revoked = enrollment.enroll(enrollment.create_token(), "fixture-revoked", "0.1")
    storage.set_host_status(revoked.host_id, HostStatus.REVOKED)
    token = "ps4_" + secrets.token_urlsafe(32)
    settings = PS4MCPSettings(
        hashlib.sha256(token.encode()).hexdigest(), int(time.time()) + 600,
        frozenset({allowed.host_id, revoked.host_id}), ("testserver",),
    )
    app = create_app(storage=storage, ps4_mcp_settings=settings,
                     mcp_allowed_hosts=["testserver"], mcp_allowed_origins=[],
                     public_auth_settings=PublicAuthSettings.from_values(
                         mode="cloudflare-access",
                         trusted_internal_cidrs="127.0.0.0/8",
                         trusted_proxy_cidrs="192.0.2.10/32",
                         team_domain="https://fixture.cloudflareaccess.com",
                         audience="fixture-aud"))
    return app, token, allowed, hidden, revoked, settings


@pytest.mark.asyncio
async def test_scoped_real_mcp_and_admin_denial(staged):
    app, token, allowed, hidden, revoked, _ = staged
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("192.0.2.10", 50000))
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver",
                                   headers={"Authorization": f"Bearer {token}"}) as http:
            async with streamable_http_client("http://testserver/ps4/mcp",
                                              http_client=http) as streams:
                async with ClientSession(streams[0], streams[1]) as session:
                    await session.initialize()
                    tools = await session.list_tools()
                    assert {tool.name for tool in tools.tools} == {"hosts_list"}
                    result = await session.call_tool("hosts_list", {})
                    assert not result.isError
                    hosts = result.structuredContent["hosts"]
                    assert hosts == [{"host_id": allowed.host_id, "hostname": "fixture-allowed",
                                      "label": None, "status": "offline"}]
                    assert hidden.host_id not in str(result)
                    assert revoked.host_id not in str(result)
                    assert allowed.credential not in str(result)
                    for name in ("host_exec", "host_script_run", "host_read", "host_edit",
                                 "host_service", "host_git", "host_capabilities", "job_get", "audit_recent"):
                        denied = await session.call_tool(name, {})
                        assert denied.isError, name
            admin = await http.post("/mcp", headers=ACCEPT, json={
                "jsonrpc":"2.0", "id":1, "method":"initialize", "params":{}})
            assert admin.status_code == 403


@pytest.mark.asyncio
async def test_credential_required_even_on_loopback(staged, monkeypatch):
    app, token, *_rest, settings = staged
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 50000)),
            base_url="http://testserver",
        ) as http:
            for extra in ([], [("Authorization", "Bearer wrong")],
                          [("Authorization", "Bearer ps4_" + "a"*43)],
                          [("Authorization", f"Bearer {token}"), ("Authorization", f"Bearer {token}")],
                          [("cf-access-jwt-assertion", "fixture-jwt")]):
                response = await http.post("/ps4/mcp", headers=list(ACCEPT.items())+extra,
                                           json={"jsonrpc":"2.0","id":1,"method":"ping"})
                assert response.status_code == 401
                assert token not in response.text
            admin = await http.post("/mcp", headers={**ACCEPT, "Authorization": f"Bearer {token}"},
                json={"jsonrpc":"2.0","id":1,"method":"ping"})
            assert admin.status_code == 403
            # Existing trusted local admin endpoint remains unchanged.
            async with streamable_http_client("http://testserver/mcp", http_client=http) as streams:
                async with ClientSession(streams[0], streams[1]) as session:
                    await session.initialize()
                    assert len((await session.list_tools()).tools) == 10
            monkeypatch.setattr("sentinel_bs_hub.ps4_mcp.time.time", lambda: settings.expires_at)
            response = await http.post("/ps4/mcp",
                headers={**ACCEPT, "Authorization":f"Bearer {token}"},
                json={"jsonrpc":"2.0","id":1,"method":"ping"})
            assert response.status_code == 401


@pytest.mark.asyncio
async def test_disabled_by_default_and_no_path_fallthrough():
    app = create_app()
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                    base_url="http://localhost") as http:
            response = await http.post("/ps4/mcp", headers=ACCEPT,
                json={"jsonrpc":"2.0","id":1,"method":"ping"})
            assert response.status_code == 404


def test_invalid_configuration_fails_closed():
    valid = {"token_sha256":"a"*64, "expires_at":int(time.time())+300,
             "host_ids":frozenset({"test-host"})}
    for bad in ({"token_sha256":"not-a-hash"}, {"expires_at":0},
                {"expires_at":int(time.time())+90000}, {"host_ids":frozenset()},
                {"host_ids":frozenset({"*"})}, {"allowed_hosts":("*",)}):
        with pytest.raises(ValueError):
            PS4MCPSettings(**{**valid, **bad})
    assert PS4MCPSettings.from_env({}) is None
    with pytest.raises(ValueError):
        PS4MCPSettings.from_env({"SENTINEL_BS_PS4_MCP_ENABLED":"1"})

@pytest.mark.asyncio
async def test_physical_client_wire_contract(staged):
    """Mirror Garlic's stateless JSON-RPC sequence and exact protocol version."""
    app, token, allowed, *_ = staged
    headers = {**ACCEPT, "Authorization": f"Bearer {token}",
               "MCP-Protocol-Version": "2025-06-18"}
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=("192.0.2.10", 50000)),
            base_url="http://testserver", headers=headers,
        ) as http:
            init = await http.post("/ps4/mcp", json={
                "jsonrpc":"2.0","id":1,"method":"initialize",
                "params":{"protocolVersion":"2025-06-18","capabilities":{},
                          "clientInfo":{"name":"garlic-ps4-mcp","version":"0.1"}}})
            assert init.status_code == 200
            assert init.json()["result"]["protocolVersion"] == "2025-06-18"
            assert "mcp-session-id" not in init.headers
            notification = await http.post("/ps4/mcp", json={
                "jsonrpc":"2.0","method":"notifications/initialized"})
            assert notification.status_code == 202 and not notification.content
            listing = await http.post("/ps4/mcp", json={
                "jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
            assert listing.status_code == 200 and listing.json()["id"] == 2
            assert [t["name"] for t in listing.json()["result"]["tools"]] == ["hosts_list"]
            call = await http.post("/ps4/mcp", json={
                "jsonrpc":"2.0","id":3,"method":"tools/call",
                "params":{"name":"hosts_list","arguments":{}}})
            assert call.status_code == 200
            body = call.json()
            assert body["id"] == 3
            assert body["result"]["structuredContent"]["hosts"][0]["host_id"] == allowed.host_id
            assert len(call.content) < 8192
            denied = await http.post("/ps4/mcp", headers={"Host":"untrusted.example"},
                json={"jsonrpc":"2.0","id":4,"method":"ping"})
            assert denied.status_code == 421
            wrong_path = await http.post("/ps4/admin", json={
                "jsonrpc":"2.0","id":5,"method":"tools/list","params":{}})
            assert wrong_path.status_code == 404


def test_invalid_optional_config_preserves_hub_start(monkeypatch, tmp_path):
    from sentinel_bs_hub.main import main
    captured = {}
    monkeypatch.setenv("SENTINEL_BS_PS4_MCP_ENABLED", "1")
    monkeypatch.setenv("SENTINEL_BS_PS4_MCP_TOKEN_SHA256", "invalid")
    monkeypatch.setattr("sentinel_bs_hub.main.uvicorn.run",
                        lambda app, **kwargs: captured.update(app=app))
    main(["serve", "--db", str(tmp_path / "hub.db")])
    assert not any(getattr(route, "name", None) == "ps4-mcp"
                   for route in captured["app"].routes)


@pytest.mark.asyncio
async def test_expired_optional_credential_does_not_prevent_hub_restart(staged):
    from dataclasses import replace
    app, token, *_rest, settings = staged
    expired = replace(settings, expires_at=int(time.time()) - 10)
    restarted = create_app(storage=app.state.storage, ps4_mcp_settings=expired,
                           mcp_allowed_hosts=["testserver"], mcp_allowed_origins=[])
    async with restarted.router.lifespan_context(restarted):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=restarted), base_url="http://testserver",
        ) as http:
            response = await http.post("/ps4/mcp",
                headers={**ACCEPT, "Authorization": f"Bearer {token}"},
                json={"jsonrpc":"2.0","id":1,"method":"ping"})
            assert response.status_code == 401
            async with streamable_http_client("http://testserver/mcp", http_client=http) as streams:
                async with ClientSession(streams[0], streams[1]) as session:
                    await session.initialize()
                    assert len((await session.list_tools()).tools) == 10

@pytest.mark.asyncio
async def test_ps4_credential_is_separate_from_oauth(staged):
    app, token, *_rest, settings = staged
    class Verifier:
        def __init__(self): self.calls = []
        async def verify(self, bearer):
            self.calls.append(bearer)
            return {"iss":"https://auth.example.test", "sub":"fixture-owner",
                    "client_id":"fixture", "scope":"sentinel:read sentinel:write"}
    verifier = Verifier()
    oauth = PublicAuthSettings.from_values(
        mode="oauth", trusted_internal_cidrs="127.0.0.0/8",
        trusted_proxy_cidrs="192.0.2.10/32",
        oauth_issuer_url="https://auth.example.test",
        oauth_resource_url="https://testserver/mcp",
        oauth_jwks_uri="https://auth.example.test/.well-known/jwks.json",
        oauth_scopes="sentinel:read,sentinel:write")
    current = create_app(storage=app.state.storage, ps4_mcp_settings=settings,
                         public_auth_settings=oauth, oauth_verifier=verifier,
                         mcp_allowed_hosts=["testserver"], mcp_allowed_origins=[])
    async with current.router.lifespan_context(current):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=current, client=("192.0.2.10", 50000)),
            base_url="https://testserver",
        ) as http:
            ping = {"jsonrpc":"2.0","id":1,"method":"ping"}
            denied = await http.post("/mcp", headers={**ACCEPT,"Authorization":f"Bearer {token}"}, json=ping)
            assert denied.status_code == 403 and not verifier.calls
            denied = await http.post("/ps4/mcp", headers={**ACCEPT,"Authorization":"Bearer fixture-oauth"}, json=ping)
            assert denied.status_code == 401 and not verifier.calls
            ok = await http.post("/ps4/mcp", headers={**ACCEPT,"Authorization":f"Bearer {token}"}, json=ping)
            assert ok.status_code == 200 and not verifier.calls
            http.headers["Authorization"] = "Bearer fixture-oauth"
            async with streamable_http_client("https://testserver/mcp", http_client=http) as streams:
                async with ClientSession(streams[0], streams[1]) as session:
                    await session.initialize()
                    assert len((await session.list_tools()).tools) == 10
            assert set(verifier.calls) == {"fixture-oauth"}
