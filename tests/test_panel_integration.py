from __future__ import annotations

import httpx
import pytest

from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.main import main
from sentinel_bs_hub.panel.auth import PanelAuthSettings
from sentinel_bs_hub.storage import SQLiteStorage


class AcceptingPanelVerifier:
    def __init__(self) -> None:
        self.tokens: list[str] = []

    async def verify(self, token: str) -> dict[str, object]:
        self.tokens.append(token)
        return {"sub": "panel-owner"}


@pytest.mark.asyncio
async def test_panel_mount_auth_off_preserves_private_hub_routes(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(storage=storage)
    transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 50000))

    async with httpx.AsyncClient(transport=transport, base_url="http://hub") as client:
        panel = await client.get("/panel/")
        health = await client.get("/healthz")
        hosts = await client.get("/api/hosts")

    assert panel.status_code == 200
    assert "Dashboard" in panel.text
    assert health.status_code == 200
    assert health.json()["ok"] is True
    assert hosts.status_code == 200
    assert hosts.json() == []


@pytest.mark.asyncio
async def test_panel_cloudflare_auth_is_scoped_to_panel_mount(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    verifier = AcceptingPanelVerifier()
    panel_settings = PanelAuthSettings.from_values(
        mode="cloudflare-access",
        trusted_proxy_cidrs="192.168.1.100/32",
        team_domain="https://long-star-c310.cloudflareaccess.com",
        audience="panel-aud",
    )
    app = create_app(
        storage=storage,
        panel_auth_settings=panel_settings,
        panel_access_verifier=verifier,
    )
    transport = httpx.ASGITransport(app=app, client=("192.168.1.100", 50000))

    async with httpx.AsyncClient(transport=transport, base_url="http://hub") as client:
        denied = await client.get("/panel/")
        allowed = await client.get(
            "/panel/",
            headers={"cf-access-jwt-assertion": "panel-token"},
        )
        health = await client.get("/healthz")

    assert denied.status_code == 403
    assert denied.json() == {"detail": "forbidden"}
    assert allowed.status_code == 200
    assert verifier.tokens == ["panel-token"]
    assert health.status_code == 200


def test_main_builds_independent_mcp_and_panel_access_config(monkeypatch, tmp_path) -> None:
    captured: dict[str, object] = {}
    verifier_audiences: list[str] = []

    class FakeVerifier:
        def __init__(self, *, team_domain: str, audience: str, **kwargs) -> None:
            self.team_domain = team_domain
            self.audience = audience
            verifier_audiences.append(audience)

        async def verify(self, token: str) -> dict[str, object]:
            return {"sub": "fixture"}

    def fake_run(app, **kwargs) -> None:
        captured["app"] = app
        captured.update(kwargs)

    monkeypatch.setattr("sentinel_bs_hub.main.CloudflareAccessVerifier", FakeVerifier)
    monkeypatch.setattr("sentinel_bs_hub.main.uvicorn.run", fake_run)
    monkeypatch.setenv("SENTINEL_BS_MCP_PUBLIC_AUTH", "cloudflare-access")
    monkeypatch.setenv("SENTINEL_BS_MCP_TRUSTED_INTERNAL_CIDRS", "127.0.0.0/8")
    monkeypatch.setenv("SENTINEL_BS_MCP_TRUSTED_PROXY_CIDRS", "192.168.1.100/32")
    monkeypatch.setenv("SENTINEL_BS_CF_ACCESS_TEAM_DOMAIN", "https://long-star-c310.cloudflareaccess.com")
    monkeypatch.setenv("SENTINEL_BS_CF_ACCESS_AUD", "mcp-aud")
    monkeypatch.setenv("SENTINEL_BS_PANEL_AUTH_MODE", "cloudflare-access")
    monkeypatch.setenv("SENTINEL_BS_PANEL_TRUSTED_PROXY_CIDRS", "192.168.1.100/32")
    monkeypatch.setenv("SENTINEL_BS_PANEL_CF_TEAM_DOMAIN", "https://long-star-c310.cloudflareaccess.com")
    monkeypatch.setenv("SENTINEL_BS_PANEL_CF_ACCESS_AUD", "panel-aud")

    main(["serve", "--db", str(tmp_path / "hub.db")])

    app = captured["app"]
    assert app.state.public_auth_settings.audience == "mcp-aud"
    assert app.state.panel_auth_settings.audience == "panel-aud"
    assert verifier_audiences == ["mcp-aud", "panel-aud"]
    assert captured["proxy_headers"] is False


def test_main_rejects_shared_mcp_and_panel_access_audience(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr("sentinel_bs_hub.main.uvicorn.run", lambda *args, **kwargs: None)
    monkeypatch.setenv("SENTINEL_BS_MCP_PUBLIC_AUTH", "cloudflare-access")
    monkeypatch.setenv("SENTINEL_BS_MCP_TRUSTED_INTERNAL_CIDRS", "127.0.0.0/8")
    monkeypatch.setenv("SENTINEL_BS_MCP_TRUSTED_PROXY_CIDRS", "192.168.1.100/32")
    monkeypatch.setenv("SENTINEL_BS_CF_ACCESS_TEAM_DOMAIN", "https://long-star-c310.cloudflareaccess.com")
    monkeypatch.setenv("SENTINEL_BS_CF_ACCESS_AUD", "shared-aud")
    monkeypatch.setenv("SENTINEL_BS_PANEL_AUTH_MODE", "cloudflare-access")
    monkeypatch.setenv("SENTINEL_BS_PANEL_TRUSTED_PROXY_CIDRS", "192.168.1.100/32")
    monkeypatch.setenv("SENTINEL_BS_PANEL_CF_TEAM_DOMAIN", "https://long-star-c310.cloudflareaccess.com")
    monkeypatch.setenv("SENTINEL_BS_PANEL_CF_ACCESS_AUD", "shared-aud")

    with pytest.raises(ValueError, match="audience"):
        main(["serve", "--db", str(tmp_path / "hub.db")])
