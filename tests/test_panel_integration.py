from __future__ import annotations

import os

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
        settings = await client.get("/panel/settings")
        operations = await client.get("/panel/operations")
        health = await client.get("/healthz")
        hosts = await client.get("/api/hosts")

    assert panel.status_code == 200
    assert "Hosts" in panel.text
    assert 'href="/panel/" aria-current="page">Hosts</a>' in panel.text
    assert 'href="/panel/activity">Activity</a>' in panel.text
    assert 'href="/panel/settings">Settings</a>' not in panel.text
    assert settings.status_code == 404
    assert operations.status_code == 404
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
        denied_operations = await client.get("/panel/operations")
        allowed = await client.get(
            "/panel/",
            headers={"cf-access-jwt-assertion": "panel-token"},
        )
        allowed_operations = await client.get(
            "/panel/operations",
            headers={"cf-access-jwt-assertion": "panel-token"},
        )
        health = await client.get("/healthz")

    assert denied.status_code == 403
    assert denied.json() == {"detail": "forbidden"}
    assert denied_operations.status_code == 403
    assert allowed.status_code == 200
    assert allowed_operations.status_code == 200
    assert "Operations" in allowed_operations.text
    assert verifier.tokens == ["panel-token", "panel-token"]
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


def test_main_wires_policy_manager_security_from_installer_env(monkeypatch, tmp_path) -> None:
    captured: dict[str, object] = {}

    class FakeVerifier:
        def __init__(self, *, team_domain: str, audience: str, **kwargs) -> None:
            self.team_domain = team_domain
            self.audience = audience

        async def verify(self, token: str) -> dict[str, object]:
            return {"sub": "owner-sub"}

    def fake_run(app, **kwargs) -> None:
        captured["app"] = app
        captured.update(kwargs)

    owners = tmp_path / "panel-owner-subjects.json"
    owners.write_text('{"version":1,"subjects":["owner-sub"]}', encoding="utf-8")
    owners.chmod(0o640)
    csrf = tmp_path / "panel-csrf.secret"
    csrf.write_bytes(b"c" * 32)
    csrf.chmod(0o640)
    signing = tmp_path / "policy-signing.seed"
    signing.write_bytes(bytes(range(32)))
    signing.chmod(0o640)

    from sentinel_bs_hub.panel.policy_security import PolicyManagerSecuritySettings

    real_from_values = PolicyManagerSecuritySettings.from_values
    monkeypatch.setattr(
        "sentinel_bs_hub.main.PolicyManagerSecuritySettings.from_values",
        lambda **kwargs: real_from_values(
            **kwargs,
            enforce_root_owner=False,
            expected_group_gid=os.getgid(),
        ),
    )
    monkeypatch.setattr("sentinel_bs_hub.main.CloudflareAccessVerifier", FakeVerifier)
    monkeypatch.setattr("sentinel_bs_hub.main.uvicorn.run", fake_run)
    monkeypatch.setenv("SENTINEL_BS_PANEL_AUTH_MODE", "cloudflare-access")
    monkeypatch.setenv("SENTINEL_BS_PANEL_TRUSTED_PROXY_CIDRS", "127.0.0.1/32")
    monkeypatch.setenv("SENTINEL_BS_PANEL_CF_TEAM_DOMAIN", "https://team.cloudflareaccess.com")
    monkeypatch.setenv("SENTINEL_BS_PANEL_CF_ACCESS_AUD", "panel-aud")
    monkeypatch.setenv("SENTINEL_BS_POLICY_MANAGER_MODE", "enabled")
    monkeypatch.setenv("SENTINEL_BS_PANEL_PUBLIC_ORIGIN", "https://hub.example")
    monkeypatch.setenv("SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE", str(owners))
    monkeypatch.setenv("SENTINEL_BS_PANEL_CSRF_SECRET_FILE", str(csrf))
    monkeypatch.setenv("SENTINEL_BS_POLICY_SIGNING_KEY_FILE", str(signing))

    main(["serve", "--db", str(tmp_path / "hub.db")])

    app = captured["app"]
    assert app.state.policy_security.mode == "enabled"
    assert app.state.policy_security.public_origin == "https://hub.example"
    assert app.state.policy_service is not None
    assert app.state.policy_backend is not None


def test_main_keeps_read_only_policy_backend_when_mutations_are_off(monkeypatch, tmp_path) -> None:
    captured: dict[str, object] = {}

    def fake_run(app, **kwargs) -> None:
        captured["app"] = app

    signing = tmp_path / "policy-signing.seed"
    signing.write_bytes(bytes(range(32)))
    signing.chmod(0o640)

    monkeypatch.setattr("sentinel_bs_hub.main.uvicorn.run", fake_run)
    monkeypatch.setenv("SENTINEL_BS_POLICY_MANAGER_MODE", "off")
    monkeypatch.setenv("SENTINEL_BS_POLICY_SIGNING_KEY_FILE", str(signing))

    main(["serve", "--db", str(tmp_path / "hub.db")])

    app = captured["app"]
    assert app.state.policy_security.mode == "off"
    assert app.state.policy_security.signing_key_file == signing
    assert app.state.policy_service is not None
    assert app.state.policy_backend is not None
