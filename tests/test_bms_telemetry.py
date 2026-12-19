from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.bms_telemetry import BmsTelemetrySettings
from sentinel_bs_hub.enrollment import secret_hash
from sentinel_bs_hub.models import HostStatus
from sentinel_bs_hub.storage import SQLiteStorage


BMS_TOKEN = "bms_" + "X" * 43  # Synthetic credential.
BMS_AUTH = {"Authorization": f"Bearer {BMS_TOKEN}"}
HTTPS = {"X-Forwarded-Proto": "https"}
PROXY = ("127.0.0.3", 40000)
SAMPLE_TIME = datetime(2026, 12, 19, 9, 0, tzinfo=UTC)


def enroll(enrollment, name):
    return enrollment.enroll(enrollment.create_token(), name, "1.0")


def telemetry_path(host_id):
    return f"/api/bms/v1/hosts/{host_id}/telemetry"


@pytest.fixture
def hub(tmp_path):
    app = create_app(storage=SQLiteStorage(tmp_path / "hub.db"))
    legacy = enroll(app.state.enrollment, "legacy")
    linux = enroll(app.state.enrollment, "linux")
    windows = enroll(app.state.enrollment, "windows")
    hidden = enroll(app.state.enrollment, "other")
    retired = enroll(app.state.enrollment, "retired")
    storage = app.state.storage
    for host_id, os_name, available in [
        (linux.host_id, "Linux", 0), (windows.host_id, "Windows", 2**31),
    ]:
        storage.update_host_telemetry(
            host_id, updated_at=SAMPLE_TIME, telemetry={
                "os_name": os_name,
                "memory_total_bytes": 2**34,
                "memory_available_bytes": available,
                "cpu_count": 8,
                "config": {"obscured": "excluded"},
                "_lifecycle_confirmed_release_id": "excluded",
            },
        )
    storage.set_host_status(retired.host_id, HostStatus.REVOKED)
    settings = BmsTelemetrySettings.from_values(
        secret_hash(BMS_TOKEN), ",".join(
            host.host_id for host in (legacy, linux, windows, retired)
        ),
    )
    app = create_app(storage=storage, bms_telemetry_settings=settings)
    return app, legacy, linux, windows, hidden, retired


def test_bms_telemetry_projects_only_allowed_fields_and_handles_old_agents(hub):
    app, legacy, linux, windows, _, _ = hub
    with TestClient(app, client=PROXY, headers=BMS_AUTH | HTTPS) as client:
        for host, os_name, available in [(linux, "Linux", 0), (windows, "Windows", 2**31)]:
            response = client.get(telemetry_path(host.host_id))
            assert response.status_code == 200
            assert response.headers["cache-control"] == "no-store"
            assert response.json() == {
                "os_name": os_name,
                "memory_total_bytes": 2**34,
                "memory_available_bytes": available,
                "telemetry_updated_at": "2026-12-19T09:00:00Z",
            }
        path = telemetry_path(legacy.host_id)
        response = client.get(path)
        assert response.status_code == 200
        assert response.json() == {
            "os_name": None,
            "memory_total_bytes": None,
            "memory_available_bytes": None,
            "telemetry_updated_at": None,
        }
        app.state.storage.update_host_telemetry(
            legacy.host_id, updated_at=SAMPLE_TIME, telemetry={"os_name": "Linux"},
        )
        assert client.get(path).json() == {
            "os_name": "Linux",
            "memory_total_bytes": None,
            "memory_available_bytes": None,
            "telemetry_updated_at": "2026-12-19T09:00:00Z",
        }


def test_bms_telemetry_rejects_missing_invalid_and_other_credentials(hub):
    app, _, target, _, _, _ = hub
    path = telemetry_path(target.host_id)
    with TestClient(app, client=PROXY, headers=HTTPS) as client:
        for headers in [
            {},
            {"Authorization": "Bearer bms_" + "Y" * 43},
            {"Authorization": f"Bearer {target.credential}"},
            {"Authorization": "Bearer mock-mcp-token"},
            list(BMS_AUTH.items()) * 2,
        ]:
            response = client.get(path, headers=headers)
            assert response.status_code == 401
            assert response.headers["www-authenticate"] == 'Bearer realm="bms:telemetry:read"'
            assert response.headers["cache-control"] == "no-store"
        response = client.get(path, params={"token": BMS_TOKEN})
        assert response.status_code == 401


def test_bms_telemetry_requires_trusted_tls_ingress_and_target_scope(hub):
    app, _, allowed, _, hidden, retired = hub
    path = telemetry_path(allowed.host_id)
    for peer in [("198.51.100.10", 40000), ("127.0.0.1", 40000)]:
        client = TestClient(app, client=peer, headers=BMS_AUTH | HTTPS)
        response = client.get(path, headers={"X-Forwarded-For": PROXY[0]})
        assert response.status_code == 403
    with TestClient(app, client=PROXY, headers=BMS_AUTH) as client:
        for headers in [{}, {"X-Forwarded-Proto": "http"}, list(HTTPS.items()) * 2]:
            assert client.get(path, headers=headers).status_code == 403
        assert client.get(telemetry_path(hidden.host_id), headers=HTTPS).status_code == 404
        assert client.get(telemetry_path(retired.host_id), headers=HTTPS).status_code == 404
        assert client.post(path, headers=HTTPS).status_code in {404, 405}
        assert client.get("/api/hosts", headers=HTTPS).status_code == 404


def test_bms_bearer_cannot_authorize_agent_routes_panel_or_internal_mcp(hub):
    app, _, _, _, _, _ = hub
    with TestClient(app, client=("127.0.0.1", 40000), headers=BMS_AUTH) as client:
        for route in sorted(app.routes, key=lambda route: str(getattr(route, "path", ""))):
            path = getattr(route, "path", "")
            if path.startswith(("/api/enroll", "/api/credential/", "/api/trust/")):
                assert client.post(path, json={}).status_code == 403
        for path in ["/api/hosts", "/mcp", "/panel/"]:
            response = client.get(path)
            assert response.status_code == 403
            assert response.json() == {"detail": "insufficient scope"}
        response = client.post("/mcp", json={"method": "tools/call"})
        assert response.status_code == 403


def test_disabled_endpoint_inventory_and_docs_have_no_default_public_access():
    app = create_app()
    with TestClient(app, client=("127.0.0.1", 40000)) as client:
        for path in ["/api/hosts", "/openapi.json", "/docs", "/redoc"]:
            assert client.get(path).status_code == 404
        assert client.get("/api/hosts", headers={"Authorization": "Bearer fake"}).status_code == 404
        assert client.get("/healthz").status_code == 200
        assert client.get(telemetry_path("00000000-0000-0000-0000-000000000001"), headers=BMS_AUTH | HTTPS).status_code == 404
        response = client.post("/api/enroll", json={"token": {"unexpected": BMS_TOKEN}})
        assert response.status_code == 422
        assert BMS_TOKEN not in response.text

    app = create_app(enable_local_inventory=True)
    remote = TestClient(app, client=("198.51.100.10", 40000))
    assert remote.get("/api/hosts", headers={"X-Forwarded-For": "127.0.0.1"}).status_code == 404
    local = TestClient(app, client=("127.0.0.1", 40000))
    assert local.get("/api/hosts").json() == []


@pytest.mark.parametrize("digest, hosts", [("bad", ""), ("f" * 64, ""), ("", "bad")])
def test_bms_partial_or_invalid_configuration_fails_closed(digest, hosts):
    with pytest.raises(ValueError, match="BMS telemetry requires"):
        BmsTelemetrySettings.from_values(digest, hosts)


def test_bms_telemetry_serve_settings_are_opt_in(monkeypatch, tmp_path):
    from sentinel_bs_hub.main import main

    host_id = "00000000-0000-0000-0000-000000000001"
    monkeypatch.setenv("SENTINEL_BS_BMS_TELEMETRY_TOKEN_SHA256", secret_hash(BMS_TOKEN))
    monkeypatch.setenv("SENTINEL_BS_BMS_TELEMETRY_HOST_IDS", host_id)

    def verify(app, **kwargs):
        assert kwargs["proxy_headers"] is False
        client = TestClient(app, client=PROXY, headers=BMS_AUTH | HTTPS)
        assert client.get(telemetry_path(host_id)).status_code == 404
        assert client.get(telemetry_path(host_id), headers={"Authorization": "Bearer fake"}).status_code == 401

    monkeypatch.setattr("sentinel_bs_hub.main.uvicorn.run", verify)
    main(["serve", "--db", str(tmp_path / "hub.db")])
