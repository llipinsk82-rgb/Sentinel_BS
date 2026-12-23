from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.bms_telemetry import BmsFleetSettings, BmsTelemetrySettings
from sentinel_bs_hub.enrollment import secret_hash
from sentinel_bs_hub.models import HostStatus
from sentinel_bs_hub.storage import SQLiteStorage

FLEET = "bms_fleet_" + "F" * 43
TELEMETRY = "bms_" + "T" * 43
PATH = "/api/bms/v1/fleet"
PROXY = ("127.0.0.3", 40000)
HTTPS = {"X-Forwarded-Proto": "https"}
AUTH = {"Authorization": "Bearer " + FLEET}
STAMP = datetime(2026, 12, 19, 9, 0, tzinfo=UTC)


@pytest.fixture
def hub(tmp_path):
    storage = SQLiteStorage(tmp_path / "hub.db")
    app = create_app(storage=storage)
    enroll = app.state.enrollment
    hosts = [enroll.enroll(enroll.create_token(), name, "1.0") for name in ("linux", "retired")]
    storage.update_host_telemetry(hosts[0].host_id, updated_at=STAMP, telemetry={"os_name": "Linux", "cpu_count": 8})
    storage.set_host_status(hosts[1].host_id, HostStatus.REVOKED)
    app = create_app(
        storage=storage,
        bms_fleet_settings=BmsFleetSettings.from_value(secret_hash(FLEET)),
        bms_telemetry_settings=BmsTelemetrySettings.from_values(secret_hash(TELEMETRY), hosts[0].host_id),
    )
    return app, hosts


def test_fleet_minimal_projection(hub):
    app, hosts = hub
    with TestClient(app, client=PROXY, headers=HTTPS | AUTH) as client:
        result = client.get(PATH)
        assert result.status_code == 200
        assert result.headers["cache-control"] == "no-store"
        rows = {row["host_id"]: row for row in result.json()}
        assert set(rows) == {host.host_id for host in hosts}
        assert rows[hosts[0].host_id]["hostname"] == "linux"
        assert rows[hosts[1].host_id]["status"] == "revoked"
        for row in rows.values():
            assert set(row) == {"host_id", "hostname", "label", "agent_version", "status", "last_seen_at"}


def test_scope_and_ingress_boundaries(hub):
    app, hosts = hub
    telemetry = f"/api/bms/v1/hosts/{hosts[0].host_id}/telemetry"
    with TestClient(app, client=PROXY, headers=HTTPS) as client:
        for auth in [{}, {"Authorization": "Bearer " + TELEMETRY}, list(AUTH.items()) * 2,
                     {"Authorization": "Bearer bms_fleet_" + "X" * 43}]:
            assert client.get(PATH, headers=auth).status_code == 401
        assert client.get(telemetry, headers=AUTH).status_code == 401
        assert client.get(telemetry, headers={"Authorization": "Bearer " + TELEMETRY}).status_code == 200
        assert client.get(PATH, headers=AUTH, params={"extra": "1"}).status_code == 400
        assert client.post(PATH, headers=AUTH).status_code in {404, 405}
        for path in ["/mcp", "/api/hosts", "/panel/", "/healthz"]:
            assert client.get(path, headers=AUTH).status_code == 404
    # The MCP session manager allows only one lifespan per app instance.
    client = TestClient(app, client=PROXY, headers=AUTH)
    assert client.get(PATH).status_code == 403
    assert client.get(PATH, headers=list(HTTPS.items()) * 2).status_code == 403
    client = TestClient(app, client=("127.0.0.1", 40000), headers=HTTPS | AUTH)
    assert client.get(PATH).status_code == 403
    assert client.get("/api/hosts").status_code == 403
    assert client.post("/mcp", json={}).status_code == 403


def test_fleet_disabled_by_default_and_invalid_digest():
    assert BmsFleetSettings.from_value("") is None
    with pytest.raises(ValueError):
        BmsFleetSettings.from_value("bad")
    with TestClient(create_app(), client=PROXY, headers=HTTPS | AUTH) as client:
        assert client.get(PATH).status_code == 404


def test_fleet_configuration_is_opt_in(monkeypatch, tmp_path):
    from sentinel_bs_hub.main import main

    monkeypatch.setenv("SENTINEL_BS_BMS_FLEET_TOKEN_SHA256", secret_hash(FLEET))

    def verify(app, **kwargs):
        assert kwargs["proxy_headers"] is False
        with TestClient(app, client=PROXY, headers=HTTPS | AUTH) as client:
            assert client.get(PATH).json() == []

    monkeypatch.setattr("sentinel_bs_hub.main.uvicorn.run", verify)
    main(["serve", "--db", str(tmp_path / "hub.db")])
