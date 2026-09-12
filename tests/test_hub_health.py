from fastapi.testclient import TestClient

from sentinel_bs_hub.app import create_app
from sentinel_bs_shared.protocol import PROTOCOL_VERSION


def test_healthz_reports_protocol_version() -> None:
    app = create_app()
    with TestClient(app) as client:
        response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {
        "ok": True,
        "service": "sentinel-bs-hub",
        "protocol_version": PROTOCOL_VERSION,
    }
