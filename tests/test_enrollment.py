import sqlite3
from uuid import UUID

from fastapi.testclient import TestClient

from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.enrollment import EnrollmentError, EnrollmentService
from sentinel_bs_hub.storage import SQLiteStorage


def _storage(tmp_path) -> SQLiteStorage:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    return storage


def test_enrollment_token_is_single_use_and_secrets_are_hashed(tmp_path) -> None:
    storage = _storage(tmp_path)
    service = EnrollmentService(storage)
    token = service.create_token(ttl_seconds=600)

    result = service.enroll(token, "os1.blackserv.eu", "0.1.0")

    UUID(result.host_id)
    assert result.credential
    host = storage.get_host(result.host_id)
    assert host is not None
    assert host.credential_hash != result.credential

    with sqlite3.connect(storage.path) as connection:
        token_rows = connection.execute(
            "SELECT token_hash FROM enrollment_tokens"
        ).fetchall()
        credential_rows = connection.execute(
            "SELECT credential_hash FROM hosts"
        ).fetchall()
    stored_values = {value for row in token_rows + credential_rows for value in row}
    assert token not in stored_values
    assert result.credential not in stored_values

    try:
        service.enroll(token, "os1.blackserv.eu", "0.1.0")
    except EnrollmentError:
        pass
    else:
        raise AssertionError("used enrollment token was accepted twice")


def test_expired_enrollment_token_is_rejected(tmp_path) -> None:
    storage = _storage(tmp_path)
    service = EnrollmentService(storage)
    token = service.create_token(ttl_seconds=-1)

    try:
        service.enroll(token, "os1.blackserv.eu", "0.1.0")
    except EnrollmentError:
        pass
    else:
        raise AssertionError("expired enrollment token was accepted")


def test_enroll_http_endpoint_returns_generic_401_for_reuse(tmp_path) -> None:
    storage = _storage(tmp_path)
    app = create_app(storage=storage)
    token = app.state.enrollment.create_token()

    with TestClient(app) as client:
        response = client.post(
            "/api/enroll",
            json={
                "token": token,
                "hostname": "os1.blackserv.eu",
                "agent_version": "0.1.0",
            },
        )
        reused = client.post(
            "/api/enroll",
            json={
                "token": token,
                "hostname": "os1.blackserv.eu",
                "agent_version": "0.1.0",
            },
        )

    assert response.status_code == 201
    UUID(response.json()["host_id"])
    assert response.json()["credential"]
    assert reused.status_code == 401
    assert reused.json() == {"detail": "invalid enrollment token"}
