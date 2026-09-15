from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.enrollment import EnrollmentService
from sentinel_bs_hub.models import HostStatus
from sentinel_bs_hub.registry import HostRegistry
from sentinel_bs_hub.storage import SQLiteStorage
from sentinel_bs_shared.protocol import Envelope, HeartbeatPayload, HelloPayload, MessageType


def _hello(host_id: str) -> Envelope:
    return Envelope.new(
        MessageType.HELLO,
        host_id=host_id,
        payload=HelloPayload(
            hostname="os1.blackserv.eu",
            agent_version="0.1.1",
            capabilities=["ping", "heartbeat"],
            capabilities_hash="caps",
            config_revision=2,
        ).model_dump(),
    )


def test_reconnecting_expires_to_offline_only_after_grace(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    enrollment = EnrollmentService(storage)
    token = enrollment.create_token()
    identity = enrollment.enroll(token, "os1.blackserv.eu", "0.1.0")
    now = [datetime(2026, 9, 12, 21, 0, tzinfo=UTC)]
    registry = HostRegistry(storage, reconnect_grace_seconds=10, now_fn=lambda: now[0])

    registry.mark_online(identity.host_id, HelloPayload.model_validate(_hello(identity.host_id).payload))
    registry.mark_reconnecting(identity.host_id)

    now[0] += timedelta(seconds=9)
    registry.expire_reconnecting()
    assert storage.get_host(identity.host_id).status is HostStatus.RECONNECTING

    now[0] += timedelta(seconds=2)
    registry.expire_reconnecting()
    assert storage.get_host(identity.host_id).status is HostStatus.OFFLINE


def test_heartbeat_updates_last_seen_and_hosts_api_hides_credentials(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(storage=storage)
    token = app.state.enrollment.create_token()
    identity = app.state.enrollment.enroll(token, "old-name", "0.1.0")
    headers = {"Authorization": f"Bearer {identity.credential}"}

    with TestClient(app) as client:
        with client.websocket_connect("/agent/ws", headers=headers) as ws:
            ws.send_text(_hello(identity.host_id).model_dump_json())
            Envelope.model_validate_json(ws.receive_text())
            before = storage.get_host(identity.host_id).last_seen_at
            ws.send_text(
                Envelope.new(
                    MessageType.HEARTBEAT,
                    host_id=identity.host_id,
                    payload=HeartbeatPayload(status="ok").model_dump(),
                ).model_dump_json()
            )
            response = client.get("/api/hosts")
            after = storage.get_host(identity.host_id).last_seen_at

    assert response.status_code == 200
    hosts = response.json()
    assert len(hosts) == 1
    assert hosts[0]["host_id"] == identity.host_id
    assert hosts[0]["status"] == "online"
    assert "credential" not in hosts[0]
    assert "credential_hash" not in hosts[0]
    assert after is not None and before is not None and after >= before


def test_new_registry_clears_transient_host_states(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    enrollment = EnrollmentService(storage)
    first = enrollment.enroll(enrollment.create_token(), "os1", "0.1.0")
    second = enrollment.enroll(enrollment.create_token(), "os2", "0.1.0")
    storage.set_host_status(first.host_id, HostStatus.ONLINE)
    storage.set_host_status(second.host_id, HostStatus.RECONNECTING)

    HostRegistry(storage)

    assert storage.get_host(first.host_id).status is HostStatus.OFFLINE
    assert storage.get_host(second.host_id).status is HostStatus.OFFLINE
