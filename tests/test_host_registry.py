from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.enrollment import EnrollmentService
from sentinel_bs_hub.models import HostStatus
from sentinel_bs_hub.registry import HostRegistry
from sentinel_bs_hub.storage import SQLiteStorage
from sentinel_bs_shared.protocol import (
    CapabilitiesUpdatePayload,
    Envelope,
    HeartbeatPayload,
    HelloPayload,
    MessageType,
)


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
    app = create_app(storage=storage, enable_local_inventory=True)
    token = app.state.enrollment.create_token()
    identity = app.state.enrollment.enroll(token, "old-name", "0.1.0")
    headers = {"Authorization": f"Bearer {identity.credential}"}

    with TestClient(app, client=("127.0.0.1", 50000)) as client:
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


def test_hello_and_heartbeat_refresh_persisted_telemetry(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(storage=storage, enable_local_inventory=True)
    identity = app.state.enrollment.enroll(
        app.state.enrollment.create_token(), "old-name", "0.1.0"
    )
    headers = {"Authorization": f"Bearer {identity.credential}"}
    first = {
        "os_name": "Debian GNU/Linux",
        "os_version": "12",
        "kernel_release": "6.8.12-amd64",
        "architecture": "x86_64",
        "cpu_count": 8,
        "memory_total_bytes": 8 * 1024**3,
        "memory_available_bytes": 3 * 1024**3,
        "storage_total_bytes": 100 * 1024**3,
        "storage_free_bytes": 40 * 1024**3,
        "uptime_seconds": 12345,
    }
    hello = HelloPayload(
        hostname="os1.blackserv.eu",
        agent_version="0.1.1",
        capabilities=["ping", "heartbeat"],
        capabilities_hash="caps",
        config_revision=2,
        telemetry=first,
    )

    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        with client.websocket_connect("/agent/ws", headers=headers) as ws:
            ws.send_text(
                Envelope.new(
                    MessageType.HELLO,
                    host_id=identity.host_id,
                    payload=hello.model_dump(mode="json"),
                ).model_dump_json()
            )
            Envelope.model_validate_json(ws.receive_text())
            connected = storage.get_host(identity.host_id)
            assert connected is not None
            assert hasattr(connected, "telemetry")
            assert connected.telemetry["uptime_seconds"] == 12345
            first_updated = connected.telemetry_updated_at
            assert first_updated is not None

            second = {**first, "memory_available_bytes": 2 * 1024**3, "uptime_seconds": 12375}
            ws.send_text(
                Envelope.new(
                    MessageType.HEARTBEAT,
                    host_id=identity.host_id,
                    payload=HeartbeatPayload(status="ok", telemetry=second).model_dump(mode="json"),
                ).model_dump_json()
            )
            response = client.get("/api/hosts")

    refreshed = storage.get_host(identity.host_id)
    assert refreshed is not None
    assert refreshed.telemetry["memory_available_bytes"] == 2 * 1024**3
    assert refreshed.telemetry["uptime_seconds"] == 12375
    assert refreshed.telemetry_updated_at is not None
    assert refreshed.telemetry_updated_at >= first_updated
    public = response.json()[0]
    assert public["telemetry"]["os_name"] == "Debian GNU/Linux"
    assert "PATH" not in public["telemetry"]


@pytest.mark.parametrize("terminal_status", [HostStatus.DISABLED, HostStatus.REVOKED])
def test_terminal_host_state_cannot_be_revived_or_marked_reconnecting(tmp_path, terminal_status) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    enrollment = EnrollmentService(storage)
    identity = enrollment.enroll(enrollment.create_token(), "os1", "0.1.0")
    registry = HostRegistry(storage)
    storage.set_host_status(identity.host_id, terminal_status)
    hello = HelloPayload.model_validate(_hello(identity.host_id).payload)

    with pytest.raises(PermissionError):
        registry.mark_online(identity.host_id, hello)
    with pytest.raises(PermissionError):
        registry.heartbeat(identity.host_id, HeartbeatPayload(status="ok"))
    with pytest.raises(PermissionError):
        registry.update_capabilities(
            identity.host_id,
            CapabilitiesUpdatePayload(
                label="blocked",
                capabilities=["ping"],
                capabilities_hash="blocked",
                config_revision=3,
            ),
        )

    registry.mark_reconnecting(identity.host_id)
    assert storage.get_host(identity.host_id).status is terminal_status


def test_hello_target_telemetry_is_not_locally_confirmed_until_heartbeat(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    enrollment = EnrollmentService(storage)
    identity = enrollment.enroll(enrollment.create_token(), "os1", "0.1.0")
    registry = HostRegistry(storage)
    release_id = "a" * 40
    telemetry = {
        "os_name": "Debian GNU/Linux",
        "os_version": "12",
        "kernel_release": "6.1.0",
        "architecture": "x86_64",
        "release_id": release_id,
    }
    hello = HelloPayload(
        hostname="os1",
        agent_version="0.1.0",
        capabilities=["heartbeat"],
        capabilities_hash="caps",
        config_revision=1,
        telemetry=telemetry,
    )

    registry.mark_online(identity.host_id, hello)
    connected = storage.get_host(identity.host_id)
    assert connected is not None
    assert connected.telemetry["release_id"] == release_id
    assert "_lifecycle_confirmed_release_id" not in connected.telemetry

    registry.heartbeat(
        identity.host_id,
        HeartbeatPayload(status="ok", telemetry=telemetry),
    )
    refreshed = storage.get_host(identity.host_id)
    assert refreshed is not None
    assert refreshed.telemetry["_lifecycle_confirmed_release_id"] == release_id
    internal = registry.verification_hosts()[0]
    public = registry.public_hosts()[0]
    assert internal["telemetry"]["_lifecycle_confirmed_release_id"] == release_id
    assert "_lifecycle_confirmed_release_id" not in public["telemetry"]
