from fastapi.testclient import TestClient

from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.storage import SQLiteStorage
from sentinel_bs_shared.protocol import (
    CapabilitiesUpdatePayload,
    Envelope,
    HelloPayload,
    MessageType,
)


def test_capabilities_update_changes_registry_without_hub_restart(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(storage=storage, enable_local_inventory=True)
    token = app.state.enrollment.create_token()
    identity = app.state.enrollment.enroll(token, "os1.blackserv.eu", "0.1.0")
    headers = {"Authorization": f"Bearer {identity.credential}"}
    hello = Envelope.new(
        MessageType.HELLO,
        host_id=identity.host_id,
        payload=HelloPayload(
            hostname="os1.blackserv.eu",
            agent_version="0.1.0",
            capabilities=["ping"],
            capabilities_hash="hash-1",
            config_revision=1,
        ).model_dump(),
    )

    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        with client.websocket_connect("/agent/ws", headers=headers) as ws:
            ws.send_text(hello.model_dump_json())
            ws.receive_text()
            update = CapabilitiesUpdatePayload(
                capabilities=["heartbeat", "ping"],
                capabilities_hash="hash-2",
                config_revision=2,
                label="os1",
            )
            ws.send_text(
                Envelope.new(
                    MessageType.CAPABILITIES_UPDATE,
                    host_id=identity.host_id,
                    payload=update.model_dump(),
                ).model_dump_json()
            )
            ws.send_text(
                Envelope.new(MessageType.PING, host_id=identity.host_id).model_dump_json()
            )
            ws.receive_text()
            hosts = client.get("/api/hosts").json()

    assert hosts[0]["label"] == "os1"
    assert hosts[0]["capabilities"] == ["heartbeat", "ping"]
    assert hosts[0]["capabilities_hash"] == "hash-2"
    assert hosts[0]["config_revision"] == 2
