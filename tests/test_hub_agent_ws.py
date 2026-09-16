import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.storage import SQLiteStorage
from sentinel_bs_shared.protocol import Envelope, HelloPayload, MessageType


def _enrolled_app(tmp_path):
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(storage=storage)
    token = app.state.enrollment.create_token()
    identity = app.state.enrollment.enroll(token, "os1.blackserv.eu", "0.1.0")
    return app, identity


def _hello(host_id: str) -> Envelope:
    payload = HelloPayload(
        hostname="os1.blackserv.eu",
        agent_version="0.1.0",
        capabilities=["ping"],
        capabilities_hash="abc",
        config_revision=1,
    )
    return Envelope.new(MessageType.HELLO, host_id=host_id, payload=payload.model_dump())


def _headers(credential: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {credential}"}


def test_hello_registers_host_and_disconnect_removes_session(tmp_path) -> None:
    app, identity = _enrolled_app(tmp_path)
    with TestClient(app) as client:
        with client.websocket_connect("/agent/ws", headers=_headers(identity.credential)) as ws:
            ws.send_text(_hello(identity.host_id).model_dump_json())
            reply = Envelope.model_validate_json(ws.receive_text())

            assert reply.message_type is MessageType.PONG
            assert reply.host_id == identity.host_id
            assert app.state.sessions.is_connected(identity.host_id)

        assert not app.state.sessions.is_connected(identity.host_id)


def test_ping_receives_pong_after_hello(tmp_path) -> None:
    app, identity = _enrolled_app(tmp_path)
    with TestClient(app) as client:
        with client.websocket_connect("/agent/ws", headers=_headers(identity.credential)) as ws:
            ws.send_text(_hello(identity.host_id).model_dump_json())
            Envelope.model_validate_json(ws.receive_text())
            ws.send_text(Envelope.new(MessageType.PING, host_id=identity.host_id).model_dump_json())
            reply = Envelope.model_validate_json(ws.receive_text())

            assert reply.message_type is MessageType.PONG
            assert reply.host_id == identity.host_id


def test_invalid_protocol_message_closes_with_policy_violation(tmp_path) -> None:
    app, identity = _enrolled_app(tmp_path)
    with TestClient(app) as client:
        with pytest.raises(WebSocketDisconnect) as exc_info:
            with client.websocket_connect("/agent/ws", headers=_headers(identity.credential)) as ws:
                ws.send_text("not-json")
                ws.receive_text()

    assert exc_info.value.code == 1008


def test_new_hub_negotiates_policy_manager_v1_and_binds_it_to_session(tmp_path) -> None:
    app, identity = _enrolled_app(tmp_path)
    hello = _hello(identity.host_id)
    hello.payload["control_features"] = ["policy_manager_v1"]
    with TestClient(app) as client:
        with client.websocket_connect("/agent/ws", headers=_headers(identity.credential)) as ws:
            ws.send_text(hello.model_dump_json())
            reply = Envelope.model_validate_json(ws.receive_text())
            assert reply.payload == {"version": "policy-manager-hello-v1", "control_features": ["policy_manager_v1"]}
            assert app.state.sessions.supports(identity.host_id, "policy_manager_v1") is True


def test_old_agent_gets_legacy_empty_pong_and_no_policy_feature(tmp_path) -> None:
    app, identity = _enrolled_app(tmp_path)
    with TestClient(app) as client:
        with client.websocket_connect("/agent/ws", headers=_headers(identity.credential)) as ws:
            ws.send_text(_hello(identity.host_id).model_dump_json())
            reply = Envelope.model_validate_json(ws.receive_text())
            assert reply.payload == {}
            assert app.state.sessions.supports(identity.host_id, "policy_manager_v1") is False
