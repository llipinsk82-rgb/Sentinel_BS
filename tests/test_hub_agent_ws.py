import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from sentinel_bs_hub.app import create_app
from sentinel_bs_shared.protocol import Envelope, HelloPayload, MessageType


def _hello(host_id: str = "host-test") -> Envelope:
    payload = HelloPayload(
        hostname="os1.blackserv.eu",
        agent_version="0.1.0",
        capabilities=["ping"],
        capabilities_hash="abc",
        config_revision=1,
    )
    return Envelope.new(MessageType.HELLO, host_id=host_id, payload=payload.model_dump())


def test_hello_registers_host_and_disconnect_removes_it() -> None:
    app = create_app()
    with TestClient(app) as client:
        with client.websocket_connect("/agent/ws") as ws:
            ws.send_text(_hello().model_dump_json())
            reply = Envelope.model_validate_json(ws.receive_text())

            assert reply.message_type is MessageType.PONG
            assert reply.host_id == "host-test"
            assert app.state.sessions.is_connected("host-test")

        assert not app.state.sessions.is_connected("host-test")


def test_ping_receives_pong_after_hello() -> None:
    app = create_app()
    with TestClient(app) as client:
        with client.websocket_connect("/agent/ws") as ws:
            ws.send_text(_hello().model_dump_json())
            Envelope.model_validate_json(ws.receive_text())
            ws.send_text(Envelope.new(MessageType.PING, host_id="host-test").model_dump_json())
            reply = Envelope.model_validate_json(ws.receive_text())

            assert reply.message_type is MessageType.PONG
            assert reply.host_id == "host-test"


def test_invalid_protocol_message_closes_with_policy_violation() -> None:
    app = create_app()
    with TestClient(app) as client:
        with pytest.raises(WebSocketDisconnect) as exc_info:
            with client.websocket_connect("/agent/ws") as ws:
                ws.send_text("not-json")
                ws.receive_text()

    assert exc_info.value.code == 1008
