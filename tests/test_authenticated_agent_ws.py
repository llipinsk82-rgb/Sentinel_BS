import threading

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.models import HostStatus
from sentinel_bs_hub.storage import SQLiteStorage
from sentinel_bs_shared.protocol import Envelope, HeartbeatPayload, HelloPayload, MessageType


def _hello(host_id: str, hostname: str = "os1-live.blackserv.eu") -> Envelope:
    return Envelope.new(
        MessageType.HELLO,
        host_id=host_id,
        payload=HelloPayload(
            hostname=hostname,
            agent_version="0.1.1",
            capabilities=["ping", "heartbeat"],
            capabilities_hash="caps-new",
            config_revision=2,
        ).model_dump(),
    )


def _app_and_two_hosts(tmp_path):
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(storage=storage)
    token_a = app.state.enrollment.create_token()
    token_b = app.state.enrollment.create_token()
    host_a = app.state.enrollment.enroll(token_a, "old-a", "0.1.0")
    host_b = app.state.enrollment.enroll(token_b, "old-b", "0.1.0")
    return app, storage, host_a, host_b


def _expect_policy_close(client: TestClient, *, headers=None, message: Envelope) -> int:
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/agent/ws", headers=headers or {}) as ws:
            ws.send_text(message.model_dump_json())
            ws.receive_text()
    return exc_info.value.code


def test_valid_credential_updates_runtime_and_disconnect_marks_reconnecting(tmp_path) -> None:
    app, storage, host_a, _ = _app_and_two_hosts(tmp_path)
    headers = {"Authorization": f"Bearer {host_a.credential}"}

    with TestClient(app) as client:
        with client.websocket_connect("/agent/ws", headers=headers) as ws:
            ws.send_text(_hello(host_a.host_id).model_dump_json())
            reply = Envelope.model_validate_json(ws.receive_text())
            assert reply.message_type is MessageType.PONG
            online = storage.get_host(host_a.host_id)
            assert online is not None
            assert online.status is HostStatus.ONLINE
            assert online.hostname == "os1-live.blackserv.eu"
            assert online.agent_version == "0.1.1"
            assert online.capabilities == ["ping", "heartbeat"]
            assert online.capabilities_hash == "caps-new"
            assert online.config_revision == 2
            assert online.last_seen_at is not None

    reconnecting = storage.get_host(host_a.host_id)
    assert reconnecting is not None
    assert reconnecting.status is HostStatus.RECONNECTING


def test_missing_wrong_and_cross_host_credentials_are_rejected(tmp_path) -> None:
    app, _, host_a, host_b = _app_and_two_hosts(tmp_path)
    with TestClient(app) as client:
        assert _expect_policy_close(client, message=_hello(host_a.host_id)) == 1008
        assert _expect_policy_close(
            client,
            headers={"Authorization": "Bearer wrong"},
            message=_hello(host_a.host_id),
        ) == 1008
        assert _expect_policy_close(
            client,
            headers={"Authorization": f"Bearer {host_a.credential}"},
            message=_hello(host_b.host_id),
        ) == 1008


def test_duplicate_authenticated_session_is_rejected_without_evicting_first(tmp_path) -> None:
    app, _, host_a, _ = _app_and_two_hosts(tmp_path)
    headers = {"Authorization": f"Bearer {host_a.credential}"}

    with TestClient(app) as client:
        with client.websocket_connect("/agent/ws", headers=headers) as first:
            first.send_text(_hello(host_a.host_id).model_dump_json())
            reply = Envelope.model_validate_json(first.receive_text())
            assert reply.message_type is MessageType.PONG

            with pytest.raises(WebSocketDisconnect) as exc_info:
                with client.websocket_connect("/agent/ws", headers=headers) as second:
                    second.send_text(_hello(host_a.host_id).model_dump_json())
                    second.receive_text()
            assert exc_info.value.code == 1013
            assert app.state.sessions.is_connected(host_a.host_id)

            first.send_text(
                Envelope.new(MessageType.PING, host_id=host_a.host_id).model_dump_json()
            )
            pong = Envelope.model_validate_json(first.receive_text())
            assert pong.message_type is MessageType.PONG



def test_policy_recovery_is_scheduled_after_eligible_reconnect(tmp_path) -> None:
    app, _, host_a, _ = _app_and_two_hosts(tmp_path)
    calls: list[str] = []

    class RecoveryService:
        async def reconcile_unknown_for_host(self, host_id: str) -> list[tuple[str, str]]:
            calls.append(host_id)
            return []

    app.state.policy_service = RecoveryService()
    headers = {"Authorization": f"Bearer {host_a.credential}"}
    hello = Envelope.new(
        MessageType.HELLO,
        host_id=host_a.host_id,
        payload=HelloPayload(
            hostname="os1-live.blackserv.eu",
            agent_version="0.2.0",
            capabilities=["ping", "heartbeat"],
            capabilities_hash="caps-policy",
            config_revision=3,
            control_features=["policy_manager_v1"],
        ).model_dump(),
    )

    with TestClient(app) as client:
        with client.websocket_connect("/agent/ws", headers=headers) as ws:
            ws.send_text(hello.model_dump_json())
            reply = Envelope.model_validate_json(ws.receive_text())
            assert reply.message_type is MessageType.PONG
            assert reply.payload["control_features"] == ["policy_manager_v1"]
            ws.send_text(
                Envelope.new(MessageType.PING, host_id=host_a.host_id).model_dump_json()
            )
            assert Envelope.model_validate_json(ws.receive_text()).message_type is MessageType.PONG

    assert calls == [host_a.host_id]


def test_policy_recovery_retries_transient_failure_on_same_session(tmp_path, monkeypatch) -> None:
    import sentinel_bs_hub.app as app_module

    app, _, host_a, _ = _app_and_two_hosts(tmp_path)
    calls: list[str] = []
    recovered = threading.Event()

    class RecoveryService:
        async def reconcile_unknown_for_host(self, host_id: str) -> list[tuple[str, str]]:
            calls.append(host_id)
            if len(calls) == 1:
                raise RuntimeError("transient recovery failure")
            recovered.set()
            return []

    monkeypatch.setattr(app_module, "_POLICY_RECOVERY_RETRY_DELAYS", (0.0,), raising=False)
    app.state.policy_service = RecoveryService()
    headers = {"Authorization": f"Bearer {host_a.credential}"}
    hello = Envelope.new(
        MessageType.HELLO,
        host_id=host_a.host_id,
        payload=HelloPayload(
            hostname="os1-live.blackserv.eu",
            agent_version="0.2.0",
            capabilities=["ping", "heartbeat"],
            capabilities_hash="caps-policy",
            config_revision=3,
            control_features=["policy_manager_v1"],
        ).model_dump(),
    )

    with TestClient(app) as client:
        with client.websocket_connect("/agent/ws", headers=headers) as ws:
            ws.send_text(hello.model_dump_json())
            assert Envelope.model_validate_json(ws.receive_text()).message_type is MessageType.PONG
            assert recovered.wait(timeout=1.0), "reconnect recovery was not retried"
            ws.send_text(Envelope.new(MessageType.PING, host_id=host_a.host_id).model_dump_json())
            assert Envelope.model_validate_json(ws.receive_text()).message_type is MessageType.PONG

    assert calls == [host_a.host_id, host_a.host_id]


@pytest.mark.parametrize("terminal_status", [HostStatus.DISABLED, HostStatus.REVOKED])
def test_terminal_host_old_credential_is_rejected_and_status_is_preserved(tmp_path, terminal_status) -> None:
    app, storage, host_a, _ = _app_and_two_hosts(tmp_path)
    storage.set_host_status(host_a.host_id, terminal_status)
    headers = {"Authorization": f"Bearer {host_a.credential}"}

    with TestClient(app) as client:
        assert _expect_policy_close(
            client,
            headers=headers,
            message=_hello(host_a.host_id),
        ) == 1008

    host = storage.get_host(host_a.host_id)
    assert host is not None
    assert host.status is terminal_status


def test_terminal_state_race_closes_existing_websocket_without_reviving_host(tmp_path) -> None:
    app, storage, host_a, _ = _app_and_two_hosts(tmp_path)
    headers = {"Authorization": f"Bearer {host_a.credential}"}

    with TestClient(app) as client:
        with client.websocket_connect("/agent/ws", headers=headers) as ws:
            ws.send_text(_hello(host_a.host_id).model_dump_json())
            assert Envelope.model_validate_json(ws.receive_text()).message_type is MessageType.PONG
            storage.set_host_status(host_a.host_id, HostStatus.REVOKED)
            ws.send_text(
                Envelope.new(
                    MessageType.HEARTBEAT,
                    host_id=host_a.host_id,
                    payload=HeartbeatPayload(status="ok").model_dump(),
                ).model_dump_json()
            )
            with pytest.raises(WebSocketDisconnect) as exc_info:
                ws.receive_text()
            assert exc_info.value.code == 1008

    host = storage.get_host(host_a.host_id)
    assert host is not None
    assert host.status is HostStatus.REVOKED
