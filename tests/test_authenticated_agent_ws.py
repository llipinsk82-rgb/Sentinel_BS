import asyncio
import sqlite3
import threading
import time

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.jobs import JobStatus
from sentinel_bs_hub.models import HostStatus
from sentinel_bs_hub.storage import SQLiteStorage
from sentinel_bs_shared.protocol import (
    Envelope,
    HeartbeatPayload,
    HelloPayload,
    JobResultPayload,
    MessageType,
)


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


def test_incompatible_wire_version_never_registers_authenticated_host(tmp_path):
    app, storage, host_a, _ = _app_and_two_hosts(tmp_path)
    headers = {"Authorization": f"Bearer {host_a.credential}"}
    incompatible = _hello(host_a.host_id).model_copy(update={"protocol_version": 2})
    with TestClient(app) as client:
        assert _expect_policy_close(client, headers=headers, message=incompatible) == 1008
    assert storage.get_host(host_a.host_id).status is HostStatus.OFFLINE
    assert not app.state.sessions.is_connected(host_a.host_id)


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



def test_invalidated_authenticated_socket_cannot_heartbeat_and_replacement_recovers_online(tmp_path) -> None:
    app, storage, host_a, _ = _app_and_two_hosts(tmp_path)
    headers = {"Authorization": f"Bearer {host_a.credential}"}

    with TestClient(app) as client:
        with client.websocket_connect("/agent/ws", headers=headers) as stale:
            stale.send_text(_hello(host_a.host_id).model_dump_json())
            assert Envelope.model_validate_json(stale.receive_text()).message_type is MessageType.PONG

            before = storage.get_host(host_a.host_id)
            assert before is not None and before.status is HostStatus.ONLINE
            before_seen = before.last_seen_at

            assert app.state.sessions.invalidate(host_a.host_id) is True
            fenced = storage.get_host(host_a.host_id)
            assert fenced is not None and fenced.status is HostStatus.RECONNECTING

            stale.send_text(
                Envelope.new(
                    MessageType.HEARTBEAT,
                    host_id=host_a.host_id,
                    payload=HeartbeatPayload(status="ok").model_dump(),
                ).model_dump_json()
            )
            with pytest.raises(WebSocketDisconnect) as exc_info:
                stale.receive_text()
            assert exc_info.value.code == 1008

            after_stale = storage.get_host(host_a.host_id)
            assert after_stale is not None
            assert after_stale.status is HostStatus.RECONNECTING
            assert after_stale.last_seen_at == before_seen

        with client.websocket_connect("/agent/ws", headers=headers) as replacement:
            replacement.send_text(_hello(host_a.host_id).model_dump_json())
            assert (
                Envelope.model_validate_json(replacement.receive_text()).message_type
                is MessageType.PONG
            )
            online = storage.get_host(host_a.host_id)
            assert online is not None and online.status is HostStatus.ONLINE
            assert app.state.sessions.is_connected(host_a.host_id)


def test_job_result_audit_failure_retries_without_dropping_websocket(tmp_path, monkeypatch) -> None:
    app, _storage, host_a, _ = _app_and_two_hosts(tmp_path)
    headers = {"Authorization": f"Bearer {host_a.credential}"}

    with TestClient(app) as client:
        with client.websocket_connect("/agent/ws", headers=headers) as ws:
            ws.send_text(_hello(host_a.host_id).model_dump_json())
            assert Envelope.model_validate_json(ws.receive_text()).message_type is MessageType.PONG

            job = app.state.jobs.store.create(
                host_id=host_a.host_id,
                operation="exec",
                args_summary={"command": "echo", "argc": 2, "sha256": "a" * 64},
                actor="operator:test",
                timeout_seconds=10,
                correlation_id="ws-result-audit-live-retry",
            )
            app.state.jobs.store.transition(job.job_id, JobStatus.DISPATCHED)
            app.state.jobs.store.transition(job.job_id, JobStatus.RUNNING)

            original_append = app.state.jobs.audit.append_in_transaction
            calls = 0

            def flaky_audit(connection, event):
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise sqlite3.OperationalError("simulated audit failure")
                return original_append(connection, event)

            monkeypatch.setattr(app.state.jobs.audit, "append_in_transaction", flaky_audit)
            ws.send_text(
                Envelope.new(
                    MessageType.JOB_RESULT,
                    host_id=host_a.host_id,
                    job_id=job.job_id,
                    payload=JobResultPayload(
                        status="success",
                        exit_code=0,
                        stdout="ok",
                        stderr="",
                        truncated=False,
                        duration_ms=1,
                    ).model_dump(),
                ).model_dump_json()
            )

            ws.send_text(Envelope.new(MessageType.PING, host_id=host_a.host_id).model_dump_json())
            pong = Envelope.model_validate_json(ws.receive_text())
            assert pong.message_type is MessageType.PONG
            assert app.state.sessions.is_connected(host_a.host_id) is True

            for _ in range(100):
                current = app.state.jobs.get(job.job_id)
                if current is not None and current.status is JobStatus.SUCCESS:
                    break
                time.sleep(0.01)

            done = app.state.jobs.get(job.job_id)
            assert done is not None and done.status is JobStatus.SUCCESS
            assert calls >= 2
            events = app.state.jobs.audit.recent(host_id=host_a.host_id)
            assert len([event for event in events if event.job_id == job.job_id]) == 1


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


def test_credential_recovery_fences_old_session_and_only_new_credential_reconnects(tmp_path) -> None:
    import base64
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.credential_recovery import credential_recovery_message
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    def b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    authority_public = authority.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    app = create_app(storage=storage, policy_authority_public_key=authority_public)
    host_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    host_public = host_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    host_key_id = key_id_for_public_key(host_key.public_key())
    enrolled = app.state.enrollment.enroll(
        app.state.enrollment.create_token(),
        "os1",
        "0.1.0",
        attestation_public_key=host_public,
        attestation_key_id=host_key_id,
    )
    original_trust = storage.get_host_trust(enrolled.host_id)
    token = app.state.enrollment.create_credential_recovery_token(enrolled.host_id)
    signature = b64u(host_key.sign(credential_recovery_message(enrolled.host_id, token)))

    with TestClient(app) as client:
        with client.websocket_connect(
            "/agent/ws",
            headers={"Authorization": f"Bearer {enrolled.credential}"},
        ) as old_ws:
            old_ws.send_text(_hello(enrolled.host_id).model_dump_json())
            assert Envelope.model_validate_json(old_ws.receive_text()).message_type is MessageType.PONG
            response = client.post(
                "/api/credential/recover",
                json={
                    "token": token,
                    "host_id": enrolled.host_id,
                    "attestation_key_id": host_key_id,
                    "signature_b64u": signature,
                },
            )
            assert response.status_code == 200
            assert storage.get_host(enrolled.host_id).status is HostStatus.RECONNECTING
            with pytest.raises(WebSocketDisconnect) as closed:
                old_ws.receive_text()
            assert closed.value.code == 1008

        new_credential = response.json()["credential"]
        assert _expect_policy_close(
            client,
            headers={"Authorization": f"Bearer {enrolled.credential}"},
            message=_hello(enrolled.host_id),
        ) == 1008
        with client.websocket_connect(
            "/agent/ws",
            headers={"Authorization": f"Bearer {new_credential}"},
        ) as new_ws:
            new_ws.send_text(_hello(enrolled.host_id).model_dump_json())
            assert Envelope.model_validate_json(new_ws.receive_text()).message_type is MessageType.PONG

    assert storage.get_host_trust(enrolled.host_id) == original_trust


def test_disconnect_finalizes_active_idempotent_non_lifecycle_job_as_unknown(tmp_path) -> None:
    app, storage, host_a, _ = _app_and_two_hosts(tmp_path)
    storage.set_host_status(host_a.host_id, HostStatus.ONLINE)
    handle = app.state.sessions.connect(host_a.host_id, object())
    job, created = app.state.jobs.store.create_idempotent(
        host_id=host_a.host_id,
        operation="edit",
        args_summary={"path": "/tmp/example", "operation": "write"},
        actor="cf-access:owner-sub",
        timeout_seconds=30,
        correlation_id="disconnect-idempotent-mutation",
        idempotency_key="mutation-disconnect-1",
        request_digest="a" * 64,
    )
    assert created is True
    app.state.jobs.store.transition(job.job_id, JobStatus.DISPATCHED)
    app.state.jobs.store.transition(job.job_id, JobStatus.RUNNING)

    assert app.state.sessions.disconnect(host_a.host_id, handle) is True

    failed = app.state.jobs.get(job.job_id)
    assert failed is not None
    assert failed.status is JobStatus.FAILED
    assert failed.error_code == "agent_disconnected_outcome_unknown"
    events = [
        event
        for event in app.state.jobs.audit.recent(host_id=host_a.host_id)
        if event.job_id == job.job_id
    ]
    assert len(events) == 1
    assert events[0].result == JobStatus.FAILED.value
    ledger = app.state.jobs.store.lookup_idempotent(
        host_id=host_a.host_id,
        operation="edit",
        actor="cf-access:owner-sub",
        idempotency_key="mutation-disconnect-1",
        request_digest="a" * 64,
    )
    assert ledger is not None
    assert ledger.job_id == job.job_id
    assert ledger.status is JobStatus.FAILED


@pytest.mark.asyncio
async def test_lifecycle_disconnect_audit_failure_retries_without_stranding_job(tmp_path, monkeypatch) -> None:
    app, storage, host_a, _ = _app_and_two_hosts(tmp_path)
    storage.set_host_status(host_a.host_id, HostStatus.ONLINE)
    handle = app.state.sessions.connect(host_a.host_id, object())
    job = app.state.jobs.store.create(
        host_id=host_a.host_id,
        operation="lifecycle_update",
        args_summary={"release_id": "a" * 40, "archive_sha256": "b" * 64},
        actor="cf-access:owner-sub",
        timeout_seconds=420,
        correlation_id="disconnect-audit-retry",
    )
    app.state.jobs.store.transition(job.job_id, JobStatus.DISPATCHED)
    app.state.jobs.store.transition(job.job_id, JobStatus.RUNNING)

    original_append = app.state.jobs.audit.append_in_transaction
    calls = 0

    def flaky_append(connection, event):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise sqlite3.OperationalError("simulated audit failure")
        return original_append(connection, event)

    monkeypatch.setattr(app.state.jobs.audit, "append_in_transaction", flaky_append)

    assert app.state.sessions.disconnect(host_a.host_id, handle) is True
    assert app.state.sessions.is_connected(host_a.host_id) is False

    for _ in range(100):
        current = app.state.jobs.get(job.job_id)
        if current is not None and current.status is JobStatus.FAILED:
            break
        await asyncio.sleep(0.01)

    failed = app.state.jobs.get(job.job_id)
    assert failed is not None
    assert failed.status is JobStatus.FAILED
    assert failed.error_code == "agent_disconnected_outcome_unknown"
    assert calls >= 2
    events = [
        event
        for event in app.state.jobs.audit.recent(host_id=host_a.host_id)
        if event.job_id == job.job_id
    ]
    assert len(events) == 1


@pytest.mark.asyncio
async def test_lifecycle_disconnect_snapshot_failure_retries_without_stranding_job(tmp_path, monkeypatch) -> None:
    app, storage, host_a, _ = _app_and_two_hosts(tmp_path)
    storage.set_host_status(host_a.host_id, HostStatus.ONLINE)
    handle = app.state.sessions.connect(host_a.host_id, object())
    job = app.state.jobs.store.create(
        host_id=host_a.host_id,
        operation="lifecycle_update",
        args_summary={"release_id": "c" * 40, "archive_sha256": "d" * 64},
        actor="cf-access:owner-sub",
        timeout_seconds=420,
        correlation_id="disconnect-snapshot-retry",
    )
    app.state.jobs.store.transition(job.job_id, JobStatus.DISPATCHED)
    app.state.jobs.store.transition(job.job_id, JobStatus.RUNNING)

    original_snapshot = app.state.jobs.active_lifecycle_job_ids
    calls = 0

    def flaky_snapshot(host_id):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise sqlite3.OperationalError("simulated snapshot failure")
        return original_snapshot(host_id)

    monkeypatch.setattr(app.state.jobs, "active_lifecycle_job_ids", flaky_snapshot)

    assert app.state.sessions.disconnect(host_a.host_id, handle) is True
    assert app.state.sessions.is_connected(host_a.host_id) is False

    for _ in range(100):
        current = app.state.jobs.get(job.job_id)
        if current is not None and current.status is JobStatus.FAILED:
            break
        await asyncio.sleep(0.01)

    failed = app.state.jobs.get(job.job_id)
    assert failed is not None
    assert failed.status is JobStatus.FAILED
    assert failed.error_code == "agent_disconnected_outcome_unknown"
    events = [
        event
        for event in app.state.jobs.audit.recent(host_id=host_a.host_id)
        if event.job_id == job.job_id
    ]
    assert len(events) == 1


@pytest.mark.asyncio
async def test_lifecycle_disconnect_reconnecting_failure_retries_without_stranding_job(tmp_path, monkeypatch) -> None:
    app, storage, host_a, _ = _app_and_two_hosts(tmp_path)
    storage.set_host_status(host_a.host_id, HostStatus.ONLINE)
    handle = app.state.sessions.connect(host_a.host_id, object())
    job = app.state.jobs.store.create(
        host_id=host_a.host_id,
        operation="lifecycle_update",
        args_summary={"release_id": "5" * 40, "archive_sha256": "6" * 64},
        actor="cf-access:owner-sub",
        timeout_seconds=420,
        correlation_id="disconnect-reconnecting-retry",
    )
    app.state.jobs.store.transition(job.job_id, JobStatus.DISPATCHED)
    app.state.jobs.store.transition(job.job_id, JobStatus.RUNNING)

    original_mark = app.state.registry.mark_reconnecting
    calls = 0

    def flaky_mark(host_id):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise sqlite3.OperationalError("simulated reconnect status failure")
        return original_mark(host_id)

    monkeypatch.setattr(app.state.registry, "mark_reconnecting", flaky_mark)

    assert app.state.sessions.disconnect(host_a.host_id, handle) is True
    assert app.state.sessions.is_connected(host_a.host_id) is False

    for _ in range(100):
        current = app.state.jobs.get(job.job_id)
        host = storage.get_host(host_a.host_id)
        if (
            current is not None
            and current.status is JobStatus.FAILED
            and host is not None
            and host.status is HostStatus.RECONNECTING
        ):
            break
        await asyncio.sleep(0.01)

    failed = app.state.jobs.get(job.job_id)
    host = storage.get_host(host_a.host_id)
    assert failed is not None and failed.status is JobStatus.FAILED
    assert failed.error_code == "agent_disconnected_outcome_unknown"
    assert host is not None and host.status is HostStatus.RECONNECTING
    assert calls >= 2


@pytest.mark.asyncio
async def test_lifecycle_disconnect_status_retry_does_not_downgrade_replacement_session(tmp_path, monkeypatch) -> None:
    app, storage, host_a, _ = _app_and_two_hosts(tmp_path)
    storage.set_host_status(host_a.host_id, HostStatus.ONLINE)
    old_handle = app.state.sessions.connect(host_a.host_id, object())

    original_mark = app.state.registry.mark_reconnecting
    calls = 0

    def flaky_mark(host_id):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise sqlite3.OperationalError("simulated reconnect status failure")
        return original_mark(host_id)

    monkeypatch.setattr(app.state.registry, "mark_reconnecting", flaky_mark)

    assert app.state.sessions.disconnect(host_a.host_id, old_handle) is True
    replacement = app.state.sessions.connect(host_a.host_id, object())
    storage.set_host_status(host_a.host_id, HostStatus.ONLINE)

    await asyncio.sleep(0.1)

    assert app.state.sessions.is_current(host_a.host_id, replacement) is True
    host = storage.get_host(host_a.host_id)
    assert host is not None and host.status is HostStatus.ONLINE
    assert calls == 1


def test_authenticated_disconnect_finalizes_active_lifecycle_job(tmp_path) -> None:
    app, _storage, host_a, _ = _app_and_two_hosts(tmp_path)
    headers = {"Authorization": f"Bearer {host_a.credential}"}

    with TestClient(app) as client:
        with client.websocket_connect("/agent/ws", headers=headers) as ws:
            ws.send_text(_hello(host_a.host_id).model_dump_json())
            assert Envelope.model_validate_json(ws.receive_text()).message_type is MessageType.PONG
            job = app.state.jobs.store.create(
                host_id=host_a.host_id,
                operation="lifecycle_update",
                args_summary={"release_id": "e" * 40, "archive_sha256": "f" * 64},
                actor="cf-access:owner-sub",
                timeout_seconds=420,
                correlation_id="disconnect-lifecycle",
            )
            app.state.jobs.store.transition(job.job_id, JobStatus.DISPATCHED)
            app.state.jobs.store.transition(job.job_id, JobStatus.RUNNING)

        failed = app.state.jobs.get(job.job_id)
        assert failed is not None
        assert failed.status is JobStatus.FAILED
        assert failed.error_code == "agent_disconnected_outcome_unknown"
        events = [event for event in app.state.jobs.audit.recent(host_id=host_a.host_id) if event.job_id == job.job_id]
        assert len(events) == 1
        assert events[0].result == JobStatus.FAILED.value


def test_forced_session_close_finalizes_active_lifecycle_before_ws_handler_exit(tmp_path) -> None:
    app, _storage, host_a, _ = _app_and_two_hosts(tmp_path)
    headers = {"Authorization": f"Bearer {host_a.credential}"}

    with TestClient(app) as client:
        with client.websocket_connect("/agent/ws", headers=headers) as ws:
            ws.send_text(_hello(host_a.host_id).model_dump_json())
            assert Envelope.model_validate_json(ws.receive_text()).message_type is MessageType.PONG
            job = app.state.jobs.store.create(
                host_id=host_a.host_id,
                operation="lifecycle_update",
                args_summary={"release_id": "a" * 40, "archive_sha256": "b" * 64},
                actor="cf-access:owner-sub",
                timeout_seconds=420,
                correlation_id="forced-close-lifecycle",
            )
            app.state.jobs.store.transition(job.job_id, JobStatus.DISPATCHED)
            app.state.jobs.store.transition(job.job_id, JobStatus.RUNNING)

            assert asyncio.run(app.state.sessions.close(host_a.host_id, code=1008)) is True
            failed = app.state.jobs.get(job.job_id)
            assert failed is not None
            assert failed.status is JobStatus.FAILED
            assert failed.error_code == "agent_disconnected_outcome_unknown"


def test_pre_authentication_hello_deadline(tmp_path, monkeypatch):
    from sentinel_bs_hub import app as app_module
    monkeypatch.setattr(app_module, "_AGENT_HELLO_TIMEOUT_SECONDS", 0.05)
    app, storage, host, _ = _app_and_two_hosts(tmp_path)
    with TestClient(app) as client:
        with pytest.raises(WebSocketDisconnect) as failure:
            with client.websocket_connect("/agent/ws", headers={"Authorization": f"Bearer {host.credential}"}) as ws:
                ws.receive_text()
        assert failure.value.code == 1008
    assert storage.get_host(host.host_id).status is HostStatus.OFFLINE
    assert not app.state.sessions.is_connected(host.host_id)


def test_pre_authentication_hello_size_limit(tmp_path, monkeypatch):
    from sentinel_bs_hub import app as app_module
    monkeypatch.setattr(app_module, "_AGENT_HELLO_MAX_BYTES", 1024)
    app, storage, host, _ = _app_and_two_hosts(tmp_path)
    with TestClient(app) as client:
        assert _expect_policy_close(client,
            headers={"Authorization": f"Bearer {host.credential}"},
            message=_hello(host.host_id, hostname="a" * 2048)) == 1008
    assert storage.get_host(host.host_id).status is HostStatus.OFFLINE


def test_linux_ota_negotiation_preserves_policy_handshake(tmp_path):
    app, _, identity, _ = _app_and_two_hosts(tmp_path)
    hello = Envelope.new(MessageType.HELLO,host_id=identity.host_id,payload=HelloPayload(
        hostname="linux-fixture",agent_version="0.1.0",capabilities=["heartbeat","lifecycle_update"],
        capabilities_hash="fixture",config_revision=1,
        control_features=["policy_manager_v1","lifecycle_download_v1"],runtime_config_read=True
    ).model_dump())
    with TestClient(app) as client:
        with client.websocket_connect("/agent/ws",headers={"Authorization":"Bearer "+identity.credential}) as ws:
            ws.send_text(hello.model_dump_json())
            pong = Envelope.model_validate_json(ws.receive_text())
            assert pong.payload["control_features"] == ["policy_manager_v1"]
            assert app.state.sessions.supports(identity.host_id,"lifecycle_download_v1")
            assert app.state.sessions.supports(identity.host_id,"runtime_config_save_v1")


@pytest.mark.parametrize('typed', [False, True])
@pytest.mark.parametrize('writable', [False, True])
def test_windows_typed_config_negotiation_is_additive(tmp_path, typed, writable):
    app, _, identity, _ = _app_and_two_hosts(tmp_path)
    features = ['windows_runtime_config_v1'] + (['windows_runtime_config_save_v1'] if writable else [])
    hello = Envelope.new(MessageType.HELLO, host_id=identity.host_id, payload=HelloPayload(
        hostname='windows-fixture', agent_version='0.1.0', capabilities=['heartbeat'],
        capabilities_hash='fixture', config_revision=1, control_features=features,
        windows_managed_config=typed).model_dump())
    with TestClient(app) as client:
        with client.websocket_connect('/agent/ws', headers={'Authorization': 'Bearer ' + identity.credential}) as ws:
            ws.send_text(hello.model_dump_json())
            pong = Envelope.model_validate_json(ws.receive_text())
            assert pong.payload['windows_runtime_config_v1'] is True
            assert pong.payload.get('windows_managed_config_v1', False) is typed
            assert app.state.sessions.supports(identity.host_id, 'windows_managed_config_v1') is typed
            assert app.state.sessions.supports(identity.host_id, 'runtime_config_save_v1') is writable
