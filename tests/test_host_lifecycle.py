from __future__ import annotations

from datetime import UTC, datetime

import pytest

from sentinel_bs_hub.audit import AuditLog
from sentinel_bs_hub.enrollment import EnrollmentService, secret_hash
from sentinel_bs_hub.lifecycle import HostLifecycleService
from sentinel_bs_hub.models import HostStatus
from sentinel_bs_hub.sessions import AgentSessionRegistry
from sentinel_bs_hub.storage import SQLiteStorage


class _WebSocket:
    def __init__(self) -> None:
        self.closed: list[int] = []

    async def close(self, code: int = 1000) -> None:
        self.closed.append(code)


@pytest.mark.asyncio
async def test_revoke_host_tombstones_credential_closes_session_and_audits(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    enrollment = EnrollmentService(storage)
    identity = enrollment.enroll(enrollment.create_token(), "os1", "0.1.0")
    sessions = AgentSessionRegistry()
    websocket = _WebSocket()
    sessions.connect(identity.host_id, websocket)
    now = datetime(2026, 9, 21, 2, 10, tzinfo=UTC)
    service = HostLifecycleService(storage, sessions, audit, now_fn=lambda: now)

    changed = await service.revoke_host(identity.host_id, actor="cf-access:owner-sub")

    assert changed is True
    host = storage.get_host(identity.host_id)
    assert host is not None
    assert host.status is HostStatus.REVOKED
    assert host.credential_hash != secret_hash(identity.credential)
    assert sessions.is_connected(identity.host_id) is False
    assert websocket.closed == [1008]

    events = audit.recent(host_id=identity.host_id, operation="host_revoke", limit=10)
    assert len(events) == 1
    assert events[0].actor == "cf-access:owner-sub"
    assert events[0].result == "success"
    assert events[0].args_summary == {"status": "revoked"}

    assert await service.revoke_host(identity.host_id, actor="cf-access:owner-sub") is False
    assert storage.get_host(identity.host_id).status is HostStatus.REVOKED


@pytest.mark.asyncio
async def test_revoke_unknown_host_is_rejected_without_audit(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    service = HostLifecycleService(storage, AgentSessionRegistry(), audit)

    with pytest.raises(KeyError):
        await service.revoke_host("missing", actor="cf-access:owner-sub")
    assert audit.recent(host_id="missing", operation="host_revoke", limit=10) == []


@pytest.mark.asyncio
async def test_create_app_wires_lifecycle_to_live_hub_components(tmp_path) -> None:
    from sentinel_bs_hub.app import create_app

    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(storage=storage)
    identity = app.state.enrollment.enroll(
        app.state.enrollment.create_token(), "os1", "0.1.0"
    )
    websocket = _WebSocket()
    app.state.sessions.connect(identity.host_id, websocket)

    assert app.state.lifecycle.storage is app.state.storage
    assert app.state.lifecycle.sessions is app.state.sessions
    assert app.state.lifecycle.audit is app.state.jobs.audit

    assert await app.state.lifecycle.revoke_host(
        identity.host_id, actor="cf-access:owner-sub"
    ) is True
    assert storage.get_host(identity.host_id).status is HostStatus.REVOKED
    assert websocket.closed == [1008]
