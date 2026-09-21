from __future__ import annotations

import html
import re

from fastapi.testclient import TestClient

from sentinel_bs_hub.panel.policy_security import PolicyManagerSecuritySettings
from sentinel_bs_hub.panel.routes import build_panel_app


HOST_ID = "host-alpha"


class _Registry:
    def __init__(self, status: str = "online") -> None:
        self.status = status

    def public_hosts(self):
        return [
            {
                "host_id": HOST_ID,
                "hostname": "alpha.blackserv.eu",
                "label": "Alpha",
                "agent_version": "0.1.0",
                "status": self.status,
                "last_seen_at": None,
                "capabilities": ["heartbeat"],
                "capabilities_hash": "caps",
                "config_revision": 1,
                "telemetry": {},
                "telemetry_updated_at": None,
            }
        ]


class _Jobs:
    def list_recent(self, *, host_id=None, limit=50):
        return []


class _Audit:
    def recent(self, *, host_id=None, operation=None, limit=100):
        return []


class _Lifecycle:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    async def revoke_host(self, host_id: str, *, actor: str) -> bool:
        self.calls.append((host_id, actor))
        return True


class _SubjectMiddleware:
    def __init__(self, app, subject: str | None):
        self.app = app
        self.subject = subject

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and self.subject is not None:
            scope = dict(scope)
            scope["sentinel_bs.panel_subject"] = self.subject
        await self.app(scope, receive, send)


def _client(*, subject: str | None = "owner-sub", status: str = "online"):
    lifecycle = _Lifecycle()
    security = PolicyManagerSecuritySettings(
        mode="off",
        public_origin=None,
        owner_subjects=frozenset({"owner-sub"}),
        csrf_secret=b"",
        signing_key_file=None,
    )
    app = build_panel_app(
        registry=_Registry(status),
        jobs=_Jobs(),
        audit=_Audit(),
        storage=None,
        policy_security=security,
        lifecycle_service=lifecycle,
    )
    return TestClient(_SubjectMiddleware(app, subject)), lifecycle


def _csrf(text: str) -> str:
    match = re.search(r'name="lifecycle_csrf_token" value="([^"]+)"', text)
    assert match is not None
    return html.unescape(match.group(1))


def test_owner_active_host_gets_explicit_revoke_form() -> None:
    client, _ = _client()
    page = client.get(f"/hosts/{HOST_ID}")

    assert page.status_code == 200
    assert f'action="/hosts/{HOST_ID}/revoke"' in page.text
    assert 'name="lifecycle_csrf_token"' in page.text
    assert f'name="confirmation" placeholder="REVOKE {HOST_ID}"' in page.text


def test_non_owner_and_revoked_host_do_not_get_revoke_form() -> None:
    non_owner, _ = _client(subject="reader-sub")
    revoked, _ = _client(status="revoked")

    assert f"/hosts/{HOST_ID}/revoke" not in non_owner.get(f"/hosts/{HOST_ID}").text
    assert f"/hosts/{HOST_ID}/revoke" not in revoked.get(f"/hosts/{HOST_ID}").text


def test_revoke_requires_owner_csrf_and_exact_confirmation() -> None:
    client, lifecycle = _client()
    token = _csrf(client.get(f"/hosts/{HOST_ID}").text)

    bad_token = client.post(
        f"/hosts/{HOST_ID}/revoke",
        data={
            "lifecycle_csrf_token": "invalid",
            "confirmation": f"REVOKE {HOST_ID}",
        },
        follow_redirects=False,
    )
    assert bad_token.status_code == 403

    wrong_confirmation = client.post(
        f"/hosts/{HOST_ID}/revoke",
        data={
            "lifecycle_csrf_token": token,
            "confirmation": "REVOKE",
        },
        follow_redirects=False,
    )
    assert wrong_confirmation.status_code == 400

    accepted = client.post(
        f"/hosts/{HOST_ID}/revoke",
        data={
            "lifecycle_csrf_token": token,
            "confirmation": f"REVOKE {HOST_ID}",
        },
        follow_redirects=False,
    )
    assert accepted.status_code == 303
    assert accepted.headers["location"] == f"/hosts/{HOST_ID}"
    assert lifecycle.calls == [(HOST_ID, "cf-access:owner-sub")]

    non_owner, non_owner_lifecycle = _client(subject="reader-sub")
    blocked = non_owner.post(
        f"/hosts/{HOST_ID}/revoke",
        data={
            "lifecycle_csrf_token": token,
            "confirmation": f"REVOKE {HOST_ID}",
        },
        follow_redirects=False,
    )
    assert blocked.status_code == 403
    assert non_owner_lifecycle.calls == []


def test_host_revoke_is_allowed_as_audit_filter() -> None:
    client, _ = _client()
    response = client.get("/audit?operation=host_revoke")
    assert response.status_code == 200
