from __future__ import annotations

import html
import re

import pytest
from fastapi.testclient import TestClient

import sentinel_bs_hub.panel.routes as routes_module
from sentinel_bs_hub.panel.policy_security import PolicyManagerSecuritySettings
from sentinel_bs_hub.panel.routes import build_panel_app


HOST_ID = "host-alpha"


class _Registry:
    def __init__(
        self,
        status: str = "online",
        *,
        capabilities: list[str] | None = None,
        release_id: str | None = "a" * 40,
    ) -> None:
        self.status = status
        self.capabilities = ["heartbeat", "lifecycle_update"] if capabilities is None else capabilities
        self.release_id = release_id

    def public_hosts(self):
        return [
            {
                "host_id": HOST_ID,
                "hostname": "alpha.blackserv.eu",
                "label": "Alpha",
                "agent_version": "0.1.0",
                "status": self.status,
                "last_seen_at": None,
                "capabilities": list(self.capabilities),
                "capabilities_hash": "caps",
                "config_revision": 1,
                "telemetry": ({"release_id": self.release_id} if self.release_id else {}),
                "telemetry_updated_at": None,
            }
        ]


class _Jobs:
    def list_recent(self, *, host_id=None, limit=50):
        return []


class _Audit:
    def recent(self, *, host_id=None, operation=None, limit=100):
        return []


class _Operations:
    def __init__(self) -> None:
        self.actor: str | None = None
        self.service_calls: list[dict[str, str]] = []

    def with_actor(self, actor: str):
        self.actor = actor
        return self

    async def host_service(
        self,
        host_id: str,
        service: str,
        action: str,
        *,
        timeout_seconds: float = 30,
        operation_key: str | None = None,
    ):
        self.service_calls.append(
            {
                "host_id": host_id,
                "service": service,
                "action": action,
                "operation_key": operation_key or "",
                "actor": self.actor or "",
            }
        )
        return {"job_id": "job-restart", "status": "queued"}


class _Lifecycle:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.update_calls: list[dict[str, str]] = []

    async def revoke_host(self, host_id: str, *, actor: str) -> bool:
        self.calls.append((host_id, actor))
        return True

    async def update_host(
        self,
        host_id: str,
        *,
        release_id: str,
        archive_sha256: str,
        actor: str,
    ):
        self.update_calls.append(
            {
                "host_id": host_id,
                "release_id": release_id,
                "archive_sha256": archive_sha256,
                "actor": actor,
            }
        )
        return object()


class _SubjectMiddleware:
    def __init__(self, app, subject: str | None):
        self.app = app
        self.subject = subject

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and self.subject is not None:
            scope = dict(scope)
            scope["sentinel_bs.panel_subject"] = self.subject
        await self.app(scope, receive, send)


def _client(
    *,
    subject: str | None = "owner-sub",
    status: str = "online",
    capabilities: list[str] | None = None,
    default_origin: bool = True,
    operations: _Operations | None = None,
):
    lifecycle = _Lifecycle()
    security = PolicyManagerSecuritySettings(
        mode="enabled",
        public_origin="https://hub.example",
        owner_subjects=frozenset({"owner-sub"}),
        csrf_secret=b"c" * 32,
        signing_key_file=None,
    )
    app = build_panel_app(
        registry=_Registry(status, capabilities=capabilities),
        jobs=_Jobs(),
        audit=_Audit(),
        storage=None,
        policy_security=security,
        operations_service=operations,
        lifecycle_service=lifecycle,
    )
    return (
        TestClient(
            _SubjectMiddleware(app, subject),
            headers={"Origin": "https://hub.example"} if default_origin else {},
        ),
        lifecycle,
    )


def _csrf(text: str) -> str:
    match = re.search(r'name="lifecycle_csrf_token" value="([^"]+)"', text)
    assert match is not None
    return html.unescape(match.group(1))


def _restart_csrf(text: str) -> str:
    match = re.search(r'name="restart_csrf_token" value="([^"]+)"', text)
    assert match is not None
    return html.unescape(match.group(1))


def test_owner_active_host_gets_explicit_revoke_form() -> None:
    client, _ = _client()
    page = client.get(f"/hosts/{HOST_ID}")

    assert page.status_code == 200
    assert f'action="/hosts/{HOST_ID}/revoke"' in page.text
    assert 'id="decommission"' in page.text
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


def test_lifecycle_mutations_require_exact_single_configured_origin(monkeypatch) -> None:
    release_id = "b" * 40
    archive_sha256 = "c" * 64
    monkeypatch.setattr(routes_module, "running_release_id", lambda: release_id, raising=False)

    for path, confirmation, extra in (
        (f"/hosts/{HOST_ID}/revoke", f"REVOKE {HOST_ID}", {}),
        (
            f"/hosts/{HOST_ID}/update",
            f"UPDATE {HOST_ID}",
            {"archive_sha256": archive_sha256},
        ),
    ):
        for headers in (
            None,
            {"Origin": "https://evil.example"},
            [("Origin", "https://hub.example"), ("Origin", "https://hub.example")],
        ):
            client, lifecycle = _client(default_origin=False)
            token = _csrf(client.get(f"/hosts/{HOST_ID}").text)
            response = client.request(
                "POST",
                path,
                data={
                    "lifecycle_csrf_token": token,
                    "confirmation": confirmation,
                    **extra,
                },
                headers=headers,
                follow_redirects=False,
            )
            assert response.status_code == 403
            assert lifecycle.calls == []
            assert lifecycle.update_calls == []

        client, lifecycle = _client()
        token = _csrf(client.get(f"/hosts/{HOST_ID}").text)
        accepted = client.post(
            path,
            data={
                "lifecycle_csrf_token": token,
                "confirmation": confirmation,
                **extra,
            },
            headers={"Origin": "https://hub.example"},
            follow_redirects=False,
        )
        assert accepted.status_code == 303


def test_host_revoke_is_allowed_as_audit_filter() -> None:
    client, _ = _client()
    response = client.get("/audit?operation=host_revoke")
    assert response.status_code == 200


def test_owner_lifecycle_host_gets_update_form_for_running_hub_release(monkeypatch) -> None:
    monkeypatch.setattr(routes_module, "running_release_id", lambda: "b" * 40, raising=False)
    client, _ = _client()

    page = client.get(f"/hosts/{HOST_ID}")

    assert page.status_code == 200
    assert f'action="/hosts/{HOST_ID}/update"' in page.text
    assert 'id="lifecycle"' in page.text
    assert ("b" * 40) in page.text
    assert 'name="archive_sha256"' in page.text
    assert f'name="confirmation" placeholder="UPDATE {HOST_ID}"' in page.text


def test_update_form_is_hidden_without_capability_or_running_hub_release(monkeypatch) -> None:
    monkeypatch.setattr(routes_module, "running_release_id", lambda: "b" * 40, raising=False)
    without_capability, _ = _client(capabilities=[])
    assert f"/hosts/{HOST_ID}/update" not in without_capability.get(f"/hosts/{HOST_ID}").text

    monkeypatch.setattr(routes_module, "running_release_id", lambda: None, raising=False)
    without_release, _ = _client()
    assert f"/hosts/{HOST_ID}/update" not in without_release.get(f"/hosts/{HOST_ID}").text


def test_update_requires_owner_csrf_exact_confirmation_and_archive_sha(monkeypatch) -> None:
    release_id = "b" * 40
    archive_sha256 = "c" * 64
    monkeypatch.setattr(routes_module, "running_release_id", lambda: release_id, raising=False)
    client, lifecycle = _client()
    token = _csrf(client.get(f"/hosts/{HOST_ID}").text)

    wrong_confirmation = client.post(
        f"/hosts/{HOST_ID}/update",
        data={
            "lifecycle_csrf_token": token,
            "confirmation": "UPDATE",
            "archive_sha256": archive_sha256,
        },
        follow_redirects=False,
    )
    assert wrong_confirmation.status_code == 400

    invalid_hash = client.post(
        f"/hosts/{HOST_ID}/update",
        data={
            "lifecycle_csrf_token": token,
            "confirmation": f"UPDATE {HOST_ID}",
            "archive_sha256": "bad",
        },
        follow_redirects=False,
    )
    assert invalid_hash.status_code == 400

    accepted = client.post(
        f"/hosts/{HOST_ID}/update",
        data={
            "lifecycle_csrf_token": token,
            "confirmation": f"UPDATE {HOST_ID}",
            "archive_sha256": archive_sha256,
        },
        follow_redirects=False,
    )
    assert accepted.status_code == 303
    assert lifecycle.update_calls == [
        {
            "host_id": HOST_ID,
            "release_id": release_id,
            "archive_sha256": archive_sha256,
            "actor": "cf-access:owner-sub",
        }
    ]


def test_lifecycle_update_is_allowed_as_audit_filter() -> None:
    client, _ = _client()
    response = client.get("/audit?operation=lifecycle_update")
    assert response.status_code == 200


def test_credential_recover_is_allowed_as_audit_filter() -> None:
    client, _ = _client()
    response = client.get("/audit?operation=credential_recover")
    assert response.status_code == 200


@pytest.mark.parametrize(
    "operation",
    [
        "trust_rotate_attestation_stage",
        "trust_rotate_attestation_activate",
        "trust_rotate_abort",
    ],
)
def test_attestation_rotation_operations_are_allowed_as_audit_filters(operation: str) -> None:
    client, _ = _client()
    response = client.get(f"/audit?operation={operation}")
    assert response.status_code == 200


def test_non_owner_host_card_hides_mutation_affordances() -> None:
    operations = _Operations()
    owner, _ = _client(
        subject="owner-sub",
        capabilities=["heartbeat", "services", "lifecycle_update"],
        operations=operations,
    )
    reader, _ = _client(
        subject="reader-sub",
        capabilities=["heartbeat", "services", "lifecycle_update"],
        operations=_Operations(),
    )

    owner_page = owner.get("/")
    reader_page = reader.get("/")

    for label in ("Edit config", "Restart agent", "Revoke host"):
        assert label in owner_page.text
        assert label not in reader_page.text
    assert "Update agent" not in owner_page.text
    assert "Update agent" not in reader_page.text


def test_revoked_host_card_hides_lifecycle_mutation_affordances() -> None:
    client, _ = _client(
        status="revoked",
        capabilities=["heartbeat", "services", "lifecycle_update"],
        operations=_Operations(),
    )

    page = client.get("/")

    assert page.status_code == 200
    for label in ("Restart agent", "Update agent", "Revoke host"):
        assert label not in page.text


def test_restart_agent_requires_owner_origin_and_csrf() -> None:
    operations = _Operations()
    client, _ = _client(
        capabilities=["heartbeat", "services"],
        operations=operations,
    )
    page = client.get(f"/hosts/{HOST_ID}")
    token = _restart_csrf(page.text)

    bad_csrf = client.post(
        f"/hosts/{HOST_ID}/restart-agent",
        data={"restart_csrf_token": "bad"},
        follow_redirects=False,
    )
    assert bad_csrf.status_code == 403

    no_origin, _ = _client(
        capabilities=["heartbeat", "services"],
        operations=_Operations(),
        default_origin=False,
    )
    no_origin_token = _restart_csrf(no_origin.get(f"/hosts/{HOST_ID}").text)
    bad_origin = no_origin.post(
        f"/hosts/{HOST_ID}/restart-agent",
        data={"restart_csrf_token": no_origin_token},
        follow_redirects=False,
    )
    assert bad_origin.status_code == 403

    reader, _ = _client(
        subject="reader-sub",
        capabilities=["heartbeat", "services"],
        operations=_Operations(),
    )
    blocked = reader.post(
        f"/hosts/{HOST_ID}/restart-agent",
        data={"restart_csrf_token": token},
        follow_redirects=False,
    )
    assert blocked.status_code == 403
    assert operations.service_calls == []


def test_restart_agent_dispatches_only_sentinel_agent_restart() -> None:
    operations = _Operations()
    client, _ = _client(
        capabilities=["heartbeat", "services"],
        operations=operations,
    )
    token = _restart_csrf(client.get(f"/hosts/{HOST_ID}").text)

    response = client.post(
        f"/hosts/{HOST_ID}/restart-agent",
        data={"restart_csrf_token": token},
        follow_redirects=False,
    )

    assert response.status_code == 303
    assert response.headers["location"] == f"/hosts/{HOST_ID}"
    assert len(operations.service_calls) == 1
    call = operations.service_calls[0]
    assert call["host_id"] == HOST_ID
    assert call["service"] == "sentinel-agent"
    assert call["action"] == "restart"
    assert call["actor"] == "cf-access:owner-sub"
    assert call["operation_key"].startswith("panel-restart-")
