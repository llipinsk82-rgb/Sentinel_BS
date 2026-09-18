from __future__ import annotations

from dataclasses import replace
import html
import os
import json
import re
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from sentinel_bs_hub.panel.policy_backend import HubPolicyPanelBackend

from sentinel_bs_hub.panel.policy_security import PolicyManagerSecuritySettings
from sentinel_bs_hub.panel.policy_views import (
    PolicyApplyView,
    PolicyDiffRow,
    PolicyPanelSnapshot,
    PolicyReviewView,
)
from sentinel_bs_hub.panel.routes import build_panel_app
from sentinel_bs_shared.policy_control import PolicyDocumentV1


HOST_ID = "host-alpha"
DIGEST = "a" * 64
DESIRED_DIGEST = "b" * 64


class _Registry:
    def public_hosts(self):
        return [
            {
                "host_id": HOST_ID,
                "hostname": "alpha.blackserv.eu",
                "label": "Alpha",
                "agent_version": "0.2.0",
                "status": "online",
                "last_seen_at": None,
                "capabilities": ["exec", "read"],
                "capabilities_hash": "caps",
                "config_revision": 7,
            }
        ]


class _Jobs:
    def list_recent(self, *, host_id=None, limit=50):
        return []


class _Audit:
    def recent(self, *, host_id=None, operation=None, limit=100):
        return []


class _SubjectMiddleware:
    def __init__(self, app, subject: str | None):
        self.app = app
        self.subject = subject

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and self.subject is not None:
            scope = dict(scope)
            scope["sentinel_bs.panel_subject"] = self.subject
        await self.app(scope, receive, send)


class _Backend:
    def __init__(self, *, editable: bool = True, reason: str | None = None):
        self.snapshot_value = PolicyPanelSnapshot(
            host_id=HOST_ID,
            display_name="Alpha",
            policy=PolicyDocumentV1.model_validate(
                {
                    "allowed_commands": [
                        {
                            "command": "<img src=x onerror=alert(1)>",
                            "allowed_subcommands": ["--version"],
                            "privileged": False,
                        }
                    ],
                    "file_ops": {"paths": [{"path": "/opt/sandbox", "access": "rw"}]},
                    "services": {
                        "demo": {
                            "unit": "demo.service",
                            "actions": ["status", "restart"],
                            "privileged": False,
                        }
                    },
                    "features": {
                        "exec": True,
                        "script_run": False,
                        "files": True,
                        "services": True,
                        "git": False,
                        "heartbeat": True,
                    },
                    "limits": {
                        "max_timeout_seconds": 120,
                        "max_output_bytes": 65536,
                        "max_read_bytes": 262144,
                        "max_write_bytes": 262144,
                        "max_parallel_jobs": 2,
                        "job_cache_size": 128,
                    },
                }
            ),
            config_digest=DIGEST,
            config_revision=7,
            editable=editable,
            read_only_reason=reason,
            state="ready",
        )
        self.review_value = PolicyReviewView(
            review_id="00000000-0000-0000-0000-000000000111",
            host_id=HOST_ID,
            base_config_digest=DIGEST,
            desired_config_digest=DESIRED_DIGEST,
            risk="high_risk",
            confirmation_token="fixture-confirmation-token",
            diff=(
                PolicyDiffRow(
                    domain="commands",
                    action="add",
                    key="sudo",
                    before="Not allowed",
                    after="Privileged command",
                ),
            ),
        )
        self.apply_value = PolicyApplyView(status="conflict", observed_config_digest="c" * 64)
        self.review_calls = []
        self.apply_calls = []
        self.ack_calls = []

    async def snapshot(self, host_id: str) -> PolicyPanelSnapshot:
        assert host_id == HOST_ID
        return self.snapshot_value

    async def review(self, host_id: str, desired: PolicyDocumentV1, actor: str) -> PolicyReviewView:
        self.review_calls.append((host_id, desired, actor))
        return self.review_value

    async def get_review(self, review_id: str) -> PolicyReviewView | None:
        return self.review_value if review_id == self.review_value.review_id else None

    async def apply(
        self,
        host_id: str,
        review_id: str,
        actor: str,
        *,
        confirmation_token: str | None = None,
    ) -> PolicyApplyView:
        self.apply_calls.append((host_id, review_id, actor, confirmation_token))
        return self.apply_value

    async def acknowledge(self, host_id: str, apply_id: str, actor: str) -> bool:
        self.ack_calls.append((host_id, apply_id, actor))
        return True


def _security(tmp_path, *, enabled: bool = True) -> PolicyManagerSecuritySettings:
    if not enabled:
        return PolicyManagerSecuritySettings.from_values(mode="off")
    owners = tmp_path / "owners.json"
    owners.write_text('{"version":1,"subjects":["owner-sub"]}', encoding="utf-8")
    owners.chmod(0o640)
    csrf = tmp_path / "csrf.key"
    csrf.write_bytes(b"c" * 32)
    csrf.chmod(0o640)
    signing = tmp_path / "signing.key"
    signing.write_bytes(b"s" * 32)
    signing.chmod(0o640)
    return PolicyManagerSecuritySettings.from_values(
        mode="enabled",
        panel_auth_mode="cloudflare-access",
        public_origin="https://hub.example",
        owner_subjects_file=owners,
        csrf_secret_file=csrf,
        signing_key_file=signing,
        enforce_root_owner=False,
        expected_group_gid=os.getgid(),
    )


def _client(
    tmp_path,
    *,
    subject="owner-sub",
    enabled=True,
    editable=True,
    reason=None,
    raise_server_exceptions=True,
):
    backend = _Backend(editable=editable, reason=reason)
    app = build_panel_app(
        registry=_Registry(),
        jobs=_Jobs(),
        audit=_Audit(),
        storage=None,
        policy_security=_security(tmp_path, enabled=enabled),
        policy_backend=backend,
    )
    return TestClient(
        _SubjectMiddleware(app, subject),
        raise_server_exceptions=raise_server_exceptions,
    ), backend


def _csrf(response_text: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', response_text)
    assert match is not None
    return html.unescape(match.group(1))


def _desired_json(backend: _Backend) -> str:
    return json.dumps(
        backend.snapshot_value.policy.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
    )


def test_policy_mode_off_has_read_only_page_and_no_mutation_routes(tmp_path):
    client, _ = _client(tmp_path, enabled=False)
    page = client.get(f"/policy/{HOST_ID}/commands")
    assert page.status_code == 200
    assert "Policy Manager is disabled" in page.text
    assert client.post(f"/policy/{HOST_ID}/review").status_code in {404, 405}
    assert client.post(f"/policy/{HOST_ID}/apply").status_code in {404, 405}


def test_owner_policy_page_renders_compact_editor_and_escapes_hostile_values(tmp_path):
    client, _ = _client(tmp_path)
    response = client.get(f"/policy/{HOST_ID}/commands")
    assert response.status_code == 200
    assert "Policy version aaaaaaaa" in response.text
    assert "Config rev 7" in response.text
    assert "Commands" in response.text
    assert "Paths" in response.text
    assert "Services" in response.text
    assert "Capabilities" in response.text
    assert "Limits" in response.text
    assert "&lt;img src=x onerror=alert(1)&gt;" in response.text
    assert "<img src=x onerror=alert(1)>" not in response.text
    assert "Review changes" in response.text
    assert 'data-policy-editor="commands"' in response.text


def test_legacy_host_is_visible_but_read_only_with_reason(tmp_path):
    client, _ = _client(
        tmp_path,
        editable=False,
        reason="Agent does not support policy_manager_v1",
    )
    response = client.get(f"/policy/{HOST_ID}/paths")
    assert response.status_code == 200
    assert "Read only" in response.text
    assert "Agent does not support policy_manager_v1" in response.text
    assert "Review changes" not in response.text


def test_review_requires_owner_exact_origin_and_csrf(tmp_path):
    client, backend = _client(tmp_path)
    page = client.get(f"/policy/{HOST_ID}/commands")
    token = _csrf(page.text)
    body = {"csrf_token": token, "desired_policy_json": _desired_json(backend)}

    assert client.post(f"/policy/{HOST_ID}/review", data=body).status_code == 403
    assert (
        client.post(
            f"/policy/{HOST_ID}/review",
            data=body,
            headers={"Origin": "https://evil.example"},
        ).status_code
        == 403
    )

    non_owner, _ = _client(tmp_path, subject="not-owner")
    non_owner_page = non_owner.get(f"/policy/{HOST_ID}/commands")
    assert non_owner_page.status_code == 200
    assert "Read only" in non_owner_page.text
    assert (
        non_owner.post(
            f"/policy/{HOST_ID}/review",
            data=body,
            headers={"Origin": "https://hub.example"},
        ).status_code
        == 403
    )

    accepted = client.post(
        f"/policy/{HOST_ID}/review",
        data=body,
        headers={"Origin": "https://hub.example"},
    )
    assert accepted.status_code == 200
    assert backend.review_calls[0][2] == "cf-access:owner-sub"


def test_review_renders_authoritative_diff_and_high_risk_confirmation(tmp_path):
    client, backend = _client(tmp_path)
    page = client.get(f"/policy/{HOST_ID}/commands")
    token = _csrf(page.text)
    review = client.post(
        f"/policy/{HOST_ID}/review",
        data={"csrf_token": token, "desired_policy_json": _desired_json(backend)},
        headers={"Origin": "https://hub.example"},
    )
    assert review.status_code == 200
    assert "High-risk expansion" in review.text
    assert "sudo" in review.text
    assert "Not allowed" in review.text
    assert "Privileged command" in review.text
    assert 'data-initial-focus="cancel"' in review.text
    assert "Apply policy" in review.text


def test_apply_conflict_preserves_review_and_unknown_never_claims_applied(tmp_path):
    client, backend = _client(tmp_path)
    page = client.get(f"/policy/{HOST_ID}/commands")
    token = _csrf(page.text)

    conflict = client.post(
        f"/policy/{HOST_ID}/apply",
        data={
            "csrf_token": token,
            "review_id": backend.review_value.review_id,
            "confirmation": "confirmed",
            "confirmation_token": backend.review_value.confirmation_token,
        },
        headers={"Origin": "https://hub.example"},
    )
    assert conflict.status_code == 200
    assert 'data-policy-state="conflict"' in conflict.text
    assert "Policy changed since review" in conflict.text
    assert "Apply policy" in conflict.text
    assert "disabled" in conflict.text
    assert "Applied" not in conflict.text

    backend.apply_value = PolicyApplyView(status="unknown", observed_config_digest=None)
    unknown = client.post(
        f"/policy/{HOST_ID}/apply",
        data={
            "csrf_token": token,
            "review_id": backend.review_value.review_id,
            "confirmation": "confirmed",
            "confirmation_token": backend.review_value.confirmation_token,
        },
        headers={"Origin": "https://hub.example"},
    )
    assert unknown.status_code == 200
    assert 'data-policy-state="unknown"' in unknown.text
    assert "Apply outcome is unknown" in unknown.text
    assert "Applied" not in unknown.text


def test_owner_editor_exposes_structured_controls_for_every_policy_domain(tmp_path):
    client, _ = _client(tmp_path)
    expectations = {
        "commands": ("data-policy-command", "data-policy-subcommands", 'data-policy-add="command"'),
        "paths": ("data-policy-path", "data-policy-access", 'data-policy-add="path"'),
        "services": ("data-policy-service-name", "data-policy-service-unit", 'data-policy-add="service"'),
        "capabilities": ("data-policy-feature", "exec", "heartbeat"),
        "limits": ("data-policy-limit", "max_parallel_jobs", "max_timeout_seconds"),
    }
    for domain, markers in expectations.items():
        response = client.get(f"/policy/{HOST_ID}/{domain}")
        assert response.status_code == 200
        for marker in markers:
            assert marker in response.text


def test_policy_editor_js_serializes_structured_draft_before_review() -> None:
    from pathlib import Path

    script = (
        Path(__file__).resolve().parents[1]
        / "hub"
        / "sentinel_bs_hub"
        / "panel"
        / "static"
        / "panel.js"
    ).read_text(encoding="utf-8")
    assert "syncPolicyDraft" in script
    assert "JSON.parse" in script
    assert "data-policy-add" in script
    assert "data-policy-remove" in script
    assert "data-policy-limit" in script
    assert "Object.create(null)" in script
    assert "seenServiceNames.has(name)" in script
    assert "Object.defineProperty(services, name" in script
    assert "Duplicate service name" in script
    assert "syncPolicyDraft(form)" in script
    assert "catch (error)" in script
    assert "event.preventDefault()" in script
    assert "form.reportValidity()" in script
    assert "setCustomValidity('')" in script
    assert "data-policy-service-name" in script


def test_applied_state_updates_trusted_policy_version_oob(tmp_path):
    client, backend = _client(tmp_path)
    page = client.get(f"/policy/{HOST_ID}/commands")
    token = _csrf(page.text)
    backend.apply_value = PolicyApplyView(status="applied", observed_config_digest="d" * 64)
    response = client.post(
        f"/policy/{HOST_ID}/apply",
        data={
            "csrf_token": token,
            "review_id": backend.review_value.review_id,
            "confirmation": "confirmed",
            "confirmation_token": backend.review_value.confirmation_token,
        },
        headers={"Origin": "https://hub.example"},
    )
    assert response.status_code == 200
    assert 'id="policy-version"' in response.text
    assert 'hx-swap-oob="outerHTML"' in response.text
    assert "Policy version dddddddd" in response.text


@pytest.mark.asyncio
async def test_hub_backend_snapshot_is_read_only_while_durable_apply_incident_is_active():
    policy = _Backend().snapshot_value.policy

    class _Storage:
        def get_active_policy_apply_for_host(self, host_id: str):
            assert host_id == HOST_ID
            return SimpleNamespace(status="unknown")

    class _Service:
        storage = _Storage()

        async def attest(self, host_id: str):
            assert host_id == HOST_ID
            return SimpleNamespace(policy_document=policy, config_digest=DIGEST)

    backend = HubPolicyPanelBackend(_Service(), _Registry())
    snapshot = await backend.snapshot(HOST_ID)

    assert snapshot.editable is False
    assert snapshot.state == "unknown"
    assert snapshot.read_only_reason is not None
    assert "active policy apply" in snapshot.read_only_reason.lower()


def test_active_policy_incident_blocks_forged_review_post(tmp_path):
    client, backend = _client(tmp_path)
    initial = client.get(f"/policy/{HOST_ID}/commands")
    token = _csrf(initial.text)

    backend.snapshot_value = replace(
        backend.snapshot_value,
        editable=False,
        read_only_reason="Active policy apply is unresolved (unknown)",
        state="unknown",
    )

    page = client.get(f"/policy/{HOST_ID}/commands")
    assert page.status_code == 200
    assert "Active policy apply is unresolved" in page.text
    assert "Review changes" not in page.text

    response = client.post(
        f"/policy/{HOST_ID}/review",
        data={"csrf_token": token, "desired_policy_json": _desired_json(backend)},
        headers={"Origin": "https://hub.example"},
    )
    assert response.status_code == 409
    assert backend.review_calls == []

    apply_response = client.post(
        f"/policy/{HOST_ID}/apply",
        data={
            "csrf_token": token,
            "review_id": backend.review_value.review_id,
            "confirmation": "confirmed",
            "confirmation_token": backend.review_value.confirmation_token,
        },
        headers={"Origin": "https://hub.example"},
    )
    assert apply_response.status_code == 409
    assert backend.apply_calls == []


def test_owner_ack_requires_owner_origin_and_csrf_then_unlocks_incident(tmp_path):
    client, backend = _client(tmp_path)
    backend.snapshot_value = replace(
        backend.snapshot_value,
        editable=False,
        read_only_reason="Reconciled apply requires owner acknowledgement",
        state="applied_after_unknown_awaiting_owner_ack",
        active_apply_id="apply-awaiting-ack",
    )

    page = client.get(f"/policy/{HOST_ID}/commands")
    assert page.status_code == 200
    assert "Acknowledge reconciled apply" in page.text
    token = _csrf(page.text)

    bad_origin = client.post(
        f"/policy/{HOST_ID}/ack",
        data={"csrf_token": token, "apply_id": "apply-awaiting-ack", "domain": "commands"},
        headers={"Origin": "https://evil.example"},
        follow_redirects=False,
    )
    assert bad_origin.status_code == 403
    assert backend.ack_calls == []

    bad_csrf = client.post(
        f"/policy/{HOST_ID}/ack",
        data={"csrf_token": "invalid", "apply_id": "apply-awaiting-ack", "domain": "commands"},
        headers={"Origin": "https://hub.example"},
        follow_redirects=False,
    )
    assert bad_csrf.status_code == 403
    assert backend.ack_calls == []

    accepted = client.post(
        f"/policy/{HOST_ID}/ack",
        data={"csrf_token": token, "apply_id": "apply-awaiting-ack", "domain": "commands"},
        headers={"Origin": "https://hub.example"},
        follow_redirects=False,
    )
    assert accepted.status_code == 303
    assert accepted.headers["location"].endswith(f"/policy/{HOST_ID}/commands")
    assert backend.ack_calls == [
        (HOST_ID, "apply-awaiting-ack", "cf-access:owner-sub")
    ]


def test_divergent_conflict_hold_exposes_explicit_owner_resolution(tmp_path):
    client, backend = _client(tmp_path)
    backend.snapshot_value = replace(
        backend.snapshot_value,
        editable=False,
        read_only_reason="Reconciliation conflict requires owner resolution",
        state="conflict_after_unknown_awaiting_owner_resolution",
        active_apply_id="apply-conflict-hold",
    )

    page = client.get(f"/policy/{HOST_ID}/commands")
    assert page.status_code == 200
    assert "Resolve reconciliation conflict" in page.text
    token = _csrf(page.text)

    accepted = client.post(
        f"/policy/{HOST_ID}/ack",
        data={
            "csrf_token": token,
            "apply_id": "apply-conflict-hold",
            "domain": "commands",
        },
        headers={"Origin": "https://hub.example"},
        follow_redirects=False,
    )
    assert accepted.status_code == 303
    assert backend.ack_calls == [
        (HOST_ID, "apply-conflict-hold", "cf-access:owner-sub")
    ]



def test_owner_can_resolve_divergent_reconciliation_conflict(tmp_path):
    client, backend = _client(tmp_path)
    backend.snapshot_value = replace(
        backend.snapshot_value,
        editable=False,
        read_only_reason="Reconciliation conflict requires owner resolution",
        state="conflict_after_unknown_awaiting_owner_resolution",
        active_apply_id="apply-divergent",
    )

    page = client.get(f"/policy/{HOST_ID}/commands")
    assert page.status_code == 200
    assert "Resolve reconciliation conflict" in page.text
    token = _csrf(page.text)

    accepted = client.post(
        f"/policy/{HOST_ID}/ack",
        data={
            "csrf_token": token,
            "apply_id": "apply-divergent",
            "domain": "commands",
        },
        headers={"Origin": "https://hub.example"},
        follow_redirects=False,
    )
    assert accepted.status_code == 303
    assert accepted.headers["location"].endswith(f"/policy/{HOST_ID}/commands")
    assert backend.ack_calls == [
        (HOST_ID, "apply-divergent", "cf-access:owner-sub")
    ]

def test_review_returns_422_for_rollback_incompatible_policy(tmp_path):
    from sentinel_bs_hub.policy_control import PolicyRollbackCompatibilityError

    client, backend = _client(tmp_path, raise_server_exceptions=False)

    async def reject_review(host_id: str, desired: PolicyDocumentV1, actor: str):
        raise PolicyRollbackCompatibilityError(
            "policy is not compatible with supported rollback target"
        )

    backend.review = reject_review
    page = client.get(f"/policy/{HOST_ID}/commands")
    token = _csrf(page.text)
    response = client.post(
        f"/policy/{HOST_ID}/review",
        data={"csrf_token": token, "desired_policy_json": _desired_json(backend)},
        headers={"Origin": "https://hub.example"},
    )

    assert response.status_code == 422
    assert response.json()["detail"] == "policy not compatible with supported rollback target"
