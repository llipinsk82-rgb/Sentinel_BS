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
    POLICY_DOMAINS,
    PolicyApplyView,
    PolicyDiffRow,
    PolicyPanelSnapshot,
    PolicyReviewView,
)
from sentinel_bs_hub.panel.routes import build_panel_app
from sentinel_bs_shared.policy_control import AgentConfigV1, PolicyDocumentV1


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
        self.snapshot_value = replace(
            self.snapshot_value,
            config=AgentConfigV1.model_validate(
                {
                    **self.snapshot_value.policy.model_dump(mode="json"),
                    "agent": {"label": "Alpha"},
                    "playbooks": {
                        "health": {
                            "description": "Inspect host health.",
                            "when": "Health is requested.",
                            "steps": ["Run hostname."],
                        }
                    },
                    "security": {
                        "trusted_fetch_hosts": ["github.com"],
                        "file_url_timeout_seconds": 15,
                    },
                }
            ),
        )
        self.review_value = PolicyReviewView(
            review_id="00000000-0000-0000-0000-000000000111",
            host_id=HOST_ID,
            base_config_digest=DIGEST,
            desired_config_digest=DESIRED_DIGEST,
            risk="high_risk",
            confirmation_token="fixture-confirmation-token",
            rollback_available=True,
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
        self.review_config_calls = []
        self.rollback_review_calls = []
        self.apply_calls = []
        self.ack_calls = []

    async def snapshot(
        self, host_id: str, *, allow_runtime_config: bool = False
    ) -> PolicyPanelSnapshot:
        assert host_id == HOST_ID
        return self.snapshot_value

    async def review(self, host_id: str, desired: PolicyDocumentV1, actor: str) -> PolicyReviewView:
        self.review_calls.append((host_id, desired, actor))
        return self.review_value

    async def review_config(self, host_id: str, desired: AgentConfigV1, actor: str) -> PolicyReviewView:
        self.review_config_calls.append((host_id, desired, actor))
        return self.review_value

    async def review_rollback(self, host_id: str, source_review_id: str, actor: str) -> PolicyReviewView:
        self.rollback_review_calls.append((host_id, source_review_id, actor))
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


def test_policy_mode_off_has_read_only_canonical_config_and_no_mutation_routes(tmp_path):
    client, backend = _client(tmp_path, enabled=False)
    page = client.get(f"/hosts/{HOST_ID}/config/edit")
    assert page.status_code == 200
    assert "Policy Manager is disabled" in page.text
    assert "Save config" not in page.text
    assert 'name="desired_config_yaml"' not in page.text
    assert "View config" in page.text

    legacy = client.get(f"/policy/{HOST_ID}/commands", follow_redirects=False)
    assert legacy.status_code == 307
    assert legacy.headers["location"].endswith(f"/hosts/{HOST_ID}/config/edit")
    assert client.post(f"/policy/{HOST_ID}/review").status_code in {404, 405}
    assert client.post(f"/policy/{HOST_ID}/apply").status_code in {404, 405}


def test_view_config_renders_human_summary_without_default_noise(tmp_path):
    client, _ = _client(tmp_path)
    response = client.get(f"/hosts/{HOST_ID}/config")
    assert response.status_code == 200
    for heading in ("Available commands", "Allowed paths", "Managed services", "Playbooks"):
        assert heading in response.text
    assert "&lt;img src=x onerror=alert(1)&gt;" in response.text
    assert "<img src=x onerror=alert(1)>" not in response.text
    assert "/opt/sandbox" in response.text
    assert "read / write" in response.text
    assert "demo.service" in response.text
    assert "Inspect host health." in response.text
    for heading in ("Features", "Limits", "Security"):
        assert f">{heading}<" not in response.text


def test_edit_config_is_one_yaml_surface_with_review_and_cancel(tmp_path):
    client, _ = _client(tmp_path)
    response = client.get(f"/hosts/{HOST_ID}/config/edit")
    assert response.status_code == 200
    assert "Edit config — Alpha" in response.text
    assert response.text.count('name="desired_config_yaml"') == 1
    assert "&lt;img src=x onerror=alert(1)&gt;" in response.text
    assert "<img src=x onerror=alert(1)>" not in response.text
    assert "Save config" in response.text
    assert "Cancel" in response.text
    assert "Save opens a review of the proposed changes" in response.text
    assert 'data-config-yaml' in response.text
    assert 'class="config-meta"' not in response.text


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
    assert "Save config" not in response.text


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


def test_canonical_editor_replaces_structured_policy_domains(tmp_path):
    client, _ = _client(tmp_path)
    response = client.get(f"/hosts/{HOST_ID}/config/edit")
    assert response.status_code == 200
    assert 'name="desired_config_yaml"' in response.text
    assert "allowed_commands:" in response.text
    assert "file_ops:" in response.text
    assert "services:" in response.text
    assert "playbooks:" in response.text
    assert "security:" in response.text
    assert "# COMMANDS" not in response.text
    assert "# Example - remove # to enable:" not in response.text
    for marker in (
        "data-policy-command",
        "data-policy-path",
        "data-policy-service-name",
        "data-policy-feature",
        "data-policy-limit",
        "data-policy-playbook-name",
        "data-policy-trusted-fetch-hosts",
        "data-policy-add",
    ):
        assert marker not in response.text


def test_panel_js_has_no_structured_policy_editor_code() -> None:
    from pathlib import Path

    script = (
        Path(__file__).resolve().parents[1]
        / "hub"
        / "sentinel_bs_hub"
        / "panel"
        / "static"
        / "panel.js"
    ).read_text(encoding="utf-8")
    for marker in (
        "syncPolicyDraft",
        "data-policy-add",
        "data-policy-remove",
        "data-policy-limit",
        "data-policy-service-name",
        "data-policy-playbook-name",
        "data-policy-trusted-fetch-hosts",
        "data-dirty-policy",
    ):
        assert marker not in script
    assert "data-config-form" in script
    assert "data-dirty-config" in script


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


@pytest.mark.asyncio
async def test_owner_runtime_config_fallback_can_edit_without_root_attestation():
    config = _Backend().snapshot_value.config

    class _Storage:
        def get_active_policy_apply_for_host(self, host_id: str):
            return None

    class _Sessions:
        async def request_runtime_config(self, host_id: str):
            assert host_id == HOST_ID
            return SimpleNamespace(config=config)

    class _Service:
        storage = _Storage()
        sessions = _Sessions()

        async def attest(self, host_id: str):
            from sentinel_bs_hub.policy_control import PolicyControlUnavailable
            raise PolicyControlUnavailable("policy trust unavailable")

    backend = HubPolicyPanelBackend(_Service(), _Registry())
    hidden = await backend.snapshot(HOST_ID)
    shown = await backend.snapshot(HOST_ID, allow_runtime_config=True)

    assert hidden.config is None
    assert shown.config == config
    assert shown.runtime_config_unattested is True
    assert shown.editable is True
    assert shown.read_only_reason is None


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
    assert "Save config" not in page.text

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
    assert accepted.headers["location"].endswith(f"/hosts/{HOST_ID}/config/edit")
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
    assert accepted.headers["location"].endswith(f"/hosts/{HOST_ID}/config/edit")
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


@pytest.mark.asyncio
async def test_hub_backend_snapshot_exposes_full_root_attested_config_document():
    from sentinel_bs_shared.policy_control import AgentConfigV1

    config = AgentConfigV1.model_validate(
        {
            "agent": {"label": "Alpha"},
            "allowed_commands": ["hostname"],
            "features": {"exec": True, "heartbeat": True},
            "playbooks": {
                "inspect_host_health": {
                    "description": "Inspect host health.",
                    "when": "Health diagnostics are requested.",
                    "steps": ["Run uptime."],
                }
            },
            "security": {"trusted_fetch_hosts": [], "file_url_timeout_seconds": 15},
        }
    )

    class _Storage:
        def get_active_policy_apply_for_host(self, host_id: str):
            assert host_id == HOST_ID
            return None

    class _Service:
        storage = _Storage()

        async def attest(self, host_id: str):
            assert host_id == HOST_ID
            return SimpleNamespace(
                config_document=config,
                policy_document=config.policy_document(),
                config_digest=DIGEST,
            )

    snapshot = await HubPolicyPanelBackend(_Service(), _Registry()).snapshot(HOST_ID)

    assert snapshot.config is config
    assert snapshot.policy == config.policy_document()
    assert "inspect_host_health" in snapshot.config.playbooks
    assert snapshot.config.security.file_url_timeout_seconds == 15


def test_policy_manager_v2_domains_include_full_config_surfaces():
    from sentinel_bs_hub.panel.policy_views import POLICY_DOMAINS

    assert "playbooks" in POLICY_DOMAINS
    assert "security" in POLICY_DOMAINS
    assert "advanced" in POLICY_DOMAINS


def test_advanced_yaml_renders_and_reviews_full_authoritative_config(tmp_path):
    import yaml

    client, backend = _client(tmp_path)
    page = client.get(f"/policy/{HOST_ID}/advanced")

    assert page.status_code == 200
    assert 'data-config-yaml' in page.text
    assert "playbooks:" in page.text
    assert "security:" in page.text
    token = _csrf(page.text)
    desired = backend.snapshot_value.config.model_copy(
        update={
            "security": backend.snapshot_value.config.security.model_copy(
                update={"trusted_fetch_hosts": ("github.com", "pypi.org")}
            )
        }
    )
    raw_yaml = yaml.safe_dump(
        desired.model_dump(mode="json"),
        sort_keys=True,
        allow_unicode=True,
    )

    review = client.post(
        f"/policy/{HOST_ID}/review",
        data={"csrf_token": token, "desired_config_yaml": raw_yaml},
        headers={"Origin": "https://hub.example"},
    )

    assert review.status_code == 200
    assert backend.review_config_calls
    assert backend.review_config_calls[0][1] == desired
    assert backend.review_config_calls[0][2] == "cf-access:owner-sub"


def test_advanced_yaml_rejects_invalid_full_config(tmp_path):
    client, _ = _client(tmp_path)
    page = client.get(f"/policy/{HOST_ID}/advanced")
    token = _csrf(page.text)

    response = client.post(
        f"/policy/{HOST_ID}/review",
        data={
            "csrf_token": token,
            "desired_config_yaml": "agent:\n  label: Alpha\nunknown_field: true\n",
        },
        headers={"Origin": "https://hub.example"},
    )

    assert response.status_code == 422
    assert response.json()["detail"] == "invalid config"


def test_structured_playbooks_and_security_review_full_config(tmp_path):
    client, backend = _client(tmp_path)
    page = client.get(f"/policy/{HOST_ID}/security")
    token = _csrf(page.text)
    desired = backend.snapshot_value.config.model_copy(
        update={
            "security": backend.snapshot_value.config.security.model_copy(
                update={"trusted_fetch_hosts": ("github.com", "pypi.org")}
            )
        }
    )

    response = client.post(
        f"/policy/{HOST_ID}/review",
        data={
            "csrf_token": token,
            "desired_config_json": desired.model_dump_json(exclude_none=False),
        },
        headers={"Origin": "https://hub.example"},
    )

    assert response.status_code == 200
    assert backend.review_config_calls
    assert backend.review_config_calls[0][1] == desired
    assert backend.review_config_calls[0][2] == "cf-access:owner-sub"


def test_config_editor_uses_yaml_without_hidden_structured_json_frontend() -> None:
    from pathlib import Path

    script = (
        Path(__file__).resolve().parents[1]
        / "hub"
        / "sentinel_bs_hub"
        / "panel"
        / "static"
        / "panel.js"
    ).read_text(encoding="utf-8")
    assert 'textarea[name="desired_config_json"]' not in script
    assert "draft.playbooks" not in script
    assert "draft.security.trusted_fetch_hosts" not in script
    assert "data-config-form" in script


def test_applied_full_config_review_exposes_rollback_review_action(tmp_path):
    client, backend = _client(tmp_path)
    page = client.get(f"/policy/{HOST_ID}/advanced")
    token = _csrf(page.text)
    backend.apply_value = PolicyApplyView(status="applied", observed_config_digest="d" * 64)

    applied = client.post(
        f"/policy/{HOST_ID}/apply",
        data={
            "csrf_token": token,
            "review_id": backend.review_value.review_id,
            "confirmation": "confirmed",
            "confirmation_token": backend.review_value.confirmation_token,
        },
        headers={"Origin": "https://hub.example"},
    )

    assert applied.status_code == 200
    assert "Review rollback" in applied.text
    assert f'hx-post="/policy/{HOST_ID}/rollback/review"' in applied.text
    assert f'name="source_review_id" value="{backend.review_value.review_id}"' in applied.text


def test_rollback_review_requires_owner_csrf_origin_and_uses_backend(tmp_path):
    client, backend = _client(tmp_path)
    page = client.get(f"/policy/{HOST_ID}/advanced")
    token = _csrf(page.text)

    response = client.post(
        f"/policy/{HOST_ID}/rollback/review",
        data={
            "csrf_token": token,
            "source_review_id": backend.review_value.review_id,
        },
        headers={"Origin": "https://hub.example"},
    )

    assert response.status_code == 200
    assert backend.rollback_review_calls == [
        (HOST_ID, backend.review_value.review_id, "cf-access:owner-sub")
    ]
    assert "Review policy changes" in response.text

    rejected = client.post(
        f"/policy/{HOST_ID}/rollback/review",
        data={
            "csrf_token": token,
            "source_review_id": backend.review_value.review_id,
        },
        headers={"Origin": "https://evil.example"},
    )
    assert rejected.status_code == 403


def test_structured_and_advanced_yaml_full_config_have_same_canonical_digest(tmp_path):
    import yaml
    from sentinel_bs_shared.policy_control import sha256_digest

    client, backend = _client(tmp_path)
    desired = backend.snapshot_value.config.model_copy(
        update={
            "security": backend.snapshot_value.config.security.model_copy(
                update={"trusted_fetch_hosts": ("github.com", "pypi.org")}
            )
        }
    )

    structured_page = client.get(f"/policy/{HOST_ID}/security")
    structured = client.post(
        f"/policy/{HOST_ID}/review",
        data={
            "csrf_token": _csrf(structured_page.text),
            "desired_config_json": desired.model_dump_json(exclude_none=False),
        },
        headers={"Origin": "https://hub.example"},
    )
    assert structured.status_code == 200
    structured_config = backend.review_config_calls[-1][1]

    advanced_page = client.get(f"/policy/{HOST_ID}/advanced")
    advanced = client.post(
        f"/policy/{HOST_ID}/review",
        data={
            "csrf_token": _csrf(advanced_page.text),
            "desired_config_yaml": yaml.safe_dump(
                desired.model_dump(mode="json", exclude_none=False),
                sort_keys=True,
                allow_unicode=True,
            ),
        },
        headers={"Origin": "https://hub.example"},
    )
    assert advanced.status_code == 200
    advanced_config = backend.review_config_calls[-1][1]

    assert structured_config == advanced_config == desired
    assert sha256_digest(structured_config) == sha256_digest(advanced_config)


@pytest.mark.parametrize(
    "raw_yaml",
    [
        "agent:\n  label: Alpha\nsecurity:\n  trusted_fetch_hosts: [github.com]\nsecurity:\n  trusted_fetch_hosts: [pypi.org]\n",
        "agent:\n  label: Alpha\nservices:\n  demo:\n    unit: demo.service\n    actions: [explode]\n    privileged: false\n",
    ],
)
def test_advanced_yaml_fails_closed_on_duplicate_keys_and_runtime_invalid_values(tmp_path, raw_yaml):
    client, _ = _client(tmp_path)
    page = client.get(f"/policy/{HOST_ID}/advanced")

    response = client.post(
        f"/policy/{HOST_ID}/review",
        data={
            "csrf_token": _csrf(page.text),
            "desired_config_yaml": raw_yaml,
        },
        headers={"Origin": "https://hub.example"},
    )

    assert response.status_code == 422
    assert response.json()["detail"] == "invalid config"


def test_applied_legacy_review_does_not_offer_unavailable_rollback(tmp_path):
    client, backend = _client(tmp_path)
    backend.review_value = replace(backend.review_value, rollback_available=False)
    backend.apply_value = PolicyApplyView(status="applied", observed_config_digest="d" * 64)
    page = client.get(f"/policy/{HOST_ID}/commands")

    response = client.post(
        f"/policy/{HOST_ID}/apply",
        data={
            "csrf_token": _csrf(page.text),
            "review_id": backend.review_value.review_id,
            "confirmation": "confirmed",
            "confirmation_token": backend.review_value.confirmation_token,
        },
        headers={"Origin": "https://hub.example"},
    )

    assert response.status_code == 200
    assert "Review rollback" not in response.text


@pytest.mark.parametrize("domain", ["commands", "paths", "services", "capabilities", "limits"])
def test_legacy_structured_domains_redirect_to_single_yaml_editor(tmp_path, domain):
    client, _ = _client(tmp_path)
    response = client.get(f"/policy/{HOST_ID}/{domain}", follow_redirects=False)
    assert response.status_code == 307
    assert response.headers["location"].endswith(f"/hosts/{HOST_ID}/config/edit")


def test_canonical_config_page_has_no_policy_domain_navigation(tmp_path):
    client, _ = _client(tmp_path)
    page = client.get(f"/hosts/{HOST_ID}/config/edit")

    assert page.status_code == 200
    for domain in POLICY_DOMAINS:
        assert f'/policy/{HOST_ID}/{domain}' not in page.text
    assert 'name="desired_config_yaml"' in page.text


def test_policy_page_persistently_exposes_rollback_for_current_applied_v2_review(tmp_path):
    client, backend = _client(tmp_path)
    backend.snapshot_value = replace(
        backend.snapshot_value,
        rollback_source_review_id=backend.review_value.review_id,
    )

    page = client.get(f"/policy/{HOST_ID}/commands")

    assert page.status_code == 200
    assert "Review rollback" in page.text
    assert f'hx-post="/policy/{HOST_ID}/rollback/review"' in page.text
    assert f'name="source_review_id" value="{backend.review_value.review_id}"' in page.text


@pytest.mark.asyncio
async def test_backend_exposes_rollback_only_when_latest_applied_v2_digest_is_current():
    config = _Backend().snapshot_value.config
    assert config is not None

    class _Storage:
        def get_active_policy_apply_for_host(self, host_id: str):
            assert host_id == HOST_ID
            return None

        def get_latest_applied_v2_review_for_host(self, host_id: str):
            assert host_id == HOST_ID
            return SimpleNamespace(
                review_id="00000000-0000-0000-0000-000000000222",
                desired_config_digest=DIGEST,
            )

    class _Service:
        storage = _Storage()

        async def attest(self, host_id: str):
            assert host_id == HOST_ID
            return SimpleNamespace(
                config_document=config,
                policy_document=config.policy_document(),
                config_digest=DIGEST,
            )

    snapshot = await HubPolicyPanelBackend(_Service(), _Registry()).snapshot(HOST_ID)
    assert snapshot.rollback_source_review_id == "00000000-0000-0000-0000-000000000222"

    _Service.storage.get_latest_applied_v2_review_for_host = lambda _host_id: SimpleNamespace(
        review_id="00000000-0000-0000-0000-000000000333",
        desired_config_digest="f" * 64,
    )
    stale = await HubPolicyPanelBackend(_Service(), _Registry()).snapshot(HOST_ID)
    assert stale.rollback_source_review_id is None


def test_canonical_config_page_uses_simple_host_config_shell(tmp_path):
    client, _ = _client(tmp_path)
    page = client.get(f"/hosts/{HOST_ID}/config/edit")

    assert page.status_code == 200
    assert "← Back to host" in page.text
    assert f'href="/hosts/{HOST_ID}"' in page.text
    assert "Edit config — Alpha" in page.text
    assert "Save opens a review of the proposed changes" in page.text
    assert "Policy version" not in page.text
    assert 'name="desired_config_yaml"' in page.text
    assert "Overview" not in page.text
    assert 'aria-current="page">Policy</a>' not in page.text
    for domain in POLICY_DOMAINS:
        assert f'/policy/{HOST_ID}/{domain}' not in page.text


def test_canonical_config_view_is_summary_and_edit_is_one_yaml_surface(tmp_path):
    client, backend = _client(tmp_path)

    view = client.get(f"/hosts/{HOST_ID}/config")
    assert view.status_code == 200
    assert "View config — Alpha" in view.text
    assert "Available commands" in view.text
    assert "Allowed paths" in view.text
    assert "Managed services" in view.text
    assert "Playbooks" in view.text
    assert '<textarea name="desired_config_yaml"' not in view.text
    assert "allowed_commands:" in view.text
    assert "# - rm " in view.text
    assert "Policy version" not in view.text

    edit = client.get(f"/hosts/{HOST_ID}/config/edit")
    assert edit.status_code == 200
    assert "Edit config — Alpha" in edit.text
    assert edit.text.count('name="desired_config_yaml"') == 1
    assert "Save config" in edit.text
    assert "Cancel" in edit.text
    assert "allowed_commands:" in edit.text
    assert "# COMMANDS" not in edit.text
    assert backend.snapshot_value.config.agent.label == "Alpha"


def test_canonical_config_is_read_only_for_non_owner_and_legacy_host(tmp_path):
    non_owner, _ = _client(tmp_path, subject="not-owner")
    page = non_owner.get(f"/hosts/{HOST_ID}/config/edit")
    assert page.status_code == 200
    assert "Your account has read-only access" in page.text
    assert 'name="desired_config_yaml"' not in page.text


def test_unattested_runtime_config_is_visible_to_owner_as_read_only_yaml(tmp_path):
    client, backend = _client(tmp_path, editable=False)
    backend.snapshot_value = replace(
        backend.snapshot_value,
        policy=None,
        config_digest=None,
        read_only_reason="Runtime config is shown without root attestation; editing requires root-attested policy state",
        runtime_config_unattested=True,
    )
    view = client.get(f"/hosts/{HOST_ID}/config")
    edit = client.get(f"/hosts/{HOST_ID}/config/edit")

    assert "Runtime configuration (not root-attested)" in view.text
    assert "allowed_commands:" in view.text
    assert "editing requires root-attested" in view.text
    assert 'name="desired_config_yaml"' not in edit.text
    assert "Save config" not in edit.text

    legacy, _ = _client(
        tmp_path,
        editable=False,
        reason="Agent does not support policy_manager_v1",
    )
    page = legacy.get(f"/hosts/{HOST_ID}/config/edit")
    assert page.status_code == 200
    assert "Agent does not support policy_manager_v1" in page.text
    assert 'name="desired_config_yaml"' not in page.text


def test_all_legacy_policy_gets_redirect_to_canonical_config_edit(tmp_path):
    client, _ = _client(tmp_path)
    for domain in POLICY_DOMAINS:
        response = client.get(f"/policy/{HOST_ID}/{domain}", follow_redirects=False)
        assert response.status_code == 307
        assert response.headers["location"].endswith(f"/hosts/{HOST_ID}/config/edit")

    index = client.get("/policy", follow_redirects=False)
    assert index.status_code == 307
    assert index.headers["location"].endswith(f"/hosts/{HOST_ID}/config/edit")


def test_htmx_invalid_config_returns_inline_validation_without_echoing_as_html(tmp_path):
    client, _ = _client(tmp_path)
    page = client.get(f"/hosts/{HOST_ID}/config/edit")
    token = _csrf(page.text)
    raw = "agent:\n  label: Alpha\nunknown_field: <script>alert(1)</script>\n"

    response = client.post(
        f"/policy/{HOST_ID}/review",
        data={"csrf_token": token, "desired_config_yaml": raw},
        headers={
            "Origin": "https://hub.example",
            "HX-Request": "true",
        },
    )
    assert response.status_code == 422
    assert "Config validation failed" in response.text
    assert "<script>alert(1)</script>" not in response.text


def test_non_htmx_invalid_config_keeps_existing_422_json_contract(tmp_path):
    client, _ = _client(tmp_path)
    page = client.get(f"/hosts/{HOST_ID}/config/edit")
    response = client.post(
        f"/policy/{HOST_ID}/review",
        data={
            "csrf_token": _csrf(page.text),
            "desired_config_yaml": "agent:\n  label: Alpha\nunknown_field: true\n",
        },
        headers={"Origin": "https://hub.example"},
    )
    assert response.status_code == 422
    assert response.json()["detail"] == "invalid config"


@pytest.mark.parametrize("writable", [True, False])
@pytest.mark.parametrize("typed", [False, True])
def test_windows_yaml_native_view_and_owner_save(tmp_path, writable, typed):
    from sentinel_bs_shared.protocol import WindowsRuntimeConfigV1, WindowsManagedRuntimeConfigV1, RuntimeConfigSaveResultPayloadV1
    from sentinel_bs_shared.windows_config import parse_windows_config_yaml
    from uuid import uuid4
    import hashlib
    raw = r"allowed_commands: ['C:\Program Files\GitHub CLI\gh.exe']"
    desired = raw + "\nfeatures: {exec: true}"
    client, backend = _client(tmp_path)
    backend.snapshot_value = replace(backend.snapshot_value, policy=None,
        config=WindowsRuntimeConfigV1(yaml_text=raw,writable=writable),
        config_digest=hashlib.sha256(raw.encode()).hexdigest(),
        editable=writable, runtime_config_unattested=True)
    calls = []
    class Sessions:
        def supports(self, host_id, feature):
            return feature == "windows_runtime_config_v1" or (typed and feature == "windows_managed_config_v1")
        async def save_runtime_config(self, host_id, *, expected_config_digest, config):
            calls.append((host_id,expected_config_digest,config))
            return RuntimeConfigSaveResultPayloadV1(request_id=str(uuid4()),status="saved")
    backend.service = SimpleNamespace(sessions=Sessions())
    view = client.get(f"/hosts/{HOST_ID}/config")
    assert view.status_code == 200 and "GitHub CLI" in view.text
    page = client.get(f"/hosts/{HOST_ID}/config/edit")
    if not writable:
        assert "Save config" not in page.text
        return
    assert "Save config" in page.text and "GitHub CLI" in page.text
    body = {"csrf_token": _csrf(page.text), "desired_config_yaml": desired,
            "expected_config_digest": hashlib.sha256(raw.encode()).hexdigest()}
    wrong = client.post(f"/hosts/{HOST_ID}/config/save",data=body,headers={"Origin":"https://evil.example"})
    assert wrong.status_code == 403 and not calls
    response = client.post(f"/hosts/{HOST_ID}/config/save",data=body,headers={"Origin":"https://hub.example"})
    assert response.status_code == 200
    assert len(calls) == 1
    if typed:
        assert isinstance(calls[0][2], WindowsManagedRuntimeConfigV1)
        assert calls[0][2].config == parse_windows_config_yaml(desired)
        body["desired_config_yaml"] = "features: ["
        invalid = client.post(f"/hosts/{HOST_ID}/config/save", data=body, headers={"Origin": "https://hub.example"})
        assert invalid.status_code == 422 and len(calls) == 1
    else:
        assert isinstance(calls[0][2], WindowsRuntimeConfigV1)
        assert calls[0][2].yaml_text == desired


@pytest.mark.asyncio
@pytest.mark.parametrize("typed", [False, True])
async def test_windows_runtime_read_owner_only_and_save_negotiation(typed):
    from sentinel_bs_shared.protocol import WindowsRuntimeConfigV1, WindowsManagedRuntimeConfigV1
    from sentinel_bs_shared.windows_config import parse_windows_config_yaml, render_windows_config_yaml
    from sentinel_bs_hub.policy_control import PolicyControlUnavailable
    import hashlib
    raw = "agent: {}"
    class Sessions:
        writable = False
        calls = 0
        def supports(self, host_id, feature):
            return feature == "runtime_config_save_v1" and self.writable
        async def request_runtime_config(self, host_id):
            self.calls += 1
            return SimpleNamespace(config=WindowsManagedRuntimeConfigV1(config=parse_windows_config_yaml(raw), writable=True) if typed else WindowsRuntimeConfigV1(yaml_text=raw,writable=True), observed_config_digest="e"*64, runtime_config_revision=42)
    class Service:
        storage = SimpleNamespace(get_active_policy_apply_for_host=lambda host_id: None)
        sessions = Sessions()
        async def attest(self, host_id):
            raise PolicyControlUnavailable("no signed attestation")
    service=Service()
    backend=HubPolicyPanelBackend(service,_Registry())
    hidden=await backend.snapshot(HOST_ID)
    assert hidden.config is None and service.sessions.calls == 0
    read=await backend.snapshot(HOST_ID,allow_runtime_config=True)
    assert read.config.yaml_text == (render_windows_config_yaml(parse_windows_config_yaml(raw)) if typed else raw) and not read.editable
    assert read.config_digest == ("e"*64 if typed else hashlib.sha256(raw.encode()).hexdigest())
    assert read.config_revision == (42 if typed else 7)
    service.sessions.writable=True
    assert (await backend.snapshot(HOST_ID,allow_runtime_config=True)).editable
