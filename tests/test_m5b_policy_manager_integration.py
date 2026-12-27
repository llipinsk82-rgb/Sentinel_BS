from __future__ import annotations

import asyncio
import html
import json
import os
import re
import socket
import sys
from pathlib import Path

import httpx
import pytest
import uvicorn
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from sentinel_bs_agent.config import ConfigManager
from sentinel_bs_agent.identity import AgentIdentityFile
from sentinel_bs_agent.policy_trust import (
    finalize_root_trust,
    prepare_host_attestation_key,
)
from sentinel_bs_agent.privileged import UnixPrivilegedClient, serve_privileged_socket
from sentinel_bs_agent.runtime import AgentRuntime
from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.enrollment import EnrollmentService
from sentinel_bs_hub.panel.auth import PanelAuthSettings
from sentinel_bs_hub.panel.policy_security import PolicyManagerSecuritySettings
from sentinel_bs_hub.policy_control import PolicyControlService
from sentinel_bs_hub.storage import SQLiteStorage
from sentinel_bs_shared.policy_control import AgentConfigV1, PolicyDocumentV1, sha256_digest
from sentinel_bs_shared.policy_crypto import (
    PolicyStateAttestationSignedV1,
    key_id_for_public_key,
    sign_model,
)
from sentinel_bs_shared.protocol import (
    PolicyApplyResultPayloadV1,
    PolicyStateAttestationPayloadV1,
)

EXPECTED_TOOLS = {
    "hosts_list",
    "host_capabilities", "host_update",
    "host_exec",
    "host_script_run",
    "host_read",
    "host_edit",
    "host_service",
    "host_git",
    "job_get",
    "audit_recent",
    "project_memory",
    "project_verify_stage",
}


class OwnerVerifier:
    async def verify(self, token: str) -> dict[str, object]:
        assert token == "owner-token"
        return {"sub": "owner-sub"}


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _raw_public_key(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _raw_private_key(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _policy_security(tmp_path: Path, authority: Ed25519PrivateKey) -> PolicyManagerSecuritySettings:
    security = tmp_path / "hub-security"
    security.mkdir()
    owners = security / "owners.json"
    owners.write_text('{"version":1,"subjects":["owner-sub"]}', encoding="utf-8")
    owners.chmod(0o640)
    csrf = security / "csrf.key"
    csrf.write_bytes(b"c" * 32)
    csrf.chmod(0o640)
    signing = security / "policy-signing.key"
    signing.write_bytes(_raw_private_key(authority))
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


def _panel_auth() -> PanelAuthSettings:
    return PanelAuthSettings.from_values(
        mode="cloudflare-access",
        trusted_proxy_cidrs="127.0.0.1/32",
        team_domain="https://team.cloudflareaccess.com",
        audience="panel-test-aud",
    )


def _csrf(text: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', text)
    assert match is not None
    return html.unescape(match.group(1))


def _hidden(text: str, name: str) -> str:
    match = re.search(rf'name="{re.escape(name)}" value="([^"]+)"', text)
    assert match is not None
    return html.unescape(match.group(1))


def _config_yaml(text: str) -> tuple[str, dict[str, object]]:
    match = re.search(
        r'<textarea[^>]*name="desired_config_yaml"[^>]*>(.*?)</textarea>',
        text,
        flags=re.DOTALL,
    )
    assert match is not None
    raw = html.unescape(match.group(1))
    decoded = yaml.safe_load(raw)
    assert isinstance(decoded, dict)
    return raw, decoded


async def _wait_for_tool_value(
    session: ClientSession,
    tool_name: str,
    args: dict[str, object],
    predicate,
    timeout: float = 4.0,
):
    deadline = asyncio.get_running_loop().time() + timeout
    last = None
    while asyncio.get_running_loop().time() < deadline:
        result = await session.call_tool(tool_name, args)
        assert not result.isError
        last = result.structuredContent
        if predicate(last):
            return last
        await asyncio.sleep(0.02)
    raise AssertionError(f"{tool_name} did not reach expected state; last={last!r}")


@pytest.mark.asyncio
async def test_full_policy_manager_apply_keeps_same_agent_and_mcp_session(tmp_path: Path) -> None:
    uid = os.geteuid()
    gid = os.getegid()
    authority = Ed25519PrivateKey.generate()
    policy_security = _policy_security(tmp_path, authority)

    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(
        storage=storage,
        panel_auth_settings=_panel_auth(),
        panel_access_verifier=OwnerVerifier(),
        policy_security=policy_security,
    )

    trust_dir = tmp_path / "agent-trust"
    trust_dir.mkdir(mode=0o755)
    attestation_public, attestation_key_id = prepare_host_attestation_key(
        trust_dir,
        expected_uid=uid,
        expected_gid=gid,
    )
    token = app.state.enrollment.create_token()
    enrolled = app.state.enrollment.enroll(
        token,
        "m5b-e2e.blackserv.local",
        "0.2.0",
        attestation_public_key=attestation_public,
        attestation_key_id=attestation_key_id,
    )
    finalize_root_trust(
        trust_dir,
        host_id=enrolled.host_id,
        authority_public_key=_raw_public_key(authority),
        expected_uid=uid,
        expected_gid=gid,
    )
    identity = AgentIdentityFile(enrolled.host_id, enrolled.credential)

    command = "python3"
    config_path = trust_dir / "config.yaml"
    config_path.write_text(
        yaml.safe_dump(
            {
                "agent": {"label": "m5b-e2e"},
                "allowed_commands": [command],
                "features": {"exec": True, "heartbeat": True},
                "limits": {
                    "max_timeout_seconds": 2,
                    "max_output_bytes": 4096,
                    "max_read_bytes": 4096,
                    "max_write_bytes": 4096,
                    "max_parallel_jobs": 2,
                    "job_cache_size": 32,
                },
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    config_path.chmod(0o640)

    helper_socket = tmp_path / "privileged.sock"
    helper_server = await serve_privileged_socket(
        socket_path=helper_socket,
        config_path=config_path,
        trust_dir=trust_dir,
        expected_uid=uid,
        expected_gid=gid,
    )

    port = _free_tcp_port()
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    )
    server_task = asyncio.create_task(server.serve())
    stop = asyncio.Event()
    agent_task: asyncio.Task | None = None

    try:
        for _ in range(300):
            if server.started:
                break
            await asyncio.sleep(0.01)
        assert server.started

        runtime = AgentRuntime(
            identity=identity,
            hostname="m5b-e2e.blackserv.local",
            hub_ws_url=f"ws://127.0.0.1:{port}/agent/ws",
            config_manager=ConfigManager(config_path),
            heartbeat_interval=0.03,
            config_poll_interval=0.01,
            jitter_fn=lambda: 0.0,
            privileged_client=UnixPrivilegedClient(helper_socket),
        )
        agent_task = asyncio.create_task(runtime.run(stop))

        async with streamable_http_client(f"http://127.0.0.1:{port}/mcp") as streams:
            async with ClientSession(streams[0], streams[1]) as mcp:
                await mcp.initialize()
                hosts = await _wait_for_tool_value(
                    mcp,
                    "hosts_list",
                    {},
                    lambda value: bool(value)
                    and any(
                        item["host_id"] == identity.host_id
                        and item["status"] == "online"
                        for item in value["result"]
                    )
                    and bool(
                        storage.get_host(identity.host_id).telemetry.get("os_name")
                    ),
                )
                assert len(hosts["result"]) == 1
                assert app.state.sessions.supports(identity.host_id, "policy_manager_v1")
                generation_before = app.state.sessions._sessions[identity.host_id].handle.generation
                assert {tool.name for tool in (await mcp.list_tools()).tools} == EXPECTED_TOOLS

                submitted = await mcp.call_tool(
                    "host_exec",
                    {
                        "host_id": identity.host_id,
                        "argv": ["python3", "-c", "print('before-policy')"],
                        "timeout_seconds": 1,
                    },
                )
                assert not submitted.isError
                before_job = await _wait_for_tool_value(
                    mcp,
                    "job_get",
                    {"job_id": submitted.structuredContent["job_id"]},
                    lambda value: value["found"] and value["status"] == "success",
                )
                assert "before-policy" in before_job["stdout"]

                panel_headers = {"Cf-Access-Jwt-Assertion": "owner-token"}
                async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}") as browser:
                    page = await browser.get(
                        f"/panel/hosts/{identity.host_id}/config/edit",
                        headers=panel_headers,
                    )
                    assert page.status_code == 200
                    assert "Policy version" not in page.text
                    # Exercise the actual reviewed form and signed helper, including
                    # re-reading the assignment from SQLite on every new GET.
                    from test_editor_review import Inputs
                    from sentinel_bs_hub.panel.editor_review import editor_config, render_editor_config
                    from sentinel_bs_shared.policy_control import sha256_digest
                    headers = {**panel_headers, "Origin": "https://hub.example"}
                    original = AgentConfigV1.model_validate(_config_yaml(page.text)[1])
                    active = original
                    for name in ("admin", "superadmin", "admin", "custom"):
                        proposed = (original if name == "custom" else
                                    editor_config("linux", name == "superadmin", active))
                        review = await browser.post(
                            f"/panel/policy/{identity.host_id}/review", headers=headers,
                            data={"csrf_token": _csrf(page.text), "editor_mode": "unified",
                                  "expected_config_digest": sha256_digest(active),
                                  "editor_profile": name,
                                  "desired_config_yaml": render_editor_config(proposed)},
                        )
                        assert review.status_code == 200, review.text[:180]
                        assert ConfigManager(config_path).load().managed_config == active
                        applied = await browser.post(
                            f"/panel/policy/{identity.host_id}/apply", headers=headers,
                            data=Inputs(review.text).fields,
                        )
                        assert 'data-policy-state="applied"' in applied.text, applied.text[:400]
                        assert "<span>?</span>" not in applied.text
                        page = await browser.get(
                            f"/panel/hosts/{identity.host_id}/config/edit", headers=panel_headers,
                        )
                        if name == "custom":
                            assert not re.search(
                                r'<option value="(?:admin|superadmin)"[^>]* selected>', page.text
                            )
                        else:
                            assert re.search(rf'<option value="{name}"[^>]* selected>', page.text)
                        active = ConfigManager(config_path).load().managed_config
                        assert active == proposed and active.agent == original.agent
                        fleet = app.state.fleet_config_service.get_state(identity.host_id)
                        assert fleet.status == "in_sync" and fleet.attestation_digest
                        assert fleet.effective_digest == fleet.desired_digest == sha256_digest(active)
                        assert fleet.effective_revision == fleet.desired_revision
                    _, desired = _config_yaml(page.text)
                    desired["allowed_commands"] = []

                    review = await browser.post(
                        f"/panel/policy/{identity.host_id}/review",
                        headers={**panel_headers, "Origin": "https://hub.example"},
                        data={
                            "csrf_token": _csrf(page.text),
                            "desired_config_yaml": yaml.safe_dump(desired, sort_keys=False, allow_unicode=True),
                        },
                    )
                    assert review.status_code == 200
                    assert "No expansion" in review.text
                    review_id = _hidden(review.text, "review_id")

                    applied = await browser.post(
                        f"/panel/policy/{identity.host_id}/apply",
                        headers={**panel_headers, "Origin": "https://hub.example"},
                        data={
                            "csrf_token": _csrf(review.text),
                            "review_id": review_id,
                        },
                    )
                    assert applied.status_code == 200
                    assert 'data-policy-state="applied"' in applied.text
                    assert "Applied" in applied.text

                generation_after = app.state.sessions._sessions[identity.host_id].handle.generation
                assert generation_after == generation_before
                assert app.state.sessions.is_connected(identity.host_id)
                assert {tool.name for tool in (await mcp.list_tools()).tools} == EXPECTED_TOOLS

                updated = AgentConfigV1.model_validate(yaml.safe_load(config_path.read_text(encoding="utf-8")))
                assert updated.allowed_commands == ()

                denied = await mcp.call_tool(
                    "host_exec",
                    {
                        "host_id": identity.host_id,
                        "argv": ["python3", "-c", "print('must-not-run')"],
                        "timeout_seconds": 1,
                    },
                )
                assert not denied.isError
                denied_job = await _wait_for_tool_value(
                    mcp,
                    "job_get",
                    {"job_id": denied.structuredContent["job_id"]},
                    lambda value: value["found"] and value["status"] in {"failed", "timed_out"},
                )
                assert denied_job["status"] == "failed"
                assert "must-not-run" not in denied_job.get("stdout", "")
                assert {tool.name for tool in (await mcp.list_tools()).tools} == EXPECTED_TOOLS
    finally:
        stop.set()
        if agent_task is not None:
            try:
                await asyncio.wait_for(agent_task, timeout=2)
            except Exception:
                agent_task.cancel()
                await asyncio.gather(agent_task, return_exceptions=True)
        server.should_exit = True
        await asyncio.gather(server_task, return_exceptions=True)
        helper_server.close()
        await helper_server.wait_closed()


class _CompromisedAgentSessions:
    def __init__(
        self,
        *,
        host_id: str,
        attestation_key: Ed25519PrivateKey,
        current: AgentConfigV1,
    ) -> None:
        self.host_id = host_id
        self.attestation_key = attestation_key
        self.current = current
        self.claimed_digest: str | None = None

    def supports(self, host_id: str, feature: str) -> bool:
        return host_id == self.host_id and feature == "policy_manager_v1"

    async def request_policy_state(self, host_id, challenge, *, timeout=10.0):
        assert host_id == self.host_id
        policy = PolicyDocumentV1.model_validate(
            self.current.policy_document().model_dump(mode="json")
        )
        key_id = key_id_for_public_key(self.attestation_key.public_key())
        signed = PolicyStateAttestationSignedV1(
            host_id=self.host_id,
            challenge_id=challenge.challenge_id,
            nonce_b64u=challenge.nonce_b64u,
            attestation_key_id=key_id,
            config_digest=sha256_digest(self.current),
            policy_digest=sha256_digest(policy),
            config_document=self.current,
            issued_at=int(__import__("time").time()),
        )
        return PolicyStateAttestationPayloadV1(
            challenge_id=challenge.challenge_id,
            attestation=sign_model(
                self.attestation_key,
                signed,
                key_id=key_id,
            ),
        )

    async def request_policy_apply(self, host_id, request_id, payload, *, timeout=15.0):
        assert host_id == self.host_id
        assert self.claimed_digest is not None
        # Compromised Agent lies about helper success without changing root state.
        return PolicyApplyResultPayloadV1(
            request_id=request_id,
            status="helper_success",
            observed_config_digest=self.claimed_digest,
            runtime_config_revision=2,
        )


@pytest.mark.asyncio
async def test_compromised_agent_cannot_turn_forged_helper_success_into_applied(tmp_path: Path) -> None:
    authority = Ed25519PrivateKey.generate()
    attestation = Ed25519PrivateKey.generate()
    storage = SQLiteStorage(tmp_path / "compromised.db")
    storage.initialize()
    enrollment = EnrollmentService(
        storage,
        authority_public_key=_raw_public_key(authority),
    )
    token = enrollment.create_token()
    result = enrollment.enroll(
        token,
        "compromised.blackserv.local",
        "0.2.0",
        attestation_public_key=_raw_public_key(attestation),
        attestation_key_id=key_id_for_public_key(attestation.public_key()),
    )
    current = AgentConfigV1.model_validate(
        {
            "agent": {"label": "compromised"},
            "allowed_commands": ["hostname"],
            "features": {"exec": True, "heartbeat": True},
        }
    )
    sessions = _CompromisedAgentSessions(
        host_id=result.host_id,
        attestation_key=attestation,
        current=current,
    )
    service = PolicyControlService(storage, sessions, authority)
    desired = PolicyDocumentV1.model_validate(
        {
            **PolicyDocumentV1.model_validate(
                current.policy_document().model_dump(mode="json")
            ).model_dump(mode="json"),
            "allowed_commands": [],
        }
    )
    review = await service.review(result.host_id, desired, "cf-access:owner-sub")
    sessions.claimed_digest = review.desired_config_digest

    outcome = await service.apply(
        result.host_id,
        review.review_id,
        "cf-access:owner-sub",
    )
    assert outcome.status == "unknown"
    assert outcome.observed_config_digest == sha256_digest(current)
    with storage.connect() as connection:
        row = connection.execute(
            "SELECT status FROM policy_applies ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
    assert row is not None
    assert row["status"] == "unknown"


@pytest.mark.asyncio
async def test_post_write_unknown_reason_is_persisted_and_blocks_auto_reconcile(tmp_path: Path) -> None:
    authority = Ed25519PrivateKey.generate()
    attestation = Ed25519PrivateKey.generate()
    storage = SQLiteStorage(tmp_path / "post-write-unknown.db")
    storage.initialize()
    enrollment = EnrollmentService(
        storage,
        authority_public_key=_raw_public_key(authority),
    )
    token = enrollment.create_token()
    result = enrollment.enroll(
        token,
        "post-write-unknown.blackserv.local",
        "0.2.0",
        attestation_public_key=_raw_public_key(attestation),
        attestation_key_id=key_id_for_public_key(attestation.public_key()),
    )
    current = AgentConfigV1.model_validate(
        {
            "agent": {"label": "post-write-unknown"},
            "allowed_commands": ["hostname"],
            "features": {"exec": True, "heartbeat": True},
        }
    )
    sessions = _CompromisedAgentSessions(
        host_id=result.host_id,
        attestation_key=attestation,
        current=current,
    )
    service = PolicyControlService(storage, sessions, authority)
    desired = PolicyDocumentV1.model_validate(
        current.policy_document().model_dump(mode="json")
    )
    review = await service.review(result.host_id, desired, "cf-access:owner-sub")

    async def unknown_apply(host_id, request_id, payload, *, timeout=15.0):
        return PolicyApplyResultPayloadV1(
            request_id=request_id,
            status="unknown",
            observed_config_digest=None,
            runtime_config_revision=None,
            safe_error_code="policy_apply_state_unknown",
        )

    sessions.request_policy_apply = unknown_apply
    outcome = await service.apply(
        result.host_id,
        review.review_id,
        "cf-access:owner-sub",
    )

    assert outcome.status == "unknown"
    assert outcome.uncertainty_reason == "policy_apply_state_unknown"
    active = storage.get_active_policy_apply_for_host(result.host_id)
    assert active is not None
    assert active.status == "unknown"
    assert active.uncertainty_reason == "policy_apply_state_unknown"

    reconciled = await service.reconcile_unknown_for_host(result.host_id)
    assert reconciled == [(active.apply_id, "unknown")]
    still_active = storage.get_active_policy_apply_for_host(result.host_id)
    assert still_active is not None
    assert still_active.status == "unknown"
    assert still_active.uncertainty_reason == "policy_apply_state_unknown"



def _rotation_stage_result(record):
    from sentinel_bs_agent.runtime import AttestationRotationStageResult

    assert record.target_key_id is not None
    assert record.activation_nonce is not None
    return AttestationRotationStageResult(
        rotation_id=record.rotation_id,
        state=record.state,
        expected_generation=record.expected_generation,
        target_generation=record.target_generation,
        old_key_id=record.expected_key_id,
        new_key_id=record.target_key_id,
        activation_nonce=record.activation_nonce,
    )


def _rotation_state_result(record):
    from sentinel_bs_agent.runtime import AttestationRotationStateResult

    return AttestationRotationStateResult(
        rotation_id=record.rotation_id,
        state=record.state,
        expected_generation=record.expected_generation,
        target_generation=record.target_generation,
        old_key_id=record.expected_key_id,
        new_key_id=record.target_key_id,
    )


def _rotation_b64u(raw: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _rotation_test_root(tmp_path: Path, *, suffix: str):
    from sentinel_bs_agent.policy_trust import (
        finalize_root_trust,
        load_root_trust,
        prepare_host_attestation_key,
    )
    from sentinel_bs_hub.enrollment import EnrollmentService

    trust_dir = tmp_path / f"rotation-root-{suffix}"
    trust_dir.mkdir(mode=0o755)
    public_key, key_id = prepare_host_attestation_key(
        trust_dir,
        expected_uid=os.geteuid(),
        expected_gid=os.getegid(),
    )
    authority = Ed25519PrivateKey.generate()
    storage = SQLiteStorage(tmp_path / f"rotation-{suffix}.db")
    storage.initialize()
    enrollment = EnrollmentService(
        storage,
        authority_public_key=_raw_public_key(authority),
    )
    enrolled = enrollment.enroll(
        enrollment.create_token(ttl_seconds=600),
        f"rotation-{suffix}.blackserv.local",
        "0.2.0",
        attestation_public_key=public_key,
        attestation_key_id=key_id,
    )
    finalize_root_trust(
        trust_dir,
        host_id=enrolled.host_id,
        authority_public_key=_raw_public_key(authority),
        expected_uid=os.geteuid(),
        expected_gid=os.getegid(),
    )
    old_trust = load_root_trust(
        trust_dir,
        expected_uid=os.geteuid(),
        expected_gid=os.getegid(),
    )
    return trust_dir, storage, enrollment, enrolled, authority, old_trust


@pytest.mark.asyncio
async def test_attestation_rotation_e2e_cutover_retries_and_reloaded_generation(tmp_path: Path) -> None:
    import time
    from datetime import UTC, datetime, timedelta

    from sentinel_bs_agent.main import rotate_root_attestation
    from sentinel_bs_agent.policy_trust import load_root_trust
    from sentinel_bs_hub.enrollment import EnrollmentError
    from sentinel_bs_hub.policy_control import PolicyApplyCoordinator
    from sentinel_bs_shared.policy_crypto import PolicyApplyAuthorizationV1
    from sentinel_bs_shared.trust_rotation import (
        AttestationRotationActivationV1,
        parse_rotation_token,
    )

    trust_dir, storage, enrollment, enrolled, authority, old_trust = _rotation_test_root(
        tmp_path, suffix="cutover"
    )
    token = enrollment.create_attestation_rotation_token(
        enrolled.host_id, ttl_seconds=600
    )
    rotation_id, _ = parse_rotation_token(token)

    async def stage(_hub_url, supplied_token, envelope):
        return _rotation_stage_result(
            enrollment.stage_attestation_rotation(supplied_token, envelope)
        )

    async def activate(_hub_url, supplied_token, envelope):
        return _rotation_state_result(
            enrollment.activate_attestation_rotation(supplied_token, envelope)
        )

    async def status(_hub_url, supplied_rotation_id, envelope):
        return _rotation_state_result(
            enrollment.attestation_rotation_status(supplied_rotation_id, envelope)
        )

    rotated = await rotate_root_attestation(
        hub_http_url="https://hub.example",
        token=token,
        policy_trust_dir=trust_dir,
        stage_func=stage,
        activate_func=activate,
        status_func=status,
    )

    hub_trust = storage.get_host_trust(enrolled.host_id)
    assert hub_trust is not None
    assert hub_trust.attestation_generation == 2
    assert hub_trust.attestation_key_id == rotated.attestation_key_id
    assert hub_trust.attestation_key_id != old_trust.attestation_key_id
    reloaded = load_root_trust(
        trust_dir,
        expected_uid=os.geteuid(),
        expected_gid=os.getegid(),
    )
    assert reloaded.attestation_key_id == hub_trust.attestation_key_id
    generation_payload = json.loads(
        (trust_dir / "trust-generations.json").read_text(encoding="ascii")
    )
    assert generation_payload["attestation_generation"] == 2

    record = storage.get_attestation_rotation(rotation_id)
    assert record is not None
    assert record.state == "activated"
    assert record.activation_nonce is not None
    assert record.target_key_id == hub_trust.attestation_key_id
    now = int(time.time())
    retry_model = AttestationRotationActivationV1(
        rotation_id=rotation_id,
        host_id=enrolled.host_id,
        new_attestation_key_id=hub_trust.attestation_key_id,
        target_generation=2,
        activation_nonce_b64u=_rotation_b64u(record.activation_nonce),
        issued_at=now,
        expires_at=now + 60,
    )
    retry_envelope = sign_model(
        reloaded.attestation_private_key,
        retry_model,
        key_id=reloaded.attestation_key_id,
    )
    retry = enrollment.activate_attestation_rotation(token, retry_envelope)
    assert retry.state == "activated"
    assert retry.target_generation == 2

    with storage.connect() as connection:
        connection.execute(
            "UPDATE trust_rotation_tokens SET expires_at = ? WHERE rotation_id = ?",
            ((datetime.now(UTC) - timedelta(seconds=1)).isoformat(), rotation_id),
        )
    with pytest.raises(EnrollmentError, match="invalid attestation rotation"):
        enrollment.activate_attestation_rotation(token, retry_envelope)

    current_config = AgentConfigV1()
    desired_policy = PolicyDocumentV1(allowed_commands=["hostname"])
    desired_config = AgentConfigV1.model_validate(desired_policy.model_dump(mode="json"))
    current = int(time.time())
    authorization = PolicyApplyAuthorizationV1(
        request_id="55555555-5555-4555-8555-555555555555",
        review_id="66666666-6666-4666-8666-666666666666",
        host_id=enrolled.host_id,
        authority_key_id=key_id_for_public_key(authority.public_key()),
        expected_config_digest=sha256_digest(current_config),
        desired_config_digest=sha256_digest(desired_config),
        desired_policy_document=desired_policy,
        base_attestation_digest="a" * 64,
        issued_at=current - 1,
        expires_at=current + 30,
        operator_subject="owner",
        risk_class="no_expansion",
    )
    authorization_envelope = sign_model(
        authority,
        authorization,
        key_id=key_id_for_public_key(authority.public_key()),
    )

    class _RetiredOldKeySession:
        async def request_policy_apply(self, host_id, request_id, payload, timeout=15.0):
            return PolicyApplyResultPayloadV1(
                request_id=request_id,
                status="helper_success",
                observed_config_digest=authorization.desired_config_digest,
                runtime_config_revision=2,
            )

        async def request_policy_state(self, host_id, challenge, timeout=15.0):
            signed = PolicyStateAttestationSignedV1(
                host_id=enrolled.host_id,
                challenge_id=challenge.challenge_id,
                nonce_b64u=challenge.nonce_b64u,
                attestation_key_id=old_trust.attestation_key_id,
                config_digest=authorization.desired_config_digest,
                policy_digest=sha256_digest(desired_policy),
                config_document=desired_config,
                issued_at=int(time.time()),
            )
            return PolicyStateAttestationPayloadV1(
                challenge_id=challenge.challenge_id,
                attestation=sign_model(
                    old_trust.attestation_private_key,
                    signed,
                    key_id=old_trust.attestation_key_id,
                ),
            )

    old_key_outcome = await PolicyApplyCoordinator(
        storage, _RetiredOldKeySession()
    ).apply(
        enrolled.host_id,
        authorization_envelope,
        authorization,
    )
    assert old_key_outcome.status == "unknown"
    assert old_key_outcome.uncertainty_reason == "policy_apply_authorization_quarantine"


@pytest.mark.asyncio
async def test_attestation_rotation_e2e_revoke_after_stage_blocks_activation_and_status(tmp_path: Path) -> None:
    import time
    from datetime import UTC, datetime

    from sentinel_bs_agent.policy_trust import load_root_trust
    from sentinel_bs_hub.enrollment import EnrollmentError, secret_hash
    from sentinel_bs_shared.trust_rotation import (
        AttestationRotationActivationV1,
        AttestationRotationStageV1,
        AttestationRotationStatusProofV1,
        parse_rotation_token,
        rotation_token_digest,
    )

    trust_dir, storage, enrollment, enrolled, _authority, old_trust = _rotation_test_root(
        tmp_path, suffix="revoke"
    )
    target = Ed25519PrivateKey.generate()
    target_id = key_id_for_public_key(target.public_key())
    token = enrollment.create_attestation_rotation_token(enrolled.host_id, ttl_seconds=600)
    rotation_id, _ = parse_rotation_token(token)
    now = int(time.time())
    stage_model = AttestationRotationStageV1(
        rotation_id=rotation_id,
        host_id=enrolled.host_id,
        token_digest=rotation_token_digest(token),
        current_attestation_key_id=old_trust.attestation_key_id,
        new_attestation_key_id=target_id,
        new_attestation_public_key_b64u=_rotation_b64u(_raw_public_key(target)),
        expected_generation=1,
        target_generation=2,
        issued_at=now,
        expires_at=now + 60,
    )
    staged = enrollment.stage_attestation_rotation(
        token,
        sign_model(
            old_trust.attestation_private_key,
            stage_model,
            key_id=old_trust.attestation_key_id,
        ),
    )
    assert staged.state == "staged"
    assert staged.activation_nonce is not None

    storage.revoke_host(
        enrolled.host_id,
        revoked_credential_hash=secret_hash("terminal-rotation-test"),
        revoked_at=datetime.now(UTC),
    )
    invalidated = storage.get_attestation_rotation(rotation_id)
    assert invalidated is not None
    assert invalidated.state == "aborted"

    activation = AttestationRotationActivationV1(
        rotation_id=rotation_id,
        host_id=enrolled.host_id,
        new_attestation_key_id=target_id,
        target_generation=2,
        activation_nonce_b64u=_rotation_b64u(staged.activation_nonce),
        issued_at=now,
        expires_at=now + 60,
    )
    with pytest.raises(EnrollmentError, match="invalid attestation rotation"):
        enrollment.activate_attestation_rotation(
            token, sign_model(target, activation, key_id=target_id)
        )

    status_model = AttestationRotationStatusProofV1(
        rotation_id=rotation_id,
        host_id=enrolled.host_id,
        attestation_key_id=target_id,
        target_generation=2,
        client_nonce_b64u=_rotation_b64u(b"\x73" * 32),
        issued_at=now,
        expires_at=now + 60,
    )
    with pytest.raises(EnrollmentError, match="invalid attestation rotation"):
        enrollment.attestation_rotation_status(
            rotation_id,
            sign_model(target, status_model, key_id=target_id),
        )

    trust_after = storage.get_host_trust(enrolled.host_id)
    assert trust_after is not None
    assert trust_after.attestation_generation == 1
    assert trust_after.attestation_key_id == old_trust.attestation_key_id
    assert load_root_trust(
        trust_dir,
        expected_uid=os.geteuid(),
        expected_gid=os.getegid(),
    ).attestation_key_id == old_trust.attestation_key_id


@pytest.mark.asyncio
async def test_attestation_rotation_e2e_lost_activation_response_converges_without_credential_change(tmp_path: Path) -> None:
    from sentinel_bs_agent.identity import AgentIdentityFile, load_identity, save_identity
    from sentinel_bs_agent.main import rotate_root_attestation
    from sentinel_bs_agent.policy_trust import load_root_trust

    trust_dir, storage, enrollment, enrolled, _authority, old_trust = _rotation_test_root(
        tmp_path, suffix="lost-response"
    )
    identity_path = tmp_path / "identity.json"
    save_identity(identity_path, AgentIdentityFile(enrolled.host_id, enrolled.credential))
    identity_before = identity_path.read_bytes()
    token = enrollment.create_attestation_rotation_token(enrolled.host_id, ttl_seconds=600)
    activation_commits = 0
    status_calls = 0

    async def stage(_hub_url, supplied_token, envelope):
        return _rotation_stage_result(
            enrollment.stage_attestation_rotation(supplied_token, envelope)
        )

    async def activate_then_lose(_hub_url, supplied_token, envelope):
        nonlocal activation_commits
        committed = enrollment.activate_attestation_rotation(supplied_token, envelope)
        assert committed.state == "activated"
        activation_commits += 1
        raise RuntimeError("simulated lost activation HTTP response")

    async def status(_hub_url, supplied_rotation_id, envelope):
        nonlocal status_calls
        status_calls += 1
        return _rotation_state_result(
            enrollment.attestation_rotation_status(supplied_rotation_id, envelope)
        )

    rotated = await rotate_root_attestation(
        hub_http_url="https://hub.example",
        token=token,
        policy_trust_dir=trust_dir,
        stage_func=stage,
        activate_func=activate_then_lose,
        status_func=status,
    )

    assert activation_commits == 1
    assert status_calls == 2
    assert rotated.attestation_key_id != old_trust.attestation_key_id
    hub_trust = storage.get_host_trust(enrolled.host_id)
    assert hub_trust is not None
    assert hub_trust.attestation_generation == 2
    assert hub_trust.attestation_key_id == rotated.attestation_key_id
    assert load_root_trust(
        trust_dir,
        expected_uid=os.geteuid(),
        expected_gid=os.getegid(),
    ).attestation_key_id == rotated.attestation_key_id
    assert identity_path.read_bytes() == identity_before
    assert load_identity(identity_path) == AgentIdentityFile(
        enrolled.host_id, enrolled.credential
    )


@pytest.mark.asyncio
async def test_authority_campaign_mixed_fleet_cutover_restart_and_new_enrollment(tmp_path, monkeypatch) -> None:
    from datetime import UTC, datetime, timedelta
    from types import SimpleNamespace

    from sentinel_bs_hub.authority_keys import AuthorityKeyUnavailable, PolicyAuthorityKeyStore
    from sentinel_bs_hub.enrollment import EnrollmentService
    from sentinel_bs_hub.policy_control import PolicyControlService, VerifiedPolicyState
    from sentinel_bs_shared.policy_crypto import (
        PolicyConfirmationBindingV1,
        SignatureEnvelopeV1,
        SignatureValidationError,
        verify_signed_model,
    )

    storage = SQLiteStorage(tmp_path / "authority-campaign.db")
    storage.initialize()
    old = Ed25519PrivateKey.from_private_bytes(b"\xb1" * 32)
    new = Ed25519PrivateKey.from_private_bytes(b"\xb2" * 32)
    old_id = key_id_for_public_key(old.public_key())
    new_id = key_id_for_public_key(new.public_key())

    security = tmp_path / "authority-campaign-security"
    security.mkdir(mode=0o700)
    signing = security / "policy-signing.seed"
    signing.write_bytes(_raw_private_key(old))
    signing.chmod(0o640)
    key_store = PolicyAuthorityKeyStore(signing)
    storage.ensure_authority_state(old_id)
    target_public, target_id = key_store.stage_next_seed(_raw_private_key(new))
    assert target_id == new_id
    campaign_id = "00000000-0000-4000-8000-000000000701"
    storage.stage_authority_campaign(
        campaign_id, new_id, target_public, 2, datetime.now(UTC)
    )

    enrollment = EnrollmentService(
        storage,
        authority_provider=lambda: key_store.load(storage).canonical_public_binding(),
    )

    def enroll_trusted(suffix: int):
        host_key = Ed25519PrivateKey.from_private_bytes(bytes([suffix]) * 32)
        result = enrollment.enroll(
            enrollment.create_token(),
            f"campaign-{suffix}.example",
            "0.2.0",
            attestation_public_key=_raw_public_key(host_key),
            attestation_key_id=key_id_for_public_key(host_key.public_key()),
        )
        assert result.authority_key_id == old_id
        return result, host_key

    host_a, _ = enroll_trusted(0x31)
    host_b, _ = enroll_trusted(0x32)

    def activate_host(host_id: str, marker: int) -> None:
        now = datetime.now(UTC)
        rotation_id = f"00000000-0000-4000-8000-{marker:012d}"
        storage.create_authority_rotation(
            rotation_id,
            f"{marker:064x}"[-64:],
            host_id,
            now + timedelta(minutes=5),
            now=now,
        )
        staged = storage.stage_authority_rotation(
            rotation_id,
            f"{marker:064x}"[-64:],
            host_id,
            now,
            expected_generation=1,
            target_generation=2,
            expected_key_id=old_id,
            target_key_id=new_id,
            activation_nonce=bytes([marker % 251 + 1]) * 32,
        )
        assert staged is not None and staged.state == "staged"
        activated = storage.activate_authority_rotation(
            rotation_id,
            f"{marker:064x}"[-64:],
            host_id,
            now,
            target_generation=2,
            target_key_id=new_id,
            activation_nonce=bytes([marker % 251 + 1]) * 32,
        )
        assert activated is not None and activated.state == "activated"

    activate_host(host_a.host_id, 711)
    ring = key_store.load(storage)
    assert set(ring.signers) == {old_id, new_id}

    service = PolicyControlService(
        storage,
        object(),
        None,
        authority_keyring_provider=lambda: key_store.load(storage),
    )
    current = AgentConfigV1()
    desired = AgentConfigV1.model_validate(
        {**current.model_dump(mode="json"), "allowed_commands": ["hostname"]}
    )

    async def fake_attest(host_id: str, *, now: int | None = None):
        return VerifiedPolicyState(
            host_id=host_id,
            config_digest=sha256_digest(current),
            policy_digest=sha256_digest(current.policy_document()),
            config_document=current,
            policy_document=current.policy_document(),
            attestation_digest="d" * 64,
            attested_at=2_000_000_000,
        )

    monkeypatch.setattr(service, "attest", fake_attest)
    review_a = await service.review_config(host_a.host_id, desired, "owner", now=2_000_000_000)
    review_b = await service.review_config(host_b.host_id, desired, "owner", now=2_000_000_000)
    env_a = SignatureEnvelopeV1.model_validate_json(review_a.confirmation_token)
    env_b = SignatureEnvelopeV1.model_validate_json(review_b.confirmation_token)
    assert env_a.key_id == new_id
    assert env_b.key_id == old_id
    verify_signed_model(new.public_key(), env_a, PolicyConfirmationBindingV1)
    verify_signed_model(old.public_key(), env_b, PolicyConfirmationBindingV1)
    with pytest.raises(SignatureValidationError):
        verify_signed_model(old.public_key(), env_a, PolicyConfirmationBindingV1)

    newcomer, _ = enroll_trusted(0x33)
    assert storage.get_host_trust(newcomer.host_id).authority_key_id == old_id
    assert storage.promote_authority_campaign(campaign_id, datetime.now(UTC)) is None

    activate_host(host_b.host_id, 712)
    assert storage.promote_authority_campaign(campaign_id, datetime.now(UTC)) is None
    activate_host(newcomer.host_id, 713)

    promoted = storage.promote_authority_campaign(campaign_id, datetime.now(UTC))
    assert promoted is not None
    assert promoted.canonical_key_id == new_id
    assert promoted.canonical_generation == 2

    # DB promotion is authoritative even before filenames are normalized.
    restarted_ring = PolicyAuthorityKeyStore(signing).load(storage)
    assert restarted_ring.canonical_key_id == new_id
    assert restarted_ring.canonical_generation == 2
    assert set(restarted_ring.signers) == {new_id}
    with pytest.raises(AuthorityKeyUnavailable):
        restarted_ring.signer_for(old_id)

    key_store.finalize_promoted_files(new_id)
    normalized_ring = PolicyAuthorityKeyStore(signing).load(storage)
    assert set(normalized_ring.signers) == {new_id}
    assert key_store.previous_public_binding()[1] == old_id
    assert not key_store.next_path.exists()

    post_key = Ed25519PrivateKey.from_private_bytes(b"\x34" * 32)
    post = enrollment.enroll(
        enrollment.create_token(),
        "post-campaign.example",
        "0.2.0",
        attestation_public_key=_raw_public_key(post_key),
        attestation_key_id=key_id_for_public_key(post_key.public_key()),
    )
    assert post.authority_key_id == new_id
    assert storage.get_host_trust(post.host_id).authority_generation == 2


def test_authority_campaign_promotion_fences_all_uncertain_policy_states(tmp_path) -> None:
    from datetime import UTC, datetime, timedelta

    from sentinel_bs_hub.models import HostRecord, HostStatus

    active_statuses = (
        "applying",
        "unknown",
        "applied_after_unknown_awaiting_owner_ack",
        "conflict_after_unknown_awaiting_owner_resolution",
    )

    for index, active_status in enumerate(active_statuses, start=1):
        storage = SQLiteStorage(tmp_path / f"promotion-fence-{index}.db")
        storage.initialize()
        old = Ed25519PrivateKey.from_private_bytes(bytes([0x40 + index]) * 32)
        new = Ed25519PrivateKey.from_private_bytes(bytes([0x50 + index]) * 32)
        old_id = key_id_for_public_key(old.public_key())
        new_id = key_id_for_public_key(new.public_key())
        storage.ensure_authority_state(old_id)
        campaign_id = f"00000000-0000-4000-8000-{800 + index:012d}"
        storage.stage_authority_campaign(
            campaign_id, new_id, _raw_public_key(new), 2, datetime.now(UTC)
        )
        host_id = f"00000000-0000-4000-8000-{900 + index:012d}"
        storage.create_host(
            HostRecord(
                host_id=host_id,
                hostname=f"fence-{index}.example",
                label=None,
                agent_version="0.2.0",
                credential_hash=f"{index:064x}"[-64:],
                status=HostStatus.OFFLINE,
                capabilities=[],
                capabilities_hash="caps",
                config_revision=1,
            )
        )
        with storage.connect() as connection:
            connection.execute(
                """
                UPDATE hosts SET attestation_public_key=?, attestation_key_id=?,
                    authority_key_id=?, attestation_generation=1, authority_generation=2
                WHERE host_id=?
                """,
                (
                    bytes([0x60 + index]) * 32,
                    "ed25519-sha256:" + f"{0x60 + index:02x}" * 32,
                    new_id,
                    host_id,
                ),
            )
            connection.execute(
                """
                INSERT INTO policy_applies (
                    apply_id, review_id, host_id, expected_config_digest,
                    desired_config_digest, actor_subject, status, created_at,
                    uncertainty_reason, authorization_expires_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    f"00000000-0000-4000-8000-{1000 + index:012d}",
                    f"00000000-0000-4000-8000-{1100 + index:012d}",
                    host_id,
                    "a" * 64,
                    "b" * 64,
                    "owner",
                    active_status,
                    datetime.now(UTC).isoformat(),
                    None,
                    None,
                ),
            )
        assert storage.promote_authority_campaign(campaign_id, datetime.now(UTC)) is None

    # Outstanding issued/staged rotation independently blocks promotion.
    storage = SQLiteStorage(tmp_path / "promotion-outstanding.db")
    storage.initialize()
    old = Ed25519PrivateKey.from_private_bytes(b"\x61" * 32)
    new = Ed25519PrivateKey.from_private_bytes(b"\x62" * 32)
    old_id = key_id_for_public_key(old.public_key())
    new_id = key_id_for_public_key(new.public_key())
    storage.ensure_authority_state(old_id)
    campaign_id = "00000000-0000-4000-8000-000000000880"
    storage.stage_authority_campaign(
        campaign_id, new_id, _raw_public_key(new), 2, datetime.now(UTC)
    )
    enrollment = EnrollmentService(storage, authority_public_key=_raw_public_key(old))
    host_key = Ed25519PrivateKey.from_private_bytes(b"\x63" * 32)
    host = enrollment.enroll(
        enrollment.create_token(),
        "outstanding.example",
        "0.2.0",
        attestation_public_key=_raw_public_key(host_key),
        attestation_key_id=key_id_for_public_key(host_key.public_key()),
    )
    now = datetime.now(UTC)
    storage.create_authority_rotation(
        "00000000-0000-4000-8000-000000000881",
        "88" * 32,
        host.host_id,
        now + timedelta(minutes=5),
        now=now,
    )
    with storage.connect() as connection:
        connection.execute(
            "UPDATE hosts SET authority_key_id=?, authority_generation=2 WHERE host_id=?",
            (new_id, host.host_id),
        )
    assert storage.promote_authority_campaign(campaign_id, now) is None

    # Revoked hosts are terminal and their outstanding rows are invalidated.
    from sentinel_bs_hub.enrollment import secret_hash
    storage.revoke_host(
        host.host_id,
        revoked_credential_hash=secret_hash("revoked-campaign-host"),
        revoked_at=now,
    )
    promoted = storage.promote_authority_campaign(campaign_id, now)
    assert promoted is not None and promoted.canonical_key_id == new_id
