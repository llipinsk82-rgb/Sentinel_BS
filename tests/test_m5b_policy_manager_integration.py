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
    "host_capabilities",
    "host_exec",
    "host_script_run",
    "host_read",
    "host_edit",
    "host_service",
    "host_git",
    "job_get",
    "audit_recent",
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


def _policy_json(text: str) -> dict[str, object]:
    match = re.search(
        r'<textarea name="desired_policy_json"[^>]*>(.*?)</textarea>',
        text,
        flags=re.DOTALL,
    )
    assert match is not None
    return json.loads(html.unescape(match.group(1)))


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

    command = Path(sys.executable).name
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
                        "argv": [sys.executable, "-c", "print('before-policy')"],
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
                        f"/panel/policy/{identity.host_id}/commands",
                        headers=panel_headers,
                    )
                    assert page.status_code == 200
                    assert "Policy version" in page.text
                    desired = _policy_json(page.text)
                    desired["allowed_commands"] = []

                    review = await browser.post(
                        f"/panel/policy/{identity.host_id}/review",
                        headers={**panel_headers, "Origin": "https://hub.example"},
                        data={
                            "csrf_token": _csrf(page.text),
                            "desired_policy_json": json.dumps(desired, separators=(",", ":")),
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
                        "argv": [sys.executable, "-c", "print('must-not-run')"],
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
            self.current.model_dump(mode="json", exclude={"agent"})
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
                current.model_dump(mode="json", exclude={"agent"})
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
        current.model_dump(mode="json", exclude={"agent"})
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
