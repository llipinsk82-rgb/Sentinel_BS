import asyncio
import json
from pathlib import Path

import pytest

from sentinel_bs_agent.executor import ExecutionStatus, OperationRequest
from sentinel_bs_agent.privileged import (
    MAX_REQUEST_BYTES,
    UnixPrivilegedClient,
    serve_privileged_socket,
)


def _config(path: Path) -> None:
    path.write_text(
        """
allowed_commands:
  - command: echo
    allowed_subcommands: [root]
    privileged: true
  - printf
services:
  app:
    unit: app.service
    actions: [status]
    privileged: true
features:
  exec: true
  script_run: true
  services: true
""",
        encoding="utf-8",
    )


@pytest.mark.asyncio
async def test_real_unix_helper_allows_only_privileged_rules(tmp_path) -> None:
    config = tmp_path / "config.yaml"
    socket_path = tmp_path / "helper.sock"
    _config(config)
    server = await serve_privileged_socket(socket_path=socket_path, config_path=config)
    client = UnixPrivilegedClient(socket_path)

    try:
        privileged = await client.execute(
            OperationRequest("exec", {"argv": ["echo", "root"]}, timeout_seconds=1)
        )
        non_privileged = await client.execute(
            OperationRequest("exec", {"argv": ["printf", "no"]}, timeout_seconds=1)
        )
        root_script = await client.execute(
            OperationRequest(
                "script_run",
                {"interpreter": "printf", "content": "no"},
                timeout_seconds=1,
            )
        )
    finally:
        server.close()
        await server.wait_closed()

    assert privileged.status is ExecutionStatus.SUCCESS
    assert privileged.stdout == "root\n"
    assert non_privileged.error_code == "policy_denied"
    assert root_script.error_code == "policy_denied"


@pytest.mark.asyncio
async def test_helper_rejects_oversized_request_without_crashing(tmp_path) -> None:
    config = tmp_path / "config.yaml"
    socket_path = tmp_path / "helper.sock"
    _config(config)
    server = await serve_privileged_socket(socket_path=socket_path, config_path=config)

    try:
        reader, writer = await asyncio.open_unix_connection(socket_path)
        writer.write(b"{" + b"x" * MAX_REQUEST_BYTES + b"}\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.readline(), timeout=2)
        writer.close()
        await writer.wait_closed()
    finally:
        server.close()
        await server.wait_closed()

    payload = json.loads(response)
    assert payload["status"] == "failed"
    assert payload["error_code"] == "request_too_large"


@pytest.mark.asyncio
async def test_client_returns_controlled_failure_when_socket_missing(tmp_path) -> None:
    client = UnixPrivilegedClient(tmp_path / "missing.sock")
    result = await client.execute(
        OperationRequest("exec", {"argv": ["echo", "root"]}, timeout_seconds=1)
    )
    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "privileged_helper_unavailable"


def _write_policy_trust_fixture(root: Path, host_id: str):
    import os
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    root.mkdir(parents=True)
    root.chmod(0o755)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    attestation = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    authority_public = authority.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    attestation_seed = attestation.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    (root / "policy-authority.pub").write_bytes(authority_public)
    (root / "policy-authority.pub").chmod(0o644)
    (root / "attestation.key").write_bytes(attestation_seed)
    (root / "attestation.key").chmod(0o600)
    (root / "host-id").write_text(host_id + "\n", encoding="ascii")
    (root / "host-id").chmod(0o644)
    return attestation, os.geteuid(), os.getegid()


@pytest.mark.asyncio
async def test_privileged_helper_returns_root_signed_policy_attestation(tmp_path) -> None:
    from sentinel_bs_shared.policy_crypto import (
        PolicyStateAttestationSignedV1,
        verify_signed_model,
    )
    from sentinel_bs_shared.protocol import PolicyStateChallengePayloadV1

    host_id = "00000000-0000-0000-0000-0000000000aa"
    config = tmp_path / "config.yaml"
    config.write_text(
        "agent:\n  label: os2\n"
        "allowed_commands:\n  - hostname\n"
        "features:\n  exec: true\n  heartbeat: true\n",
        encoding="utf-8",
    )
    config.chmod(0o640)
    trust = tmp_path / "trust"
    attestation_key, uid, gid = _write_policy_trust_fixture(trust, host_id)
    socket_path = tmp_path / "helper.sock"
    server = await serve_privileged_socket(
        socket_path=socket_path,
        config_path=config,
        trust_dir=trust,
        expected_uid=uid,
        expected_gid=gid,
    )
    client = UnixPrivilegedClient(socket_path)
    challenge = PolicyStateChallengePayloadV1(
        challenge_id="00000000-0000-0000-0000-0000000000bb",
        nonce_b64u="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        expires_at=int(__import__("time").time()) + 20,
    )

    try:
        envelope = await client.attest_policy_state(challenge, expected_host_id=host_id)
    finally:
        server.close()
        await server.wait_closed()

    signed = verify_signed_model(
        attestation_key.public_key(), envelope, PolicyStateAttestationSignedV1
    )
    assert signed.host_id == host_id
    assert signed.challenge_id == challenge.challenge_id


@pytest.mark.asyncio
async def test_legacy_execution_request_with_kind_field_is_not_diverted(tmp_path) -> None:
    config = tmp_path / "config.yaml"
    socket_path = tmp_path / "helper.sock"
    _config(config)
    server = await serve_privileged_socket(socket_path=socket_path, config_path=config)

    try:
        reader, writer = await asyncio.open_unix_connection(socket_path)
        writer.write(
            json.dumps(
                {
                    "kind": "policy_state_challenge",
                    "operation": "exec",
                    "args": {"argv": ["echo", "root"]},
                    "timeout_seconds": 1,
                },
                separators=(",", ":"),
            ).encode("utf-8")
            + b"\n"
        )
        await writer.drain()
        response = json.loads(await asyncio.wait_for(reader.readline(), timeout=2))
        writer.close()
        await writer.wait_closed()
    finally:
        server.close()
        await server.wait_closed()

    assert response["status"] == "success"
    assert response["stdout"] == "root\n"
