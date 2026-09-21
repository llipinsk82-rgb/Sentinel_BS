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
async def test_real_unix_helper_performs_only_policy_scoped_file_edits(tmp_path) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    config = tmp_path / "config-edit.yaml"
    config.write_text(
        f"""
file_ops:
  paths:
    - path: {allowed}
      access: rw
features:
  files: true
""",
        encoding="utf-8",
    )
    socket_path = tmp_path / "helper-edit.sock"
    server = await serve_privileged_socket(socket_path=socket_path, config_path=config)
    client = UnixPrivilegedClient(socket_path)
    target = allowed / "file.txt"

    try:
        write = await client.execute(
            OperationRequest("edit", {"path": str(target), "mode": "write", "content": "alpha"})
        )
        denied = await client.execute(
            OperationRequest(
                "edit",
                {"path": str(outside / "no.txt"), "mode": "write", "content": "no"},
            )
        )
    finally:
        server.close()
        await server.wait_closed()

    assert write.status is ExecutionStatus.SUCCESS
    assert target.read_text(encoding="utf-8") == "alpha"
    assert denied.status is ExecutionStatus.FAILED
    assert denied.error_code == "policy_denied"
    assert not (outside / "no.txt").exists()


@pytest.mark.asyncio
async def test_helper_reloads_canonical_policy_for_every_operation_request(tmp_path) -> None:
    allowed = tmp_path / "allowed-reload"
    allowed.mkdir()
    config = tmp_path / "config-reload.yaml"
    config.write_text(
        f"""
file_ops:
  paths:
    - path: {allowed}
      access: rw
features:
  files: true
""",
        encoding="utf-8",
    )
    socket_path = tmp_path / "helper-reload.sock"
    server = await serve_privileged_socket(socket_path=socket_path, config_path=config)
    client = UnixPrivilegedClient(socket_path)
    target = allowed / "file.txt"

    try:
        first = await client.execute(
            OperationRequest("edit", {"path": str(target), "mode": "write", "content": "first"})
        )
        assert first.status is ExecutionStatus.SUCCESS
        assert target.read_text(encoding="utf-8") == "first"

        config.write_text(
            f"""
file_ops:
  paths:
    - path: {allowed}
      access: r
features:
  files: true
""",
            encoding="utf-8",
        )
        second = await client.execute(
            OperationRequest("edit", {"path": str(target), "mode": "write", "content": "second"})
        )
    finally:
        server.close()
        await server.wait_closed()

    assert second.status is ExecutionStatus.FAILED
    assert second.error_code == "policy_denied"
    assert target.read_text(encoding="utf-8") == "first"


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


def test_policy_apply_post_write_unknown_is_exposed_as_safe_helper_code(monkeypatch, tmp_path) -> None:
    import base64
    import sentinel_bs_agent.privileged as privileged
    from sentinel_bs_agent.policy_trust import PolicyApplyStateUnknownError
    from sentinel_bs_shared.policy_crypto import SignatureEnvelopeV1

    def b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    envelope = SignatureEnvelopeV1(
        key_id="fixture-key",
        payload_b64u=b64u(b"fixture"),
        signature_b64u=b64u(b"s" * 64),
    )

    from types import SimpleNamespace

    def fail_after_config(*args, **kwargs):
        raise PolicyApplyStateUnknownError("post-write finalization failed")

    monkeypatch.setattr(
        privileged,
        "load_root_trust",
        lambda *args, **kwargs: SimpleNamespace(authority_public_key=object()),
    )
    monkeypatch.setattr(
        privileged,
        "verify_signed_model",
        lambda *args, **kwargs: SimpleNamespace(
            request_id="00000000-0000-0000-0000-000000000322"
        ),
    )
    monkeypatch.setattr(privileged, "apply_signed_policy", fail_after_config)

    response = privileged._execute_policy_apply_request(
        {"kind": "policy_apply", "authorization": envelope.model_dump(mode="json")},
        config_path=tmp_path / "config.yaml",
        trust_dir=tmp_path / "trust",
        expected_uid=0,
        expected_gid=0,
    )

    assert response == {
        "ok": False,
        "status": "unknown",
        "error_code": "policy_apply_state_unknown",
    }


@pytest.mark.asyncio
async def test_policy_apply_client_preserves_safe_helper_error_code(tmp_path) -> None:
    import base64
    from sentinel_bs_agent.privileged import PolicyControlError
    from sentinel_bs_shared.policy_crypto import SignatureEnvelopeV1

    socket_path = tmp_path / "helper.sock"

    async def handle(reader, writer):
        await reader.readline()
        writer.write(
            b'{"ok":false,"status":"unknown","error_code":"policy_apply_state_unknown"}\n'
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_unix_server(handle, path=str(socket_path))
    client = UnixPrivilegedClient(socket_path)

    def b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    envelope = SignatureEnvelopeV1(
        key_id="fixture-key",
        payload_b64u=b64u(b"fixture"),
        signature_b64u=b64u(b"s" * 64),
    )

    try:
        with pytest.raises(PolicyControlError) as exc_info:
            await client.apply_policy(envelope)
    finally:
        server.close()
        await server.wait_closed()

    assert exc_info.value.error_code == "policy_apply_state_unknown"


def test_policy_apply_helper_has_no_fallible_trust_step_after_config_write(monkeypatch, tmp_path) -> None:
    import base64
    from types import SimpleNamespace
    import sentinel_bs_agent.privileged as privileged
    from sentinel_bs_agent.policy_trust import PolicyTrustError
    from sentinel_bs_shared.policy_crypto import SignatureEnvelopeV1

    applied = False
    request_id = "00000000-0000-0000-0000-000000000321"

    def b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    envelope = SignatureEnvelopeV1(
        key_id="fixture-key",
        payload_b64u=b64u(b"fixture"),
        signature_b64u=b64u(b"s" * 64),
    )

    def fake_load_root_trust(*args, **kwargs):
        if applied:
            raise PolicyTrustError("post-write trust lookup must not occur")
        return SimpleNamespace(authority_public_key=object())

    def fake_verify(*args, **kwargs):
        return SimpleNamespace(request_id=request_id)

    def fake_apply(*args, **kwargs):
        nonlocal applied
        applied = True
        return "helper_success", "a" * 64

    monkeypatch.setattr(privileged, "load_root_trust", fake_load_root_trust)
    monkeypatch.setattr(privileged, "verify_signed_model", fake_verify)
    monkeypatch.setattr(privileged, "apply_signed_policy", fake_apply)

    response = privileged._execute_policy_apply_request(
        {"kind": "policy_apply", "authorization": envelope.model_dump(mode="json")},
        config_path=tmp_path / "config.yaml",
        trust_dir=tmp_path / "trust",
        expected_uid=0,
        expected_gid=0,
    )

    assert response == {
        "ok": True,
        "status": "helper_success",
        "request_id": request_id,
        "observed_config_digest": "a" * 64,
    }


def test_policy_apply_dispatcher_accepts_v2_authorization(monkeypatch, tmp_path) -> None:
    import base64
    from types import SimpleNamespace

    import sentinel_bs_agent.privileged as privileged
    from sentinel_bs_shared.policy_crypto import (
        PolicyApplyAuthorizationV1,
        PolicyApplyAuthorizationV2,
        SignatureEnvelopeV1,
        SignatureValidationError,
    )

    request_id = "00000000-0000-0000-0000-000000000399"

    def b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    envelope = SignatureEnvelopeV1(
        key_id="fixture-key",
        payload_b64u=b64u(b"fixture-v2"),
        signature_b64u=b64u(b"s" * 64),
    )
    seen_models = []

    monkeypatch.setattr(
        privileged,
        "load_root_trust",
        lambda *args, **kwargs: SimpleNamespace(authority_public_key=object()),
    )

    def fake_verify(_key, _envelope, model):
        seen_models.append(model)
        if model is PolicyApplyAuthorizationV2:
            return SimpleNamespace(request_id=request_id)
        if model is PolicyApplyAuthorizationV1:
            raise SignatureValidationError("not v1")
        raise AssertionError(model)

    monkeypatch.setattr(privileged, "verify_signed_model", fake_verify)
    monkeypatch.setattr(
        privileged,
        "apply_signed_policy",
        lambda *args, **kwargs: ("helper_success", "d" * 64),
    )

    response = privileged._execute_policy_apply_request(
        {"kind": "policy_apply", "authorization": envelope.model_dump(mode="json")},
        config_path=tmp_path / "config.yaml",
        trust_dir=tmp_path / "trust",
        expected_uid=0,
        expected_gid=0,
    )

    assert response == {
        "ok": True,
        "status": "helper_success",
        "request_id": request_id,
        "observed_config_digest": "d" * 64,
    }
    assert seen_models[0] is PolicyApplyAuthorizationV2
