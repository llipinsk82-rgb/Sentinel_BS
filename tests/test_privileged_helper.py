import asyncio
import json
from pathlib import Path

import pytest

import sentinel_bs_agent.privileged as privileged_module
from sentinel_bs_agent.executor import ExecutionStatus, OperationRequest
from sentinel_bs_agent.privileged import (
    MAX_REQUEST_BYTES,
    UnixPrivilegedClient,
    serve_privileged_socket,
)
from sentinel_bs_agent.config import ConfigManager
from sentinel_bs_shared.policy_control import AgentConfigV1, sha256_digest



@pytest.fixture(autouse=True)
def _isolate_existing_lifecycle_tests_from_real_systemd(monkeypatch, request):
    legacy = {
        "test_helper_lifecycle_update_rereads_capability_before_staged_updater",
        "test_helper_signals_process_shutdown_only_after_successful_lifecycle_update",
        "test_privileged_client_uses_operation_timeout_for_lifecycle_update",
        "test_helper_serializes_concurrent_lifecycle_updates",
        "test_download_ota_requires_existing_local_capability",
    }
    if request.node.name in legacy:
        monkeypatch.setattr(
            privileged_module, "_arm_lifecycle_rollback_guard",
            lambda _release_id: None,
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
async def test_runtime_config_save_is_cas_backed_up_and_path_fixed(tmp_path) -> None:
    config = tmp_path / "config.yaml"
    _config(config)
    config.chmod(0o640)
    outside = tmp_path / "outside.yaml"
    outside.write_text("unchanged\n", encoding="utf-8")
    server = await serve_privileged_socket(socket_path=tmp_path / "helper.sock", config_path=config)
    client = UnixPrivilegedClient(tmp_path / "helper.sock")
    original = config.read_bytes()
    current = ConfigManager(config).load().managed_config
    assert current is not None
    desired = AgentConfigV1.model_validate({"agent": {"label": "saved"}})
    try:
        result = await client.save_runtime_config(expected_config_digest=sha256_digest(current), config=desired)
        conflict = await client.save_runtime_config(expected_config_digest="0" * 64, config=desired)
    finally:
        server.close()
        await server.wait_closed()
    assert result["status"] == "saved"
    assert config.with_name("config.yaml.bak").read_bytes() == original
    assert config.stat().st_mode & 0o777 == 0o640
    assert ConfigManager(config).load().managed_config == desired
    assert conflict["status"] == "conflict"
    assert outside.read_text(encoding="utf-8") == "unchanged\n"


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


@pytest.mark.asyncio
async def test_helper_lifecycle_update_rereads_capability_before_staged_updater(
    tmp_path, monkeypatch
) -> None:
    config = tmp_path / "config-lifecycle-update.yaml"
    config.write_text("features:\n  heartbeat: true\n", encoding="utf-8")
    socket_path = tmp_path / "helper-lifecycle.sock"
    calls: list[tuple[str, str]] = []

    def fake_update(release_id: str, archive_sha256: str) -> str:
        calls.append((release_id, archive_sha256))
        return release_id

    monkeypatch.setattr(privileged_module, "apply_staged_agent_update", fake_update, raising=False)
    server = await serve_privileged_socket(socket_path=socket_path, config_path=config)
    client = UnixPrivilegedClient(socket_path)
    request = OperationRequest(
        "lifecycle_update",
        {"release_id": "a" * 40, "archive_sha256": "b" * 64},
        timeout_seconds=120,
    )

    try:
        denied = await client.execute(request)
        config.write_text("features:\n  lifecycle_update: true\n", encoding="utf-8")
        allowed = await client.execute(request)
    finally:
        server.close()
        await server.wait_closed()

    assert denied.status is ExecutionStatus.FAILED
    assert denied.error_code == "policy_denied"
    assert calls == [("a" * 40, "b" * 64)]
    assert allowed.status is ExecutionStatus.SUCCESS
    assert json.loads(allowed.stdout) == {
        "release_id": "a" * 40,
        "restart_required": True,
    }


@pytest.mark.asyncio
async def test_helper_signals_process_shutdown_only_after_successful_lifecycle_update(
    tmp_path, monkeypatch
) -> None:
    config = tmp_path / "config-lifecycle-update-shutdown.yaml"
    config.write_text("features:\n  lifecycle_update: true\n", encoding="utf-8")
    socket_path = tmp_path / "helper-lifecycle-shutdown.sock"
    completed = asyncio.Event()

    monkeypatch.setattr(
        privileged_module,
        "apply_staged_agent_update",
        lambda release_id, archive_sha256: release_id,
        raising=False,
    )
    server = await serve_privileged_socket(
        socket_path=socket_path,
        config_path=config,
        on_lifecycle_update_success=completed.set,
    )
    client = UnixPrivilegedClient(socket_path)

    try:
        result = await client.execute(
            OperationRequest(
                "lifecycle_update",
                {"release_id": "a" * 40, "archive_sha256": "b" * 64},
                timeout_seconds=120,
            )
        )
        await asyncio.wait_for(completed.wait(), timeout=1)
    finally:
        server.close()
        await server.wait_closed()

    assert result.status is ExecutionStatus.SUCCESS
    assert completed.is_set()


@pytest.mark.asyncio
async def test_guard_failure_rollback_cleans_stale_handoff_marker(tmp_path, monkeypatch) -> None:
    config = tmp_path / "config-lifecycle-guard-failure.yaml"
    config.write_text(
        "features:\n  lifecycle_update: true\n",
        encoding="utf-8",
    )
    socket_path = tmp_path / "helper-lifecycle-guard-failure.sock"
    release_id = "a" * 40
    restored = []
    cleaned = []

    monkeypatch.setattr(
        privileged_module,
        "apply_staged_agent_update",
        lambda requested, _digest: requested,
    )

    def fail_guard(_release_id: str) -> None:
        raise privileged_module.subprocess.CalledProcessError(
            1, ["systemctl", "restart", "--no-block", "sentinel-bs-ota-guard.service"]
        )

    monkeypatch.setattr(privileged_module, "_arm_lifecycle_rollback_guard", fail_guard)
    monkeypatch.setattr(
        privileged_module,
        "_restore_previous_after_guard_failure",
        lambda selected: restored.append(selected),
    )
    monkeypatch.setattr(
        privileged_module,
        "_remove_lifecycle_handoff_marker",
        lambda marker: cleaned.append(Path(marker)),
    )

    server = await serve_privileged_socket(socket_path=socket_path, config_path=config)
    client = UnixPrivilegedClient(socket_path)
    try:
        result = await client.execute(
            OperationRequest(
                "lifecycle_update",
                {"release_id": release_id, "archive_sha256": "b" * 64},
                timeout_seconds=120,
            )
        )
    finally:
        server.close()
        await server.wait_closed()

    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "lifecycle_guard_failed_rolled_back"
    assert restored == [release_id]
    assert cleaned == [Path(privileged_module.DEFAULT_LIFECYCLE_HANDOFF_MARKER)]


@pytest.mark.asyncio
async def test_privileged_client_uses_operation_timeout_for_lifecycle_update(tmp_path, monkeypatch) -> None:
    config = tmp_path / "config-lifecycle-timeout.yaml"
    config.write_text("features:\n  lifecycle_update: true\n", encoding="utf-8")
    socket_path = tmp_path / "helper-lifecycle-timeout.sock"
    monkeypatch.setattr(
        privileged_module,
        "apply_staged_agent_update",
        lambda release_id, archive_sha256: release_id,
        raising=False,
    )
    observed: list[float] = []
    original_wait_for = asyncio.wait_for

    async def capture_wait_for(awaitable, timeout):
        observed.append(float(timeout))
        return await original_wait_for(awaitable, timeout=2)

    monkeypatch.setattr(privileged_module.asyncio, "wait_for", capture_wait_for)
    server = await serve_privileged_socket(socket_path=socket_path, config_path=config)
    client = UnixPrivilegedClient(socket_path)
    try:
        result = await client.execute(
            OperationRequest(
                "lifecycle_update",
                {"release_id": "a" * 40, "archive_sha256": "b" * 64},
                timeout_seconds=360,
            )
        )
    finally:
        server.close()
        await server.wait_closed()

    assert result.status is ExecutionStatus.SUCCESS
    assert any(timeout > 300 for timeout in observed)


@pytest.mark.asyncio
async def test_helper_serializes_concurrent_lifecycle_updates(tmp_path, monkeypatch) -> None:
    import threading
    import time as time_module

    config = tmp_path / "config-lifecycle-serial.yaml"
    config.write_text("features:\n  lifecycle_update: true\n", encoding="utf-8")
    socket_path = tmp_path / "helper-lifecycle-serial.sock"
    guard = threading.Lock()
    active = 0
    maximum = 0

    def staged_update(release_id, archive_sha256):
        nonlocal active, maximum
        with guard:
            active += 1
            maximum = max(maximum, active)
        time_module.sleep(0.05)
        with guard:
            active -= 1
        return release_id

    monkeypatch.setattr(privileged_module, "apply_staged_agent_update", staged_update)
    server = await serve_privileged_socket(socket_path=socket_path, config_path=config)
    client = UnixPrivilegedClient(socket_path)
    try:
        first, second = await asyncio.gather(
            client.execute(
                OperationRequest(
                    "lifecycle_update",
                    {"release_id": "a" * 40, "archive_sha256": "b" * 64},
                    timeout_seconds=120,
                )
            ),
            client.execute(
                OperationRequest(
                    "lifecycle_update",
                    {"release_id": "c" * 40, "archive_sha256": "d" * 64},
                    timeout_seconds=120,
                )
            ),
        )
    finally:
        server.close()
        await server.wait_closed()

    assert first.status is ExecutionStatus.SUCCESS
    assert second.status is ExecutionStatus.SUCCESS
    assert maximum == 1


@pytest.mark.asyncio
async def test_real_unix_helper_performs_only_policy_scoped_file_reads(tmp_path) -> None:
    allowed = tmp_path / "allowed-read"
    allowed.mkdir()
    outside = tmp_path / "outside-read"
    outside.mkdir()
    allowed_file = allowed / "secret.txt"
    allowed_file.write_text("root-readable\n", encoding="utf-8")
    outside_file = outside / "no.txt"
    outside_file.write_text("no\n", encoding="utf-8")
    config = tmp_path / "config-read.yaml"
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
    socket_path = tmp_path / "helper-read.sock"
    server = await serve_privileged_socket(socket_path=socket_path, config_path=config)
    client = UnixPrivilegedClient(socket_path)

    try:
        allowed_result = await client.execute(
            OperationRequest("read", {"path": str(allowed_file), "max_bytes": 64})
        )
        denied_result = await client.execute(
            OperationRequest("read", {"path": str(outside_file), "max_bytes": 64})
        )
    finally:
        server.close()
        await server.wait_closed()

    assert allowed_result.status is ExecutionStatus.SUCCESS
    assert allowed_result.stdout == "root-readable\n"
    assert denied_result.status is ExecutionStatus.FAILED
    assert denied_result.error_code == "policy_denied"


@pytest.mark.asyncio
async def test_real_unix_helper_read_rejects_final_component_symlink_swap(
    tmp_path, monkeypatch
) -> None:
    from sentinel_bs_agent.policy import LocalPolicy

    allowed = tmp_path / "allowed-read-swap"
    allowed.mkdir()
    outside = tmp_path / "outside-read-swap"
    outside.mkdir()
    target = allowed / "secret.txt"
    target.write_text("allowed\n", encoding="utf-8")
    outside_file = outside / "shadow.txt"
    outside_file.write_text("outside-secret\n", encoding="utf-8")
    config = tmp_path / "config-read-swap.yaml"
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

    original_authorize_read = LocalPolicy.authorize_read
    swapped = False

    def swap_after_authorization(self, path):
        nonlocal swapped
        authorized = original_authorize_read(self, path)
        if Path(path) == target and not swapped:
            target.unlink()
            target.symlink_to(outside_file)
            swapped = True
        return authorized

    monkeypatch.setattr(LocalPolicy, "authorize_read", swap_after_authorization)
    socket_path = tmp_path / "helper-read-swap.sock"
    server = await serve_privileged_socket(socket_path=socket_path, config_path=config)
    client = UnixPrivilegedClient(socket_path)

    try:
        result = await client.execute(
            OperationRequest("read", {"path": str(target), "max_bytes": 64})
        )
    finally:
        server.close()
        await server.wait_closed()

    assert swapped is True
    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "policy_denied"
    assert "outside-secret" not in result.stdout


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["list", "search", "project_snapshot"])
async def test_real_unix_helper_directory_reads_reject_root_symlink_swap(
    tmp_path, monkeypatch, mode
) -> None:
    from sentinel_bs_agent.policy import LocalPolicy

    allowed = tmp_path / "allowed-directory-read"
    allowed.mkdir()
    (allowed / "safe.txt").write_text("safe\n", encoding="utf-8")
    outside = tmp_path / "outside-directory-read"
    outside.mkdir()
    (outside / "outside-secret.log").write_text("secret\n", encoding="utf-8")
    (outside / "leakdir").mkdir()
    original_allowed = tmp_path / "allowed-before-swap"
    config = tmp_path / "config-directory-read.yaml"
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

    original_authorize_read = LocalPolicy.authorize_read
    swapped = False

    def swap_after_authorization(self, path):
        nonlocal swapped
        authorized = original_authorize_read(self, path)
        if Path(path) == allowed and not swapped:
            allowed.rename(original_allowed)
            allowed.symlink_to(outside, target_is_directory=True)
            swapped = True
        return authorized

    monkeypatch.setattr(LocalPolicy, "authorize_read", swap_after_authorization)
    socket_path = tmp_path / f"helper-directory-{mode}.sock"
    server = await serve_privileged_socket(socket_path=socket_path, config_path=config)
    client = UnixPrivilegedClient(socket_path)
    args = {"path": str(allowed), "mode": mode, "max_entries": 20}
    if mode == "search":
        args.update({"pattern": "*.log", "max_depth": 2})
    elif mode == "project_snapshot":
        args.update({"max_depth": 2})

    try:
        result = await client.execute(OperationRequest("read", args))
    finally:
        server.close()
        await server.wait_closed()

    assert swapped is True
    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "policy_denied"
    assert "outside-secret" not in result.stdout
    assert "leakdir" not in result.stdout


@pytest.mark.asyncio
async def test_helper_lifecycle_handoff_runs_only_for_selected_release_after_response(
    tmp_path, monkeypatch
) -> None:
    release_id = "e" * 40
    config = tmp_path / "config-lifecycle-handoff.yaml"
    config.write_text("features:\n  lifecycle_update: true\n", encoding="utf-8")
    socket_path = tmp_path / "helper-lifecycle-handoff.sock"
    prepared = []
    completed = asyncio.Event()

    monkeypatch.setattr(
        privileged_module,
        "current_release_id",
        lambda _root=Path("/"): release_id,
        raising=False,
    )

    def prepare(selected_release: str) -> None:
        prepared.append(selected_release)

    monkeypatch.setattr(
        privileged_module,
        "_prepare_lifecycle_handoff",
        prepare,
        raising=False,
    )
    server = await serve_privileged_socket(
        socket_path=socket_path,
        config_path=config,
        on_lifecycle_handoff_success=completed.set,
    )
    client = UnixPrivilegedClient(socket_path)
    try:
        result = await client.execute(
            OperationRequest(
                "lifecycle_handoff",
                {"release_id": release_id},
                timeout_seconds=30,
            )
        )
        await asyncio.wait_for(completed.wait(), timeout=1)
    finally:
        server.close()
        await server.wait_closed()

    assert result.status is ExecutionStatus.SUCCESS
    assert prepared == [release_id]
    assert completed.is_set()


def test_lifecycle_handoff_reloads_units_then_queues_service_handoff(monkeypatch, tmp_path) -> None:
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((list(argv), dict(kwargs)))
        class Completed:
            returncode = 0
        return Completed()

    monkeypatch.setattr(privileged_module.subprocess, "run", fake_run, raising=False)
    monkeypatch.setattr(
        privileged_module,
        "current_release_id",
        lambda _root=Path("/"): "f" * 40,
        raising=False,
    )

    privileged_module._prepare_lifecycle_handoff("f" * 40)
    privileged_module._queue_lifecycle_service_handoff(marker_path=tmp_path / "no-marker")

    assert [argv for argv, _kwargs in calls] == [
        ["systemctl", "daemon-reload"],
        ["systemctl", "enable", "--now", "sentinel-bs-privileged.socket"],
        ["systemctl", "enable", "sentinel-bs-agent.service"],
        ["systemctl", "restart", "--no-block", "sentinel-bs-agent.service"],
        ["systemctl", "stop", "--no-block", "sentinel-bs-privileged.service"],
    ]
    assert all(kwargs == {"check": True, "timeout": 30} for _argv, kwargs in calls)


def test_lifecycle_service_handoff_queues_external_finalizer_and_keeps_marker(tmp_path, monkeypatch) -> None:
    release_id = "f" * 40
    marker = tmp_path / ".lifecycle-handoff.pending"
    marker.write_text(release_id + "\n", encoding="utf-8")
    systemctl_calls = []
    finalizers = []

    monkeypatch.setattr(privileged_module, "current_release_id", lambda _root: release_id)
    monkeypatch.setattr(privileged_module, "_run_systemctl", lambda *args: systemctl_calls.append(args))
    monkeypatch.setattr(
        privileged_module,
        "_queue_lifecycle_handoff_finalizer",
        lambda queued_release, queued_marker: finalizers.append((queued_release, queued_marker)),
    )

    privileged_module._queue_lifecycle_service_handoff(marker_path=marker)

    assert systemctl_calls == [("restart", "--no-block", "sentinel-bs-agent.service")]
    assert finalizers == [(release_id, marker)]
    assert marker.read_text(encoding="utf-8") == release_id + "\n"


def test_lifecycle_service_handoff_queue_failure_preserves_bootstrap_marker(tmp_path, monkeypatch) -> None:
    release_id = "c" * 40
    marker = tmp_path / ".lifecycle-handoff.pending"
    marker.write_text(release_id + "\n", encoding="utf-8")

    monkeypatch.setattr(privileged_module, "current_release_id", lambda _root: release_id)

    def fail_restart(*_args):
        raise privileged_module.subprocess.CalledProcessError(1, ["systemctl", "restart"])

    monkeypatch.setattr(privileged_module, "_run_systemctl", fail_restart)

    with pytest.raises(privileged_module.subprocess.CalledProcessError):
        privileged_module._queue_lifecycle_service_handoff(marker_path=marker)

    assert marker.read_text(encoding="utf-8") == release_id + "\n"


def test_lifecycle_service_handoff_stop_failure_preserves_bootstrap_marker(tmp_path, monkeypatch) -> None:
    release_id = "b" * 40
    marker = tmp_path / ".lifecycle-handoff.pending"
    marker.write_text(release_id + "\n", encoding="utf-8")

    monkeypatch.setattr(privileged_module, "current_release_id", lambda _root: release_id)
    monkeypatch.setattr(privileged_module.os, "geteuid", lambda: 0)

    def fail_stop(*args):
        assert marker.exists(), "retry marker must survive until helper stop is accepted"
        raise privileged_module.subprocess.CalledProcessError(1, ["systemctl", *args])

    monkeypatch.setattr(privileged_module, "_run_systemctl", fail_stop)

    with pytest.raises(privileged_module.subprocess.CalledProcessError):
        privileged_module._finalize_lifecycle_service_handoff(release_id, marker_path=marker)

    assert marker.read_text(encoding="utf-8") == release_id + "\n"


def test_lifecycle_handoff_finalizer_cleans_marker_only_after_stop_is_accepted(tmp_path, monkeypatch) -> None:
    release_id = "a" * 40
    marker = tmp_path / ".lifecycle-handoff.pending"
    marker.write_text(release_id + "\n", encoding="utf-8")
    calls = []

    monkeypatch.setattr(privileged_module, "current_release_id", lambda _root: release_id)
    monkeypatch.setattr(privileged_module.os, "geteuid", lambda: 0)

    def observe_systemctl(*args):
        calls.append(args)
        assert marker.exists(), "marker must remain until stop job is accepted"

    monkeypatch.setattr(privileged_module, "_run_systemctl", observe_systemctl)

    privileged_module._finalize_lifecycle_service_handoff(release_id, marker_path=marker)

    assert calls == [("stop", "--no-block", "sentinel-bs-privileged.service")]
    assert not marker.exists()


def test_lifecycle_handoff_finalizer_is_queued_in_independent_systemd_unit(tmp_path, monkeypatch) -> None:
    release_id = "d" * 40
    marker = tmp_path / ".lifecycle-handoff.pending"
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((list(argv), dict(kwargs)))
        class Completed:
            returncode = 0
        return Completed()

    monkeypatch.setattr(privileged_module.subprocess, "run", fake_run)
    monkeypatch.setattr(privileged_module.sys, "executable", "/opt/sentinel-bs/current/venv/bin/python")

    privileged_module._queue_lifecycle_handoff_finalizer(release_id, marker)

    assert calls == [([
        "systemd-run",
        "--quiet",
        "--collect",
        f"--unit=sentinel-bs-lifecycle-handoff-finalize-{release_id[:12]}.service",
        "--service-type=exec",
        "--working-directory=/",
        "--property=NoNewPrivileges=yes",
        "--property=PrivateTmp=yes",
        "--property=ProtectHome=yes",
        "/opt/sentinel-bs/current/venv/bin/python",
        "-I",
        "-m",
        "sentinel_bs_agent.privileged",
        "--finalize-lifecycle-handoff",
        release_id,
        "--lifecycle-handoff-marker",
        str(marker),
    ], {"check": True, "timeout": 30})]

@pytest.mark.asyncio
async def test_linux_admin_profile_direct_helper_and_restricted_profiles(tmp_path):
    import os
    import shutil
    if os.name != "posix" or not shutil.which("bash"):
        pytest.skip("Linux helper only")
    examples = Path(__file__).resolve().parents[1] / "config/examples"
    config = tmp_path / "config.yaml"
    socket = tmp_path / "admin.sock"
    config.write_bytes((examples / "linux-admin.yaml").read_bytes())
    policy = ConfigManager(config).load().policy
    assert policy.resolve_exec_rule(["id", "-u"]).privileged
    assert policy.resolve_exec_rule(["bash", "-c", "true"]).privileged
    server = await serve_privileged_socket(socket_path=socket, config_path=config)
    client = UnixPrivilegedClient(socket)
    try:
        identity = await client.execute(OperationRequest("exec", {"argv": ["id", "-u"]}))
        assert identity.status is ExecutionStatus.SUCCESS
        assert identity.stdout.strip() == str(os.geteuid())
        # Harmless fixture verifies the shell route, without installing software.
        shell = await client.execute(OperationRequest("exec", {"argv": ["bash", "-c", "printf admin-fixture"]}))
        assert shell.status is ExecutionStatus.SUCCESS
        assert shell.stdout == "admin-fixture"
        for name in ("linux-onboarding.yaml", "linux-standard.yaml"):
            config.write_bytes((examples / name).read_bytes())
            denied = await client.execute(OperationRequest("exec", {"argv": ["bash", "-c", "true"]}))
            assert denied.error_code == "policy_denied"
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_download_ota_requires_existing_local_capability(tmp_path, monkeypatch):
    config = tmp_path / "config.yaml"
    config.write_text("features: {heartbeat: true}")
    socket_path = tmp_path / "ota.sock"
    calls = []
    def fake_update(release_id, archive_sha256, download, *, env_path):
        assert env_path == config.with_name("agent.env")
        calls.append((release_id, archive_sha256,download.package_sha256))
        return release_id
    monkeypatch.setattr(privileged_module,"apply_downloaded_agent_update",fake_update)
    server=await serve_privileged_socket(socket_path=socket_path,config_path=config)
    client=UnixPrivilegedClient(socket_path)
    request=OperationRequest("lifecycle_update",{"release_id":"a"*40,"archive_sha256":"b"*64,
        "download":{"origin":"https://agents.example","package_sha256":"c"*64,"ticket":"123."+ "d"*64}})
    try:
        denied=await client.execute(request)
        assert denied.error_code == "policy_denied" and not calls
        config.write_text("features: {lifecycle_update: true}")
        result=await client.execute(request)
        assert result.status is ExecutionStatus.SUCCESS
        assert calls == [("a"*40,"b"*64,"c"*64)]
    finally:
        server.close()
        await server.wait_closed()


def test_lifecycle_trial_confirmation_is_exact_and_root_owned(tmp_path, monkeypatch) -> None:
    release_id = "9" * 40
    state = tmp_path / ".ota-trial.json"
    state.write_text(json.dumps({
        "trial_id": "a" * 32,
        "previous": "b" * 40,
        "target": release_id,
        "started": 1.0,
        "deadline": 10.0,
    }), encoding="utf-8")
    state.chmod(0o600)
    monkeypatch.setattr(privileged_module, "current_release_id", lambda _root: release_id)

    assert privileged_module._confirm_lifecycle_trial(
        release_id, path=state, expected_uid=state.stat().st_uid
    ) is True
    assert not state.exists()
    lock = tmp_path / ".ota-trial.lock"
    assert lock.is_file()
    assert lock.stat().st_mode & 0o777 == 0o600


def test_lifecycle_rollback_guard_is_enabled_and_restarted(monkeypatch, tmp_path) -> None:
    release_id = "c" * 40
    state = tmp_path / ".ota-trial.json"
    state.write_text(json.dumps({
        "trial_id": "d" * 32,
        "previous": "e" * 40,
        "target": release_id,
        "started": 1.0,
        "deadline": 10.0,
    }), encoding="utf-8")
    state.chmod(0o600)
    calls = []
    monkeypatch.setattr(privileged_module, "current_release_id", lambda _root: release_id)
    real_read = privileged_module._read_lifecycle_trial
    monkeypatch.setattr(
        privileged_module,
        "_read_lifecycle_trial",
        lambda path=state, expected_uid=0: real_read(
            state, expected_uid=state.stat().st_uid
        ),
    )
    monkeypatch.setattr(
        privileged_module, "_run_systemctl", lambda *args: calls.append(args)
    )

    privileged_module._arm_lifecycle_rollback_guard(release_id)
    assert calls == [
        ("daemon-reload",),
        ("enable", "sentinel-bs-ota-guard.service"),
        ("restart", "--no-block", "sentinel-bs-ota-guard.service"),
    ]


@pytest.mark.asyncio
async def test_privileged_helper_streams_stdout_before_final_result(tmp_path) -> None:
    config = tmp_path / "config.yaml"
    config.write_text(
        "allowed_commands:\n  - command: python3\n    privileged: true\n"
        "features:\n  exec: true\n",
        encoding="utf-8",
    )
    server = await serve_privileged_socket(
        socket_path=tmp_path / "stream.sock", config_path=config
    )
    client = UnixPrivilegedClient(tmp_path / "stream.sock")
    observed: list[tuple[str, bytes]] = []
    first = asyncio.Event()

    async def on_progress(stream: str, chunk: bytes) -> None:
        observed.append((stream, chunk))
        first.set()

    code = (
        "import sys,time;"
        "sys.stdout.write('copy: 10%\\r');sys.stdout.flush();"
        "time.sleep(0.4);"
        "sys.stdout.write('copy: 100%\\n');sys.stdout.flush()"
    )
    try:
        job = asyncio.create_task(client.execute(
            OperationRequest(
                "exec", {"argv": ["python3", "-u", "-c", code]},
                timeout_seconds=5, progress=on_progress,
            )
        ))
        await asyncio.wait_for(first.wait(), timeout=3)
        assert not job.done(), "progress must arrive before the command finishes"
        result = await asyncio.wait_for(job, timeout=6)
    finally:
        server.close()
        await server.wait_closed()
    assert result.status is ExecutionStatus.SUCCESS
    assert "copy: 100%" in result.stdout
    assert b"copy: 10%" in b"".join(chunk for stream, chunk in observed if stream == "stdout")


@pytest.mark.asyncio
async def test_new_privileged_client_accepts_legacy_one_line_helper_response(tmp_path) -> None:
    # Older helpers ignore the optional stream flag and return their original
    # one-line JSON result; this is required for mixed-version fleet upgrades.
    saw_flag = asyncio.Event()

    async def legacy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        req = json.loads(await reader.readline())
        assert req["operation"] == "exec"
        assert req["stream_progress"] is True
        saw_flag.set()
        writer.write(json.dumps({
            "status": "success", "exit_code": 0,
            "stdout": "legacy\n", "stderr": "", "truncated": False,
            "duration_ms": 1, "error_code": None,
        }).encode() + b"\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_unix_server(legacy, path=str(tmp_path / "legacy.sock"))
    progress: list[bytes] = []
    client = UnixPrivilegedClient(tmp_path / "legacy.sock")
    try:
        result = await client.execute(
            OperationRequest("exec", {"argv": ["echo", "root"]}, timeout_seconds=3,
                             progress=lambda _stream, chunk: _remember(progress, chunk))
        )
    finally:
        server.close()
        await server.wait_closed()
    assert saw_flag.is_set()
    assert result.status is ExecutionStatus.SUCCESS
    assert result.stdout == "legacy\n"
    assert progress == []


async def _remember(progress: list[bytes], chunk: bytes) -> None:
    progress.append(chunk)

@pytest.mark.asyncio
async def test_real_rsync_privileged_helper_progress_before_completion(tmp_path) -> None:
    import shutil
    from sentinel_bs_agent.progress import LiveJobProgress

    if shutil.which("rsync") is None:
        pytest.skip("rsync unavailable")
    config = tmp_path / "config-rsync.yaml"
    config.write_text(
        "allowed_commands:\n  - command: rsync\n    privileged: true\n"
        "features:\n  exec: true\n",
        encoding="utf-8",
    )
    source = tmp_path / "source.bin"
    source.write_bytes(b"0" * (4 * 1024 * 1024))
    target = tmp_path / "dest"
    target.mkdir()
    argv = ["rsync", "--info=progress2", "--bwlimit=1024", str(source), str(target)]
    state = LiveJobProgress.for_dispatch("exec", {"argv": argv})
    measured = asyncio.Event()

    async def capture(stream: str, chunk: bytes) -> None:
        state.feed(stream, chunk)
        snapshot = state.snapshot(execution_ms=0)
        if (
            snapshot["percent"] is not None
            and 0 < snapshot["percent"] < 100
            and snapshot["speed_bps"] is not None
            and snapshot["speed_bps"] > 0
            and snapshot["eta_seconds"] is not None
            and snapshot["eta_seconds"] > 0
        ):
            measured.set()

    socket_path = tmp_path / "rsync-stream.sock"
    server = await serve_privileged_socket(socket_path=socket_path, config_path=config)
    client = UnixPrivilegedClient(socket_path)
    try:
        task = asyncio.create_task(client.execute(
            OperationRequest("exec", {"argv": argv}, timeout_seconds=20, progress=capture)
        ))
        await asyncio.wait_for(measured.wait(), timeout=6)
        assert not task.done(), "real copy progress must stream before completion"
        result = await asyncio.wait_for(task, timeout=15)
    finally:
        server.close()
        await server.wait_closed()

    assert result.status is ExecutionStatus.SUCCESS
    assert (target / source.name).read_bytes() == source.read_bytes()
    snapshot = state.snapshot(execution_ms=5000)
    assert snapshot["percent"] == pytest.approx(100.0)
    assert snapshot["bytes_done"] == 4 * 1024 * 1024
    assert snapshot["bytes_total"] == snapshot["bytes_done"]
