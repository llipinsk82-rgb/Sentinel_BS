from pathlib import Path

import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinel_bs_agent.identity import AgentIdentityFile, load_identity
from sentinel_bs_agent.main import (
    enroll_identity,
    migrate_root_trust,
    parse_args,
    resolve_run_identity,
)
from sentinel_bs_agent.policy_trust import load_root_trust
from sentinel_bs_agent.runtime import (
    TrustedEnrollmentResult,
    TrustMigrationResult,
    enroll_root_trusted_once,
    migrate_root_trust_once,
)
from sentinel_bs_shared.policy_crypto import key_id_for_public_key


@pytest.mark.asyncio
async def test_explicit_enrollment_writes_identity_without_enrollment_input(tmp_path) -> None:
    path = tmp_path / "identity.json"
    enrollment_value = "fixture-enroll-value"
    calls = []

    async def fake_enroll(hub_url, supplied_value, hostname, agent_version):
        calls.append((hub_url, supplied_value, hostname, agent_version))
        return AgentIdentityFile("host-new", "issued-value")

    identity = await enroll_identity(
        identity_path=path,
        hub_http_url="http://hub.local:8780",
        token=enrollment_value,
        hostname="os1.blackserv.eu",
        enroll_func=fake_enroll,
    )

    assert identity.host_id == "host-new"
    assert load_identity(path) == identity
    assert enrollment_value not in path.read_text()
    assert calls and calls[0][1] == enrollment_value


@pytest.mark.asyncio
async def test_enrollment_refuses_to_overwrite_existing_identity(tmp_path) -> None:
    path = tmp_path / "identity.json"
    path.write_text('{"host_id":"existing","credential":"keep-value"}', encoding="utf-8")

    async def must_not_run(*args, **kwargs):
        raise AssertionError("enrollment called despite existing identity")

    with pytest.raises(RuntimeError, match="identity already exists"):
        await enroll_identity(
            identity_path=path,
            hub_http_url="http://hub.local:8780",
            token="new-value",
            hostname="os1.blackserv.eu",
            enroll_func=must_not_run,
        )

    assert load_identity(path) == AgentIdentityFile("existing", "keep-value")


def test_run_requires_preexisting_identity(tmp_path) -> None:
    missing = tmp_path / "missing.json"
    with pytest.raises(RuntimeError, match="enroll"):
        resolve_run_identity(missing)

    existing = tmp_path / "identity.json"
    existing.write_text('{"host_id":"host-1","credential":"value-1"}', encoding="utf-8")
    assert resolve_run_identity(existing) == AgentIdentityFile("host-1", "value-1")


@pytest.mark.asyncio
async def test_root_trusted_enrollment_generates_key_before_enroll_and_finalizes_trust(
    tmp_path, monkeypatch
) -> None:
    identity_path = tmp_path / "identity.json"
    trust_dir = tmp_path / "trust"
    trust_dir.mkdir()
    trust_dir.chmod(0o755)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    authority_public = authority.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    authority_key_id = key_id_for_public_key(authority.public_key())
    observed = {}

    async def fake_trusted_enroll(
        hub_url,
        supplied_value,
        hostname,
        agent_version,
        *,
        attestation_public_key,
        attestation_key_id,
    ):
        observed["hub"] = hub_url
        observed["token"] = supplied_value
        observed["hostname"] = hostname
        observed["attestation_public_key"] = attestation_public_key
        observed["attestation_key_id"] = attestation_key_id
        assert (trust_dir / "attestation.key").is_file()
        return TrustedEnrollmentResult(
            identity=AgentIdentityFile(
                "00000000-0000-0000-0000-0000000000aa",
                "issued-value",
            ),
            authority_public_key=authority_public,
            authority_key_id=authority_key_id,
        )

    monkeypatch.setattr("sentinel_bs_agent.main.os.geteuid", lambda: 0)
    identity = await enroll_identity(
        identity_path=identity_path,
        hub_http_url="https://hub.example",
        token="one-time-value",
        hostname="os1.blackserv.eu",
        policy_trust_dir=trust_dir,
        trusted_enroll_func=fake_trusted_enroll,
    )

    assert identity.host_id == "00000000-0000-0000-0000-0000000000aa"
    assert load_identity(identity_path) == identity
    trust = load_root_trust(
        trust_dir,
        expected_uid=0,
        expected_gid=0,
    )
    assert trust.host_id == identity.host_id
    assert trust.authority_key_id == authority_key_id
    assert trust.attestation_key_id == observed["attestation_key_id"]
    assert observed["token"] == "one-time-value"


@pytest.mark.asyncio
async def test_root_trusted_enrollment_recovers_after_identity_save_failure(
    tmp_path, monkeypatch
) -> None:
    identity_path = tmp_path / "identity.json"
    trust_dir = tmp_path / "trust-recovery"
    trust_dir.mkdir()
    trust_dir.chmod(0o755)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    authority_public = authority.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    authority_key_id = key_id_for_public_key(authority.public_key())
    issued = AgentIdentityFile(
        "00000000-0000-0000-0000-0000000000ab",
        "issued-recovery-value",
    )
    calls = []

    async def fake_trusted_enroll(*args, **kwargs):
        calls.append((args, kwargs))
        return TrustedEnrollmentResult(
            identity=issued,
            authority_public_key=authority_public,
            authority_key_id=authority_key_id,
        )

    real_save = __import__("sentinel_bs_agent.main", fromlist=["save_identity"]).save_identity
    failed_once = False

    def fail_first_identity_save(path, identity):
        nonlocal failed_once
        if not failed_once:
            failed_once = True
            raise OSError("simulated identity fsync failure")
        real_save(path, identity)

    monkeypatch.setattr("sentinel_bs_agent.main.os.geteuid", lambda: 0)
    monkeypatch.setattr("sentinel_bs_agent.main.save_identity", fail_first_identity_save)

    with pytest.raises(OSError, match="simulated identity fsync failure"):
        await enroll_identity(
            identity_path=identity_path,
            hub_http_url="https://hub.example",
            token="consumed-one-time-value",
            hostname="os1.blackserv.eu",
            policy_trust_dir=trust_dir,
            trusted_enroll_func=fake_trusted_enroll,
        )

    assert len(calls) == 1
    assert load_identity(identity_path) is None

    recovered = await enroll_identity(
        identity_path=identity_path,
        hub_http_url="https://hub.example",
        token="replacement-value-must-not-be-used",
        hostname="os1.blackserv.eu",
        policy_trust_dir=trust_dir,
        trusted_enroll_func=fake_trusted_enroll,
    )

    assert recovered == issued
    assert load_identity(identity_path) == issued
    assert len(calls) == 1
    trust = load_root_trust(trust_dir, expected_uid=0, expected_gid=0)
    assert trust.host_id == issued.host_id
    assert trust.authority_key_id == authority_key_id
    assert not (trust_dir / "pending-enrollment.json").exists()


@pytest.mark.asyncio
async def test_root_trusted_enrollment_refuses_non_root(tmp_path, monkeypatch) -> None:
    trust_dir = tmp_path / "trust"
    trust_dir.mkdir()
    trust_dir.chmod(0o755)
    monkeypatch.setattr("sentinel_bs_agent.main.os.geteuid", lambda: 1000)

    async def must_not_run(*args, **kwargs):
        raise AssertionError("trusted enrollment ran as non-root")

    with pytest.raises(RuntimeError, match="root"):
        await enroll_identity(
            identity_path=tmp_path / "identity.json",
            hub_http_url="https://hub.example",
            token="one-time-value",
            hostname="os1.blackserv.eu",
            policy_trust_dir=trust_dir,
            trusted_enroll_func=must_not_run,
        )


@pytest.mark.asyncio
async def test_root_trust_migration_uses_host_scoped_token_and_finalizes_trust(
    tmp_path, monkeypatch
) -> None:
    trust_dir = tmp_path / "trust-migrate"
    trust_dir.mkdir()
    trust_dir.chmod(0o755)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    authority_public = authority.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    authority_key_id = key_id_for_public_key(authority.public_key())
    observed = {}

    async def fake_migrate(
        hub_url,
        supplied_value,
        host_id,
        *,
        attestation_public_key,
        attestation_key_id,
    ):
        observed["hub"] = hub_url
        observed["token"] = supplied_value
        observed["host_id"] = host_id
        observed["attestation_key_id"] = attestation_key_id
        assert len(attestation_public_key) == 32
        assert (trust_dir / "attestation.key").is_file()
        return TrustMigrationResult(
            authority_public_key=authority_public,
            authority_key_id=authority_key_id,
        )

    monkeypatch.setattr("sentinel_bs_agent.main.os.geteuid", lambda: 0)
    await migrate_root_trust(
        hub_http_url="https://hub.example",
        token="migration-token",
        host_id="00000000-0000-0000-0000-0000000000aa",
        policy_trust_dir=trust_dir,
        migrate_func=fake_migrate,
    )

    trust = load_root_trust(trust_dir, expected_uid=0, expected_gid=0)
    assert trust.host_id == observed["host_id"]
    assert trust.authority_key_id == authority_key_id
    assert trust.attestation_key_id == observed["attestation_key_id"]
    assert observed["token"] == "migration-token"


def test_trust_migration_has_explicit_root_admin_cli() -> None:
    args = parse_args(
        [
            "trust-migrate",
            "--hub-http-url",
            "https://hub.example",
            "--host-id",
            "00000000-0000-0000-0000-0000000000aa",
            "--policy-trust-dir",
            "/etc/sentinel-bs",
            "--token-stdin",
        ]
    )
    assert args.command == "trust-migrate"
    assert args.hub_http_url == "https://hub.example"
    assert args.host_id == "00000000-0000-0000-0000-0000000000aa"
    assert args.policy_trust_dir == Path("/etc/sentinel-bs")
    assert args.token_stdin is True


@pytest.mark.asyncio
async def test_root_trust_bootstrap_and_migration_require_https(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr("sentinel_bs_agent.main.os.geteuid", lambda: 0)

    async def must_not_run(*args, **kwargs):
        raise AssertionError("root trust network call used insecure transport")

    with pytest.raises(RuntimeError, match="HTTPS"):
        await enroll_identity(
            identity_path=tmp_path / "identity.json",
            hub_http_url="http://hub.example",
            token="one-time-value",
            hostname="os1.blackserv.eu",
            policy_trust_dir=tmp_path / "bootstrap",
            trusted_enroll_func=must_not_run,
        )

    with pytest.raises(RuntimeError, match="HTTPS"):
        await migrate_root_trust(
            hub_http_url="http://hub.example",
            token="migration-token",
            host_id="00000000-0000-0000-0000-0000000000aa",
            policy_trust_dir=tmp_path / "migration",
            migrate_func=must_not_run,
        )


@pytest.mark.asyncio
async def test_root_trust_http_clients_reject_plain_http_before_network() -> None:
    attestation = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    public = attestation.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    key_id = key_id_for_public_key(attestation.public_key())

    with pytest.raises(RuntimeError, match="HTTPS"):
        await enroll_root_trusted_once(
            "http://127.0.0.1:1",
            "token",
            "os1.blackserv.eu",
            attestation_public_key=public,
            attestation_key_id=key_id,
        )
    with pytest.raises(RuntimeError, match="HTTPS"):
        await migrate_root_trust_once(
            "http://127.0.0.1:1",
            "token",
            "00000000-0000-0000-0000-0000000000aa",
            attestation_public_key=public,
            attestation_key_id=key_id,
        )


@pytest.mark.asyncio
async def test_root_trusted_enrollment_recovers_after_identity_save_failure(
    tmp_path, monkeypatch
) -> None:
    from sentinel_bs_agent.identity import save_identity as persist_identity

    identity_path = tmp_path / "identity.json"
    trust_dir = tmp_path / "trust-recovery"
    trust_dir.mkdir()
    trust_dir.chmod(0o755)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    authority_public = authority.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    authority_key_id = key_id_for_public_key(authority.public_key())
    issued = AgentIdentityFile(
        "00000000-0000-0000-0000-0000000000ab",
        "issued-recovery-credential",
    )
    enrollment_calls = 0
    save_calls = 0

    async def fake_trusted_enroll(
        hub_url,
        supplied_value,
        hostname,
        agent_version,
        *,
        attestation_public_key,
        attestation_key_id,
    ):
        nonlocal enrollment_calls
        enrollment_calls += 1
        assert len(attestation_public_key) == 32
        assert attestation_key_id
        return TrustedEnrollmentResult(
            identity=issued,
            authority_public_key=authority_public,
            authority_key_id=authority_key_id,
        )

    def flaky_save(path, identity):
        nonlocal save_calls
        save_calls += 1
        if save_calls == 1:
            raise OSError("simulated identity persistence failure")
        persist_identity(path, identity)

    monkeypatch.setattr("sentinel_bs_agent.main.os.geteuid", lambda: 0)
    monkeypatch.setattr("sentinel_bs_agent.main.save_identity", flaky_save)

    with pytest.raises(OSError, match="simulated identity persistence failure"):
        await enroll_identity(
            identity_path=identity_path,
            hub_http_url="https://hub.example",
            token="one-time-value",
            hostname="os1.blackserv.eu",
            policy_trust_dir=trust_dir,
            trusted_enroll_func=fake_trusted_enroll,
        )

    trust = load_root_trust(trust_dir, expected_uid=0, expected_gid=0)
    assert trust.host_id == issued.host_id
    assert load_identity(identity_path) is None

    recovered = await enroll_identity(
        identity_path=identity_path,
        hub_http_url="https://hub.example",
        token="one-time-value",
        hostname="os1.blackserv.eu",
        policy_trust_dir=trust_dir,
        trusted_enroll_func=fake_trusted_enroll,
    )

    assert recovered == issued
    assert load_identity(identity_path) == issued
    assert enrollment_calls == 1


@pytest.mark.asyncio
async def test_root_credential_recovery_proves_attestation_and_replaces_only_credential(
    tmp_path, monkeypatch
) -> None:
    from sentinel_bs_agent.identity import save_identity
    from sentinel_bs_agent.main import recover_root_credential
    from sentinel_bs_agent.policy_trust import finalize_root_trust, prepare_host_attestation_key
    from sentinel_bs_agent.runtime import CredentialRecoveryResult
    from sentinel_bs_shared.credential_recovery import credential_recovery_message

    host_id = "00000000-0000-0000-0000-0000000000ac"
    trust_dir = tmp_path / "trust-recovery"
    trust_dir.mkdir()
    trust_dir.chmod(0o755)
    _, attestation_key_id = prepare_host_attestation_key(
        trust_dir, expected_uid=0, expected_gid=0
    )
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    authority_public = authority.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    finalize_root_trust(
        trust_dir,
        host_id=host_id,
        authority_public_key=authority_public,
        expected_uid=0,
        expected_gid=0,
    )
    identity_path = tmp_path / "identity.json"
    save_identity(identity_path, AgentIdentityFile(host_id, "old-credential"))
    import os
    os.chown(identity_path, 12345, 12346)
    original_identity_stat = identity_path.stat()
    observed = {}
    restarts = []

    async def fake_recover(
        hub_url,
        token,
        supplied_host_id,
        *,
        attestation_key_id: str,
        signature: bytes,
    ):
        trust = load_root_trust(trust_dir, expected_uid=0, expected_gid=0)
        trust.attestation_private_key.public_key().verify(
            signature, credential_recovery_message(supplied_host_id, token)
        )
        observed.update(
            hub=hub_url,
            token=token,
            host_id=supplied_host_id,
            key_id=attestation_key_id,
        )
        return CredentialRecoveryResult(host_id=supplied_host_id, credential="new-credential")

    monkeypatch.setattr("sentinel_bs_agent.main.os.geteuid", lambda: 0)
    recovered = await recover_root_credential(
        identity_path=identity_path,
        hub_http_url="https://hub.example",
        token="recovery-token",
        policy_trust_dir=trust_dir,
        recover_func=fake_recover,
        restart_func=lambda: restarts.append("sentinel-bs-agent.service"),
    )

    assert recovered == AgentIdentityFile(host_id, "new-credential")
    assert load_identity(identity_path) == recovered
    recovered_stat = identity_path.stat()
    assert (recovered_stat.st_uid, recovered_stat.st_gid) == (
        original_identity_stat.st_uid,
        original_identity_stat.st_gid,
    )
    assert recovered_stat.st_mode & 0o777 == 0o600
    assert observed == {
        "hub": "https://hub.example",
        "token": "recovery-token",
        "host_id": host_id,
        "key_id": attestation_key_id,
    }
    assert restarts == ["sentinel-bs-agent.service"]


def test_credential_recovery_has_explicit_root_admin_cli() -> None:
    args = parse_args(
        [
            "credential-recover",
            "--hub-http-url",
            "https://hub.example",
            "--identity-path",
            "/etc/sentinel-bs/identity.json",
            "--policy-trust-dir",
            "/etc/sentinel-bs",
            "--token-stdin",
            "--no-systemctl",
        ]
    )
    assert args.command == "credential-recover"
    assert args.hub_http_url == "https://hub.example"
    assert args.identity_path == Path("/etc/sentinel-bs/identity.json")
    assert args.policy_trust_dir == Path("/etc/sentinel-bs")
    assert args.token_stdin is True
    assert args.no_systemctl is True


@pytest.mark.asyncio
async def test_root_credential_recovery_rejects_symlink_identity_before_network(tmp_path, monkeypatch) -> None:
    from sentinel_bs_agent.identity import save_identity
    from sentinel_bs_agent.main import recover_root_credential

    real_identity = tmp_path / "real-identity.json"
    save_identity(
        real_identity,
        AgentIdentityFile("00000000-0000-0000-0000-0000000000ac", "old-credential"),
    )
    identity_link = tmp_path / "identity.json"
    identity_link.symlink_to(real_identity)
    trust_dir = tmp_path / "trust"
    trust_dir.mkdir()
    trust_dir.chmod(0o755)

    async def must_not_run(*args, **kwargs):
        raise AssertionError("network recovery must not run for symlink identity")

    monkeypatch.setattr("sentinel_bs_agent.main.os.geteuid", lambda: 0)
    with pytest.raises(RuntimeError, match="identity file"):
        await recover_root_credential(
            identity_path=identity_link,
            hub_http_url="https://hub.example",
            token="recovery-token",
            policy_trust_dir=trust_dir,
            recover_func=must_not_run,
            restart_func=lambda: None,
        )


@pytest.mark.asyncio
async def test_attestation_rotation_root_flow_recovers_lost_activation_and_cleans_only_after_acceptance(
    tmp_path, monkeypatch
) -> None:
    import base64

    from sentinel_bs_agent.main import rotate_root_attestation
    from sentinel_bs_agent.policy_trust import (
        finalize_root_trust,
        load_pending_attestation_rotation,
        load_root_trust,
        prepare_host_attestation_key,
    )
    from sentinel_bs_agent.runtime import (
        AttestationRotationStageResult,
        AttestationRotationStateResult,
    )
    from sentinel_bs_shared.policy_crypto import verify_signed_model
    from sentinel_bs_shared.trust_rotation import (
        AttestationRotationActivationV1,
        AttestationRotationStageV1,
        AttestationRotationStatusProofV1,
    )

    rotation_id = "11111111-1111-4111-8111-111111111111"
    host_id = "00000000-0000-0000-0000-0000000000ad"
    token = f"atr1.{rotation_id}.c2VjcmV0"
    trust_dir = tmp_path / "attestation-rotate"
    trust_dir.mkdir(mode=0o755)
    prepare_host_attestation_key(trust_dir, expected_uid=0, expected_gid=0)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    authority_public = authority.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    finalize_root_trust(
        trust_dir,
        host_id=host_id,
        authority_public_key=authority_public,
        expected_uid=0,
        expected_gid=0,
    )
    original = load_root_trust(trust_dir, expected_uid=0, expected_gid=0)
    activation_nonce = b"\x55" * 32
    observed: dict[str, object] = {"status_calls": 0}

    async def fake_stage(hub_url, supplied_token, envelope):
        assert hub_url == "https://hub.example"
        assert supplied_token == token
        stage = verify_signed_model(
            original.attestation_private_key.public_key(),
            envelope,
            AttestationRotationStageV1,
        )
        observed["stage"] = stage
        assert stage.rotation_id == rotation_id
        assert stage.host_id == host_id
        assert stage.current_attestation_key_id == original.attestation_key_id
        return AttestationRotationStageResult(
            rotation_id=rotation_id,
            state="staged",
            expected_generation=1,
            target_generation=2,
            old_key_id=stage.current_attestation_key_id,
            new_key_id=stage.new_attestation_key_id,
            activation_nonce=activation_nonce,
        )

    async def fake_activate(hub_url, supplied_token, envelope):
        stage = observed["stage"]
        raw = base64.urlsafe_b64decode(stage.new_attestation_public_key_b64u + "=")
        activation = verify_signed_model(
            Ed25519PrivateKey.from_private_bytes(
                (trust_dir / "attestation.next.key").read_bytes()
            ).public_key(),
            envelope,
            AttestationRotationActivationV1,
        )
        assert raw == Ed25519PrivateKey.from_private_bytes(
            (trust_dir / "attestation.next.key").read_bytes()
        ).public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        assert activation.activation_nonce_b64u == base64.urlsafe_b64encode(
            activation_nonce
        ).rstrip(b"=").decode("ascii")
        raise RuntimeError("simulated lost activation response")

    async def fake_status(hub_url, supplied_rotation_id, envelope):
        observed["status_calls"] = int(observed["status_calls"]) + 1
        pending_seed = (
            (trust_dir / "attestation.next.key").read_bytes()
            if (trust_dir / "attestation.next.key").exists()
            else (trust_dir / "attestation.key").read_bytes()
        )
        pending_key = Ed25519PrivateKey.from_private_bytes(pending_seed)
        proof = verify_signed_model(
            pending_key.public_key(), envelope, AttestationRotationStatusProofV1
        )
        assert supplied_rotation_id == rotation_id
        assert proof.rotation_id == rotation_id
        return AttestationRotationStateResult(
            rotation_id=rotation_id,
            state="activated",
            expected_generation=1,
            target_generation=2,
            old_key_id=original.attestation_key_id,
            new_key_id=proof.attestation_key_id,
        )

    monkeypatch.setattr("sentinel_bs_agent.main.os.geteuid", lambda: 0)
    rotated = await rotate_root_attestation(
        hub_http_url="https://hub.example",
        token=token,
        policy_trust_dir=trust_dir,
        stage_func=fake_stage,
        activate_func=fake_activate,
        status_func=fake_status,
    )

    assert rotated.host_id == host_id
    assert rotated.attestation_key_id != original.attestation_key_id
    assert observed["status_calls"] == 2
    assert load_root_trust(
        trust_dir, expected_uid=0, expected_gid=0
    ).attestation_key_id == rotated.attestation_key_id
    assert load_pending_attestation_rotation(
        trust_dir, expected_uid=0, expected_gid=0
    ) is None
    assert not (trust_dir / "attestation.previous.key").exists()
    assert not (trust_dir / "attestation.next.key").exists()


@pytest.mark.asyncio
async def test_attestation_rotation_abort_uses_current_key_and_keeps_active_binding(tmp_path, monkeypatch) -> None:
    from sentinel_bs_agent.main import abort_root_attestation
    from sentinel_bs_agent.policy_trust import (
        finalize_root_trust,
        load_pending_attestation_rotation,
        load_root_trust,
        prepare_host_attestation_key,
        prepare_pending_attestation_rotation,
    )
    from sentinel_bs_agent.runtime import AttestationRotationStateResult
    from sentinel_bs_shared.policy_crypto import verify_signed_model
    from sentinel_bs_shared.trust_rotation import (
        AttestationRotationAbortV1,
        rotation_token_digest,
    )

    rotation_id = "11111111-1111-4111-8111-111111111111"
    host_id = "00000000-0000-0000-0000-0000000000ae"
    token = f"atr1.{rotation_id}.c2VjcmV0"
    trust_dir = tmp_path / "attestation-abort"
    trust_dir.mkdir(mode=0o755)
    prepare_host_attestation_key(trust_dir, expected_uid=0, expected_gid=0)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    finalize_root_trust(
        trust_dir,
        host_id=host_id,
        authority_public_key=authority.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ),
        expected_uid=0,
        expected_gid=0,
    )
    original = load_root_trust(trust_dir, expected_uid=0, expected_gid=0)
    pending, _ = prepare_pending_attestation_rotation(
        trust_dir,
        rotation_id=rotation_id,
        token_digest=rotation_token_digest(token),
        expected_uid=0,
        expected_gid=0,
    )

    async def fake_abort(hub_url, supplied_token, envelope):
        proof = verify_signed_model(
            original.attestation_private_key.public_key(),
            envelope,
            AttestationRotationAbortV1,
        )
        assert supplied_token == token
        assert proof.current_attestation_key_id == original.attestation_key_id
        return AttestationRotationStateResult(
            rotation_id=rotation_id,
            state="aborted",
            expected_generation=1,
            target_generation=2,
            old_key_id=original.attestation_key_id,
            new_key_id=pending.new_key_id,
        )

    monkeypatch.setattr("sentinel_bs_agent.main.os.geteuid", lambda: 0)
    result = await abort_root_attestation(
        hub_http_url="https://hub.example",
        token=token,
        policy_trust_dir=trust_dir,
        abort_func=fake_abort,
    )

    assert result.state == "aborted"
    assert load_root_trust(
        trust_dir, expected_uid=0, expected_gid=0
    ).attestation_key_id == original.attestation_key_id
    assert load_pending_attestation_rotation(
        trust_dir, expected_uid=0, expected_gid=0
    ) is None
    assert not (trust_dir / "attestation.next.key").exists()


def test_attestation_rotation_has_explicit_root_admin_cli_commands() -> None:
    rotate = parse_args(
        [
            "trust-rotate-attestation",
            "--hub-http-url",
            "https://hub.example",
            "--policy-trust-dir",
            "/etc/sentinel-bs",
            "--token-stdin",
        ]
    )
    assert rotate.command == "trust-rotate-attestation"
    assert rotate.hub_http_url == "https://hub.example"
    assert rotate.policy_trust_dir == Path("/etc/sentinel-bs")
    assert rotate.token_stdin is True

    abort = parse_args(
        [
            "trust-rotate-attestation-abort",
            "--hub-http-url",
            "https://hub.example",
            "--policy-trust-dir",
            "/etc/sentinel-bs",
            "--token-stdin",
        ]
    )
    assert abort.command == "trust-rotate-attestation-abort"
    assert abort.hub_http_url == "https://hub.example"
    assert abort.policy_trust_dir == Path("/etc/sentinel-bs")
    assert abort.token_stdin is True


@pytest.mark.asyncio
async def test_attestation_rotation_root_flow_rejects_nonroot_http_and_blank_token_before_network(
    tmp_path, monkeypatch
) -> None:
    from sentinel_bs_agent.main import rotate_root_attestation

    async def must_not_run(*args, **kwargs):
        raise AssertionError("network must not run")

    monkeypatch.setattr("sentinel_bs_agent.main.os.geteuid", lambda: 1000)
    with pytest.raises(RuntimeError, match="root"):
        await rotate_root_attestation(
            hub_http_url="https://hub.example",
            token="x",
            policy_trust_dir=tmp_path,
            stage_func=must_not_run,
            activate_func=must_not_run,
            status_func=must_not_run,
        )

    monkeypatch.setattr("sentinel_bs_agent.main.os.geteuid", lambda: 0)
    with pytest.raises(RuntimeError, match="HTTPS"):
        await rotate_root_attestation(
            hub_http_url="http://hub.example",
            token="x",
            policy_trust_dir=tmp_path,
            stage_func=must_not_run,
            activate_func=must_not_run,
            status_func=must_not_run,
        )
    with pytest.raises(RuntimeError, match="token"):
        await rotate_root_attestation(
            hub_http_url="https://hub.example",
            token="   ",
            policy_trust_dir=tmp_path,
            stage_func=must_not_run,
            activate_func=must_not_run,
            status_func=must_not_run,
        )


@pytest.mark.asyncio
async def test_attestation_rotation_http_clients_require_verified_https_before_network() -> None:
    from sentinel_bs_agent.runtime import (
        abort_attestation_rotation_once,
        activate_attestation_rotation_once,
        attestation_rotation_status_once,
        stage_attestation_rotation_once,
    )
    from sentinel_bs_shared.policy_crypto import sign_model, key_id_for_public_key
    from sentinel_bs_shared.trust_rotation import AttestationRotationStatusProofV1

    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    key_id = key_id_for_public_key(key.public_key())
    proof = AttestationRotationStatusProofV1(
        rotation_id="11111111-1111-4111-8111-111111111111",
        host_id="00000000-0000-0000-0000-0000000000af",
        attestation_key_id=key_id,
        target_generation=2,
        client_nonce_b64u="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        issued_at=2_000_000_000,
        expires_at=2_000_000_060,
    )
    envelope = sign_model(key, proof, key_id=key_id)

    for func, args in (
        (stage_attestation_rotation_once, ("http://hub.example", "token", envelope)),
        (activate_attestation_rotation_once, ("http://hub.example", "token", envelope)),
        (abort_attestation_rotation_once, ("http://hub.example", "token", envelope)),
        (
            attestation_rotation_status_once,
            ("http://hub.example", proof.rotation_id, envelope),
        ),
    ):
        with pytest.raises(RuntimeError, match="HTTPS"):
            await func(*args)


@pytest.mark.asyncio
async def test_attestation_rotation_abort_revalidates_pending_key_after_network_race(
    tmp_path, monkeypatch
) -> None:
    from sentinel_bs_agent.main import abort_root_attestation
    from sentinel_bs_agent.policy_trust import (
        finalize_root_trust,
        load_root_trust,
        prepare_host_attestation_key,
        prepare_pending_attestation_rotation,
    )
    from sentinel_bs_shared.trust_rotation import rotation_token_digest

    rotation_id = "33333333-3333-4333-8333-333333333333"
    host_id = "00000000-0000-0000-0000-0000000000b0"
    token = f"atr1.{rotation_id}.c2VjcmV0"
    trust_dir = tmp_path / "attestation-abort-race"
    trust_dir.mkdir(mode=0o755)
    prepare_host_attestation_key(trust_dir, expected_uid=0, expected_gid=0)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    finalize_root_trust(
        trust_dir,
        host_id=host_id,
        authority_public_key=authority.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ),
        expected_uid=0,
        expected_gid=0,
    )
    original = load_root_trust(trust_dir, expected_uid=0, expected_gid=0)
    prepare_pending_attestation_rotation(
        trust_dir,
        rotation_id=rotation_id,
        token_digest=rotation_token_digest(token),
        expected_uid=0,
        expected_gid=0,
    )
    attacker_seed = tmp_path / "attacker.key"
    attacker_seed.write_bytes((trust_dir / "attestation.next.key").read_bytes())
    attacker_seed.chmod(0o600)
    status_calls = 0

    async def racing_abort(*args, **kwargs):
        next_key = trust_dir / "attestation.next.key"
        next_key.unlink()
        next_key.symlink_to(attacker_seed)
        raise RuntimeError("simulated ambiguous abort response")

    async def must_not_status(*args, **kwargs):
        nonlocal status_calls
        status_calls += 1
        raise AssertionError("status must not use a raced symlink key")

    monkeypatch.setattr("sentinel_bs_agent.main.os.geteuid", lambda: 0)
    with pytest.raises(Exception):
        await abort_root_attestation(
            hub_http_url="https://hub.example",
            token=token,
            policy_trust_dir=trust_dir,
            abort_func=racing_abort,
            status_func=must_not_status,
        )

    assert status_calls == 0
    assert load_root_trust(
        trust_dir, expected_uid=0, expected_gid=0
    ).attestation_key_id == original.attestation_key_id


@pytest.mark.asyncio
async def test_attestation_rotation_root_flow_resumes_after_local_promotion_crash_without_restage(
    tmp_path, monkeypatch
) -> None:
    import sentinel_bs_agent.policy_trust as policy_trust
    from sentinel_bs_agent.main import rotate_root_attestation
    from sentinel_bs_agent.runtime import AttestationRotationStateResult
    from sentinel_bs_shared.policy_crypto import verify_signed_model
    from sentinel_bs_shared.trust_rotation import (
        AttestationRotationStatusProofV1,
        rotation_token_digest,
    )

    rotation_id = "44444444-4444-4444-8444-444444444444"
    host_id = "00000000-0000-0000-0000-0000000000b1"
    token = f"atr1.{rotation_id}.c2VjcmV0"
    trust_dir = tmp_path / "attestation-resume-promotion"
    trust_dir.mkdir(mode=0o755)
    policy_trust.prepare_host_attestation_key(
        trust_dir, expected_uid=0, expected_gid=0
    )
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    policy_trust.finalize_root_trust(
        trust_dir,
        host_id=host_id,
        authority_public_key=authority.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ),
        expected_uid=0,
        expected_gid=0,
    )
    original = policy_trust.load_root_trust(
        trust_dir, expected_uid=0, expected_gid=0
    )
    pending, _ = policy_trust.prepare_pending_attestation_rotation(
        trust_dir,
        rotation_id=rotation_id,
        token_digest=rotation_token_digest(token),
        expected_uid=0,
        expected_gid=0,
    )
    real_rename = policy_trust.os.rename
    failed = False

    def crash_between_previous_and_active(src, dst, *args, **kwargs):
        nonlocal failed
        if src == "attestation.next.key" and dst == "attestation.key" and not failed:
            failed = True
            raise OSError("simulated local promotion crash")
        return real_rename(src, dst, *args, **kwargs)

    monkeypatch.setattr(policy_trust.os, "rename", crash_between_previous_and_active)
    with pytest.raises(policy_trust.PolicyTrustError, match="promotion"):
        policy_trust.promote_pending_attestation_rotation(
            trust_dir,
            rotation_id=rotation_id,
            expected_new_key_id=pending.new_key_id,
            target_generation=pending.target_generation,
            expected_uid=0,
            expected_gid=0,
        )
    monkeypatch.setattr(policy_trust.os, "rename", real_rename)

    async def must_not_stage(*args, **kwargs):
        raise AssertionError("resume after local promotion start must not restage old key")

    async def must_not_activate(*args, **kwargs):
        raise AssertionError("resume after local promotion start must not reactivate")

    status_calls = 0

    async def activated_status(hub_url, supplied_rotation_id, envelope):
        nonlocal status_calls
        status_calls += 1
        next_seed = (
            (trust_dir / "attestation.next.key").read_bytes()
            if (trust_dir / "attestation.next.key").exists()
            else (trust_dir / "attestation.key").read_bytes()
        )
        next_private = Ed25519PrivateKey.from_private_bytes(next_seed)
        proof = verify_signed_model(
            next_private.public_key(), envelope, AttestationRotationStatusProofV1
        )
        assert hub_url == "https://hub.example"
        assert supplied_rotation_id == rotation_id
        assert proof.attestation_key_id == pending.new_key_id
        return AttestationRotationStateResult(
            rotation_id=rotation_id,
            state="activated",
            expected_generation=pending.expected_generation,
            target_generation=pending.target_generation,
            old_key_id=original.attestation_key_id,
            new_key_id=pending.new_key_id,
        )

    monkeypatch.setattr("sentinel_bs_agent.main.os.geteuid", lambda: 0)
    rotated = await rotate_root_attestation(
        hub_http_url="https://hub.example",
        token=token,
        policy_trust_dir=trust_dir,
        stage_func=must_not_stage,
        activate_func=must_not_activate,
        status_func=activated_status,
    )

    assert rotated.attestation_key_id == pending.new_key_id
    assert status_calls == 2
    assert not (trust_dir / "attestation.next.key").exists()
    assert not (trust_dir / "attestation.previous.key").exists()
    assert not (trust_dir / "attestation-rotation.json").exists()



def _setup_authority_agent_trust(tmp_path, *, host_id="00000000-0000-0000-0000-0000000000c1"):
    from sentinel_bs_agent.policy_trust import finalize_root_trust, prepare_host_attestation_key

    trust_dir = tmp_path / "authority-trust"
    trust_dir.mkdir(mode=0o755)
    prepare_host_attestation_key(trust_dir, expected_uid=0, expected_gid=0)
    old_authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    finalize_root_trust(
        trust_dir,
        host_id=host_id,
        authority_public_key=old_authority.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ),
        expected_uid=0,
        expected_gid=0,
    )
    return trust_dir, old_authority


@pytest.mark.asyncio
async def test_authority_rotation_root_flow_recovers_lost_activation_accepts_and_preserves_identity(
    tmp_path, monkeypatch
) -> None:
    import base64
    from datetime import UTC, datetime, timedelta

    from sentinel_bs_agent.identity import save_identity
    from sentinel_bs_agent.main import rotate_root_authority
    from sentinel_bs_agent.policy_trust import load_pending_authority_rotation, load_root_trust
    from sentinel_bs_agent.runtime import AuthorityRotationStateResult
    from sentinel_bs_shared.policy_crypto import sign_model, verify_signed_model
    from sentinel_bs_shared.trust_rotation import (
        AuthorityRotationAcceptanceV1,
        AuthorityRotationActivationV1,
        AuthorityRotationAuthorizationV1,
        AuthorityRotationRequestV1,
        AuthorityRotationStatusProofV1,
        parse_authority_rotation_token,
    )

    host_id = "00000000-0000-0000-0000-0000000000c1"
    rotation_id = "55555555-5555-4555-8555-555555555555"
    token = f"aur1.{rotation_id}.c2VjcmV0"
    trust_dir, old_authority = _setup_authority_agent_trust(tmp_path, host_id=host_id)
    original = load_root_trust(trust_dir, expected_uid=0, expected_gid=0)
    new_authority = Ed25519PrivateKey.from_private_bytes(b"\xa2" * 32)
    new_id = key_id_for_public_key(new_authority.public_key())
    nonce = base64.urlsafe_b64encode(b"\xa3" * 32).rstrip(b"=").decode("ascii")
    identity_path = tmp_path / "identity.json"
    save_identity(identity_path, AgentIdentityFile(host_id, "credential-must-not-change"))
    identity_before = identity_path.read_bytes()
    observed = {"status_calls": 0, "accept_calls": 0}

    async def fake_stage(hub_url, supplied_token, envelope):
        assert hub_url == "https://hub.example"
        assert supplied_token == token
        request = verify_signed_model(
            original.attestation_private_key.public_key(),
            envelope,
            AuthorityRotationRequestV1,
        )
        assert request.rotation_id == rotation_id
        assert request.host_id == host_id
        authorization = AuthorityRotationAuthorizationV1(
            rotation_id=rotation_id,
            host_id=host_id,
            old_authority_key_id=original.authority_key_id,
            new_authority_key_id=new_id,
            new_authority_public_key_b64u=base64.urlsafe_b64encode(
                new_authority.public_key().public_bytes(
                    serialization.Encoding.Raw,
                    serialization.PublicFormat.Raw,
                )
            ).rstrip(b"=").decode("ascii"),
            expected_generation=1,
            target_generation=2,
            authorization_nonce_b64u=nonce,
            issued_at=request.issued_at,
            expires_at=request.expires_at,
        )
        return sign_model(
            old_authority,
            authorization,
            key_id=original.authority_key_id,
        )

    async def fake_activate(hub_url, supplied_token, envelope):
        activation = verify_signed_model(
            original.attestation_private_key.public_key(),
            envelope,
            AuthorityRotationActivationV1,
        )
        assert supplied_token == token
        assert activation.new_authority_key_id == new_id
        assert activation.authorization_nonce_b64u == nonce
        raise RuntimeError("simulated lost activation response")

    async def fake_status(hub_url, supplied_rotation_id, envelope):
        observed["status_calls"] += 1
        proof = verify_signed_model(
            original.attestation_private_key.public_key(),
            envelope,
            AuthorityRotationStatusProofV1,
        )
        assert supplied_rotation_id == rotation_id
        assert proof.target_generation == 2
        return AuthorityRotationStateResult(
            rotation_id=rotation_id,
            state="activated",
            expected_generation=1,
            target_generation=2,
            old_key_id=original.authority_key_id,
            new_key_id=new_id,
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )

    async def fake_accept(hub_url, supplied_rotation_id, envelope):
        observed["accept_calls"] += 1
        proof = verify_signed_model(
            original.attestation_private_key.public_key(),
            envelope,
            AuthorityRotationStatusProofV1,
        )
        assert supplied_rotation_id == rotation_id
        now = int(datetime.now(UTC).timestamp())
        acceptance = AuthorityRotationAcceptanceV1(
            rotation_id=rotation_id,
            host_id=host_id,
            authority_key_id=new_id,
            authority_generation=2,
            client_nonce_b64u=proof.client_nonce_b64u,
            config_digest="ab" * 32,
            issued_at=now,
            expires_at=now + 60,
        )
        return sign_model(new_authority, acceptance, key_id=new_id)

    monkeypatch.setattr("sentinel_bs_agent.main.os.geteuid", lambda: 0)
    rotated = await rotate_root_authority(
        hub_http_url="https://hub.example",
        token=token,
        policy_trust_dir=trust_dir,
        stage_func=fake_stage,
        activate_func=fake_activate,
        status_func=fake_status,
        accept_func=fake_accept,
    )

    assert rotated.authority_key_id == new_id
    assert observed == {"status_calls": 1, "accept_calls": 1}
    assert identity_path.read_bytes() == identity_before
    assert load_pending_authority_rotation(
        trust_dir, expected_uid=0, expected_gid=0
    ) is None
    assert not (trust_dir / "policy-authority.previous.pub").exists()
    assert not (trust_dir / "policy-authority.next.pub").exists()
    assert not (trust_dir / "authority-rotation.json").exists()
    assert parse_authority_rotation_token(token)[0] == rotation_id


@pytest.mark.asyncio
async def test_authority_rotation_expired_preactivation_status_reverts_local_pin_and_preserves_identity(
    tmp_path, monkeypatch
) -> None:
    import base64
    from datetime import UTC, datetime, timedelta

    from sentinel_bs_agent.identity import save_identity
    from sentinel_bs_agent.main import rotate_root_authority
    from sentinel_bs_agent.policy_trust import load_root_trust
    from sentinel_bs_agent.runtime import AuthorityRotationStateResult
    from sentinel_bs_shared.policy_crypto import sign_model, verify_signed_model
    from sentinel_bs_shared.trust_rotation import (
        AuthorityRotationAuthorizationV1,
        AuthorityRotationRequestV1,
        AuthorityRotationStatusProofV1,
    )

    host_id = "00000000-0000-0000-0000-0000000000c2"
    rotation_id = "66666666-6666-4666-8666-666666666666"
    token = f"aur1.{rotation_id}.c2VjcmV0"
    trust_dir, old_authority = _setup_authority_agent_trust(tmp_path, host_id=host_id)
    original = load_root_trust(trust_dir, expected_uid=0, expected_gid=0)
    new_authority = Ed25519PrivateKey.from_private_bytes(b"\xa4" * 32)
    new_id = key_id_for_public_key(new_authority.public_key())
    nonce = base64.urlsafe_b64encode(b"\xa5" * 32).rstrip(b"=").decode("ascii")
    identity_path = tmp_path / "identity-expired.json"
    save_identity(identity_path, AgentIdentityFile(host_id, "credential-stable"))
    identity_before = identity_path.read_bytes()

    async def fake_stage(hub_url, supplied_token, envelope):
        request = verify_signed_model(
            original.attestation_private_key.public_key(), envelope, AuthorityRotationRequestV1
        )
        authorization = AuthorityRotationAuthorizationV1(
            rotation_id=rotation_id,
            host_id=host_id,
            old_authority_key_id=original.authority_key_id,
            new_authority_key_id=new_id,
            new_authority_public_key_b64u=base64.urlsafe_b64encode(
                new_authority.public_key().public_bytes(
                    serialization.Encoding.Raw,
                    serialization.PublicFormat.Raw,
                )
            ).rstrip(b"=").decode("ascii"),
            expected_generation=1,
            target_generation=2,
            authorization_nonce_b64u=nonce,
            issued_at=request.issued_at,
            expires_at=request.expires_at,
        )
        return sign_model(old_authority, authorization, key_id=original.authority_key_id)

    async def fake_activate(*args, **kwargs):
        raise RuntimeError("activation unavailable")

    async def fake_status(hub_url, supplied_rotation_id, envelope):
        verify_signed_model(
            original.attestation_private_key.public_key(),
            envelope,
            AuthorityRotationStatusProofV1,
        )
        return AuthorityRotationStateResult(
            rotation_id=rotation_id,
            state="staged",
            expected_generation=1,
            target_generation=2,
            old_key_id=original.authority_key_id,
            new_key_id=new_id,
            expires_at=datetime.now(UTC) - timedelta(seconds=1),
        )

    async def must_not_accept(*args, **kwargs):
        raise AssertionError("acceptance must not run for uncommitted rotation")

    monkeypatch.setattr("sentinel_bs_agent.main.os.geteuid", lambda: 0)
    with pytest.raises(RuntimeError, match="reverted"):
        await rotate_root_authority(
            hub_http_url="https://hub.example",
            token=token,
            policy_trust_dir=trust_dir,
            stage_func=fake_stage,
            activate_func=fake_activate,
            status_func=fake_status,
            accept_func=must_not_accept,
        )

    assert load_root_trust(
        trust_dir, expected_uid=0, expected_gid=0
    ).authority_key_id == original.authority_key_id
    assert identity_path.read_bytes() == identity_before
    assert not (trust_dir / "policy-authority.next.pub").exists()
    assert not (trust_dir / "policy-authority.previous.pub").exists()
    assert not (trust_dir / "authority-rotation.json").exists()


def test_authority_rotation_has_explicit_root_admin_cli_commands() -> None:
    rotate = parse_args(
        [
            "trust-rotate-authority",
            "--hub-http-url",
            "https://hub.example",
            "--policy-trust-dir",
            "/etc/sentinel-bs",
            "--token-stdin",
        ]
    )
    assert rotate.command == "trust-rotate-authority"
    assert rotate.hub_http_url == "https://hub.example"
    assert rotate.policy_trust_dir == Path("/etc/sentinel-bs")
    assert rotate.token_stdin is True

    abort = parse_args(
        [
            "trust-rotate-authority-abort",
            "--hub-http-url",
            "https://hub.example",
            "--policy-trust-dir",
            "/etc/sentinel-bs",
            "--token-stdin",
        ]
    )
    assert abort.command == "trust-rotate-authority-abort"
    assert abort.hub_http_url == "https://hub.example"
    assert abort.policy_trust_dir == Path("/etc/sentinel-bs")
    assert abort.token_stdin is True


@pytest.mark.asyncio
async def test_authority_rotation_http_clients_require_verified_https_before_network() -> None:
    from sentinel_bs_agent.runtime import (
        abort_authority_rotation_once,
        activate_authority_rotation_once,
        authority_rotation_accept_once,
        authority_rotation_status_once,
        stage_authority_rotation_once,
    )
    from sentinel_bs_shared.policy_crypto import sign_model
    from sentinel_bs_shared.trust_rotation import AuthorityRotationStatusProofV1

    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    key_id = key_id_for_public_key(key.public_key())
    proof = AuthorityRotationStatusProofV1(
        rotation_id="77777777-7777-4777-8777-777777777777",
        host_id="00000000-0000-0000-0000-0000000000c3",
        attestation_key_id=key_id,
        target_generation=2,
        client_nonce_b64u="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        issued_at=2_000_000_000,
        expires_at=2_000_000_060,
    )
    envelope = sign_model(key, proof, key_id=key_id)

    for func, args in (
        (stage_authority_rotation_once, ("http://hub.example", "token", envelope)),
        (activate_authority_rotation_once, ("http://hub.example", "token", envelope)),
        (abort_authority_rotation_once, ("http://hub.example", "token", envelope)),
        (authority_rotation_status_once, ("http://hub.example", proof.rotation_id, envelope)),
        (authority_rotation_accept_once, ("http://hub.example", proof.rotation_id, envelope)),
    ):
        with pytest.raises(RuntimeError, match="HTTPS"):
            await func(*args)


@pytest.mark.asyncio
async def test_attestation_abort_cleans_pending_state_when_status_confirms_remote_abort_after_abort_error(
    tmp_path, monkeypatch
) -> None:
    from sentinel_bs_agent.main import abort_root_attestation
    from sentinel_bs_agent.policy_trust import (
        finalize_root_trust,
        load_pending_attestation_rotation,
        load_root_trust,
        prepare_host_attestation_key,
        prepare_pending_attestation_rotation,
    )
    from sentinel_bs_agent.runtime import AttestationRotationStateResult
    from sentinel_bs_shared.trust_rotation import rotation_token_digest

    rotation_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    host_id = "00000000-0000-0000-0000-0000000000d1"
    token = f"atr1.{rotation_id}.c2VjcmV0"
    trust_dir = tmp_path / "attestation-abort-status-aborted"
    trust_dir.mkdir(mode=0o755)
    prepare_host_attestation_key(trust_dir, expected_uid=0, expected_gid=0)
    authority = Ed25519PrivateKey.from_private_bytes(b"\xb1" * 32)
    finalize_root_trust(
        trust_dir,
        host_id=host_id,
        authority_public_key=authority.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ),
        expected_uid=0,
        expected_gid=0,
    )
    original = load_root_trust(trust_dir, expected_uid=0, expected_gid=0)
    pending, _ = prepare_pending_attestation_rotation(
        trust_dir,
        rotation_id=rotation_id,
        token_digest=rotation_token_digest(token),
        expected_uid=0,
        expected_gid=0,
    )

    async def fake_abort(*args, **kwargs):
        raise RuntimeError("expired mutation token")

    async def fake_status(*args, **kwargs):
        return AttestationRotationStateResult(
            rotation_id=rotation_id,
            state="aborted",
            expected_generation=pending.expected_generation,
            target_generation=pending.target_generation,
            old_key_id=pending.old_key_id,
            new_key_id=pending.new_key_id,
        )

    monkeypatch.setattr("sentinel_bs_agent.main.os.geteuid", lambda: 0)
    result = await abort_root_attestation(
        hub_http_url="https://hub.example",
        token=token,
        policy_trust_dir=trust_dir,
        abort_func=fake_abort,
        status_func=fake_status,
    )

    assert result.state == "aborted"
    assert load_root_trust(
        trust_dir, expected_uid=0, expected_gid=0
    ).attestation_key_id == original.attestation_key_id
    assert load_pending_attestation_rotation(
        trust_dir, expected_uid=0, expected_gid=0
    ) is None
    assert not (trust_dir / "attestation.next.key").exists()


@pytest.mark.asyncio
async def test_authority_abort_reverts_pending_state_when_status_confirms_remote_abort_after_abort_error(
    tmp_path, monkeypatch
) -> None:
    import base64
    from datetime import UTC, datetime

    from sentinel_bs_agent.main import abort_root_authority
    from sentinel_bs_agent.policy_trust import (
        load_pending_authority_rotation,
        load_root_trust,
        prepare_pending_authority_rotation,
    )
    from sentinel_bs_agent.runtime import AuthorityRotationStateResult
    from sentinel_bs_shared.policy_crypto import sign_model
    from sentinel_bs_shared.trust_rotation import (
        AuthorityRotationAuthorizationV1,
        AuthorityRotationRequestV1,
        authority_rotation_token_digest,
    )

    host_id = "00000000-0000-0000-0000-0000000000d2"
    rotation_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    token = f"aur1.{rotation_id}.c2VjcmV0"
    trust_dir, old_authority = _setup_authority_agent_trust(tmp_path, host_id=host_id)
    original = load_root_trust(trust_dir, expected_uid=0, expected_gid=0)
    new_authority = Ed25519PrivateKey.from_private_bytes(b"\xb2" * 32)
    new_public = new_authority.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    new_id = key_id_for_public_key(new_authority.public_key())
    now = 2_000_000_000
    request = AuthorityRotationRequestV1(
        rotation_id=rotation_id,
        host_id=host_id,
        token_digest=authority_rotation_token_digest(token),
        current_authority_key_id=original.authority_key_id,
        expected_generation=1,
        target_generation=2,
        issued_at=now,
        expires_at=now + 60,
    )
    authorization = AuthorityRotationAuthorizationV1(
        rotation_id=rotation_id,
        host_id=host_id,
        old_authority_key_id=original.authority_key_id,
        new_authority_key_id=new_id,
        new_authority_public_key_b64u=base64.urlsafe_b64encode(new_public).rstrip(b"=").decode("ascii"),
        expected_generation=1,
        target_generation=2,
        authorization_nonce_b64u=base64.urlsafe_b64encode(b"\xb3" * 32).rstrip(b"=").decode("ascii"),
        issued_at=now,
        expires_at=now + 60,
    )
    pending = prepare_pending_authority_rotation(
        trust_dir,
        request=request,
        authorization=sign_model(old_authority, authorization, key_id=original.authority_key_id),
        expected_uid=0,
        expected_gid=0,
    )

    async def fake_abort(*args, **kwargs):
        raise RuntimeError("expired mutation token")

    async def fake_status(*args, **kwargs):
        return AuthorityRotationStateResult(
            rotation_id=rotation_id,
            state="aborted",
            expected_generation=pending.expected_generation,
            target_generation=pending.target_generation,
            old_key_id=pending.old_key_id,
            new_key_id=pending.new_key_id,
            expires_at=datetime.now(UTC),
        )

    monkeypatch.setattr("sentinel_bs_agent.main.os.geteuid", lambda: 0)
    result = await abort_root_authority(
        hub_http_url="https://hub.example",
        token=token,
        policy_trust_dir=trust_dir,
        abort_func=fake_abort,
        status_func=fake_status,
    )

    assert result.state == "aborted"
    assert load_root_trust(
        trust_dir, expected_uid=0, expected_gid=0
    ).authority_key_id == original.authority_key_id
    assert load_pending_authority_rotation(
        trust_dir, expected_uid=0, expected_gid=0
    ) is None
    assert not (trust_dir / "policy-authority.next.pub").exists()
    assert not (trust_dir / "authority-rotation.json").exists()
