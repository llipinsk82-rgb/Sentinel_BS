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
