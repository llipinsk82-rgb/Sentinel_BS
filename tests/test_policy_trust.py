from __future__ import annotations

import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinel_bs_agent.config import ConfigManager
from sentinel_bs_agent.policy_trust import (
    PolicyTrustError,
    attest_policy_state,
    finalize_root_trust,
    load_root_trust,
    prepare_host_attestation_key,
)
from sentinel_bs_shared.policy_control import PolicyDocumentV1, sha256_digest
from sentinel_bs_shared.policy_crypto import (
    PolicyStateAttestationSignedV1,
    key_id_for_public_key,
    verify_signed_model,
)
from sentinel_bs_shared.protocol import PolicyStateChallengePayloadV1


HOST_ID = "00000000-0000-0000-0000-0000000000aa"
CHALLENGE_ID = "00000000-0000-0000-0000-0000000000bb"
NONCE = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"


def _raw_public(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _raw_private(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _write_trust(root: Path, attestation_key: Ed25519PrivateKey) -> Ed25519PrivateKey:
    root.mkdir(parents=True)
    root.chmod(0o755)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    (root / "policy-authority.pub").write_bytes(_raw_public(authority))
    (root / "policy-authority.pub").chmod(0o644)
    (root / "attestation.key").write_bytes(_raw_private(attestation_key))
    (root / "attestation.key").chmod(0o600)
    (root / "host-id").write_text(HOST_ID + "\n", encoding="ascii")
    (root / "host-id").chmod(0o644)
    return authority


def _write_config(path: Path) -> None:
    path.write_text(
        "agent:\n  label: os2\n"
        "allowed_commands:\n  - hostname\n"
        "file_ops:\n  paths:\n    - path: /opt\n      access: rw\n"
        "features:\n  exec: true\n  files: true\n  heartbeat: true\n",
        encoding="utf-8",
    )
    path.chmod(0o640)


def test_root_attestation_signs_exact_managed_config(tmp_path) -> None:
    trust = tmp_path / "etc-sentinel"
    attestation_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    _write_trust(trust, attestation_key)
    config = tmp_path / "config.yaml"
    _write_config(config)
    challenge = PolicyStateChallengePayloadV1(
        challenge_id=CHALLENGE_ID,
        nonce_b64u=NONCE,
        expires_at=2_000_000_030,
    )

    envelope = attest_policy_state(
        challenge,
        expected_host_id=HOST_ID,
        config_path=config,
        trust_dir=trust,
        now=2_000_000_000,
        expected_uid=os.geteuid(),
        expected_gid=os.getegid(),
    )
    signed = verify_signed_model(
        attestation_key.public_key(),
        envelope,
        PolicyStateAttestationSignedV1,
    )
    snapshot = ConfigManager(config).load()
    assert snapshot.managed_config is not None
    expected_policy = PolicyDocumentV1.model_validate(
        snapshot.managed_config.policy_document().model_dump()
    )
    assert signed.host_id == HOST_ID
    assert signed.challenge_id == CHALLENGE_ID
    assert signed.nonce_b64u == NONCE
    assert signed.attestation_key_id == key_id_for_public_key(attestation_key.public_key())
    assert signed.config_document == snapshot.managed_config
    assert signed.config_digest == snapshot.config_digest
    assert signed.policy_digest == sha256_digest(expected_policy)
    assert signed.issued_at == 2_000_000_000


def test_root_attestation_rejects_wrong_host_and_expired_challenge(tmp_path) -> None:
    trust = tmp_path / "etc-sentinel"
    attestation_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    _write_trust(trust, attestation_key)
    config = tmp_path / "config.yaml"
    _write_config(config)
    challenge = PolicyStateChallengePayloadV1(
        challenge_id=CHALLENGE_ID,
        nonce_b64u=NONCE,
        expires_at=2_000_000_001,
    )

    with pytest.raises(PolicyTrustError, match="host"):
        attest_policy_state(
            challenge,
            expected_host_id="00000000-0000-0000-0000-0000000000cc",
            config_path=config,
            trust_dir=trust,
            now=2_000_000_000,
            expected_uid=os.geteuid(),
            expected_gid=os.getegid(),
        )
    with pytest.raises(PolicyTrustError, match="expired"):
        attest_policy_state(
            challenge,
            expected_host_id=HOST_ID,
            config_path=config,
            trust_dir=trust,
            now=2_000_000_001,
            expected_uid=os.geteuid(),
            expected_gid=os.getegid(),
        )
    with pytest.raises(PolicyTrustError, match="expired"):
        attest_policy_state(
            challenge,
            expected_host_id=HOST_ID,
            config_path=config,
            trust_dir=trust,
            now=2_000_000_002,
            expected_uid=os.geteuid(),
            expected_gid=os.getegid(),
        )


def test_root_attestation_rejects_symlink_or_wrong_mode_trust_file(tmp_path) -> None:
    trust = tmp_path / "etc-sentinel"
    attestation_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    _write_trust(trust, attestation_key)
    config = tmp_path / "config.yaml"
    _write_config(config)
    challenge = PolicyStateChallengePayloadV1(
        challenge_id=CHALLENGE_ID,
        nonce_b64u=NONCE,
        expires_at=2_000_000_030,
    )

    real = trust / "real.key"
    real.write_bytes((trust / "attestation.key").read_bytes())
    real.chmod(0o600)
    (trust / "attestation.key").unlink()
    (trust / "attestation.key").symlink_to(real)
    with pytest.raises(PolicyTrustError):
        attest_policy_state(
            challenge,
            expected_host_id=HOST_ID,
            config_path=config,
            trust_dir=trust,
            now=2_000_000_000,
            expected_uid=os.geteuid(),
            expected_gid=os.getegid(),
        )

    (trust / "attestation.key").unlink()
    (trust / "attestation.key").write_bytes(_raw_private(attestation_key))
    (trust / "attestation.key").chmod(0o640)
    with pytest.raises(PolicyTrustError, match="mode"):
        attest_policy_state(
            challenge,
            expected_host_id=HOST_ID,
            config_path=config,
            trust_dir=trust,
            now=2_000_000_000,
            expected_uid=os.geteuid(),
            expected_gid=os.getegid(),
        )


def test_root_attestation_rejects_symlink_config(tmp_path) -> None:
    trust = tmp_path / "etc-sentinel"
    attestation_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    _write_trust(trust, attestation_key)
    real_config = tmp_path / "real-config.yaml"
    _write_config(real_config)
    config = tmp_path / "config.yaml"
    config.symlink_to(real_config)
    challenge = PolicyStateChallengePayloadV1(
        challenge_id=CHALLENGE_ID,
        nonce_b64u=NONCE,
        expires_at=2_000_000_030,
    )

    with pytest.raises(PolicyTrustError, match="config"):
        attest_policy_state(
            challenge,
            expected_host_id=HOST_ID,
            config_path=config,
            trust_dir=trust,
            now=2_000_000_000,
            expected_uid=os.geteuid(),
            expected_gid=os.getegid(),
        )


def test_root_bootstrap_prepares_attestation_key_once_and_finalizes_immutable_trust(tmp_path) -> None:
    trust = tmp_path / "etc-sentinel"
    trust.mkdir()
    trust.chmod(0o755)
    uid = os.geteuid()
    gid = os.getegid()

    first_public, first_key_id = prepare_host_attestation_key(
        trust,
        expected_uid=uid,
        expected_gid=gid,
    )
    second_public, second_key_id = prepare_host_attestation_key(
        trust,
        expected_uid=uid,
        expected_gid=gid,
    )
    assert first_public == second_public
    assert first_key_id == second_key_id
    assert (trust / "attestation.key").stat().st_mode & 0o777 == 0o600

    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    authority_public = _raw_public(authority)
    finalize_root_trust(
        trust,
        host_id=HOST_ID,
        authority_public_key=authority_public,
        expected_uid=uid,
        expected_gid=gid,
    )
    loaded = load_root_trust(trust, expected_uid=uid, expected_gid=gid)
    assert loaded.host_id == HOST_ID
    assert loaded.attestation_key_id == first_key_id
    assert loaded.authority_key_id == key_id_for_public_key(authority.public_key())

    other_authority = Ed25519PrivateKey.generate()
    with pytest.raises(PolicyTrustError):
        finalize_root_trust(
            trust,
            host_id=HOST_ID,
            authority_public_key=_raw_public(other_authority),
            expected_uid=uid,
            expected_gid=gid,
        )
    with pytest.raises(PolicyTrustError):
        finalize_root_trust(
            trust,
            host_id="00000000-0000-0000-0000-0000000000cc",
            authority_public_key=authority_public,
            expected_uid=uid,
            expected_gid=gid,
        )


def test_root_bootstrap_and_finalize_require_shared_policy_lock(tmp_path) -> None:
    uid = os.geteuid()
    gid = os.getegid()

    prepare_dir = tmp_path / "prepare-lock"
    prepare_dir.mkdir()
    prepare_dir.chmod(0o755)
    outside = tmp_path / "outside-lock"
    outside.write_bytes(b"")
    (prepare_dir / ".policy-control.lock").symlink_to(outside)
    with pytest.raises(PolicyTrustError, match="lock"):
        prepare_host_attestation_key(
            prepare_dir,
            expected_uid=uid,
            expected_gid=gid,
        )

    finalize_dir = tmp_path / "finalize-lock"
    finalize_dir.mkdir()
    finalize_dir.chmod(0o755)
    attestation = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    (finalize_dir / "attestation.key").write_bytes(_raw_private(attestation))
    (finalize_dir / "attestation.key").chmod(0o600)
    (finalize_dir / ".policy-control.lock").symlink_to(outside)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    with pytest.raises(PolicyTrustError, match="lock"):
        finalize_root_trust(
            finalize_dir,
            host_id=HOST_ID,
            authority_public_key=_raw_public(authority),
            expected_uid=uid,
            expected_gid=gid,
        )


def test_root_attestation_accepts_hub_ahead_within_30_second_skew(tmp_path) -> None:
    trust = tmp_path / "etc-sentinel"
    attestation_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    _write_trust(trust, attestation_key)
    config = tmp_path / "config.yaml"
    _write_config(config)
    agent_now = 2_000_000_000
    challenge = PolicyStateChallengePayloadV1(
        challenge_id=CHALLENGE_ID,
        nonce_b64u=NONCE,
        # Hub may be 30s ahead and the challenge itself has a 30s lifetime.
        expires_at=agent_now + 60,
    )

    envelope = attest_policy_state(
        challenge,
        expected_host_id=HOST_ID,
        config_path=config,
        trust_dir=trust,
        now=agent_now,
        expected_uid=os.geteuid(),
        expected_gid=os.getegid(),
    )
    signed = verify_signed_model(
        attestation_key.public_key(),
        envelope,
        PolicyStateAttestationSignedV1,
    )
    assert signed.issued_at == agent_now


def test_root_attestation_rejects_challenge_beyond_30_second_skew_window(tmp_path) -> None:
    trust = tmp_path / "etc-sentinel"
    attestation_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    _write_trust(trust, attestation_key)
    config = tmp_path / "config.yaml"
    _write_config(config)
    agent_now = 2_000_000_000
    challenge = PolicyStateChallengePayloadV1(
        challenge_id=CHALLENGE_ID,
        nonce_b64u=NONCE,
        expires_at=agent_now + 61,
    )

    with pytest.raises(PolicyTrustError, match="expiry"):
        attest_policy_state(
            challenge,
            expected_host_id=HOST_ID,
            config_path=config,
            trust_dir=trust,
            now=agent_now,
            expected_uid=os.geteuid(),
            expected_gid=os.getegid(),
        )


def test_pending_enrollment_publish_is_atomic_on_write_failure(tmp_path, monkeypatch) -> None:
    import os
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_agent.policy_trust import (
        PolicyTrustError,
        prepare_host_attestation_key,
        save_pending_trusted_enrollment,
    )
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    trust_dir = tmp_path / "trust-atomic-receipt"
    trust_dir.mkdir(mode=0o755)
    prepare_host_attestation_key(trust_dir, expected_uid=os.geteuid(), expected_gid=os.getegid())
    authority = Ed25519PrivateKey.generate()
    authority_public = authority.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    seed = (trust_dir / "attestation.key").read_bytes()
    attestation = Ed25519PrivateKey.from_private_bytes(seed)
    real_write = os.write
    failed = False

    def fail_receipt_write(fd, data):
        nonlocal failed
        target = os.readlink(f"/proc/self/fd/{fd}")
        if ".pending-enrollment.json.tmp-" in target and not failed:
            failed = True
            real_write(fd, bytes(data[: max(1, len(data) // 2)]))
            raise OSError("simulated crash during receipt write")
        return real_write(fd, data)

    monkeypatch.setattr("sentinel_bs_agent.policy_trust.os.write", fail_receipt_write)
    with pytest.raises(PolicyTrustError, match="atomic create"):
        save_pending_trusted_enrollment(
            trust_dir,
            host_id="00000000-0000-0000-0000-0000000000aa",
            credential="issued-secret",
            authority_public_key=authority_public,
            attestation_key_id=key_id_for_public_key(attestation.public_key()),
            expected_uid=os.geteuid(),
            expected_gid=os.getegid(),
        )
    assert failed
    assert not (trust_dir / "pending-enrollment.json").exists()


ROTATION_ID = "11111111-1111-4111-8111-111111111111"
ROTATION_ID_2 = "22222222-2222-4222-8222-222222222222"


def test_attestation_rotation_pending_state_is_root_safe_idempotent_and_token_bound(tmp_path) -> None:
    from sentinel_bs_agent.policy_trust import (
        PolicyTrustError,
        load_pending_attestation_rotation,
        prepare_pending_attestation_rotation,
    )
    from sentinel_bs_shared.trust_rotation import rotation_token_digest

    trust = tmp_path / "rotation-pending"
    active = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    _write_trust(trust, active)
    uid = os.geteuid()
    gid = os.getegid()
    token = f"atr1.{ROTATION_ID}.c2VjcmV0"
    digest = rotation_token_digest(token)

    first, first_seed = prepare_pending_attestation_rotation(
        trust,
        rotation_id=ROTATION_ID,
        token_digest=digest,
        expected_uid=uid,
        expected_gid=gid,
    )
    second, second_seed = prepare_pending_attestation_rotation(
        trust,
        rotation_id=ROTATION_ID,
        token_digest=digest,
        expected_uid=uid,
        expected_gid=gid,
    )

    assert first == second
    assert first_seed == second_seed
    assert first.host_id == HOST_ID
    assert first.old_key_id == key_id_for_public_key(active.public_key())
    assert first.expected_generation == 1
    assert first.target_generation == 2
    assert first.new_key_id == key_id_for_public_key(
        Ed25519PrivateKey.from_private_bytes(first_seed).public_key()
    )
    assert load_pending_attestation_rotation(
        trust, expected_uid=uid, expected_gid=gid
    ) == first
    assert (trust / "attestation.next.key").stat().st_mode & 0o777 == 0o600
    assert (trust / "attestation-rotation.json").stat().st_mode & 0o777 == 0o600
    assert (trust / "trust-generations.json").stat().st_mode & 0o777 == 0o600
    assert (trust / "trust-generations.json").read_text(encoding="ascii") == (
        '{"attestation_generation":1,"authority_generation":1,"version":1}'
    )
    receipt = (trust / "attestation-rotation.json").read_text(encoding="ascii")
    assert token not in receipt
    assert first_seed.hex() not in receipt
    assert digest in receipt

    with pytest.raises(PolicyTrustError, match="pending attestation rotation"):
        prepare_pending_attestation_rotation(
            trust,
            rotation_id=ROTATION_ID_2,
            token_digest="22" * 32,
            expected_uid=uid,
            expected_gid=gid,
        )
    with pytest.raises(PolicyTrustError, match="pending attestation rotation"):
        prepare_pending_attestation_rotation(
            trust,
            rotation_id=ROTATION_ID,
            token_digest="33" * 32,
            expected_uid=uid,
            expected_gid=gid,
        )


def test_attestation_rotation_pending_state_rejects_symlink_wrong_mode_and_receipt_tamper(tmp_path) -> None:
    import json

    from sentinel_bs_agent.policy_trust import (
        PolicyTrustError,
        load_pending_attestation_rotation,
        prepare_pending_attestation_rotation,
    )

    uid = os.geteuid()
    gid = os.getegid()

    trust_symlink = tmp_path / "rotation-symlink"
    _write_trust(trust_symlink, Ed25519PrivateKey.from_private_bytes(bytes(range(32))))
    outside = tmp_path / "outside-next.key"
    outside.write_bytes(b"x" * 32)
    outside.chmod(0o600)
    (trust_symlink / "attestation.next.key").symlink_to(outside)
    with pytest.raises(PolicyTrustError):
        prepare_pending_attestation_rotation(
            trust_symlink,
            rotation_id=ROTATION_ID,
            token_digest="11" * 32,
            expected_uid=uid,
            expected_gid=gid,
        )

    trust_mode = tmp_path / "rotation-mode"
    _write_trust(trust_mode, Ed25519PrivateKey.from_private_bytes(bytes(range(32))))
    pending, _ = prepare_pending_attestation_rotation(
        trust_mode,
        rotation_id=ROTATION_ID,
        token_digest="11" * 32,
        expected_uid=uid,
        expected_gid=gid,
    )
    (trust_mode / "attestation.next.key").chmod(0o640)
    with pytest.raises(PolicyTrustError, match="mode"):
        load_pending_attestation_rotation(
            trust_mode, expected_uid=uid, expected_gid=gid
        )
    (trust_mode / "attestation.next.key").chmod(0o600)

    receipt_path = trust_mode / "attestation-rotation.json"
    receipt = json.loads(receipt_path.read_text(encoding="ascii"))
    receipt["new_key_id"] = pending.old_key_id
    receipt_path.write_text(
        json.dumps(receipt, sort_keys=True, separators=(",", ":")), encoding="ascii"
    )
    receipt_path.chmod(0o600)
    with pytest.raises(PolicyTrustError, match="pending attestation rotation"):
        load_pending_attestation_rotation(
            trust_mode, expected_uid=uid, expected_gid=gid
        )


def test_attestation_rotation_promotion_is_atomic_monotonic_and_cleanup_is_separate(tmp_path) -> None:
    import json

    from sentinel_bs_agent.policy_trust import (
        clear_completed_attestation_rotation,
        load_pending_attestation_rotation,
        load_root_trust,
        prepare_pending_attestation_rotation,
        promote_pending_attestation_rotation,
    )

    trust = tmp_path / "rotation-promote"
    old = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    _write_trust(trust, old)
    uid = os.geteuid()
    gid = os.getegid()
    pending, new_seed = prepare_pending_attestation_rotation(
        trust,
        rotation_id=ROTATION_ID,
        token_digest="11" * 32,
        expected_uid=uid,
        expected_gid=gid,
    )

    promoted = promote_pending_attestation_rotation(
        trust,
        rotation_id=ROTATION_ID,
        expected_new_key_id=pending.new_key_id,
        target_generation=2,
        expected_uid=uid,
        expected_gid=gid,
    )

    assert promoted.attestation_key_id == pending.new_key_id
    assert (trust / "attestation.key").read_bytes() == new_seed
    assert (trust / "attestation.previous.key").read_bytes() == _raw_private(old)
    assert not (trust / "attestation.next.key").exists()
    assert load_pending_attestation_rotation(
        trust, expected_uid=uid, expected_gid=gid
    ) == pending
    generations = json.loads((trust / "trust-generations.json").read_text(encoding="ascii"))
    assert generations == {
        "version": 1,
        "attestation_generation": 2,
        "authority_generation": 1,
    }
    assert load_root_trust(trust, expected_uid=uid, expected_gid=gid).attestation_key_id == pending.new_key_id

    again = promote_pending_attestation_rotation(
        trust,
        rotation_id=ROTATION_ID,
        expected_new_key_id=pending.new_key_id,
        target_generation=2,
        expected_uid=uid,
        expected_gid=gid,
    )
    assert again.attestation_key_id == pending.new_key_id
    assert (trust / "attestation.previous.key").read_bytes() == _raw_private(old)

    clear_completed_attestation_rotation(
        trust,
        rotation_id=ROTATION_ID,
        expected_uid=uid,
        expected_gid=gid,
    )
    assert not (trust / "attestation.previous.key").exists()
    assert not (trust / "attestation-rotation.json").exists()
    assert not (trust / "attestation.next.key").exists()
    assert (trust / "attestation.key").read_bytes() == new_seed


def test_attestation_rotation_clear_pending_before_activation_never_deletes_active_key(tmp_path) -> None:
    from sentinel_bs_agent.policy_trust import (
        clear_pending_attestation_rotation,
        prepare_pending_attestation_rotation,
    )

    trust = tmp_path / "rotation-abort-cleanup"
    active = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    _write_trust(trust, active)
    uid = os.geteuid()
    gid = os.getegid()
    prepare_pending_attestation_rotation(
        trust,
        rotation_id=ROTATION_ID,
        token_digest="11" * 32,
        expected_uid=uid,
        expected_gid=gid,
    )

    clear_pending_attestation_rotation(
        trust,
        rotation_id=ROTATION_ID,
        expected_uid=uid,
        expected_gid=gid,
    )

    assert (trust / "attestation.key").read_bytes() == _raw_private(active)
    assert not (trust / "attestation.next.key").exists()
    assert not (trust / "attestation-rotation.json").exists()
    assert not (trust / "attestation.previous.key").exists()


def test_attestation_rotation_prepare_recovers_orphan_next_after_receipt_write_crash(
    tmp_path, monkeypatch
) -> None:
    import sentinel_bs_agent.policy_trust as policy_trust

    trust = tmp_path / "rotation-prepare-crash"
    active = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    _write_trust(trust, active)
    uid = os.geteuid()
    gid = os.getegid()
    token_digest = "44" * 32
    real_write = policy_trust._write_atomic_new_or_match_file
    failed = False

    def fail_receipt_once(dir_fd, name, content, **kwargs):
        nonlocal failed
        if name == "attestation-rotation.json" and not failed:
            failed = True
            raise PolicyTrustError("simulated receipt crash")
        return real_write(dir_fd, name, content, **kwargs)

    monkeypatch.setattr(policy_trust, "_write_atomic_new_or_match_file", fail_receipt_once)
    with pytest.raises(PolicyTrustError, match="receipt crash"):
        policy_trust.prepare_pending_attestation_rotation(
            trust,
            rotation_id=ROTATION_ID,
            token_digest=token_digest,
            expected_uid=uid,
            expected_gid=gid,
        )
    assert failed
    orphan_seed = (trust / "attestation.next.key").read_bytes()
    assert len(orphan_seed) == 32
    assert not (trust / "attestation-rotation.json").exists()

    monkeypatch.setattr(policy_trust, "_write_atomic_new_or_match_file", real_write)
    pending, resumed_seed = policy_trust.prepare_pending_attestation_rotation(
        trust,
        rotation_id=ROTATION_ID,
        token_digest=token_digest,
        expected_uid=uid,
        expected_gid=gid,
    )

    assert resumed_seed == orphan_seed
    assert pending.new_key_id == key_id_for_public_key(
        Ed25519PrivateKey.from_private_bytes(orphan_seed).public_key()
    )
    assert (trust / "attestation-rotation.json").is_file()


def test_attestation_rotation_promotion_resumes_after_previous_written_before_rename_crash(
    tmp_path, monkeypatch
) -> None:
    import sentinel_bs_agent.policy_trust as policy_trust

    trust = tmp_path / "rotation-promote-crash"
    old = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    _write_trust(trust, old)
    uid = os.geteuid()
    gid = os.getegid()
    pending, new_seed = policy_trust.prepare_pending_attestation_rotation(
        trust,
        rotation_id=ROTATION_ID,
        token_digest="55" * 32,
        expected_uid=uid,
        expected_gid=gid,
    )
    real_rename = policy_trust.os.rename
    failed = False

    def fail_promotion_rename(src, dst, *args, **kwargs):
        nonlocal failed
        if src == "attestation.next.key" and dst == "attestation.key" and not failed:
            failed = True
            raise OSError("simulated promotion crash")
        return real_rename(src, dst, *args, **kwargs)

    monkeypatch.setattr(policy_trust.os, "rename", fail_promotion_rename)
    with pytest.raises(PolicyTrustError, match="promotion"):
        policy_trust.promote_pending_attestation_rotation(
            trust,
            rotation_id=ROTATION_ID,
            expected_new_key_id=pending.new_key_id,
            target_generation=pending.target_generation,
            expected_uid=uid,
            expected_gid=gid,
        )
    assert failed
    assert (trust / "attestation.key").read_bytes() == _raw_private(old)
    assert (trust / "attestation.next.key").read_bytes() == new_seed
    assert (trust / "attestation.previous.key").read_bytes() == _raw_private(old)

    monkeypatch.setattr(policy_trust.os, "rename", real_rename)
    promoted = policy_trust.promote_pending_attestation_rotation(
        trust,
        rotation_id=ROTATION_ID,
        expected_new_key_id=pending.new_key_id,
        target_generation=pending.target_generation,
        expected_uid=uid,
        expected_gid=gid,
    )

    assert promoted.attestation_key_id == pending.new_key_id
    assert (trust / "attestation.key").read_bytes() == new_seed
    assert (trust / "attestation.previous.key").read_bytes() == _raw_private(old)



def _authority_rotation_models(old_authority, new_authority, *, token=None):
    import base64
    import time
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key, sign_model
    from sentinel_bs_shared.trust_rotation import (
        AuthorityRotationAuthorizationV1,
        AuthorityRotationRequestV1,
        authority_rotation_token_digest,
        encode_authority_rotation_token,
    )

    token = token or encode_authority_rotation_token(ROTATION_ID, "c2VjcmV0")
    old_id = key_id_for_public_key(old_authority.public_key())
    new_id = key_id_for_public_key(new_authority.public_key())
    now = int(time.time())
    request = AuthorityRotationRequestV1(
        rotation_id=ROTATION_ID,
        host_id=HOST_ID,
        token_digest=authority_rotation_token_digest(token),
        current_authority_key_id=old_id,
        expected_generation=1,
        target_generation=2,
        issued_at=now,
        expires_at=now + 60,
    )
    b64u = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    authorization = AuthorityRotationAuthorizationV1(
        rotation_id=ROTATION_ID,
        host_id=HOST_ID,
        old_authority_key_id=old_id,
        new_authority_key_id=new_id,
        new_authority_public_key_b64u=b64u(_raw_public(new_authority)),
        expected_generation=1,
        target_generation=2,
        authorization_nonce_b64u=b64u(b"\xa1" * 32),
        issued_at=now,
        expires_at=now + 60,
    )
    return token, request, sign_model(old_authority, authorization, key_id=old_id)


def test_authority_rotation_pending_pin_is_root_safe_and_idempotent(tmp_path) -> None:
    import json
    from sentinel_bs_agent.policy_trust import (
        authority_rotation_local_phase,
        load_pending_authority_rotation,
        prepare_pending_authority_rotation,
    )

    trust = tmp_path / "authority-pending"
    attestation = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    old_authority = _write_trust(trust, attestation)
    new_authority = Ed25519PrivateKey.from_private_bytes(b"\x93" * 32)
    token, request, authorization = _authority_rotation_models(old_authority, new_authority)
    uid = os.geteuid()
    gid = os.getegid()

    first = prepare_pending_authority_rotation(
        trust,
        request=request,
        authorization=authorization,
        expected_uid=uid,
        expected_gid=gid,
    )
    second = prepare_pending_authority_rotation(
        trust,
        request=request,
        authorization=authorization,
        expected_uid=uid,
        expected_gid=gid,
    )

    assert first == second
    assert first.rotation_id == ROTATION_ID
    assert first.host_id == HOST_ID
    assert first.token_digest == request.token_digest
    assert first.old_key_id == request.current_authority_key_id
    assert first.expected_generation == 1
    assert first.target_generation == 2
    assert first.authorization_nonce_b64u
    assert load_pending_authority_rotation(
        trust, expected_uid=uid, expected_gid=gid
    ) == first
    assert authority_rotation_local_phase(
        trust, expected_uid=uid, expected_gid=gid
    ) == "prepared"
    assert (trust / "policy-authority.next.pub").read_bytes() == _raw_public(new_authority)
    assert (trust / "policy-authority.next.pub").stat().st_mode & 0o777 == 0o644
    assert (trust / "authority-rotation.json").stat().st_mode & 0o777 == 0o600
    assert (trust / "trust-generations.json").stat().st_mode & 0o777 == 0o600
    generations = json.loads((trust / "trust-generations.json").read_text(encoding="ascii"))
    assert generations == {
        "version": 1,
        "attestation_generation": 1,
        "authority_generation": 1,
    }
    receipt = (trust / "authority-rotation.json").read_text(encoding="ascii")
    assert token not in receipt
    assert authorization.signature_b64u not in receipt
    assert _raw_public(new_authority).hex() not in receipt
    assert request.token_digest in receipt


def test_authority_rotation_local_promotion_defers_generation_until_hub_activation(tmp_path) -> None:
    import json
    from sentinel_bs_agent.policy_trust import (
        authority_rotation_local_phase,
        clear_completed_authority_rotation,
        confirm_activated_authority_rotation,
        load_root_trust,
        prepare_pending_authority_rotation,
        promote_pending_authority_rotation,
    )
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    trust = tmp_path / "authority-promote"
    attestation = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    old_authority = _write_trust(trust, attestation)
    new_authority = Ed25519PrivateKey.from_private_bytes(b"\x94" * 32)
    _token, request, authorization = _authority_rotation_models(old_authority, new_authority)
    uid = os.geteuid()
    gid = os.getegid()
    pending = prepare_pending_authority_rotation(
        trust,
        request=request,
        authorization=authorization,
        expected_uid=uid,
        expected_gid=gid,
    )

    promoted = promote_pending_authority_rotation(
        trust,
        rotation_id=pending.rotation_id,
        expected_new_key_id=pending.new_key_id,
        expected_uid=uid,
        expected_gid=gid,
    )
    assert promoted.authority_key_id == key_id_for_public_key(new_authority.public_key())
    assert (trust / "policy-authority.pub").read_bytes() == _raw_public(new_authority)
    assert (trust / "policy-authority.previous.pub").read_bytes() == _raw_public(old_authority)
    assert authority_rotation_local_phase(
        trust, expected_uid=uid, expected_gid=gid
    ) == "local_new"
    generations = json.loads((trust / "trust-generations.json").read_text(encoding="ascii"))
    assert generations["authority_generation"] == 1

    confirmed = confirm_activated_authority_rotation(
        trust,
        rotation_id=pending.rotation_id,
        expected_new_key_id=pending.new_key_id,
        target_generation=2,
        expected_uid=uid,
        expected_gid=gid,
    )
    assert confirmed.authority_key_id == pending.new_key_id
    assert authority_rotation_local_phase(
        trust, expected_uid=uid, expected_gid=gid
    ) == "activated_local"
    generations = json.loads((trust / "trust-generations.json").read_text(encoding="ascii"))
    assert generations["authority_generation"] == 2

    clear_completed_authority_rotation(
        trust,
        rotation_id=pending.rotation_id,
        expected_uid=uid,
        expected_gid=gid,
    )
    assert not (trust / "policy-authority.next.pub").exists()
    assert not (trust / "policy-authority.previous.pub").exists()
    assert not (trust / "authority-rotation.json").exists()
    assert load_root_trust(trust, expected_uid=uid, expected_gid=gid).authority_key_id == pending.new_key_id


def test_authority_rotation_revert_requires_signed_preactivation_state_and_restores_old_pin(tmp_path) -> None:
    import json
    from sentinel_bs_agent.policy_trust import (
        PolicyTrustError,
        prepare_pending_authority_rotation,
        promote_pending_authority_rotation,
        revert_uncommitted_authority_rotation,
    )

    trust = tmp_path / "authority-revert"
    attestation = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    old_authority = _write_trust(trust, attestation)
    new_authority = Ed25519PrivateKey.from_private_bytes(b"\x95" * 32)
    _token, request, authorization = _authority_rotation_models(old_authority, new_authority)
    uid = os.geteuid()
    gid = os.getegid()
    pending = prepare_pending_authority_rotation(
        trust,
        request=request,
        authorization=authorization,
        expected_uid=uid,
        expected_gid=gid,
    )
    promote_pending_authority_rotation(
        trust,
        rotation_id=pending.rotation_id,
        expected_new_key_id=pending.new_key_id,
        expected_uid=uid,
        expected_gid=gid,
    )

    with pytest.raises(PolicyTrustError, match="pre-activation"):
        revert_uncommitted_authority_rotation(
            trust,
            rotation_id=pending.rotation_id,
            hub_state="activated",
            expected_uid=uid,
            expected_gid=gid,
        )

    reverted = revert_uncommitted_authority_rotation(
        trust,
        rotation_id=pending.rotation_id,
        hub_state="staged",
        expected_uid=uid,
        expected_gid=gid,
    )
    assert reverted.authority_key_id == pending.old_key_id
    assert (trust / "policy-authority.pub").read_bytes() == _raw_public(old_authority)
    assert not (trust / "policy-authority.next.pub").exists()
    assert not (trust / "policy-authority.previous.pub").exists()
    assert not (trust / "authority-rotation.json").exists()
    generations = json.loads((trust / "trust-generations.json").read_text(encoding="ascii"))
    assert generations["authority_generation"] == 1


def test_authority_rotation_pending_files_reject_symlink_and_receipt_tamper(tmp_path) -> None:
    import json
    from sentinel_bs_agent.policy_trust import (
        PolicyTrustError,
        load_pending_authority_rotation,
        prepare_pending_authority_rotation,
    )

    uid = os.geteuid()
    gid = os.getegid()
    trust = tmp_path / "authority-tamper"
    attestation = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    old_authority = _write_trust(trust, attestation)
    new_authority = Ed25519PrivateKey.from_private_bytes(b"\x96" * 32)
    _token, request, authorization = _authority_rotation_models(old_authority, new_authority)

    outside = tmp_path / "outside-authority.pub"
    outside.write_bytes(_raw_public(new_authority))
    outside.chmod(0o644)
    (trust / "policy-authority.next.pub").symlink_to(outside)
    with pytest.raises(PolicyTrustError):
        prepare_pending_authority_rotation(
            trust,
            request=request,
            authorization=authorization,
            expected_uid=uid,
            expected_gid=gid,
        )
    (trust / "policy-authority.next.pub").unlink()

    pending = prepare_pending_authority_rotation(
        trust,
        request=request,
        authorization=authorization,
        expected_uid=uid,
        expected_gid=gid,
    )
    receipt_path = trust / "authority-rotation.json"
    receipt = json.loads(receipt_path.read_text(encoding="ascii"))
    receipt["new_key_id"] = pending.old_key_id
    receipt_path.write_text(
        json.dumps(receipt, sort_keys=True, separators=(",", ":")), encoding="ascii"
    )
    receipt_path.chmod(0o600)
    with pytest.raises(PolicyTrustError, match="pending authority rotation"):
        load_pending_authority_rotation(trust, expected_uid=uid, expected_gid=gid)



def test_authority_rotation_prepare_recovers_orphan_next_after_receipt_crash(tmp_path, monkeypatch) -> None:
    import sentinel_bs_agent.policy_trust as policy_trust

    trust = tmp_path / "authority-prepare-crash"
    attestation = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    old_authority = _write_trust(trust, attestation)
    new_authority = Ed25519PrivateKey.from_private_bytes(b"\x97" * 32)
    _token, request, authorization = _authority_rotation_models(old_authority, new_authority)
    uid = os.geteuid()
    gid = os.getegid()
    real_write = policy_trust._write_atomic_new_or_match_file
    failed = False

    def fail_receipt(dir_fd, name, content, **kwargs):
        nonlocal failed
        if name == "authority-rotation.json" and not failed:
            failed = True
            raise PolicyTrustError("simulated receipt crash")
        return real_write(dir_fd, name, content, **kwargs)

    monkeypatch.setattr(policy_trust, "_write_atomic_new_or_match_file", fail_receipt)
    with pytest.raises(PolicyTrustError, match="simulated receipt crash"):
        policy_trust.prepare_pending_authority_rotation(
            trust,
            request=request,
            authorization=authorization,
            expected_uid=uid,
            expected_gid=gid,
        )
    assert failed
    assert (trust / "policy-authority.next.pub").read_bytes() == _raw_public(new_authority)
    assert not (trust / "authority-rotation.json").exists()

    monkeypatch.setattr(policy_trust, "_write_atomic_new_or_match_file", real_write)
    pending = policy_trust.prepare_pending_authority_rotation(
        trust,
        request=request,
        authorization=authorization,
        expected_uid=uid,
        expected_gid=gid,
    )
    assert pending.new_key_id == key_id_for_public_key(new_authority.public_key())
    assert (trust / "authority-rotation.json").is_file()
    assert policy_trust.authority_rotation_local_phase(
        trust, expected_uid=uid, expected_gid=gid
    ) == "prepared"


def test_authority_rotation_promotion_resumes_after_previous_before_active_replace_crash(
    tmp_path, monkeypatch
) -> None:
    import sentinel_bs_agent.policy_trust as policy_trust

    trust = tmp_path / "authority-promote-crash"
    attestation = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    old_authority = _write_trust(trust, attestation)
    new_authority = Ed25519PrivateKey.from_private_bytes(b"\x98" * 32)
    _token, request, authorization = _authority_rotation_models(old_authority, new_authority)
    uid = os.geteuid()
    gid = os.getegid()
    pending = policy_trust.prepare_pending_authority_rotation(
        trust,
        request=request,
        authorization=authorization,
        expected_uid=uid,
        expected_gid=gid,
    )
    real_replace = policy_trust._atomic_replace_managed_file
    failed = False

    def fail_active_replace(dir_fd, name, content, **kwargs):
        nonlocal failed
        if name == "policy-authority.pub" and not failed:
            failed = True
            raise PolicyTrustError("simulated authority promotion crash")
        return real_replace(dir_fd, name, content, **kwargs)

    monkeypatch.setattr(policy_trust, "_atomic_replace_managed_file", fail_active_replace)
    with pytest.raises(PolicyTrustError, match="simulated authority promotion crash"):
        policy_trust.promote_pending_authority_rotation(
            trust,
            rotation_id=pending.rotation_id,
            expected_new_key_id=pending.new_key_id,
            expected_uid=uid,
            expected_gid=gid,
        )
    assert failed
    assert (trust / "policy-authority.pub").read_bytes() == _raw_public(old_authority)
    assert (trust / "policy-authority.next.pub").read_bytes() == _raw_public(new_authority)
    assert (trust / "policy-authority.previous.pub").read_bytes() == _raw_public(old_authority)
    assert policy_trust.authority_rotation_local_phase(
        trust, expected_uid=uid, expected_gid=gid
    ) == "promotion_started"

    monkeypatch.setattr(policy_trust, "_atomic_replace_managed_file", real_replace)
    promoted = policy_trust.promote_pending_authority_rotation(
        trust,
        rotation_id=pending.rotation_id,
        expected_new_key_id=pending.new_key_id,
        expected_uid=uid,
        expected_gid=gid,
    )
    assert promoted.authority_key_id == pending.new_key_id
    assert policy_trust.authority_rotation_local_phase(
        trust, expected_uid=uid, expected_gid=gid
    ) == "local_new"
