from __future__ import annotations

from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinel_bs_hub.models import HostRecord, HostStatus
from sentinel_bs_hub.storage import SQLiteStorage
from sentinel_bs_shared.policy_crypto import key_id_for_public_key


def _seed(byte: int) -> bytes:
    return bytes([byte]) * 32


def _key_id(seed: bytes) -> str:
    return key_id_for_public_key(Ed25519PrivateKey.from_private_bytes(seed).public_key())


def _bound_storage(tmp_path, old_id: str) -> tuple[SQLiteStorage, str]:
    storage = SQLiteStorage(tmp_path / "authority-keys.db")
    storage.initialize()
    host_id = "00000000-0000-4000-8000-000000000401"
    host_key = Ed25519PrivateKey.from_private_bytes(_seed(9))
    storage.create_host(
        HostRecord(
            host_id=host_id,
            hostname="keys.example",
            label=None,
            agent_version="0.1.0",
            credential_hash="55" * 32,
            status=HostStatus.OFFLINE,
            capabilities=[],
            capabilities_hash="caps",
            config_revision=1,
        )
    )
    with storage.connect() as connection:
        connection.execute(
            """
            UPDATE hosts
            SET attestation_public_key=?, attestation_key_id=?, authority_key_id=?,
                attestation_generation=1, authority_generation=1
            WHERE host_id=?
            """,
            (
                host_key.public_key().public_bytes_raw(),
                key_id_for_public_key(host_key.public_key()),
                old_id,
                host_id,
            ),
        )
    storage.ensure_authority_state(old_id)
    return storage, host_id


def _write_seed(path, seed: bytes, mode: int = 0o640) -> None:
    path.write_bytes(seed)
    path.chmod(mode)


def test_authority_keyring_is_bounded_and_selects_campaign_signers(tmp_path) -> None:
    from sentinel_bs_hub.authority_keys import PolicyAuthorityKeyStore

    old_seed = _seed(1)
    new_seed = _seed(2)
    old_id = _key_id(old_seed)
    new_id = _key_id(new_seed)
    storage, _ = _bound_storage(tmp_path, old_id)
    current = tmp_path / "policy-signing.seed"
    _write_seed(current, old_seed)
    store = PolicyAuthorityKeyStore(current)

    idle = store.load(storage)
    assert idle.canonical_key_id == old_id
    assert idle.canonical_generation == 1
    assert idle.staged_key_id is None
    assert set(idle.signers) == {old_id}
    assert idle.signer_for(old_id).private_bytes_raw() == old_seed
    with pytest.raises(Exception, match="authority key unavailable"):
        idle.signer_for(new_id)

    public, staged_id = store.stage_next_seed(new_seed)
    assert staged_id == new_id
    storage.stage_authority_campaign(
        "00000000-0000-4000-8000-000000000402",
        staged_id,
        public,
        2,
        datetime(2026, 9, 21, 20, 30, tzinfo=UTC),
    )
    campaign = store.load(storage)
    assert campaign.canonical_key_id == old_id
    assert campaign.staged_key_id == new_id
    assert campaign.staged_generation == 2
    assert set(campaign.signers) == {old_id, new_id}
    assert len(campaign.signers) == 2


def test_authority_keyring_restart_after_db_promotion_uses_next_not_old(tmp_path) -> None:
    from sentinel_bs_hub.authority_keys import PolicyAuthorityKeyStore

    old_seed = _seed(3)
    new_seed = _seed(4)
    old_id = _key_id(old_seed)
    new_id = _key_id(new_seed)
    storage, host_id = _bound_storage(tmp_path, old_id)
    current = tmp_path / "policy-signing.seed"
    _write_seed(current, old_seed)
    store = PolicyAuthorityKeyStore(current)
    public, _ = store.stage_next_seed(new_seed)
    campaign_id = "00000000-0000-4000-8000-000000000403"
    now = datetime(2026, 9, 21, 20, 40, tzinfo=UTC)
    storage.stage_authority_campaign(campaign_id, new_id, public, 2, now)
    with storage.connect() as connection:
        connection.execute(
            "UPDATE hosts SET authority_key_id=?, authority_generation=2 WHERE host_id=?",
            (new_id, host_id),
        )
    promoted = storage.promote_authority_campaign(campaign_id, now)
    assert promoted is not None

    # Simulated crash: DB committed promotion; current filename is still old and next is new.
    restarted = PolicyAuthorityKeyStore(current).load(storage)
    assert restarted.canonical_key_id == new_id
    assert restarted.staged_key_id is None
    assert set(restarted.signers) == {new_id}
    assert restarted.signer_for(new_id).private_bytes_raw() == new_seed
    with pytest.raises(Exception, match="authority key unavailable"):
        restarted.signer_for(old_id)

    store.finalize_promoted_files(new_id)
    assert current.read_bytes() == new_seed
    assert current.stat().st_mode & 0o777 == 0o640
    assert not store.next_path.exists()
    assert store.previous_path.read_bytes() == old_seed
    assert store.previous_path.stat().st_mode & 0o777 == 0o600
    normalized = PolicyAuthorityKeyStore(current).load(storage)
    assert set(normalized.signers) == {new_id}


def test_authority_key_store_rejects_symlink_wrong_mode_and_previous_during_campaign(tmp_path) -> None:
    from sentinel_bs_hub.authority_keys import AuthorityKeyError, PolicyAuthorityKeyStore

    old_seed = _seed(5)
    new_seed = _seed(6)
    old_id = _key_id(old_seed)
    new_id = _key_id(new_seed)
    storage, _ = _bound_storage(tmp_path, old_id)
    current = tmp_path / "custom-signing.seed"
    _write_seed(current, old_seed)
    store = PolicyAuthorityKeyStore(current)
    assert store.next_path == tmp_path / "custom-signing.next.seed"
    assert store.previous_path == tmp_path / "custom-signing.previous.seed"

    target = tmp_path / "target.seed"
    _write_seed(target, new_seed)
    store.next_path.symlink_to(target)
    storage.stage_authority_campaign(
        "00000000-0000-4000-8000-000000000404",
        new_id,
        Ed25519PrivateKey.from_private_bytes(new_seed).public_key().public_bytes_raw(),
        2,
        datetime(2026, 9, 21, 20, 50, tzinfo=UTC),
    )
    with pytest.raises(AuthorityKeyError):
        store.load(storage)

    store.next_path.unlink()
    _write_seed(store.next_path, new_seed, 0o600)
    with pytest.raises(AuthorityKeyError):
        store.load(storage)

    store.next_path.chmod(0o640)
    _write_seed(store.previous_path, _seed(7), 0o600)
    with pytest.raises(AuthorityKeyError):
        store.load(storage)


def test_authority_previous_seed_retirement_requires_exact_safe_state(tmp_path) -> None:
    from sentinel_bs_hub.authority_keys import AuthorityKeyError, PolicyAuthorityKeyStore

    old_seed = _seed(7)
    new_seed = _seed(8)
    old_id = _key_id(old_seed)
    new_id = _key_id(new_seed)
    storage, host_id = _bound_storage(tmp_path, old_id)
    current = tmp_path / "policy-signing.seed"
    _write_seed(current, old_seed)
    store = PolicyAuthorityKeyStore(current)
    public, _ = store.stage_next_seed(new_seed)
    campaign_id = "00000000-0000-4000-8000-000000000405"
    now = datetime(2026, 9, 21, 21, 0, tzinfo=UTC)
    storage.stage_authority_campaign(campaign_id, new_id, public, 2, now)
    with storage.connect() as connection:
        connection.execute(
            "UPDATE hosts SET authority_key_id=?, authority_generation=2 WHERE host_id=?",
            (new_id, host_id),
        )
    assert storage.promote_authority_campaign(campaign_id, now) is not None
    store.finalize_promoted_files(new_id)

    with pytest.raises(AuthorityKeyError):
        store.retire_previous(storage, _key_id(_seed(10)))
    assert store.previous_path.exists()

    with storage.connect() as connection:
        connection.execute(
            "UPDATE hosts SET authority_key_id=?, authority_generation=1 WHERE host_id=?",
            (old_id, host_id),
        )
    with pytest.raises(AuthorityKeyError):
        store.retire_previous(storage, old_id)
    assert store.previous_path.exists()

    with storage.connect() as connection:
        connection.execute(
            "UPDATE hosts SET authority_key_id=?, authority_generation=2 WHERE host_id=?",
            (new_id, host_id),
        )
    store.retire_previous(storage, old_id)
    assert not store.previous_path.exists()
