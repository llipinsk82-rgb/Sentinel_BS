import sqlite3
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.enrollment import EnrollmentError, EnrollmentService
from sentinel_bs_hub.storage import SQLiteStorage


def _storage(tmp_path) -> SQLiteStorage:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    return storage


def test_enrollment_token_is_single_use_and_secrets_are_hashed(tmp_path) -> None:
    storage = _storage(tmp_path)
    service = EnrollmentService(storage)
    token = service.create_token(ttl_seconds=600)

    result = service.enroll(token, "os1.blackserv.eu", "0.1.0")

    UUID(result.host_id)
    assert result.credential
    host = storage.get_host(result.host_id)
    assert host is not None
    assert host.credential_hash != result.credential

    with sqlite3.connect(storage.path) as connection:
        token_rows = connection.execute(
            "SELECT token_hash FROM enrollment_tokens"
        ).fetchall()
        credential_rows = connection.execute(
            "SELECT credential_hash FROM hosts"
        ).fetchall()
    stored_values = {value for row in token_rows + credential_rows for value in row}
    assert token not in stored_values
    assert result.credential not in stored_values

    try:
        service.enroll(token, "os1.blackserv.eu", "0.1.0")
    except EnrollmentError:
        pass
    else:
        raise AssertionError("used enrollment token was accepted twice")


def test_expired_enrollment_token_is_rejected(tmp_path) -> None:
    storage = _storage(tmp_path)
    service = EnrollmentService(storage)
    token = service.create_token(ttl_seconds=-1)

    try:
        service.enroll(token, "os1.blackserv.eu", "0.1.0")
    except EnrollmentError:
        pass
    else:
        raise AssertionError("expired enrollment token was accepted")


def test_enroll_http_endpoint_returns_generic_401_for_reuse(tmp_path) -> None:
    storage = _storage(tmp_path)
    app = create_app(storage=storage)
    token = app.state.enrollment.create_token()

    with TestClient(app) as client:
        response = client.post(
            "/api/enroll",
            json={
                "token": token,
                "hostname": "os1.blackserv.eu",
                "agent_version": "0.1.0",
            },
        )
        reused = client.post(
            "/api/enroll",
            json={
                "token": token,
                "hostname": "os1.blackserv.eu",
                "agent_version": "0.1.0",
            },
        )

    assert response.status_code == 201
    UUID(response.json()["host_id"])
    assert response.json()["credential"]
    assert reused.status_code == 401
    assert reused.json() == {"detail": "invalid enrollment token"}


def _raw_public_key(private_key):
    from cryptography.hazmat.primitives import serialization

    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def test_enrollment_atomically_binds_attestation_key_and_returns_authority(tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    storage = _storage(tmp_path)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    service = EnrollmentService(storage, authority_public_key=_raw_public_key(authority))
    token = service.create_token(ttl_seconds=600)
    host_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    host_public = _raw_public_key(host_key)
    host_key_id = key_id_for_public_key(host_key.public_key())

    result = service.enroll(
        token,
        "os1.blackserv.eu",
        "0.1.0",
        attestation_public_key=host_public,
        attestation_key_id=host_key_id,
    )

    binding = storage.get_host_trust(result.host_id)
    assert binding is not None
    assert binding.attestation_public_key == host_public
    assert binding.attestation_key_id == host_key_id
    assert binding.authority_key_id == key_id_for_public_key(authority.public_key())
    assert result.authority_public_key == _raw_public_key(authority)
    assert result.authority_key_id == binding.authority_key_id

    other = Ed25519PrivateKey.generate()
    with pytest.raises(EnrollmentError):
        service.enroll(
            token,
            "stolen.example",
            "0.1.0",
            attestation_public_key=_raw_public_key(other),
            attestation_key_id=key_id_for_public_key(other.public_key()),
        )


def test_existing_host_trust_binding_requires_migration_token_and_is_immutable(tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    storage = _storage(tmp_path)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    service = EnrollmentService(storage, authority_public_key=_raw_public_key(authority))
    enrollment_token = service.create_token(ttl_seconds=600)
    enrolled = service.enroll(enrollment_token, "legacy.example", "0.1.0")
    assert storage.get_host_trust(enrolled.host_id) is None

    host_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    host_public = _raw_public_key(host_key)
    host_key_id = key_id_for_public_key(host_key.public_key())

    with pytest.raises(EnrollmentError):
        service.bind_existing_host_trust(
            enrolled.credential,
            enrolled.host_id,
            attestation_public_key=host_public,
            attestation_key_id=host_key_id,
        )

    migration_token = service.create_trust_migration_token(enrolled.host_id, ttl_seconds=600)
    service.bind_existing_host_trust(
        migration_token,
        enrolled.host_id,
        attestation_public_key=host_public,
        attestation_key_id=host_key_id,
    )
    binding = storage.get_host_trust(enrolled.host_id)
    assert binding is not None
    assert binding.attestation_public_key == host_public

    second_key = Ed25519PrivateKey.generate()
    second_token = service.create_trust_migration_token(enrolled.host_id, ttl_seconds=600)
    with pytest.raises(EnrollmentError):
        service.bind_existing_host_trust(
            second_token,
            enrolled.host_id,
            attestation_public_key=_raw_public_key(second_key),
            attestation_key_id=key_id_for_public_key(second_key.public_key()),
        )


def test_enroll_http_can_atomically_bootstrap_root_attestation_binding(tmp_path) -> None:
    import base64
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    def b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    storage = _storage(tmp_path)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    authority_public = _raw_public_key(authority)
    app = create_app(storage=storage, policy_authority_public_key=authority_public)
    token = app.state.enrollment.create_token()
    host_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    host_public = _raw_public_key(host_key)
    host_key_id = key_id_for_public_key(host_key.public_key())

    with TestClient(app) as client:
        response = client.post(
            "/api/enroll",
            json={
                "token": token,
                "hostname": "os1.blackserv.eu",
                "agent_version": "0.1.0",
                "attestation_public_key_b64u": b64u(host_public),
                "attestation_key_id": host_key_id,
            },
        )

    assert response.status_code == 201
    payload = response.json()
    assert payload["authority_public_key_b64u"] == b64u(authority_public)
    assert payload["authority_key_id"] == key_id_for_public_key(authority.public_key())
    binding = storage.get_host_trust(payload["host_id"])
    assert binding is not None
    assert binding.attestation_public_key == host_public


def test_trust_migration_http_rejects_agent_credential_and_allows_exact_idempotent_retry(tmp_path) -> None:
    import base64
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    def b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    storage = _storage(tmp_path)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    app = create_app(
        storage=storage,
        policy_authority_public_key=_raw_public_key(authority),
    )
    enrollment_token = app.state.enrollment.create_token()

    with TestClient(app) as client:
        enrolled = client.post(
            "/api/enroll",
            json={
                "token": enrollment_token,
                "hostname": "legacy.example",
                "agent_version": "0.1.0",
            },
        ).json()
        host_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        request = {
            "host_id": enrolled["host_id"],
            "attestation_public_key_b64u": b64u(_raw_public_key(host_key)),
            "attestation_key_id": key_id_for_public_key(host_key.public_key()),
        }
        denied = client.post(
            "/api/trust/migrate",
            json={**request, "token": enrolled["credential"]},
        )
        migration_token = app.state.enrollment.create_trust_migration_token(
            enrolled["host_id"]
        )
        accepted = client.post(
            "/api/trust/migrate",
            json={**request, "token": migration_token},
        )
        replay = client.post(
            "/api/trust/migrate",
            json={**request, "token": migration_token},
        )

    assert denied.status_code == 401
    assert accepted.status_code == 200
    assert accepted.json()["authority_public_key_b64u"] == b64u(_raw_public_key(authority))
    assert accepted.json()["authority_key_id"] == key_id_for_public_key(authority.public_key())
    assert replay.status_code == 200
    assert replay.json() == accepted.json()
    binding = storage.get_host_trust(enrolled["host_id"])
    assert binding is not None
    assert binding.attestation_public_key == _raw_public_key(host_key)


def test_trust_migration_token_ttl_is_short_and_bounded(tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    storage = _storage(tmp_path)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    service = EnrollmentService(storage, authority_public_key=_raw_public_key(authority))
    token = service.create_token(ttl_seconds=600)
    enrolled = service.enroll(token, "legacy.example", "0.1.0")

    with pytest.raises(EnrollmentError, match="ttl"):
        service.create_trust_migration_token(enrolled.host_id, ttl_seconds=0)
    with pytest.raises(EnrollmentError, match="ttl"):
        service.create_trust_migration_token(enrolled.host_id, ttl_seconds=601)
    assert service.create_trust_migration_token(
        enrolled.host_id,
        ttl_seconds=600,
    )


def test_trust_migration_retry_recovers_same_committed_binding(tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    storage = _storage(tmp_path)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    service = EnrollmentService(storage, authority_public_key=_raw_public_key(authority))
    enrollment_token = service.create_token(ttl_seconds=600)
    enrolled = service.enroll(enrollment_token, "legacy.example", "0.1.0")
    host_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    host_public = _raw_public_key(host_key)
    host_key_id = key_id_for_public_key(host_key.public_key())
    migration_token = service.create_trust_migration_token(enrolled.host_id, ttl_seconds=600)

    service.bind_existing_host_trust(
        migration_token,
        enrolled.host_id,
        attestation_public_key=host_public,
        attestation_key_id=host_key_id,
    )
    service.bind_existing_host_trust(
        migration_token,
        enrolled.host_id,
        attestation_public_key=host_public,
        attestation_key_id=host_key_id,
    )

    binding = storage.get_host_trust(enrolled.host_id)
    assert binding is not None
    assert binding.attestation_public_key == host_public
    assert binding.attestation_key_id == host_key_id


def test_trust_migration_retry_rejects_different_key_after_commit(tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    storage = _storage(tmp_path)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    service = EnrollmentService(storage, authority_public_key=_raw_public_key(authority))
    enrollment_token = service.create_token(ttl_seconds=600)
    enrolled = service.enroll(enrollment_token, "legacy.example", "0.1.0")
    host_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    migration_token = service.create_trust_migration_token(enrolled.host_id, ttl_seconds=600)
    service.bind_existing_host_trust(
        migration_token,
        enrolled.host_id,
        attestation_public_key=_raw_public_key(host_key),
        attestation_key_id=key_id_for_public_key(host_key.public_key()),
    )

    different_key = Ed25519PrivateKey.generate()
    with pytest.raises(EnrollmentError, match="invalid trust migration token"):
        service.bind_existing_host_trust(
            migration_token,
            enrolled.host_id,
            attestation_public_key=_raw_public_key(different_key),
            attestation_key_id=key_id_for_public_key(different_key.public_key()),
        )


def test_trusted_enrollment_retry_with_same_token_and_attestation_returns_same_host(tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    storage = _storage(tmp_path)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    service = EnrollmentService(storage, authority_public_key=_raw_public_key(authority))
    token = service.create_token(ttl_seconds=600)
    host_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    host_public = _raw_public_key(host_key)
    host_key_id = key_id_for_public_key(host_key.public_key())

    first = service.enroll(
        token,
        "os1.blackserv.eu",
        "0.1.0",
        attestation_public_key=host_public,
        attestation_key_id=host_key_id,
    )
    retry = service.enroll(
        token,
        "os1.blackserv.eu",
        "0.1.0",
        attestation_public_key=host_public,
        attestation_key_id=host_key_id,
    )

    assert retry == first
    assert len(storage.list_hosts()) == 1


def test_trusted_enrollment_retry_rejects_changed_binding_or_metadata(tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    storage = _storage(tmp_path)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    service = EnrollmentService(storage, authority_public_key=_raw_public_key(authority))
    token = service.create_token(ttl_seconds=600)
    host_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    host_public = _raw_public_key(host_key)
    host_key_id = key_id_for_public_key(host_key.public_key())
    service.enroll(token, "os1.blackserv.eu", "0.1.0", attestation_public_key=host_public, attestation_key_id=host_key_id)

    with pytest.raises(EnrollmentError, match="invalid enrollment token"):
        service.enroll(token, "other.blackserv.eu", "0.1.0", attestation_public_key=host_public, attestation_key_id=host_key_id)

    different = Ed25519PrivateKey.generate()
    with pytest.raises(EnrollmentError, match="invalid enrollment token"):
        service.enroll(
            token, "os1.blackserv.eu", "0.1.0",
            attestation_public_key=_raw_public_key(different),
            attestation_key_id=key_id_for_public_key(different.public_key()),
        )


def test_trusted_enrollment_recovery_does_not_store_plaintext_credential(tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    storage = _storage(tmp_path)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    service = EnrollmentService(storage, authority_public_key=_raw_public_key(authority))
    token = service.create_token(ttl_seconds=600)
    host_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    result = service.enroll(
        token, "os1.blackserv.eu", "0.1.0",
        attestation_public_key=_raw_public_key(host_key),
        attestation_key_id=key_id_for_public_key(host_key.public_key()),
    )
    with sqlite3.connect(storage.path) as connection:
        blob = connection.execute("SELECT recovery_blob FROM enrollment_tokens").fetchone()[0]
    assert result.credential.encode() not in bytes(blob)
    assert token.encode() not in bytes(blob)


def test_trusted_enrollment_recovery_expires_with_original_token(tmp_path) -> None:
    import hashlib
    from datetime import datetime, timedelta
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    storage = _storage(tmp_path)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    service = EnrollmentService(storage, authority_public_key=_raw_public_key(authority))
    token = service.create_token(ttl_seconds=600)
    host_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    kwargs = dict(
        attestation_public_key=_raw_public_key(host_key),
        attestation_key_id=key_id_for_public_key(host_key.public_key()),
    )
    service.enroll(token, "os1.blackserv.eu", "0.1.0", **kwargs)
    with sqlite3.connect(storage.path) as connection:
        expires_at = datetime.fromisoformat(
            connection.execute("SELECT expires_at FROM enrollment_tokens").fetchone()[0]
        )
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    host = storage.list_hosts()[0]
    assert storage.consume_enrollment_token_and_create_host(
        token_hash,
        expires_at + timedelta(seconds=1),
        host,
        attestation_public_key=kwargs["attestation_public_key"],
        attestation_key_id=kwargs["attestation_key_id"],
        authority_key_id=None,
        recovery_blob=b"retry-marker",
    ) is None


def test_credential_recovery_rotates_atomically_and_retry_returns_same_secret(tmp_path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.enrollment import secret_hash
    from sentinel_bs_shared.credential_recovery import credential_recovery_message
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    storage = _storage(tmp_path)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    service = EnrollmentService(storage, authority_public_key=_raw_public_key(authority))
    host_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    host_public = _raw_public_key(host_key)
    host_key_id = key_id_for_public_key(host_key.public_key())
    enrolled = service.enroll(
        service.create_token(ttl_seconds=600),
        "os1.blackserv.eu",
        "0.1.0",
        attestation_public_key=host_public,
        attestation_key_id=host_key_id,
    )

    token = service.create_credential_recovery_token(enrolled.host_id, ttl_seconds=600)
    signature = host_key.sign(credential_recovery_message(enrolled.host_id, token))
    first = service.recover_credential(
        token,
        enrolled.host_id,
        attestation_key_id=host_key_id,
        signature=signature,
    )
    retry = service.recover_credential(
        token,
        enrolled.host_id,
        attestation_key_id=host_key_id,
        signature=signature,
    )

    assert first == retry
    assert first.host_id == enrolled.host_id
    assert first.credential != enrolled.credential
    host = storage.get_host(enrolled.host_id)
    assert host is not None
    assert host.credential_hash == secret_hash(first.credential)
    with sqlite3.connect(storage.path) as connection:
        row = connection.execute(
            "SELECT token_hash, consumed_at, recovery_blob, result_credential_hash "
            "FROM credential_recovery_tokens"
        ).fetchone()
    assert row is not None
    assert row[0] == secret_hash(token)
    assert row[1] is not None
    assert row[3] == secret_hash(first.credential)
    assert token.encode() not in bytes(row[2])
    assert first.credential.encode() not in bytes(row[2])


def test_credential_recovery_retry_expires_with_original_token(tmp_path) -> None:
    from datetime import datetime, timedelta
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.enrollment import secret_hash
    from sentinel_bs_shared.credential_recovery import credential_recovery_message
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    storage = _storage(tmp_path)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    service = EnrollmentService(storage, authority_public_key=_raw_public_key(authority))
    host_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    host_public = _raw_public_key(host_key)
    host_key_id = key_id_for_public_key(host_key.public_key())
    enrolled = service.enroll(
        service.create_token(ttl_seconds=600),
        "os1.blackserv.eu",
        "0.1.0",
        attestation_public_key=host_public,
        attestation_key_id=host_key_id,
    )
    token = service.create_credential_recovery_token(enrolled.host_id, ttl_seconds=600)
    signature = host_key.sign(credential_recovery_message(enrolled.host_id, token))
    recovered = service.recover_credential(
        token,
        enrolled.host_id,
        attestation_key_id=host_key_id,
        signature=signature,
    )
    with sqlite3.connect(storage.path) as connection:
        expires_at_raw = connection.execute(
            "SELECT expires_at FROM credential_recovery_tokens WHERE token_hash = ?",
            (secret_hash(token),),
        ).fetchone()[0]
    expired_now = datetime.fromisoformat(expires_at_raw) + timedelta(seconds=1)

    committed = storage.consume_credential_recovery_token_and_rotate(
        secret_hash(token),
        enrolled.host_id,
        expired_now,
        attestation_public_key=host_public,
        attestation_key_id=host_key_id,
        credential_hash=secret_hash("ignored-new-credential"),
        recovery_blob=b"ignored-new-recovery",
    )

    assert committed is None
    host = storage.get_host(enrolled.host_id)
    assert host is not None
    assert host.credential_hash == secret_hash(recovered.credential)


def test_credential_recovery_fails_closed_after_host_revocation(tmp_path) -> None:
    from datetime import UTC, datetime
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.enrollment import secret_hash
    from sentinel_bs_shared.credential_recovery import credential_recovery_message
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    storage = _storage(tmp_path)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    service = EnrollmentService(storage, authority_public_key=_raw_public_key(authority))
    host_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    host_key_id = key_id_for_public_key(host_key.public_key())
    enrolled = service.enroll(
        service.create_token(ttl_seconds=600),
        "os1.blackserv.eu",
        "0.1.0",
        attestation_public_key=_raw_public_key(host_key),
        attestation_key_id=host_key_id,
    )
    token = service.create_credential_recovery_token(enrolled.host_id, ttl_seconds=600)
    signature = host_key.sign(credential_recovery_message(enrolled.host_id, token))
    storage.revoke_host(
        enrolled.host_id,
        revoked_credential_hash=secret_hash("revoked-tombstone"),
        revoked_at=datetime.now(UTC),
    )

    with pytest.raises(EnrollmentError, match="invalid credential recovery"):
        service.recover_credential(
            token,
            enrolled.host_id,
            attestation_key_id=host_key_id,
            signature=signature,
        )
    with pytest.raises(EnrollmentError, match="terminal"):
        service.create_credential_recovery_token(enrolled.host_id, ttl_seconds=600)


def test_credential_recovery_http_requires_attestation_proof_and_is_retry_safe(tmp_path) -> None:
    import base64
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.credential_recovery import credential_recovery_message
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    def b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    storage = _storage(tmp_path)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    app = create_app(storage=storage, policy_authority_public_key=_raw_public_key(authority))
    host_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    host_key_id = key_id_for_public_key(host_key.public_key())
    enrolled = app.state.enrollment.enroll(
        app.state.enrollment.create_token(),
        "os1.blackserv.eu",
        "0.1.0",
        attestation_public_key=_raw_public_key(host_key),
        attestation_key_id=host_key_id,
    )
    token = app.state.enrollment.create_credential_recovery_token(enrolled.host_id)
    signature = b64u(host_key.sign(credential_recovery_message(enrolled.host_id, token)))
    request = {
        "token": token,
        "host_id": enrolled.host_id,
        "attestation_key_id": host_key_id,
        "signature_b64u": signature,
    }

    with TestClient(app) as client:
        accepted = client.post("/api/credential/recover", json=request)
        retry = client.post("/api/credential/recover", json=request)
        bad = client.post(
            "/api/credential/recover",
            json={**request, "signature_b64u": b64u(b"x" * 64)},
        )

    assert accepted.status_code == 200
    assert accepted.headers["cache-control"] == "no-store"
    assert retry.status_code == 200
    assert retry.headers["cache-control"] == "no-store"
    assert retry.json() == accepted.json()
    assert accepted.json()["host_id"] == enrolled.host_id
    assert accepted.json()["credential"] != enrolled.credential
    assert bad.status_code == 401
    assert token not in str(app.state.jobs.audit.recent(host_id=enrolled.host_id))
    assert accepted.json()["credential"] not in str(app.state.jobs.audit.recent(host_id=enrolled.host_id))



def _attestation_rotation_fixture(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    storage = _storage(tmp_path)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    service = EnrollmentService(storage, authority_public_key=_raw_public_key(authority))
    current = Ed25519PrivateKey.from_private_bytes(b"\x41" * 32)
    enrolled = service.enroll(
        service.create_token(ttl_seconds=600),
        "rotation.example",
        "0.1.0",
        attestation_public_key=_raw_public_key(current),
        attestation_key_id=key_id_for_public_key(current.public_key()),
    )
    return storage, service, enrolled, current


def _rotation_b64u(raw: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def test_attestation_rotation_service_stages_activates_and_status_survives_token_expiry(tmp_path) -> None:
    from datetime import UTC, datetime, timedelta
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key, sign_model
    from sentinel_bs_shared.trust_rotation import (
        AttestationRotationActivationV1,
        AttestationRotationStageV1,
        AttestationRotationStatusProofV1,
        parse_rotation_token,
        rotation_token_digest,
    )

    storage, service, enrolled, current = _attestation_rotation_fixture(tmp_path)
    current_id = key_id_for_public_key(current.public_key())
    target = Ed25519PrivateKey.from_private_bytes(b"\x42" * 32)
    target_id = key_id_for_public_key(target.public_key())
    token = service.create_attestation_rotation_token(enrolled.host_id, ttl_seconds=600)
    rotation_id, _ = parse_rotation_token(token)
    now = int(datetime.now(UTC).timestamp())
    stage = AttestationRotationStageV1(
        rotation_id=rotation_id,
        host_id=enrolled.host_id,
        token_digest=rotation_token_digest(token),
        current_attestation_key_id=current_id,
        new_attestation_key_id=target_id,
        new_attestation_public_key_b64u=_rotation_b64u(_raw_public_key(target)),
        expected_generation=1,
        target_generation=2,
        issued_at=now,
        expires_at=now + 60,
    )
    stage_envelope = sign_model(current, stage, key_id=current_id)
    staged = service.stage_attestation_rotation(token, stage_envelope)
    assert staged.state == "staged"
    assert staged.activation_nonce is not None
    assert service.stage_attestation_rotation(token, stage_envelope) == staged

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
        service.activate_attestation_rotation(
            token,
            sign_model(current, activation, key_id=current_id),
        )
    activated = service.activate_attestation_rotation(
        token,
        sign_model(target, activation, key_id=target_id),
    )
    assert activated.state == "activated"
    trust = storage.get_host_trust(enrolled.host_id)
    assert trust is not None
    assert trust.attestation_key_id == target_id
    assert trust.attestation_generation == 2

    with storage.connect() as connection:
        connection.execute(
            "UPDATE trust_rotation_tokens SET expires_at = ? WHERE rotation_id = ?",
            ((datetime.now(UTC) - timedelta(seconds=1)).isoformat(), rotation_id),
        )
    status = AttestationRotationStatusProofV1(
        rotation_id=rotation_id,
        host_id=enrolled.host_id,
        attestation_key_id=target_id,
        target_generation=2,
        client_nonce_b64u=_rotation_b64u(b"\x91" * 32),
        issued_at=now,
        expires_at=now + 60,
    )
    assert service.attestation_rotation_status(
        rotation_id,
        sign_model(target, status, key_id=target_id),
    ).state == "activated"


def test_attestation_rotation_service_abort_is_idempotent_and_terminal_hosts_fail_closed(tmp_path) -> None:
    from datetime import UTC, datetime
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.enrollment import secret_hash
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key, sign_model
    from sentinel_bs_shared.trust_rotation import (
        AttestationRotationAbortV1,
        AttestationRotationStageV1,
        parse_rotation_token,
        rotation_token_digest,
    )

    storage, service, enrolled, current = _attestation_rotation_fixture(tmp_path)
    current_id = key_id_for_public_key(current.public_key())
    target = Ed25519PrivateKey.from_private_bytes(b"\x43" * 32)
    target_id = key_id_for_public_key(target.public_key())
    token = service.create_attestation_rotation_token(enrolled.host_id)
    rotation_id, _ = parse_rotation_token(token)
    now = int(datetime.now(UTC).timestamp())
    stage = AttestationRotationStageV1(
        rotation_id=rotation_id,
        host_id=enrolled.host_id,
        token_digest=rotation_token_digest(token),
        current_attestation_key_id=current_id,
        new_attestation_key_id=target_id,
        new_attestation_public_key_b64u=_rotation_b64u(_raw_public_key(target)),
        expected_generation=1,
        target_generation=2,
        issued_at=now,
        expires_at=now + 60,
    )
    service.stage_attestation_rotation(token, sign_model(current, stage, key_id=current_id))
    abort = AttestationRotationAbortV1(
        rotation_id=rotation_id,
        host_id=enrolled.host_id,
        token_digest=rotation_token_digest(token),
        current_attestation_key_id=current_id,
        expected_generation=1,
        target_generation=2,
        issued_at=now,
        expires_at=now + 60,
    )
    envelope = sign_model(current, abort, key_id=current_id)
    first = service.abort_attestation_rotation(token, envelope)
    assert first.state == "aborted"
    assert service.abort_attestation_rotation(token, envelope) == first

    storage.revoke_host(
        enrolled.host_id,
        revoked_credential_hash=secret_hash("rotation-terminal"),
        revoked_at=datetime.now(UTC),
    )
    with pytest.raises(EnrollmentError):
        service.create_attestation_rotation_token(enrolled.host_id)


def test_attestation_rotation_service_rejects_wrong_host_token_digest_and_expired_retry(tmp_path) -> None:
    from datetime import UTC, datetime, timedelta
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key, sign_model
    from sentinel_bs_shared.trust_rotation import (
        AttestationRotationStageV1,
        parse_rotation_token,
        rotation_token_digest,
    )

    storage, service, enrolled, current = _attestation_rotation_fixture(tmp_path)
    current_id = key_id_for_public_key(current.public_key())
    target = Ed25519PrivateKey.from_private_bytes(b"\x44" * 32)
    target_id = key_id_for_public_key(target.public_key())
    token = service.create_attestation_rotation_token(enrolled.host_id)
    rotation_id, _ = parse_rotation_token(token)
    now = int(datetime.now(UTC).timestamp())
    base = dict(
        rotation_id=rotation_id,
        host_id=enrolled.host_id,
        token_digest=rotation_token_digest(token),
        current_attestation_key_id=current_id,
        new_attestation_key_id=target_id,
        new_attestation_public_key_b64u=_rotation_b64u(_raw_public_key(target)),
        expected_generation=1,
        target_generation=2,
        issued_at=now,
        expires_at=now + 60,
    )
    wrong_digest = AttestationRotationStageV1(**{**base, "token_digest": "99" * 32})
    with pytest.raises(EnrollmentError, match="invalid attestation rotation"):
        service.stage_attestation_rotation(
            token, sign_model(current, wrong_digest, key_id=current_id)
        )
    wrong_host = AttestationRotationStageV1(
        **{**base, "host_id": "00000000-0000-4000-8000-00000000dead"}
    )
    with pytest.raises(EnrollmentError, match="invalid attestation rotation"):
        service.stage_attestation_rotation(
            token, sign_model(current, wrong_host, key_id=current_id)
        )

    valid = AttestationRotationStageV1(**base)
    envelope = sign_model(current, valid, key_id=current_id)
    service.stage_attestation_rotation(token, envelope)
    with storage.connect() as connection:
        connection.execute(
            "UPDATE trust_rotation_tokens SET expires_at = ? WHERE rotation_id = ?",
            ((datetime.now(UTC) - timedelta(seconds=1)).isoformat(), rotation_id),
        )
    with pytest.raises(EnrollmentError, match="invalid attestation rotation"):
        service.stage_attestation_rotation(token, envelope)


def test_attestation_rotation_http_stage_activate_and_audit_are_redacted(tmp_path) -> None:
    from datetime import UTC, datetime
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key, sign_model
    from sentinel_bs_shared.trust_rotation import (
        AttestationRotationActivationV1,
        AttestationRotationStageV1,
        parse_rotation_token,
        rotation_token_digest,
    )

    storage = _storage(tmp_path)
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    app = create_app(storage=storage, policy_authority_public_key=_raw_public_key(authority))
    current = Ed25519PrivateKey.from_private_bytes(b"\x45" * 32)
    current_id = key_id_for_public_key(current.public_key())
    enrolled = app.state.enrollment.enroll(
        app.state.enrollment.create_token(),
        "http-rotation.example",
        "0.1.0",
        attestation_public_key=_raw_public_key(current),
        attestation_key_id=current_id,
    )
    target = Ed25519PrivateKey.from_private_bytes(b"\x46" * 32)
    target_id = key_id_for_public_key(target.public_key())
    token = app.state.enrollment.create_attestation_rotation_token(enrolled.host_id)
    rotation_id, _ = parse_rotation_token(token)
    now = int(datetime.now(UTC).timestamp())
    stage_model = AttestationRotationStageV1(
        rotation_id=rotation_id,
        host_id=enrolled.host_id,
        token_digest=rotation_token_digest(token),
        current_attestation_key_id=current_id,
        new_attestation_key_id=target_id,
        new_attestation_public_key_b64u=_rotation_b64u(_raw_public_key(target)),
        expected_generation=1,
        target_generation=2,
        issued_at=now,
        expires_at=now + 60,
    )
    stage_envelope = sign_model(current, stage_model, key_id=current_id)

    with TestClient(app) as client:
        stage = client.post(
            "/api/trust/attestation/stage",
            json={"token": token, "envelope": stage_envelope.model_dump(mode="json")},
        )
        assert stage.status_code == 200
        stage_payload = stage.json()
        assert stage_payload["state"] == "staged"
        assert stage_payload["activation_nonce_b64u"]
        activation_model = AttestationRotationActivationV1(
            rotation_id=rotation_id,
            host_id=enrolled.host_id,
            new_attestation_key_id=target_id,
            target_generation=2,
            activation_nonce_b64u=stage_payload["activation_nonce_b64u"],
            issued_at=now,
            expires_at=now + 60,
        )
        activation_envelope = sign_model(target, activation_model, key_id=target_id)
        activated = client.post(
            "/api/trust/attestation/activate",
            json={"token": token, "envelope": activation_envelope.model_dump(mode="json")},
        )
        assert activated.status_code == 200
        assert activated.json()["state"] == "activated"

    events = app.state.jobs.audit.recent(host_id=enrolled.host_id, limit=20)
    rotation_events = [event for event in events if event.operation.startswith("trust_rotate_")]
    assert [event.operation for event in rotation_events] == [
        "trust_rotate_attestation_activate",
        "trust_rotate_attestation_stage",
    ]
    serialized = repr([event.args_summary for event in rotation_events])
    assert token not in serialized
    assert stage_envelope.signature_b64u not in serialized
    assert _rotation_b64u(_raw_public_key(target)) not in serialized
