import hashlib
import sqlite3

from sentinel_bs_hub.enrollment import EnrollmentService
from sentinel_bs_hub import mcp_oauth
from sentinel_bs_hub.main import main
from sentinel_bs_hub.storage import SQLiteStorage


def test_token_create_prints_token_once_and_db_keeps_only_hash(tmp_path, capsys) -> None:
    db = tmp_path / "hub.db"

    main(["token", "create", "--db", str(db), "--ttl", "600"])

    token = capsys.readouterr().out.strip()
    assert token
    assert " " not in token
    with sqlite3.connect(db) as connection:
        rows = connection.execute(
            "SELECT token_hash, expires_at, consumed_at FROM enrollment_tokens"
        ).fetchall()
    assert len(rows) == 1
    assert rows[0][0] != token
    assert rows[0][2] is None


def test_serve_disables_uvicorn_proxy_headers(monkeypatch, tmp_path) -> None:
    captured: dict[str, object] = {}

    def fake_run(app, **kwargs):
        captured["app"] = app
        captured.update(kwargs)

    monkeypatch.setattr("sentinel_bs_hub.main.uvicorn.run", fake_run)
    main(["serve", "--db", str(tmp_path / "hub.db")])

    assert captured["proxy_headers"] is False
    assert captured["ws_ping_interval"] == 20.0
    assert captured["ws_ping_timeout"] == 20.0


def test_cloudflare_mode_requires_team_domain_and_audience(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(
        "sentinel_bs_hub.main.uvicorn.run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("uvicorn must not start")),
    )
    monkeypatch.setenv("SENTINEL_BS_MCP_PUBLIC_AUTH", "cloudflare-access")
    monkeypatch.delenv("SENTINEL_BS_CF_ACCESS_TEAM_DOMAIN", raising=False)
    monkeypatch.delenv("SENTINEL_BS_CF_ACCESS_AUD", raising=False)

    import pytest

    with pytest.raises(ValueError, match="Cloudflare"):
        main(["serve", "--db", str(tmp_path / "hub.db")])


def test_cloudflare_env_is_wired_into_app(monkeypatch, tmp_path) -> None:
    captured: dict[str, object] = {}

    def fake_run(app, **kwargs):
        captured["app"] = app
        captured.update(kwargs)

    monkeypatch.setattr("sentinel_bs_hub.main.uvicorn.run", fake_run)
    monkeypatch.setenv("SENTINEL_BS_MCP_PUBLIC_AUTH", "cloudflare-access")
    monkeypatch.setenv(
        "SENTINEL_BS_MCP_TRUSTED_INTERNAL_CIDRS",
        "127.0.0.0/8,::1/128,192.168.1.254/32",
    )
    monkeypatch.setenv("SENTINEL_BS_MCP_TRUSTED_PROXY_CIDRS", "192.168.1.100/32")
    monkeypatch.setenv(
        "SENTINEL_BS_CF_ACCESS_TEAM_DOMAIN",
        "https://long-star-c310.cloudflareaccess.com",
    )
    monkeypatch.setenv("SENTINEL_BS_CF_ACCESS_AUD", "fixture-aud")

    main(["serve", "--db", str(tmp_path / "hub.db")])

    settings = captured["app"].state.public_auth_settings
    assert settings.mode == "cloudflare-access"
    assert settings.team_domain == "https://long-star-c310.cloudflareaccess.com"
    assert settings.audience == "fixture-aud"
    assert str(settings.trusted_internal_networks[-1]) == "192.168.1.254/32"
    assert str(settings.trusted_proxy_networks[0]) == "192.168.1.100/32"


def test_trust_migration_token_cli_mints_host_scoped_token(tmp_path, capsys) -> None:
    db = tmp_path / "hub.db"
    storage = SQLiteStorage(db)
    storage.initialize()
    enrollment = EnrollmentService(storage)
    enrollment_token = enrollment.create_token(ttl_seconds=600)
    enrolled = enrollment.enroll(enrollment_token, "os1", "0.11.18")
    signing_key = tmp_path / "policy-signing.seed"
    signing_key.write_bytes(bytes(range(32)))

    main(
        [
            "token",
            "trust-migrate",
            "--db",
            str(db),
            "--host-id",
            enrolled.host_id,
            "--signing-key-file",
            str(signing_key),
            "--ttl",
            "600",
        ]
    )

    migration_token = capsys.readouterr().out.strip()
    assert migration_token
    assert " " not in migration_token
    with sqlite3.connect(db) as connection:
        rows = connection.execute(
            "SELECT token_hash, host_id, expires_at, consumed_at FROM trust_migration_tokens"
        ).fetchall()
    assert len(rows) == 1
    assert rows[0][0] == hashlib.sha256(migration_token.encode("utf-8")).hexdigest()
    assert rows[0][1] == enrolled.host_id
    assert rows[0][3] is None



def test_oauth_mode_requires_issuer_resource_and_jwks(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(
        "sentinel_bs_hub.main.uvicorn.run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("uvicorn must not start")),
    )
    monkeypatch.setenv("SENTINEL_BS_MCP_PUBLIC_AUTH", "oauth")
    monkeypatch.delenv("SENTINEL_BS_MCP_OAUTH_ISSUER", raising=False)
    monkeypatch.delenv("SENTINEL_BS_MCP_OAUTH_RESOURCE_URL", raising=False)
    monkeypatch.delenv("SENTINEL_BS_MCP_OAUTH_JWKS_URI", raising=False)

    import pytest

    with pytest.raises(ValueError, match="OAuth"):
        main(["serve", "--db", str(tmp_path / "hub.db")])


def test_oauth_env_is_wired_into_app(monkeypatch, tmp_path) -> None:
    captured: dict[str, object] = {}

    def fake_run(app, **kwargs):
        captured["app"] = app
        captured.update(kwargs)

    monkeypatch.setattr("sentinel_bs_hub.main.uvicorn.run", fake_run)
    monkeypatch.setenv("SENTINEL_BS_MCP_PUBLIC_AUTH", "oauth")
    monkeypatch.setenv("SENTINEL_BS_MCP_TRUSTED_INTERNAL_CIDRS", "127.0.0.0/8,192.168.1.254/32")
    monkeypatch.setenv("SENTINEL_BS_MCP_TRUSTED_PROXY_CIDRS", "192.168.1.100/32")
    monkeypatch.setenv("SENTINEL_BS_MCP_OAUTH_ISSUER", "https://auth.example.test")
    monkeypatch.setenv("SENTINEL_BS_MCP_OAUTH_RESOURCE_URL", "https://mcp.blackserv.eu/mcp")
    monkeypatch.setenv("SENTINEL_BS_MCP_OAUTH_JWKS_URI", "https://auth.example.test/.well-known/jwks.json")
    monkeypatch.setenv("SENTINEL_BS_MCP_OAUTH_SCOPES", "sentinel:read,sentinel:write")

    main(["serve", "--db", str(tmp_path / "hub.db")])

    app = captured["app"]
    settings = app.state.public_auth_settings
    assert settings.mode == "oauth"
    assert settings.oauth_issuer_url == "https://auth.example.test"
    assert settings.oauth_resource_url == "https://mcp.blackserv.eu/mcp"
    assert settings.oauth_jwks_uri == "https://auth.example.test/.well-known/jwks.json"
    assert settings.oauth_scopes == ("sentinel:read", "sentinel:write")
    assert isinstance(app.state.oauth_verifier, mcp_oauth.JWTBearerVerifier)


def test_credential_recovery_token_cli_mints_only_for_trusted_host(tmp_path, capsys) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    db = tmp_path / "hub.db"
    storage = SQLiteStorage(db)
    storage.initialize()
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    authority_public = authority.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    enrollment = EnrollmentService(storage, authority_public_key=authority_public)
    host_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    host_public = host_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    enrolled = enrollment.enroll(
        enrollment.create_token(ttl_seconds=600),
        "os1",
        "0.11.18",
        attestation_public_key=host_public,
        attestation_key_id=key_id_for_public_key(host_key.public_key()),
    )

    main(
        [
            "token",
            "credential-recover",
            "--db",
            str(db),
            "--host-id",
            enrolled.host_id,
            "--ttl",
            "600",
        ]
    )

    token = capsys.readouterr().out.strip()
    assert token
    assert " " not in token
    with sqlite3.connect(db) as connection:
        row = connection.execute(
            "SELECT token_hash, host_id, consumed_at FROM credential_recovery_tokens"
        ).fetchone()
    assert row == (
        hashlib.sha256(token.encode("utf-8")).hexdigest(),
        enrolled.host_id,
        None,
    )



def test_attestation_rotation_token_cli_mints_only_for_trusted_nonterminal_host(tmp_path, capsys) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key
    from sentinel_bs_shared.trust_rotation import parse_rotation_token, rotation_token_digest

    db = tmp_path / "hub.db"
    storage = SQLiteStorage(db)
    storage.initialize()
    authority = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    authority_public = authority.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    service = EnrollmentService(storage, authority_public_key=authority_public)
    host_key = Ed25519PrivateKey.from_private_bytes(b"\x51" * 32)
    host_public = host_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    enrolled = service.enroll(
        service.create_token(),
        "rotation-cli.example",
        "0.1.0",
        attestation_public_key=host_public,
        attestation_key_id=key_id_for_public_key(host_key.public_key()),
    )

    main(
        [
            "token",
            "attestation-rotate",
            "--db",
            str(db),
            "--host-id",
            enrolled.host_id,
            "--ttl",
            "600",
        ]
    )
    token = capsys.readouterr().out.strip()
    rotation_id, secret = parse_rotation_token(token)
    assert rotation_id
    assert secret
    with sqlite3.connect(db) as connection:
        row = connection.execute(
            "SELECT rotation_id, token_hash, host_id, state FROM trust_rotation_tokens"
        ).fetchone()
    assert row == (rotation_id, rotation_token_digest(token), enrolled.host_id, "issued")
    assert token not in repr(row)



def test_authority_campaign_cli_stage_token_promote_and_retire(tmp_path, capsys) -> None:
    import json
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.authority_keys import PolicyAuthorityKeyStore
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key
    from sentinel_bs_shared.trust_rotation import (
        authority_rotation_token_digest,
        parse_authority_rotation_token,
    )

    db = tmp_path / "hub.db"
    storage = SQLiteStorage(db)
    storage.initialize()
    old = Ed25519PrivateKey.from_private_bytes(b"\x81" * 32)
    old_seed = old.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    old_id = key_id_for_public_key(old.public_key())
    service = EnrollmentService(
        storage,
        authority_public_key=old.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        ),
    )
    host_key = Ed25519PrivateKey.from_private_bytes(b"\x82" * 32)
    enrolled = service.enroll(
        service.create_token(),
        "authority-cli.example",
        "0.1.0",
        attestation_public_key=host_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        ),
        attestation_key_id=key_id_for_public_key(host_key.public_key()),
    )

    security = tmp_path / "security"
    security.mkdir(mode=0o700)
    signing = security / "policy-signing.seed"
    signing.write_bytes(old_seed)
    signing.chmod(0o640)

    main([
        "authority-campaign", "stage",
        "--db", str(db),
        "--signing-key-file", str(signing),
    ])
    first = json.loads(capsys.readouterr().out)
    assert first["current_key_id"] == old_id
    assert first["current_generation"] == 1
    assert first["target_generation"] == 2
    assert set(first) == {
        "campaign_id", "current_key_id", "current_generation",
        "target_key_id", "target_generation",
    }
    key_store = PolicyAuthorityKeyStore(signing)
    assert key_store.next_path.exists()
    assert old_seed.hex() not in json.dumps(first)

    main([
        "authority-campaign", "stage",
        "--db", str(db),
        "--signing-key-file", str(signing),
    ])
    assert json.loads(capsys.readouterr().out) == first

    main([
        "token", "authority-rotate",
        "--db", str(db),
        "--signing-key-file", str(signing),
        "--host-id", enrolled.host_id,
        "--ttl", "600",
    ])
    token = capsys.readouterr().out.strip()
    rotation_id, secret = parse_authority_rotation_token(token)
    assert rotation_id and secret
    row = storage.get_authority_rotation(rotation_id)
    assert row is not None
    assert row.host_id == enrolled.host_id
    assert row.state == "issued"
    with sqlite3.connect(db) as connection:
        stored_hash = connection.execute(
            "SELECT token_hash FROM trust_rotation_tokens WHERE rotation_id=?",
            (rotation_id,),
        ).fetchone()[0]
    assert stored_hash == authority_rotation_token_digest(token)
    assert token not in stored_hash

    # Simulate a completed per-host cutover so campaign promotion is eligible.
    with storage.connect() as connection:
        connection.execute(
            "UPDATE hosts SET authority_key_id=?, authority_generation=2 WHERE host_id=?",
            (first["target_key_id"], enrolled.host_id),
        )
        connection.execute(
            "UPDATE trust_rotation_tokens SET state='activated', activated_at=?, invalidated_at=NULL WHERE rotation_id=?",
            ("2026-09-21T22:30:00+00:00", rotation_id),
        )

    main([
        "authority-campaign", "promote",
        "--db", str(db),
        "--signing-key-file", str(signing),
    ])
    promoted = json.loads(capsys.readouterr().out)
    assert promoted == {
        "current_key_id": first["target_key_id"],
        "current_generation": 2,
        "previous_key_id": old_id,
    }
    state = storage.get_authority_campaign_state()
    assert state is not None
    assert state.campaign_id is None
    assert state.canonical_key_id == first["target_key_id"]
    assert key_store.previous_path.exists()
    assert not key_store.next_path.exists()

    main([
        "authority-campaign", "retire-previous",
        "--db", str(db),
        "--signing-key-file", str(signing),
        "--previous-key-id", old_id,
    ])
    retired = json.loads(capsys.readouterr().out)
    assert retired == {"retired_previous_key_id": old_id}
    assert not key_store.previous_path.exists()

    from sentinel_bs_hub.audit import AuditLog
    audit = AuditLog(storage)
    events = audit.recent(operation="trust_rotate_authority_promote")
    assert len(events) == 1
    assert events[0].args_summary["old_key_id"] == old_id
    assert events[0].args_summary["new_key_id"] == first["target_key_id"]



def test_authority_campaign_stage_adopts_existing_next_seed_after_file_before_db_crash(tmp_path, capsys) -> None:
    import json
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.authority_keys import PolicyAuthorityKeyStore
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    db = tmp_path / "hub.db"
    storage = SQLiteStorage(db)
    storage.initialize()
    current = Ed25519PrivateKey.from_private_bytes(b"\x83" * 32)
    target = Ed25519PrivateKey.from_private_bytes(b"\x84" * 32)
    current_id = key_id_for_public_key(current.public_key())
    storage.ensure_authority_state(current_id)

    security = tmp_path / "security"
    security.mkdir(mode=0o700)
    signing = security / "policy-signing.seed"
    signing.write_bytes(
        current.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
    )
    signing.chmod(0o640)
    key_store = PolicyAuthorityKeyStore(signing)
    target_public, target_id = key_store.stage_next_seed(
        target.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
    )

    main([
        "authority-campaign", "stage",
        "--db", str(db),
        "--signing-key-file", str(signing),
    ])
    result = json.loads(capsys.readouterr().out)
    assert result["current_key_id"] == current_id
    assert result["target_key_id"] == target_id
    assert result["target_generation"] == 2
    state = storage.get_authority_campaign_state()
    assert state is not None
    assert state.target_public_key == target_public


def test_authority_campaign_promote_db_commit_survives_file_normalization_failure(
    tmp_path, capsys, monkeypatch
) -> None:
    import json
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.authority_keys import AuthorityKeyError, PolicyAuthorityKeyStore
    from sentinel_bs_hub.models import HostRecord, HostStatus
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    db = tmp_path / "hub.db"
    storage = SQLiteStorage(db)
    storage.initialize()
    current = Ed25519PrivateKey.from_private_bytes(b"\x85" * 32)
    target = Ed25519PrivateKey.from_private_bytes(b"\x86" * 32)
    current_id = key_id_for_public_key(current.public_key())
    target_id = key_id_for_public_key(target.public_key())

    security = tmp_path / "security"
    security.mkdir(mode=0o700)
    signing = security / "policy-signing.seed"
    signing.write_bytes(
        current.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
    )
    signing.chmod(0o640)
    key_store = PolicyAuthorityKeyStore(signing)
    target_public, _ = key_store.stage_next_seed(
        target.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
    )
    storage.ensure_authority_state(current_id)
    state = storage.stage_authority_campaign(
        "00000000-0000-4000-8000-000000000621",
        target_id,
        target_public,
        2,
        __import__("datetime").datetime.now(__import__("datetime").UTC),
    )
    storage.create_host(
        HostRecord(
            host_id="00000000-0000-4000-8000-000000000622",
            hostname="promote-recovery.example",
            label=None,
            agent_version="0.1.0",
            credential_hash="77" * 32,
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
            (b"\x87" * 32, "ed25519-sha256:" + "87" * 32, target_id,
             "00000000-0000-4000-8000-000000000622"),
        )

    real_finalize = PolicyAuthorityKeyStore.finalize_promoted_files

    def fail_finalize(self, canonical_key_id):
        raise AuthorityKeyError("simulated normalization failure")

    monkeypatch.setattr(PolicyAuthorityKeyStore, "finalize_promoted_files", fail_finalize)
    import pytest
    with pytest.raises(SystemExit, match="simulated normalization failure"):
        main([
            "authority-campaign", "promote",
            "--db", str(db),
            "--signing-key-file", str(signing),
        ])
    capsys.readouterr()

    durable = storage.get_authority_campaign_state()
    assert durable is not None
    assert durable.campaign_id is None
    assert durable.canonical_key_id == target_id
    assert durable.canonical_generation == 2
    assert key_store.current_public_binding()[1] == current_id
    assert key_store.next_path.exists()

    monkeypatch.setattr(PolicyAuthorityKeyStore, "finalize_promoted_files", real_finalize)
    main([
        "authority-campaign", "promote",
        "--db", str(db),
        "--signing-key-file", str(signing),
    ])
    recovered = json.loads(capsys.readouterr().out)
    assert recovered["current_key_id"] == target_id
    assert recovered["previous_key_id"] == current_id
    assert key_store.current_public_binding()[1] == target_id
    assert key_store.previous_public_binding()[1] == current_id
    assert not key_store.next_path.exists()


def test_authority_campaign_promotion_audit_failure_rolls_back_db_transition(tmp_path, monkeypatch) -> None:
    import pytest
    from datetime import UTC, datetime
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel_bs_hub.audit import AuditLog
    from sentinel_bs_hub.authority_keys import PolicyAuthorityKeyStore
    from sentinel_bs_hub.models import HostRecord, HostStatus
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key

    db = tmp_path / "hub.db"
    storage = SQLiteStorage(db)
    storage.initialize()
    current = Ed25519PrivateKey.from_private_bytes(b"\x95" * 32)
    target = Ed25519PrivateKey.from_private_bytes(b"\x96" * 32)
    current_id = key_id_for_public_key(current.public_key())
    target_id = key_id_for_public_key(target.public_key())
    security = tmp_path / "security"
    security.mkdir(mode=0o700)
    signing = security / "policy-signing.seed"
    signing.write_bytes(
        current.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
    )
    signing.chmod(0o640)
    key_store = PolicyAuthorityKeyStore(signing)
    target_public, _ = key_store.stage_next_seed(
        target.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
    )
    storage.ensure_authority_state(current_id)
    campaign_id = "00000000-0000-4000-8000-000000000691"
    storage.stage_authority_campaign(
        campaign_id, target_id, target_public, 2, datetime.now(UTC)
    )
    host_id = "00000000-0000-4000-8000-000000000692"
    storage.create_host(
        HostRecord(
            host_id=host_id,
            hostname="promotion-audit.example",
            label=None,
            agent_version="0.1.0",
            credential_hash="98" * 32,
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
            (b"\x97" * 32, "ed25519-sha256:" + "97" * 32, target_id, host_id),
        )

    def fail_audit(*_args, **_kwargs):
        raise sqlite3.OperationalError("simulated audit persistence failure")

    monkeypatch.setattr(AuditLog, "append_in_transaction", fail_audit)
    with pytest.raises(sqlite3.OperationalError, match="audit persistence failure"):
        main([
            "authority-campaign", "promote",
            "--db", str(db),
            "--signing-key-file", str(signing),
        ])

    durable = storage.get_authority_campaign_state()
    assert durable is not None
    assert durable.campaign_id == campaign_id
    assert durable.canonical_key_id == current_id
    assert durable.canonical_generation == 1
    assert key_store.current_public_binding()[1] == current_id
    assert key_store.next_path.exists()
