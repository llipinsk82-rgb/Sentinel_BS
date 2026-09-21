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
