from __future__ import annotations

from datetime import datetime, timedelta, timezone

import asyncio

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from sentinel_bs_hub.app import create_app
from sentinel_bs_hub import mcp_oauth
from sentinel_bs_hub.public_auth import PublicAuthSettings
from sentinel_bs_hub.storage import SQLiteStorage


EXPECTED_TOOLS = {
    "hosts_list",
    "host_capabilities", "host_update",
    "host_exec",
    "host_script_run",
    "host_read",
    "host_edit",
    "host_service",
    "host_git",
    "job_get",
    "audit_recent",
    "project_memory",
    "project_verify_stage",
}


class AcceptingOAuthVerifier:
    def __init__(self) -> None:
        self.tokens: list[str] = []

    async def verify(self, token: str) -> dict[str, object]:
        self.tokens.append(token)
        return {
            "iss": "https://auth.example.test",
            "sub": "owner-123",
            "client_id": "chatgpt-fixture",
            "scope": "sentinel:read sentinel:write",
        }


class RejectingOAuthVerifier:
    async def verify(self, token: str) -> dict[str, object] | None:
        return None


def _settings() -> PublicAuthSettings:
    return PublicAuthSettings.from_values(
        mode="oauth",
        trusted_internal_cidrs="127.0.0.0/8,::1/128,192.168.1.254/32",
        trusted_proxy_cidrs="192.168.1.100/32",
        oauth_issuer_url="https://auth.example.test",
        oauth_resource_url="https://mcp.blackserv.eu/mcp",
        oauth_jwks_uri="https://auth.example.test/.well-known/jwks.json",
        oauth_scopes="sentinel:read,sentinel:write",
    )


@pytest.mark.asyncio
async def test_oauth_protected_resource_metadata_is_public_and_secret_free(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(
        storage=storage,
        public_auth_settings=_settings(),
        oauth_verifier=AcceptingOAuthVerifier(),
    )
    transport = httpx.ASGITransport(app=app, client=("203.0.113.9", 50000))

    async with httpx.AsyncClient(transport=transport, base_url="https://mcp.blackserv.eu") as client:
        response = await client.get("/.well-known/oauth-protected-resource/mcp")

    assert response.status_code == 200
    assert response.json() == {
        "resource": "https://mcp.blackserv.eu/mcp",
        "authorization_servers": ["https://auth.example.test"],
        "scopes_supported": ["sentinel:read", "sentinel:write"],
        "bearer_methods_supported": ["header"],
    }
    serialized = response.text.lower()
    assert "token" not in serialized
    assert "secret" not in serialized
    assert "jwks" not in serialized


@pytest.mark.asyncio
async def test_oauth_proxy_without_bearer_gets_rfc9728_challenge(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(
        storage=storage,
        public_auth_settings=_settings(),
        oauth_verifier=AcceptingOAuthVerifier(),
    )
    transport = httpx.ASGITransport(app=app, client=("192.168.1.100", 50000))

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="https://mcp.blackserv.eu") as client:
            response = await client.post(
                "/mcp",
                headers={"content-type": "application/json", "accept": "application/json, text/event-stream"},
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )

    assert response.status_code == 401
    assert response.json() == {"error": "invalid_token"}
    assert response.headers["www-authenticate"] == (
        'Bearer resource_metadata="https://mcp.blackserv.eu/.well-known/oauth-protected-resource/mcp"'
    )


@pytest.mark.asyncio
async def test_oauth_proxy_with_valid_bearer_reaches_exact_public_tools(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    verifier = AcceptingOAuthVerifier()
    app = create_app(
        storage=storage,
        mcp_allowed_hosts=["mcp.blackserv.eu"],
        mcp_allowed_origins=[],
        public_auth_settings=_settings(),
        oauth_verifier=verifier,
    )
    transport = httpx.ASGITransport(app=app, client=("192.168.1.100", 50000))

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=transport,
            base_url="https://mcp.blackserv.eu",
            headers={"authorization": "Bearer fixture-bearer"},
        ) as http_client:
            async with streamable_http_client(
                "https://mcp.blackserv.eu/mcp", http_client=http_client
            ) as streams:
                async with ClientSession(streams[0], streams[1]) as session:
                    await session.initialize()
                    tools = await session.list_tools()

    assert {tool.name for tool in tools.tools} == EXPECTED_TOOLS
    assert verifier.tokens
    assert set(verifier.tokens) == {"fixture-bearer"}


@pytest.mark.asyncio
async def test_oauth_rejected_bearer_is_generic_and_does_not_leak_token(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    app = create_app(
        storage=storage,
        public_auth_settings=_settings(),
        oauth_verifier=RejectingOAuthVerifier(),
    )
    transport = httpx.ASGITransport(app=app, client=("192.168.1.100", 50000))

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="https://mcp.blackserv.eu") as client:
            response = await client.post(
                "/mcp",
                headers={
                    "authorization": "Bearer super-sensitive-fixture",
                    "content-type": "application/json",
                    "accept": "application/json, text/event-stream",
                },
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )

    assert response.status_code == 401
    assert response.json() == {"error": "invalid_token"}
    assert "super-sensitive-fixture" not in response.text
    assert "invalid_signature" not in response.text


@pytest.mark.asyncio
async def test_oauth_trusted_internal_peer_still_needs_no_bearer(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    verifier = AcceptingOAuthVerifier()
    app = create_app(
        storage=storage,
        mcp_allowed_hosts=["192.168.1.200:8780"],
        mcp_allowed_origins=[],
        public_auth_settings=_settings(),
        oauth_verifier=verifier,
    )
    transport = httpx.ASGITransport(app=app, client=("192.168.1.254", 50000))

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://192.168.1.200:8780") as http_client:
            async with streamable_http_client(
                "http://192.168.1.200:8780/mcp", http_client=http_client
            ) as streams:
                async with ClientSession(streams[0], streams[1]) as session:
                    await session.initialize()
                    tools = await session.list_tools()

    assert {tool.name for tool in tools.tools} == EXPECTED_TOOLS
    assert verifier.tokens == []


OAUTH_ISSUER = "https://auth.example.test"
OAUTH_AUDIENCE = "https://mcp.blackserv.eu/mcp"
OAUTH_NOW = datetime.now(timezone.utc)


def _oauth_key(kid: str = "oauth-kid-1"):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = RSAAlgorithm.to_jwk(private.public_key(), as_dict=True)
    jwk.update({"kid": kid, "alg": "RS256", "use": "sig"})
    return private, jwk


def _oauth_token(
    private,
    *,
    kid: str = "oauth-kid-1",
    issuer: str = OAUTH_ISSUER,
    audience: str = OAUTH_AUDIENCE,
    expires: datetime | None = None,
):
    return jwt.encode(
        {
            "iss": issuer,
            "sub": "owner-123",
            "aud": audience,
            "client_id": "chatgpt-fixture",
            "scope": "sentinel:read sentinel:write",
            "iat": OAUTH_NOW - timedelta(seconds=5),
            "exp": expires or (OAUTH_NOW + timedelta(minutes=5)),
        },
        private,
        algorithm="RS256",
        headers={"kid": kid},
    )


def _jwt_verifier(jwks: dict[str, object]):
    async def fetcher():
        return jwks

    return mcp_oauth.JWTBearerVerifier(
        issuer_url=OAUTH_ISSUER,
        audience=OAUTH_AUDIENCE,
        jwks_uri="https://auth.example.test/.well-known/jwks.json",
        jwks_fetcher=fetcher,
    )


@pytest.mark.asyncio
async def test_jwt_bearer_verifier_accepts_valid_issuer_audience_and_signature() -> None:
    private, jwk = _oauth_key()
    verifier = _jwt_verifier({"keys": [jwk]})

    claims = await verifier.verify(_oauth_token(private))

    assert claims is not None
    assert claims["iss"] == OAUTH_ISSUER
    assert claims["sub"] == "owner-123"
    assert claims["aud"] == OAUTH_AUDIENCE
    assert claims["scope"] == "sentinel:read sentinel:write"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("issuer", "audience", "expires", "reason"),
    [
        ("https://wrong.example.test", OAUTH_AUDIENCE, None, "issuer_mismatch"),
        (OAUTH_ISSUER, "https://wrong.example.test/mcp", None, "audience_mismatch"),
        (OAUTH_ISSUER, OAUTH_AUDIENCE, OAUTH_NOW - timedelta(minutes=1), "expired"),
    ],
)
async def test_jwt_bearer_verifier_fails_closed_on_invalid_standard_claims(
    issuer: str, audience: str, expires: datetime | None, reason: str
) -> None:
    private, jwk = _oauth_key()
    verifier = _jwt_verifier({"keys": [jwk]})

    with pytest.raises(mcp_oauth.OAuthTokenError) as exc:
        await verifier.verify(
            _oauth_token(private, issuer=issuer, audience=audience, expires=expires)
        )

    assert exc.value.reason == reason


@pytest.mark.asyncio
async def test_jwt_bearer_verifier_rejects_bad_signature_without_token_echo() -> None:
    _, jwk = _oauth_key()
    attacker, _ = _oauth_key("attacker")
    verifier = _jwt_verifier({"keys": [jwk]})
    token = _oauth_token(attacker)

    with pytest.raises(mcp_oauth.OAuthTokenError) as exc:
        await verifier.verify(token)

    assert exc.value.reason == "invalid_signature"
    assert token not in str(exc.value)


@pytest.mark.asyncio
async def test_oauth_issuer_spelling_is_preserved_exactly_in_settings_and_verification() -> None:
    issuer = "https://auth.example.test/"
    settings = PublicAuthSettings.from_values(
        mode="oauth",
        trusted_internal_cidrs="127.0.0.0/8",
        trusted_proxy_cidrs="192.168.1.100/32",
        oauth_issuer_url=issuer,
        oauth_resource_url=OAUTH_AUDIENCE,
        oauth_jwks_uri="https://auth.example.test/.well-known/jwks.json",
        oauth_scopes="sentinel:read,sentinel:write",
    )
    assert settings.oauth_issuer_url == issuer

    private, jwk = _oauth_key()

    async def fetcher():
        return {"keys": [jwk]}

    verifier = mcp_oauth.JWTBearerVerifier(
        issuer_url=issuer,
        audience=OAUTH_AUDIENCE,
        jwks_uri="https://auth.example.test/.well-known/jwks.json",
        jwks_fetcher=fetcher,
    )
    claims = await verifier.verify(_oauth_token(private, issuer=issuer))
    assert claims is not None
    assert claims["iss"] == issuer


def test_oauth_actor_sanitization_preserves_principal_uniqueness() -> None:
    first = mcp_oauth.OAuthPrincipal(
        subject="alice/a", client_id="chatgpt?one", issuer=OAUTH_ISSUER, scopes=frozenset({"sentinel:write"})
    )
    second = mcp_oauth.OAuthPrincipal(
        subject="alice?a", client_id="chatgpt/one", issuer=OAUTH_ISSUER, scopes=frozenset({"sentinel:write"})
    )

    first_actor = mcp_oauth.actor_from_principal(first)
    second_actor = mcp_oauth.actor_from_principal(second)

    assert first_actor != second_actor
    assert first_actor == mcp_oauth.actor_from_principal(first)
    assert len(first_actor) <= 160
    assert len(second_actor) <= 160


@pytest.mark.asyncio
async def test_unknown_jwt_kids_do_not_trigger_unbounded_jwks_refreshes() -> None:
    _, known_jwk = _oauth_key("known")
    attacker, _ = _oauth_key("attacker")
    fetch_count = 0

    async def fetcher():
        nonlocal fetch_count
        fetch_count += 1
        await asyncio.sleep(0)
        return {"keys": [known_jwk]}

    verifier = mcp_oauth.JWTBearerVerifier(
        issuer_url=OAUTH_ISSUER,
        audience=OAUTH_AUDIENCE,
        jwks_uri="https://auth.example.test/.well-known/jwks.json",
        jwks_fetcher=fetcher,
    )

    for kid in ("unknown-1", "unknown-2", "unknown-3"):
        with pytest.raises(mcp_oauth.OAuthTokenError, match="jwks_unavailable"):
            await verifier.verify(_oauth_token(attacker, kid=kid))

    assert fetch_count == 1


@pytest.mark.asyncio
async def test_concurrent_unknown_jwt_kids_share_one_jwks_refresh() -> None:
    _, known_jwk = _oauth_key("known")
    attacker, _ = _oauth_key("attacker")
    fetch_count = 0

    async def fetcher():
        nonlocal fetch_count
        fetch_count += 1
        await asyncio.sleep(0.02)
        return {"keys": [known_jwk]}

    verifier = mcp_oauth.JWTBearerVerifier(
        issuer_url=OAUTH_ISSUER,
        audience=OAUTH_AUDIENCE,
        jwks_uri="https://auth.example.test/.well-known/jwks.json",
        jwks_fetcher=fetcher,
    )

    results = await asyncio.gather(
        verifier.verify(_oauth_token(attacker, kid="unknown-a")),
        verifier.verify(_oauth_token(attacker, kid="unknown-b")),
        return_exceptions=True,
    )

    assert all(isinstance(item, mcp_oauth.OAuthTokenError) for item in results)
    assert fetch_count == 1


@pytest.mark.asyncio
async def test_unknown_kid_refresh_recovers_after_bounded_cooldown() -> None:
    old_private, old_jwk = _oauth_key("old")
    new_private, new_jwk = _oauth_key("rotated")
    now = [100.0]
    published = [old_jwk]
    fetch_count = 0

    async def fetcher():
        nonlocal fetch_count
        fetch_count += 1
        return {"keys": list(published)}

    verifier = mcp_oauth.JWTBearerVerifier(
        issuer_url=OAUTH_ISSUER,
        audience=OAUTH_AUDIENCE,
        jwks_uri="https://auth.example.test/.well-known/jwks.json",
        jwks_fetcher=fetcher,
        clock=lambda: now[0],
    )

    assert await verifier.verify(_oauth_token(old_private, kid="old")) is not None
    published[:] = [old_jwk, new_jwk]
    with pytest.raises(mcp_oauth.OAuthTokenError, match="jwks_unavailable"):
        await verifier.verify(_oauth_token(new_private, kid="rotated"))
    assert fetch_count == 1

    now[0] += 31.0
    assert await verifier.verify(_oauth_token(new_private, kid="rotated")) is not None
    assert fetch_count == 2


def test_oauth_actor_field_boundaries_are_collision_free() -> None:
    split_left = mcp_oauth.OAuthPrincipal(
        subject="a:b", client_id="c", issuer=OAUTH_ISSUER, scopes=frozenset({"sentinel:write"})
    )
    split_right = mcp_oauth.OAuthPrincipal(
        subject="a", client_id="b:c", issuer=OAUTH_ISSUER, scopes=frozenset({"sentinel:write"})
    )
    absent_client = mcp_oauth.OAuthPrincipal(
        subject="alice", client_id=None, issuer=OAUTH_ISSUER, scopes=frozenset({"sentinel:write"})
    )
    literal_dash_client = mcp_oauth.OAuthPrincipal(
        subject="alice", client_id="-", issuer=OAUTH_ISSUER, scopes=frozenset({"sentinel:write"})
    )

    assert mcp_oauth.actor_from_principal(split_left) != mcp_oauth.actor_from_principal(split_right)
    assert mcp_oauth.actor_from_principal(absent_client) != mcp_oauth.actor_from_principal(literal_dash_client)


def test_oauth_principal_rejects_surrounding_whitespace_identity_claims() -> None:
    base = {
        "iss": OAUTH_ISSUER,
        "sub": "alice",
        "client_id": "chatgpt",
        "scope": "sentinel:read sentinel:write",
    }
    canonical = mcp_oauth.principal_from_claims(base, expected_issuer=OAUTH_ISSUER)
    assert canonical.subject == "alice"
    assert canonical.client_id == "chatgpt"

    for changed in (
        {**base, "sub": " alice "},
        {**base, "client_id": " chatgpt "},
    ):
        with pytest.raises(mcp_oauth.OAuthTokenError, match="invalid_claims"):
            mcp_oauth.principal_from_claims(changed, expected_issuer=OAUTH_ISSUER)
