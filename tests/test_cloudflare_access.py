from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from sentinel_bs_hub.cloudflare_access import CloudflareAccessError, CloudflareAccessVerifier

TEAM = "https://long-star-c310.cloudflareaccess.com"
AUD = "fixture-aud"
NOW = datetime.now(timezone.utc)


def _key(kid: str):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = RSAAlgorithm.to_jwk(private.public_key(), as_dict=True)
    jwk.update({"kid": kid, "alg": "RS256", "use": "sig"})
    return private, jwk


def _token(
    private,
    kid: str,
    *,
    issuer: str = TEAM,
    audience: str = AUD,
    expires: datetime | None = None,
    not_before: datetime | None = None,
):
    payload = {
        "sub": "fixture-user",
        "iss": issuer,
        "aud": audience,
        "iat": NOW - timedelta(seconds=5),
        "exp": expires or (NOW + timedelta(minutes=5)),
    }
    if not_before is not None:
        payload["nbf"] = not_before
    return jwt.encode(payload, private, algorithm="RS256", headers={"kid": kid})


def _verifier(jwks: dict[str, object], calls: list[int] | None = None):
    async def fetcher():
        if calls is not None:
            calls.append(1)
        return jwks

    return CloudflareAccessVerifier(
        team_domain=TEAM,
        audience=AUD,
        jwks_fetcher=fetcher,
        jwks_ttl_seconds=300,
    )


@pytest.mark.parametrize(
    "team_domain",
    [
        "http://team.cloudflareaccess.com",
        "team.cloudflareaccess.com",
        "https://user@team.cloudflareaccess.com",
        "https://team.cloudflareaccess.com/path",
        "https://team.cloudflareaccess.com///",
        "https://team.cloudflareaccess.com?x=1",
        "https://team.cloudflareaccess.com?",
        "https://team.cloudflareaccess.com#fragment",
        "https://team.cloudflareaccess.com#",
        "https://team.cloudflareaccess.com:bad",
        "https://team.cloudflareaccess.com:",
        "https://team.cloudflareaccess.com:443",
    ],
)
def test_team_domain_must_be_https_origin(team_domain: str) -> None:
    with pytest.raises(ValueError, match="HTTPS"):
        CloudflareAccessVerifier(team_domain=team_domain, audience=AUD)


@pytest.mark.asyncio
async def test_valid_access_assertion_is_accepted() -> None:
    private, jwk = _key("kid-1")
    verifier = _verifier({"keys": [jwk]})

    claims = await verifier.verify(_token(private, "kid-1"))

    assert claims["sub"] == "fixture-user"
    assert claims["aud"] == AUD


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("issuer", "audience", "expected_reason"),
    [
        ("https://wrong.cloudflareaccess.com", AUD, "issuer_mismatch"),
        (TEAM, "wrong-aud", "audience_mismatch"),
    ],
)
async def test_issuer_and_audience_mismatch_are_rejected(
    issuer: str, audience: str, expected_reason: str
) -> None:
    private, jwk = _key("kid-1")
    verifier = _verifier({"keys": [jwk]})

    with pytest.raises(CloudflareAccessError) as exc:
        await verifier.verify(_token(private, "kid-1", issuer=issuer, audience=audience))

    assert exc.value.reason == expected_reason


@pytest.mark.asyncio
async def test_expired_assertion_is_rejected() -> None:
    private, jwk = _key("kid-1")
    verifier = _verifier({"keys": [jwk]})

    with pytest.raises(CloudflareAccessError) as exc:
        await verifier.verify(
            _token(private, "kid-1", expires=NOW - timedelta(minutes=1))
        )

    assert exc.value.reason == "expired"


@pytest.mark.asyncio
async def test_not_yet_valid_assertion_is_rejected() -> None:
    private, jwk = _key("kid-1")
    verifier = _verifier({"keys": [jwk]})

    with pytest.raises(CloudflareAccessError) as exc:
        await verifier.verify(
            _token(private, "kid-1", not_before=NOW + timedelta(minutes=5))
        )

    assert exc.value.reason == "not_yet_valid"


@pytest.mark.asyncio
async def test_bad_signature_is_rejected() -> None:
    trusted_private, jwk = _key("kid-1")
    attacker_private, _ = _key("attacker")
    verifier = _verifier({"keys": [jwk]})

    with pytest.raises(CloudflareAccessError) as exc:
        await verifier.verify(_token(attacker_private, "kid-1"))

    assert exc.value.reason == "invalid_signature"
    assert trusted_private is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("token", ["", "not-a-jwt", "a.b.c"] )
async def test_missing_or_malformed_assertion_is_rejected(token: str) -> None:
    _, jwk = _key("kid-1")
    verifier = _verifier({"keys": [jwk]})

    with pytest.raises(CloudflareAccessError) as exc:
        await verifier.verify(token)

    assert exc.value.reason == ("missing_assertion" if not token else "malformed")


@pytest.mark.asyncio
async def test_jwks_fetch_failure_is_fail_closed() -> None:
    private, _ = _key("kid-1")

    async def failing_fetcher():
        raise RuntimeError("network unavailable")

    verifier = CloudflareAccessVerifier(
        team_domain=TEAM,
        audience=AUD,
        jwks_fetcher=failing_fetcher,
    )

    with pytest.raises(CloudflareAccessError) as exc:
        await verifier.verify(_token(private, "kid-1"))

    assert exc.value.reason == "jwks_unavailable"


@pytest.mark.asyncio
async def test_jwks_cache_is_reused_within_ttl() -> None:
    private, jwk = _key("kid-1")
    calls: list[int] = []
    verifier = _verifier({"keys": [jwk]}, calls)

    await verifier.verify(_token(private, "kid-1"))
    await verifier.verify(_token(private, "kid-1"))

    assert len(calls) == 1


@pytest.mark.asyncio
async def test_unknown_kid_refreshes_once_then_fails_closed() -> None:
    private1, jwk1 = _key("kid-1")
    private2, _ = _key("kid-2")
    calls: list[int] = []
    verifier = _verifier({"keys": [jwk1]}, calls)

    await verifier.verify(_token(private1, "kid-1"))
    with pytest.raises(CloudflareAccessError) as exc:
        await verifier.verify(_token(private2, "kid-2"))

    assert exc.value.reason == "jwks_unavailable"
    assert len(calls) == 2
