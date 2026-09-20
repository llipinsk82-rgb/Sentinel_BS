from __future__ import annotations

import asyncio
import base64
import contextvars
import hashlib
import re
import time
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import jwt
from jwt import exceptions as jwt_exceptions
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit


JWKSFetcher = Callable[[], Awaitable[dict[str, object]]]
Clock = Callable[[], float]


class OAuthTokenError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class OAuthPrincipal:
    subject: str
    client_id: str | None
    issuer: str
    scopes: frozenset[str]


_oauth_principal: contextvars.ContextVar[OAuthPrincipal | None] = contextvars.ContextVar(
    "sentinel_bs_oauth_principal", default=None
)


def get_oauth_principal() -> OAuthPrincipal | None:
    return _oauth_principal.get()


def set_oauth_principal(principal: OAuthPrincipal):
    return _oauth_principal.set(principal)


def reset_oauth_principal(token) -> None:
    _oauth_principal.reset(token)


def _actor_component(value: str, *, max_length: int = 64) -> str:
    safe = re.sub(r"[^A-Za-z0-9@._:+-]", "_", value)
    if safe == value and len(safe) <= max_length:
        return safe
    digest = base64.urlsafe_b64encode(
        hashlib.sha256(value.encode("utf-8")).digest()
    ).rstrip(b"=").decode("ascii")
    if max_length < len(digest) + 1:
        raise ValueError("max_length too small for collision-resistant actor component")
    keep = max_length - len(digest) - 1
    return f"{safe[:keep]}~{digest}"


def actor_from_principal(principal: OAuthPrincipal, *, max_length: int = 160) -> str:
    if max_length < 48:
        raise ValueError("max_length too small")
    subject = _actor_component(principal.subject)
    if principal.client_id is None:
        client_marker = "n"
        client = ""
    else:
        client_marker = "v"
        client = _actor_component(principal.client_id)
    actor = (
        f"mcp:oauth:s{len(subject)}:{subject}:"
        f"c{client_marker}{len(client)}:{client}"
    )
    if len(actor) <= max_length:
        return actor
    digest = base64.urlsafe_b64encode(
        hashlib.sha256(actor.encode("utf-8")).digest()
    ).rstrip(b"=").decode("ascii")
    keep = max_length - len(digest) - 1
    return f"{actor[:keep]}~{digest}"


def principal_from_claims(claims: dict[str, object], *, expected_issuer: str) -> OAuthPrincipal:
    issuer = claims.get("iss")
    subject = claims.get("sub")
    if (
        issuer != expected_issuer
        or not isinstance(subject, str)
        or not subject
        or subject != subject.strip()
    ):
        raise OAuthTokenError("invalid_claims")

    raw_client_id = claims.get("client_id", claims.get("azp"))
    if raw_client_id is None:
        client_id = None
    elif (
        not isinstance(raw_client_id, str)
        or not raw_client_id
        or raw_client_id != raw_client_id.strip()
    ):
        raise OAuthTokenError("invalid_claims")
    else:
        client_id = raw_client_id

    scopes: set[str] = set()
    for key in ("scope", "scp"):
        raw = claims.get(key)
        if isinstance(raw, str):
            scopes.update(item for item in raw.split() if item)
        elif isinstance(raw, list):
            scopes.update(item for item in raw if isinstance(item, str) and item)

    return OAuthPrincipal(
        subject=subject,
        client_id=client_id,
        issuer=expected_issuer,
        scopes=frozenset(scopes),
    )


def build_protected_resource_metadata_url(resource_url: str) -> str:
    parsed = urlsplit(resource_url)
    path = parsed.path or "/"
    suffix = "" if path == "/" else path
    return urlunsplit((
        parsed.scheme,
        parsed.netloc,
        "/.well-known/oauth-protected-resource" + suffix,
        "",
        "",
    ))


class JWTBearerVerifier:
    def __init__(
        self,
        *,
        issuer_url: str,
        audience: str,
        jwks_uri: str,
        jwks_ttl_seconds: float = 300,
        jwks_refresh_cooldown_seconds: float = 30,
        jwks_fetcher: JWKSFetcher | None = None,
        clock: Clock = time.monotonic,
    ) -> None:
        self.issuer_url = issuer_url.strip()
        self.audience = audience.strip()
        self.jwks_uri = jwks_uri.strip()
        if not self.issuer_url or not self.audience or not self.jwks_uri:
            raise ValueError("issuer_url, audience and jwks_uri are required")
        if jwks_ttl_seconds <= 0:
            raise ValueError("jwks_ttl_seconds must be greater than zero")
        if jwks_refresh_cooldown_seconds <= 0:
            raise ValueError("jwks_refresh_cooldown_seconds must be greater than zero")
        self.jwks_ttl_seconds = float(jwks_ttl_seconds)
        self.jwks_refresh_cooldown_seconds = float(jwks_refresh_cooldown_seconds)
        self._clock = clock
        self._jwks_fetcher = jwks_fetcher or self._fetch_jwks
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched_at: float | None = None
        self._refresh_lock = asyncio.Lock()
        self._last_refresh_attempt_at: float | None = None
        self._last_refresh_failed = False

    async def verify(self, token: str) -> dict[str, object] | None:
        if not token:
            raise OAuthTokenError("missing_bearer")
        try:
            header = jwt.get_unverified_header(token)
        except jwt_exceptions.PyJWTError as exc:
            raise OAuthTokenError("malformed") from exc

        kid = header.get("kid")
        alg = header.get("alg")
        if not isinstance(kid, str) or not kid or alg != "RS256":
            raise OAuthTokenError("malformed")

        key = await self._key_for_kid(kid)
        try:
            claims = jwt.decode(
                token,
                key=key,
                algorithms=["RS256"],
                audience=self.audience,
                issuer=self.issuer_url,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except jwt_exceptions.ExpiredSignatureError as exc:
            raise OAuthTokenError("expired") from exc
        except jwt_exceptions.ImmatureSignatureError as exc:
            raise OAuthTokenError("not_yet_valid") from exc
        except jwt_exceptions.InvalidIssuerError as exc:
            raise OAuthTokenError("issuer_mismatch") from exc
        except jwt_exceptions.InvalidAudienceError as exc:
            raise OAuthTokenError("audience_mismatch") from exc
        except jwt_exceptions.InvalidSignatureError as exc:
            raise OAuthTokenError("invalid_signature") from exc
        except jwt_exceptions.MissingRequiredClaimError as exc:
            raise OAuthTokenError("missing_claim") from exc
        except jwt_exceptions.PyJWTError as exc:
            raise OAuthTokenError("malformed") from exc
        return dict(claims)

    async def _key_for_kid(self, kid: str) -> jwt.PyJWK:
        now = self._clock()
        stale = self._fetched_at is None or now - self._fetched_at >= self.jwks_ttl_seconds
        if stale:
            await self._refresh_keys_bounded()
        key = self._keys.get(kid)
        if key is not None:
            return key

        now = self._clock()
        last_attempt = self._last_refresh_attempt_at
        if last_attempt is None or now - last_attempt >= self.jwks_refresh_cooldown_seconds:
            await self._refresh_keys_bounded()
            key = self._keys.get(kid)
            if key is not None:
                return key
        raise OAuthTokenError("jwks_unavailable")

    async def _refresh_keys_bounded(self) -> None:
        async with self._refresh_lock:
            now = self._clock()
            if (
                self._last_refresh_attempt_at is not None
                and now - self._last_refresh_attempt_at < self.jwks_refresh_cooldown_seconds
            ):
                if self._last_refresh_failed:
                    raise OAuthTokenError("jwks_unavailable")
                return
            self._last_refresh_attempt_at = now
            try:
                await self._refresh_keys()
            except Exception:
                self._last_refresh_failed = True
                raise
            self._last_refresh_failed = False

    async def _refresh_keys(self) -> None:
        try:
            payload = await self._jwks_fetcher()
            raw_keys = payload.get("keys")
            if not isinstance(raw_keys, list):
                raise ValueError("JWKS keys missing")
            parsed: dict[str, jwt.PyJWK] = {}
            for raw in raw_keys:
                if not isinstance(raw, dict):
                    continue
                kid = raw.get("kid")
                if not isinstance(kid, str) or not kid:
                    continue
                if raw.get("kty") != "RSA":
                    continue
                if raw.get("alg") not in {None, "RS256"}:
                    continue
                parsed[kid] = jwt.PyJWK.from_dict(raw, algorithm="RS256")
            if not parsed:
                raise ValueError("JWKS contains no usable signing keys")
        except OAuthTokenError:
            raise
        except Exception as exc:
            raise OAuthTokenError("jwks_unavailable") from exc
        self._keys = parsed
        self._fetched_at = self._clock()

    async def _fetch_jwks(self) -> dict[str, object]:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                response = await client.get(self.jwks_uri)
                response.raise_for_status()
                payload: Any = response.json()
        except Exception as exc:
            raise OAuthTokenError("jwks_unavailable") from exc
        if not isinstance(payload, dict):
            raise OAuthTokenError("jwks_unavailable")
        return payload
