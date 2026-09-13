from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlsplit

import httpx
import jwt
from jwt import exceptions as jwt_exceptions

JWKSFetcher = Callable[[], Awaitable[dict[str, object]]]
Clock = Callable[[], float]


class CloudflareAccessError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class CloudflareAccessVerifier:
    def __init__(
        self,
        *,
        team_domain: str,
        audience: str,
        jwks_ttl_seconds: float = 300,
        jwks_fetcher: JWKSFetcher | None = None,
        clock: Clock = time.monotonic,
    ) -> None:
        raw_team = team_domain.strip()
        normalized_audience = audience.strip()
        if not raw_team or not normalized_audience:
            raise ValueError("team_domain and audience are required")

        parsed_team = urlsplit(raw_team)
        try:
            parsed_port = parsed_team.port
        except ValueError as exc:
            raise ValueError("Cloudflare team domain must be a bare HTTPS origin") from exc
        if (
            parsed_team.scheme != "https"
            or not parsed_team.hostname
            or parsed_team.username is not None
            or parsed_team.password is not None
            or parsed_port is not None
            or parsed_team.netloc.endswith(":")
            or parsed_team.path not in {"", "/"}
            or "?" in raw_team
            or "#" in raw_team
        ):
            raise ValueError("Cloudflare team domain must be a bare HTTPS origin")
        normalized_team = raw_team[:-1] if parsed_team.path == "/" else raw_team
        if jwks_ttl_seconds <= 0:
            raise ValueError("jwks_ttl_seconds must be greater than zero")

        self.team_domain = normalized_team
        self.audience = normalized_audience
        self.jwks_ttl_seconds = float(jwks_ttl_seconds)
        self._clock = clock
        self._jwks_fetcher = jwks_fetcher or self._fetch_jwks
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched_at: float | None = None

    async def verify(self, token: str) -> dict[str, object]:
        if not token:
            raise CloudflareAccessError("missing_assertion")

        try:
            header = jwt.get_unverified_header(token)
        except jwt_exceptions.PyJWTError as exc:
            raise CloudflareAccessError("malformed") from exc

        kid = header.get("kid")
        alg = header.get("alg")
        if not isinstance(kid, str) or not kid or alg != "RS256":
            raise CloudflareAccessError("malformed")

        key = await self._key_for_kid(kid)
        try:
            claims = jwt.decode(
                token,
                key=key,
                algorithms=["RS256"],
                audience=self.audience,
                issuer=self.team_domain,
                options={"require": ["exp", "iss", "aud"]},
            )
        except jwt_exceptions.ExpiredSignatureError as exc:
            raise CloudflareAccessError("expired") from exc
        except jwt_exceptions.ImmatureSignatureError as exc:
            raise CloudflareAccessError("not_yet_valid") from exc
        except jwt_exceptions.InvalidIssuerError as exc:
            raise CloudflareAccessError("issuer_mismatch") from exc
        except jwt_exceptions.InvalidAudienceError as exc:
            raise CloudflareAccessError("audience_mismatch") from exc
        except jwt_exceptions.InvalidSignatureError as exc:
            raise CloudflareAccessError("invalid_signature") from exc
        except jwt_exceptions.PyJWTError as exc:
            raise CloudflareAccessError("malformed") from exc

        return dict(claims)

    async def _key_for_kid(self, kid: str) -> jwt.PyJWK:
        now = self._clock()
        stale = (
            self._fetched_at is None
            or now - self._fetched_at >= self.jwks_ttl_seconds
        )
        if stale:
            await self._refresh_keys()

        key = self._keys.get(kid)
        if key is not None:
            return key

        if not stale:
            await self._refresh_keys()
            key = self._keys.get(kid)
            if key is not None:
                return key

        raise CloudflareAccessError("jwks_unavailable")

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
        except CloudflareAccessError:
            raise
        except Exception as exc:
            raise CloudflareAccessError("jwks_unavailable") from exc

        self._keys = parsed
        self._fetched_at = self._clock()

    async def _fetch_jwks(self) -> dict[str, object]:
        url = f"{self.team_domain}/cdn-cgi/access/certs"
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                response = await client.get(url)
                response.raise_for_status()
                payload: Any = response.json()
        except Exception as exc:
            raise CloudflareAccessError("jwks_unavailable") from exc
        if not isinstance(payload, dict):
            raise CloudflareAccessError("jwks_unavailable")
        return payload
