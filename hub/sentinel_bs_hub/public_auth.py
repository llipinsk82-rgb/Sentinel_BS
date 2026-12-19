from __future__ import annotations

from dataclasses import dataclass
import logging
from enum import Enum
from ipaddress import IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network
from typing import Protocol
from urllib.parse import urlsplit

from .mcp_oauth import (
    OAuthTokenError,
    build_protected_resource_metadata_url,
    principal_from_claims,
    reset_oauth_principal,
    set_oauth_principal,
)

from starlette.types import ASGIApp, Receive, Scope, Send

from .cloudflare_access import CloudflareAccessError

Network = IPv4Network | IPv6Network
DEFAULT_INTERNAL_CIDRS = "127.0.0.0/8,::1/128"


class PeerKind(str, Enum):
    INTERNAL = "internal"
    PROXY = "proxy"
    UNTRUSTED = "untrusted"


@dataclass(frozen=True)
class PublicAuthSettings:
    mode: str
    trusted_internal_networks: tuple[Network, ...]
    trusted_proxy_networks: tuple[Network, ...]
    team_domain: str | None = None
    audience: str | None = None
    oauth_issuer_url: str | None = None
    oauth_resource_url: str | None = None
    oauth_jwks_uri: str | None = None
    oauth_scopes: tuple[str, ...] = ()

    @classmethod
    def from_values(
        cls,
        *,
        mode: str = "off",
        trusted_internal_cidrs: str = DEFAULT_INTERNAL_CIDRS,
        trusted_proxy_cidrs: str = "",
        team_domain: str | None = None,
        audience: str | None = None,
        oauth_issuer_url: str | None = None,
        oauth_resource_url: str | None = None,
        oauth_jwks_uri: str | None = None,
        oauth_scopes: str = "",
    ) -> "PublicAuthSettings":
        if mode not in {"off", "cloudflare-access", "oauth"}:
            raise ValueError(f"unsupported public auth mode: {mode}")

        internal = _parse_networks(trusted_internal_cidrs)
        proxy = _parse_networks(trusted_proxy_cidrs)
        for left in internal:
            for right in proxy:
                if left.version == right.version and left.overlaps(right):
                    raise ValueError("trusted internal/proxy CIDR ranges overlap")

        normalized_team = team_domain.strip().rstrip("/") if team_domain else None
        normalized_audience = audience.strip() if audience else None
        if mode == "cloudflare-access" and (not normalized_team or not normalized_audience):
            raise ValueError("Cloudflare Access mode requires team domain and audience")

        normalized_oauth_issuer = _https_url(oauth_issuer_url, "OAuth issuer")
        normalized_oauth_resource = _https_url(oauth_resource_url, "OAuth resource")
        normalized_oauth_jwks = _https_url(oauth_jwks_uri, "OAuth JWKS URI")
        normalized_oauth_scopes = tuple(
            item.strip() for item in oauth_scopes.split(",") if item.strip()
        )
        if mode == "oauth" and (
            not normalized_oauth_issuer
            or not normalized_oauth_resource
            or not normalized_oauth_jwks
        ):
            raise ValueError("OAuth mode requires issuer, resource URL and JWKS URI")
        if mode == "oauth":
            resource_parts = urlsplit(normalized_oauth_resource)
            if resource_parts.path != "/mcp" or resource_parts.query:
                raise ValueError("OAuth resource URL must use /mcp path")
        if mode == "oauth" and not {"sentinel:read", "sentinel:write"}.issubset(
            set(normalized_oauth_scopes)
        ):
            raise ValueError("OAuth scopes must include sentinel:read and sentinel:write")

        return cls(
            mode=mode,
            trusted_internal_networks=internal,
            trusted_proxy_networks=proxy,
            team_domain=normalized_team,
            audience=normalized_audience,
            oauth_issuer_url=normalized_oauth_issuer,
            oauth_resource_url=normalized_oauth_resource,
            oauth_jwks_uri=normalized_oauth_jwks,
            oauth_scopes=normalized_oauth_scopes,
        )



def _has_noncanonical_ipv4_candidate(host: str) -> bool:
    if ":" in host:
        return False
    labels = host.split(".")
    if len(labels) > 1 and labels[-1] == "":
        labels = labels[:-1]
    final = labels[-1]
    final_is_number = final.isdigit() or (
        len(final) > 2
        and final.startswith("0x")
        and all(char in "0123456789abcdef" for char in final[2:])
    )
    if not final_is_number:
        return False
    return not (
        len(labels) == 4
        and all(
            label.isdigit()
            and (label == "0" or not label.startswith("0"))
            and int(label) <= 255
            for label in labels
        )
    )


def _https_url(value: str | None, label: str) -> str | None:
    if value is None or not value.strip():
        return None
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ValueError(f"{label} must be a valid HTTPS URL")
    raw = value.strip()
    if "?" in raw or "#" in raw:
        raise ValueError(f"{label} must be a valid HTTPS URL")
    parsed = urlsplit(raw)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{label} must be a valid HTTPS URL") from exc
    if (
        parsed.scheme != "https"
        or not raw.startswith("https://")
        or not parsed.hostname
        or parsed.netloc != parsed.netloc.lower()
        or any(ord(char) > 127 for char in parsed.hostname)
        or (":" not in parsed.hostname and any(char in " #/:<>?@[\\]^|" for char in parsed.hostname))
        or "%" in parsed.netloc
        or "\\" in raw
        or parsed.hostname.startswith("0x")
        or _has_noncanonical_ipv4_candidate(parsed.hostname)
        or (":" in parsed.hostname and "." in parsed.hostname)
        or (
            ":" in parsed.hostname
            and parsed.netloc
            != f"[{IPv6Address(parsed.hostname).compressed}]"
            + (":443" if port == 443 else "")
        )
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or port not in {None, 443}
    ):
        raise ValueError(f"{label} must be a valid HTTPS URL")
    return raw

def _parse_networks(value: str) -> tuple[Network, ...]:
    if not value.strip():
        return ()

    parts = [part.strip() for part in value.split(",")]
    if any(not item for item in parts):
        raise ValueError("invalid trusted CIDR: empty item")

    networks: list[Network] = []
    for item in parts:
        try:
            networks.append(ip_network(item, strict=False))
        except ValueError as exc:
            raise ValueError(f"invalid trusted CIDR: {item}") from exc
    return tuple(networks)


def classify_peer(ip: str, settings: PublicAuthSettings) -> PeerKind:
    try:
        peer = ip_address(ip)
    except ValueError:
        return PeerKind.UNTRUSTED

    if any(peer in network for network in settings.trusted_internal_networks):
        return PeerKind.INTERNAL
    if any(peer in network for network in settings.trusted_proxy_networks):
        return PeerKind.PROXY
    return PeerKind.UNTRUSTED


logger = logging.getLogger(__name__)
_FORBIDDEN_BODY = b'{"detail":"forbidden"}'


class AccessVerifier(Protocol):
    async def verify(self, token: str) -> dict[str, object]: ...


class OAuthVerifier(Protocol):
    async def verify(self, token: str) -> dict[str, object] | None: ...


class MCPPublicAuthMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        settings: PublicAuthSettings,
        *,
        verifier: AccessVerifier | None = None,
        oauth_verifier: OAuthVerifier | None = None,
    ) -> None:
        self.app = app
        self.settings = settings
        self.verifier = verifier
        self.oauth_verifier = oauth_verifier

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return

        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        peer_ip = client[0] if client else ""
        peer_kind = classify_peer(peer_ip, self.settings)

        if peer_kind is PeerKind.INTERNAL:
            await self.app(scope, receive, send)
            return

        if self.settings.mode == "oauth":
            if peer_kind is not PeerKind.PROXY:
                await self._deny(send, "untrusted_peer")
                return
            await self._oauth(scope, receive, send)
            return

        if peer_kind is PeerKind.PROXY:
            token = single_ascii_header(scope, b"cf-access-jwt-assertion")
            if not token:
                await self._deny(send, "missing_assertion")
                return
            if self.verifier is None:
                await self._deny(send, "auth_unavailable")
                return
            try:
                await self.verifier.verify(token)
            except CloudflareAccessError as exc:
                await self._deny(send, exc.reason)
                return
            await self.app(scope, receive, send)
            return


        await self._deny(send, "untrusted_peer")

    async def _oauth(self, scope: Scope, receive: Receive, send: Send) -> None:
        auth_header = single_ascii_header(scope, b"authorization")
        if auth_header is None or not auth_header.startswith("Bearer "):
            await self._oauth_deny(send, "missing_bearer")
            return
        token = auth_header[7:].strip()
        if not token or self.oauth_verifier is None:
            await self._oauth_deny(send, "auth_unavailable" if self.oauth_verifier is None else "missing_bearer")
            return
        try:
            claims = await self.oauth_verifier.verify(token)
            if claims is None:
                raise OAuthTokenError("invalid_token")
            assert self.settings.oauth_issuer_url is not None
            principal = principal_from_claims(
                claims, expected_issuer=self.settings.oauth_issuer_url
            )
        except OAuthTokenError as exc:
            logger.warning("MCP OAuth denied: %s", exc.reason)
            await self._oauth_deny(send, exc.reason)
            return
        except Exception:
            logger.warning("MCP OAuth denied: verifier_failure")
            await self._oauth_deny(send, "verifier_failure")
            return

        ctx_token = set_oauth_principal(principal)
        try:
            await self.app(scope, receive, send)
        finally:
            reset_oauth_principal(ctx_token)

    async def _oauth_deny(self, send: Send, reason: str) -> None:
        logger.warning("MCP OAuth denied: %s", reason)
        body = b'{"error":"invalid_token"}'
        assert self.settings.oauth_resource_url is not None
        metadata_url = build_protected_resource_metadata_url(
            self.settings.oauth_resource_url
        )
        challenge = f'Bearer resource_metadata="{metadata_url}"'.encode("ascii")
        await send({
            "type": "http.response.start",
            "status": 401,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"www-authenticate", challenge),
            ],
        })
        await send({"type": "http.response.body", "body": body})

    async def _deny(self, send: Send, reason: str) -> None:
        logger.warning("MCP public auth denied: %s", reason)
        await send(
            {
                "type": "http.response.start",
                "status": 403,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(_FORBIDDEN_BODY)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": _FORBIDDEN_BODY})


def single_ascii_header(scope: Scope, name: bytes) -> str | None:
    values = [
        value
        for key, value in scope.get("headers", [])
        if key.lower() == name
    ]
    if len(values) != 1:
        return None
    try:
        return values[0].decode("ascii")
    except UnicodeDecodeError:
        return None
