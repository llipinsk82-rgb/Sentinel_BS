from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
import logging
from typing import Protocol
from urllib.parse import urlsplit

from starlette.types import ASGIApp, Receive, Scope, Send

from ..cloudflare_access import CloudflareAccessError

Network = IPv4Network | IPv6Network
logger = logging.getLogger(__name__)
_FORBIDDEN_BODY = b'{"detail":"forbidden"}'


class AccessVerifier(Protocol):
    async def verify(self, token: str) -> dict[str, object]: ...


@dataclass(frozen=True, slots=True)
class PanelAuthSettings:
    mode: str
    trusted_proxy_networks: tuple[Network, ...]
    team_domain: str | None = None
    audience: str | None = None

    @classmethod
    def from_values(
        cls,
        *,
        mode: str = "off",
        trusted_proxy_cidrs: str = "",
        team_domain: str | None = None,
        audience: str | None = None,
    ) -> "PanelAuthSettings":
        if mode not in {"off", "cloudflare-access"}:
            raise ValueError(f"unsupported panel auth mode: {mode}")

        proxies = _parse_networks(trusted_proxy_cidrs)
        normalized_team = _normalize_team_origin(team_domain) if team_domain else None
        normalized_audience = audience.strip() if audience else None

        if mode == "cloudflare-access":
            if not proxies:
                raise ValueError("Cloudflare Access mode requires a trusted proxy CIDR")
            if not normalized_team or not normalized_audience:
                raise ValueError("Cloudflare Access mode requires team domain and audience")

        return cls(
            mode=mode,
            trusted_proxy_networks=proxies,
            team_domain=normalized_team,
            audience=normalized_audience,
        )


def _parse_networks(value: str) -> tuple[Network, ...]:
    if not value.strip():
        return ()
    parts = [part.strip() for part in value.split(",")]
    if any(not part for part in parts):
        raise ValueError("invalid trusted CIDR: empty item")
    networks: list[Network] = []
    for part in parts:
        try:
            networks.append(ip_network(part, strict=False))
        except ValueError as exc:
            raise ValueError(f"invalid trusted CIDR: {part}") from exc
    return tuple(networks)


def _normalize_team_origin(value: str) -> str:
    raw = value.strip()
    if not raw:
        raise ValueError("Cloudflare team domain must be a bare HTTPS origin")
    parsed = urlsplit(raw)
    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise ValueError("Cloudflare team domain must be a bare HTTPS origin") from exc
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed_port is not None
        or parsed.netloc.endswith(":")
        or parsed.path not in {"", "/"}
        or "?" in raw
        or "#" in raw
    ):
        raise ValueError("Cloudflare team domain must be a bare HTTPS origin")
    return raw[:-1] if parsed.path == "/" else raw


def _is_trusted_proxy(peer_ip: str, settings: PanelAuthSettings) -> bool:
    try:
        peer = ip_address(peer_ip)
    except ValueError:
        return False
    return any(peer in network for network in settings.trusted_proxy_networks)


def _single_header(scope: Scope, name: bytes) -> str | None:
    values = [value for key, value in scope.get("headers", []) if key.lower() == name]
    if len(values) != 1:
        return None
    try:
        return values[0].decode("ascii")
    except UnicodeDecodeError:
        return None


class PanelAuthMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        settings: PanelAuthSettings,
        *,
        verifier: AccessVerifier | None = None,
    ) -> None:
        self.app = app
        self.settings = settings
        self.verifier = verifier

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in {"lifespan", "websocket"}:
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http" or self.settings.mode == "off":
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        peer_ip = client[0] if client else ""
        if not _is_trusted_proxy(peer_ip, self.settings):
            await self._deny(send, "untrusted_peer")
            return

        token = _single_header(scope, b"cf-access-jwt-assertion")
        if not token:
            await self._deny(send, "missing_assertion")
            return
        if self.verifier is None:
            await self._deny(send, "auth_unavailable")
            return
        try:
            claims = await self.verifier.verify(token)
        except CloudflareAccessError as exc:
            await self._deny(send, exc.reason)
            return
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject.strip():
            await self._deny(send, "missing_subject")
            return
        # Keep only the verified stable identity in request-local scope. Raw JWT
        # and the complete claims object must never be propagated to templates/audit.
        scope["sentinel_bs.panel_subject"] = subject
        await self.app(scope, receive, send)

    async def _deny(self, send: Send, reason: str) -> None:
        logger.warning("panel access denied")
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
