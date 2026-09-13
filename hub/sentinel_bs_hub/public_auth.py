from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network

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

    @classmethod
    def from_values(
        cls,
        *,
        mode: str = "off",
        trusted_internal_cidrs: str = DEFAULT_INTERNAL_CIDRS,
        trusted_proxy_cidrs: str = "",
        team_domain: str | None = None,
        audience: str | None = None,
    ) -> "PublicAuthSettings":
        if mode not in {"off", "cloudflare-access"}:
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

        return cls(
            mode=mode,
            trusted_internal_networks=internal,
            trusted_proxy_networks=proxy,
            team_domain=normalized_team,
            audience=normalized_audience,
        )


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
