from __future__ import annotations

import argparse
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path
from typing import Sequence


def _parse(text: str, *, version: int) -> set[IPv4Network | IPv6Network]:
    networks: set[IPv4Network | IPv6Network] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            network = ip_network(line, strict=True)
        except ValueError as exc:
            raise ValueError(f"invalid Cloudflare network: {line}") from exc
        if network.version != version:
            family = "IPv4" if version == 4 else "IPv6"
            raise ValueError(f"expected {family} Cloudflare network: {line}")
        networks.add(network)
    return networks


def render_allowlist(v4_text: str, v6_text: str) -> str:
    networks = _parse(v4_text, version=4) | _parse(v6_text, version=6)
    if not networks:
        raise ValueError("at least one Cloudflare network is required")

    ordered = sorted(networks, key=lambda item: (item.version, int(item.network_address), item.prefixlen))
    return "".join(f"allow {network};\n" for network in ordered) + "deny all;\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render deterministic Nginx Cloudflare source allowlist")
    parser.add_argument("--ipv4-file", required=True, type=Path)
    parser.add_argument("--ipv6-file", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)

    rendered = render_allowlist(
        args.ipv4_file.read_text(encoding="utf-8"),
        args.ipv6_file.read_text(encoding="utf-8"),
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
