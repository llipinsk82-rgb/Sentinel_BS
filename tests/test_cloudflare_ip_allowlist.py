from pathlib import Path

import pytest

from tools.cloudflare_ip_allowlist import render_allowlist


def test_render_allowlist_is_deterministic_and_deduplicated() -> None:
    rendered = render_allowlist(
        "173.245.48.0/20\n103.21.244.0/22\n173.245.48.0/20\n",
        "2400:cb00::/32\n2606:4700::/32\n2400:cb00::/32\n",
    )

    assert rendered == (
        "allow 103.21.244.0/22;\n"
        "allow 173.245.48.0/20;\n"
        "allow 2400:cb00::/32;\n"
        "allow 2606:4700::/32;\n"
        "deny all;\n"
    )


@pytest.mark.parametrize(
    ("v4_text", "v6_text"),
    [
        ("not-a-network\n", ""),
        ("173.245.48.1/20\n", ""),
        ("", "2606:4700::1/32\n"),
        ("10.0.0.0/8 trailing\n", ""),
        ("", "garbage\n"),
    ],
)
def test_render_allowlist_rejects_malformed_or_noncanonical_lines(v4_text: str, v6_text: str) -> None:
    with pytest.raises(ValueError, match="Cloudflare network"):
        render_allowlist(v4_text, v6_text)


def test_render_allowlist_rejects_wrong_address_family() -> None:
    with pytest.raises(ValueError, match="IPv4"):
        render_allowlist("2606:4700::/32\n", "")
    with pytest.raises(ValueError, match="IPv6"):
        render_allowlist("", "173.245.48.0/20\n")


def test_render_allowlist_requires_at_least_one_network() -> None:
    with pytest.raises(ValueError, match="at least one"):
        render_allowlist("\n", "\n")


def test_cli_writes_output(tmp_path: Path) -> None:
    from tools.cloudflare_ip_allowlist import main

    v4 = tmp_path / "ips-v4"
    v6 = tmp_path / "ips-v6"
    out = tmp_path / "cloudflare-mcp-allow.conf"
    v4.write_text("173.245.48.0/20\n", encoding="utf-8")
    v6.write_text("2606:4700::/32\n", encoding="utf-8")

    assert main(["--ipv4-file", str(v4), "--ipv6-file", str(v6), "--output", str(out)]) == 0
    assert out.read_text(encoding="utf-8") == (
        "allow 173.245.48.0/20;\n"
        "allow 2606:4700::/32;\n"
        "deny all;\n"
    )
