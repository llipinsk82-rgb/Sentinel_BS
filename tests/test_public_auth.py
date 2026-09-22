import pytest

from sentinel_bs_hub.public_auth import PeerKind, PublicAuthSettings, classify_peer


def test_default_auth_settings_trust_only_loopback() -> None:
    settings = PublicAuthSettings.from_values(mode="off")

    assert classify_peer("127.0.0.1", settings) is PeerKind.INTERNAL
    assert classify_peer("::1", settings) is PeerKind.INTERNAL
    assert classify_peer("192.168.1.254", settings) is PeerKind.UNTRUSTED


def test_cloudflare_mode_classifies_exact_production_peers() -> None:
    settings = PublicAuthSettings.from_values(
        mode="cloudflare-access",
        trusted_internal_cidrs="127.0.0.0/8,::1/128,192.168.1.254/32",
        trusted_proxy_cidrs="192.168.1.100/32",
        team_domain="https://long-star-c310.cloudflareaccess.com/",
        audience="fixture-aud",
    )

    assert settings.team_domain == "https://long-star-c310.cloudflareaccess.com"
    assert classify_peer("192.168.1.254", settings) is PeerKind.INTERNAL
    assert classify_peer("192.168.1.100", settings) is PeerKind.PROXY
    assert classify_peer("192.168.1.55", settings) is PeerKind.UNTRUSTED


@pytest.mark.parametrize("value", ["not-a-cidr", "192.168.1.1/33", "::1/129", "192.0.2.0/24,,", ","])
def test_invalid_trusted_cidr_is_rejected(value: str) -> None:
    with pytest.raises(ValueError, match="CIDR"):
        PublicAuthSettings.from_values(mode="off", trusted_internal_cidrs=value)


def test_overlapping_internal_and_proxy_ranges_are_rejected() -> None:
    with pytest.raises(ValueError, match="overlap"):
        PublicAuthSettings.from_values(
            mode="cloudflare-access",
            trusted_internal_cidrs="192.168.1.0/24",
            trusted_proxy_cidrs="192.168.1.100/32",
            team_domain="https://team.cloudflareaccess.com",
            audience="fixture-aud",
        )


@pytest.mark.parametrize("mode", ["cloudflare", "oauth", "enabled"])
def test_unsupported_auth_mode_is_rejected(mode: str) -> None:
    with pytest.raises(ValueError, match="mode"):
        PublicAuthSettings.from_values(mode=mode)


@pytest.mark.parametrize(
    ("team_domain", "audience"),
    [
        (None, "fixture-aud"),
        ("https://team.cloudflareaccess.com", None),
        ("", "fixture-aud"),
        ("https://team.cloudflareaccess.com", ""),
    ],
)
def test_cloudflare_mode_requires_team_domain_and_audience(
    team_domain: str | None, audience: str | None
) -> None:
    with pytest.raises(ValueError, match="Cloudflare"):
        PublicAuthSettings.from_values(
            mode="cloudflare-access",
            trusted_proxy_cidrs="192.168.1.100/32",
            team_domain=team_domain,
            audience=audience,
        )


def test_malformed_peer_ip_is_untrusted() -> None:
    settings = PublicAuthSettings.from_values(mode="off")
    assert classify_peer("not-an-ip", settings) is PeerKind.UNTRUSTED


@pytest.mark.parametrize("oauth_scopes", ["", "sentinel:read", "sentinel:write", "sentinel:reed,sentinel:write"])
def test_oauth_mode_requires_read_and_write_scopes(oauth_scopes: str) -> None:
    with pytest.raises(ValueError, match="OAuth scopes must include sentinel:read and sentinel:write"):
        PublicAuthSettings.from_values(
            mode="oauth",
            oauth_issuer_url="https://auth.example.test/",
            oauth_resource_url="https://mcp.blackserv.eu/mcp",
            oauth_jwks_uri="https://auth.example.test/.well-known/jwks.json",
            oauth_scopes=oauth_scopes,
        )

@pytest.mark.parametrize(
    "issuer_url",
    [
        "HTTPS://auth.example.test/",
        "https://Auth.example.test/",
        "https://auth.\texample.test/",
        "https://auth.example.test?",
        "https://auth.example.test#",
    ],
)
def test_oauth_mode_rejects_noncanonical_url_spellings(issuer_url: str) -> None:
    with pytest.raises(ValueError, match="OAuth issuer must be a valid HTTPS URL"):
        PublicAuthSettings.from_values(
            mode="oauth",
            oauth_issuer_url=issuer_url,
            oauth_resource_url="https://mcp.blackserv.eu/mcp",
            oauth_jwks_uri="https://auth.example.test/.well-known/jwks.json",
            oauth_scopes="sentinel:read,sentinel:write",
        )


@pytest.mark.parametrize(
    "issuer_url",
    [
        "https://127.0.0x1/",
        "https://0177.0.0.1/",
        "https://[0:0::1]/",
    ],
)
def test_oauth_mode_rejects_noncanonical_numeric_hosts(issuer_url: str) -> None:
    with pytest.raises(ValueError, match="OAuth issuer must be a valid HTTPS URL"):
        PublicAuthSettings.from_values(
            mode="oauth",
            oauth_issuer_url=issuer_url,
            oauth_resource_url="https://mcp.blackserv.eu/mcp",
            oauth_jwks_uri="https://auth.example.test/.well-known/jwks.json",
            oauth_scopes="sentinel:read,sentinel:write",
        )


def test_oauth_mode_requires_exact_mcp_resource_path() -> None:
    with pytest.raises(ValueError, match="OAuth resource URL must use /mcp path"):
        PublicAuthSettings.from_values(
            mode="oauth",
            oauth_issuer_url="https://auth.example.test/",
            oauth_resource_url="https://mcp.blackserv.eu/api/mcp",
            oauth_jwks_uri="https://auth.example.test/.well-known/jwks.json",
            oauth_scopes="sentinel:read,sentinel:write",
        )
