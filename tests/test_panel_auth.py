from __future__ import annotations

import pytest

from sentinel_bs_hub.cloudflare_access import CloudflareAccessError
from sentinel_bs_hub.panel.auth import PanelAuthMiddleware, PanelAuthSettings


class AcceptingVerifier:
    def __init__(self) -> None:
        self.tokens: list[str] = []

    async def verify(self, token: str) -> dict[str, object]:
        self.tokens.append(token)
        return {"sub": "fixture"}


class RejectingVerifier:
    async def verify(self, token: str) -> dict[str, object]:
        raise CloudflareAccessError("invalid_signature")


async def downstream(scope, receive, send) -> None:
    if scope["type"] == "lifespan":
        await send({"type": "lifespan.startup.complete"})
        return
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"panel-ok"})


def settings(mode: str = "cloudflare-access") -> PanelAuthSettings:
    return PanelAuthSettings.from_values(
        mode=mode,
        trusted_proxy_cidrs="192.168.1.100/32",
        team_domain="https://long-star-c310.cloudflareaccess.com",
        audience="panel-aud",
    )


async def call(
    peer: str,
    *,
    mode: str = "cloudflare-access",
    headers: list[tuple[bytes, bytes]] | None = None,
    verifier=None,
):
    messages: list[dict[str, object]] = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    app = PanelAuthMiddleware(downstream, settings(mode), verifier=verifier)
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": headers or [],
        "client": (peer, 41234),
    }
    await app(scope, receive, send)
    return messages


def status(messages) -> int:
    return next(m["status"] for m in messages if m["type"] == "http.response.start")


def body(messages) -> bytes:
    return b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")


def test_auth_off_has_no_proxy_requirement():
    cfg = PanelAuthSettings.from_values(mode="off")
    assert cfg.mode == "off"
    assert cfg.trusted_proxy_networks == ()
    assert cfg.team_domain is None
    assert cfg.audience is None


@pytest.mark.parametrize("mode", ["oauth", "enabled", "cloudflare"])
def test_invalid_mode_is_rejected(mode: str):
    with pytest.raises(ValueError, match="mode"):
        PanelAuthSettings.from_values(mode=mode)


@pytest.mark.parametrize("cidrs", ["not-a-cidr", "192.168.1.1/33", "192.0.2.0/24,,", ","])
def test_invalid_proxy_cidr_is_rejected(cidrs: str):
    with pytest.raises(ValueError, match="CIDR"):
        PanelAuthSettings.from_values(mode="off", trusted_proxy_cidrs=cidrs)


@pytest.mark.parametrize(
    ("team_domain", "audience"),
    [
        (None, "aud"),
        ("https://team.cloudflareaccess.com", None),
        ("http://team.cloudflareaccess.com", "aud"),
        ("https://team.cloudflareaccess.com/path", "aud"),
        ("https://team.cloudflareaccess.com:443", "aud"),
        ("https://user@team.cloudflareaccess.com", "aud"),
    ],
)
def test_cloudflare_mode_requires_bare_https_team_origin(team_domain, audience):
    with pytest.raises(ValueError, match="Cloudflare|HTTPS|origin"):
        PanelAuthSettings.from_values(
            mode="cloudflare-access",
            trusted_proxy_cidrs="192.168.1.100/32",
            team_domain=team_domain,
            audience=audience,
        )


@pytest.mark.asyncio
async def test_auth_off_passes_any_peer_without_verifier():
    messages = await call("203.0.113.10", mode="off")
    assert status(messages) == 200
    assert body(messages) == b"panel-ok"


@pytest.mark.asyncio
async def test_trusted_proxy_requires_assertion():
    messages = await call("192.168.1.100", verifier=AcceptingVerifier())
    assert status(messages) == 403
    assert body(messages) == b'{"detail":"forbidden"}'


@pytest.mark.asyncio
async def test_trusted_proxy_valid_assertion_passes():
    verifier = AcceptingVerifier()
    messages = await call(
        "192.168.1.100",
        headers=[(b"cf-access-jwt-assertion", b"panel-token")],
        verifier=verifier,
    )
    assert status(messages) == 200
    assert verifier.tokens == ["panel-token"]


@pytest.mark.asyncio
async def test_duplicate_assertion_is_denied():
    messages = await call(
        "192.168.1.100",
        headers=[
            (b"cf-access-jwt-assertion", b"one"),
            (b"cf-access-jwt-assertion", b"two"),
        ],
        verifier=AcceptingVerifier(),
    )
    assert status(messages) == 403


@pytest.mark.asyncio
async def test_rejected_assertion_is_fixed_403_without_leaks(caplog):
    messages = await call(
        "192.168.1.100",
        headers=[(b"cf-access-jwt-assertion", b"sensitive-panel-token")],
        verifier=RejectingVerifier(),
    )
    assert status(messages) == 403
    payload = body(messages)
    assert payload == b'{"detail":"forbidden"}'
    assert b"sensitive-panel-token" not in payload
    assert b"invalid_signature" not in payload
    assert "sensitive-panel-token" not in caplog.text
    assert "invalid_signature" not in caplog.text


@pytest.mark.asyncio
async def test_forwarded_headers_do_not_upgrade_untrusted_peer():
    messages = await call(
        "192.168.1.55",
        headers=[
            (b"x-forwarded-for", b"192.168.1.100"),
            (b"cf-connecting-ip", b"192.168.1.100"),
            (b"forwarded", b"for=192.168.1.100"),
            (b"cf-access-jwt-assertion", b"panel-token"),
        ],
        verifier=AcceptingVerifier(),
    )
    assert status(messages) == 403


@pytest.mark.asyncio
async def test_missing_verifier_fails_closed():
    messages = await call(
        "192.168.1.100",
        headers=[(b"cf-access-jwt-assertion", b"panel-token")],
        verifier=None,
    )
    assert status(messages) == 403


@pytest.mark.asyncio
async def test_lifespan_passes_through():
    messages: list[dict[str, object]] = []

    async def receive():
        return {"type": "lifespan.startup"}

    async def send(message):
        messages.append(message)

    app = PanelAuthMiddleware(downstream, settings(), verifier=RejectingVerifier())
    await app({"type": "lifespan", "headers": []}, receive, send)
    assert messages == [{"type": "lifespan.startup.complete"}]


@pytest.mark.asyncio
async def test_verified_subject_is_bound_to_request_scope_only():
    observed: dict[str, object] = {}

    async def subject_downstream(scope, receive, send) -> None:
        observed.update(scope)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    messages: list[dict[str, object]] = []
    async def receive(): return {"type": "http.request", "body": b"", "more_body": False}
    async def send(message): messages.append(message)
    app = PanelAuthMiddleware(subject_downstream, settings(), verifier=AcceptingVerifier())
    scope = {"type":"http","method":"GET","path":"/","headers":[(b"cf-access-jwt-assertion",b"sensitive-panel-token")],"client":("192.168.1.100",41234)}
    await app(scope, receive, send)
    assert status(messages) == 200
    assert observed["sentinel_bs.panel_subject"] == "fixture"


class MissingSubjectVerifier:
    async def verify(self, token: str) -> dict[str, object]:
        return {"email": "owner@example.invalid"}


@pytest.mark.asyncio
async def test_verified_assertion_without_subject_fails_closed():
    messages = await call("192.168.1.100", headers=[(b"cf-access-jwt-assertion", b"panel-token")], verifier=MissingSubjectVerifier())
    assert status(messages) == 403
    assert body(messages) == b'{"detail":"forbidden"}'
