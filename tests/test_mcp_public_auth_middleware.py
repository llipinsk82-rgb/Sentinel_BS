from __future__ import annotations

import pytest

from sentinel_bs_hub.cloudflare_access import CloudflareAccessError
from sentinel_bs_hub.public_auth import MCPPublicAuthMiddleware, PublicAuthSettings


class AcceptingVerifier:
    def __init__(self) -> None:
        self.tokens: list[str] = []

    async def verify(self, token: str) -> dict[str, object]:
        self.tokens.append(token)
        return {"sub": "fixture"}


class RejectingVerifier:
    async def verify(self, token: str) -> dict[str, object]:
        raise CloudflareAccessError("invalid_signature")


def _settings() -> PublicAuthSettings:
    return PublicAuthSettings.from_values(
        mode="cloudflare-access",
        trusted_internal_cidrs="127.0.0.0/8,::1/128,192.168.1.254/32",
        trusted_proxy_cidrs="192.168.1.100/32",
        team_domain="https://long-star-c310.cloudflareaccess.com",
        audience="fixture-aud",
    )


async def _downstream(scope, receive, send) -> None:
    if scope["type"] == "lifespan":
        await send({"type": "lifespan.startup.complete"})
        return
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"downstream-ok"})


async def _call(
    peer: str,
    *,
    headers: list[tuple[bytes, bytes]] | None = None,
    verifier=None,
):
    messages: list[dict[str, object]] = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    app = MCPPublicAuthMiddleware(_downstream, _settings(), verifier=verifier)
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/mcp",
        "headers": headers or [],
        "client": (peer, 41234),
    }
    await app(scope, receive, send)
    return messages


def _status(messages) -> int:
    return next(m["status"] for m in messages if m["type"] == "http.response.start")


def _body(messages) -> bytes:
    return b"".join(
        m.get("body", b"") for m in messages if m["type"] == "http.response.body"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("peer", ["127.0.0.1", "::1", "192.168.1.254"])
async def test_trusted_internal_peer_passes_without_jwt(peer: str) -> None:
    verifier = AcceptingVerifier()
    messages = await _call(peer, verifier=verifier)

    assert _status(messages) == 200
    assert _body(messages) == b"downstream-ok"
    assert verifier.tokens == []


@pytest.mark.asyncio
async def test_proxy_peer_without_assertion_is_denied() -> None:
    messages = await _call("192.168.1.100", verifier=AcceptingVerifier())

    assert _status(messages) == 403
    assert _body(messages) == b'{"detail":"forbidden"}'


@pytest.mark.asyncio
async def test_proxy_peer_with_valid_assertion_passes() -> None:
    verifier = AcceptingVerifier()
    messages = await _call(
        "192.168.1.100",
        headers=[(b"cf-access-jwt-assertion", b"fixture-jwt")],
        verifier=verifier,
    )

    assert _status(messages) == 200
    assert verifier.tokens == ["fixture-jwt"]


@pytest.mark.asyncio
async def test_proxy_peer_with_rejected_assertion_is_denied_without_leaking_reason() -> None:
    messages = await _call(
        "192.168.1.100",
        headers=[(b"cf-access-jwt-assertion", b"sensitive-token")],
        verifier=RejectingVerifier(),
    )

    assert _status(messages) == 403
    body = _body(messages)
    assert body == b'{"detail":"forbidden"}'
    assert b"invalid_signature" not in body
    assert b"sensitive-token" not in body


@pytest.mark.asyncio
async def test_forwarding_headers_never_upgrade_untrusted_peer() -> None:
    messages = await _call(
        "192.168.1.55",
        headers=[
            (b"x-forwarded-for", b"192.168.1.254"),
            (b"cf-connecting-ip", b"192.168.1.254"),
            (b"cf-access-jwt-assertion", b"fixture-jwt"),
        ],
        verifier=AcceptingVerifier(),
    )

    assert _status(messages) == 403


@pytest.mark.asyncio
async def test_lifespan_scope_passes_through() -> None:
    messages: list[dict[str, object]] = []

    async def receive():
        return {"type": "lifespan.startup"}

    async def send(message):
        messages.append(message)

    app = MCPPublicAuthMiddleware(_downstream, _settings(), verifier=RejectingVerifier())
    await app({"type": "lifespan", "headers": []}, receive, send)

    assert messages == [{"type": "lifespan.startup.complete"}]
