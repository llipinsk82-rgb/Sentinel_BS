"""Opt-in, separately authenticated MCP endpoint exposing only host summaries."""
from __future__ import annotations

import hashlib
import hmac
import re
import time
from dataclasses import dataclass
from collections.abc import Callable, Mapping
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from .mcp_server import DEFAULT_MCP_ALLOWED_HOSTS

_TOKEN = re.compile(rb"Bearer (ps4_[A-Za-z0-9_-]{43})")
_HOST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
_MAX_TTL = 86400


@dataclass(frozen=True)
class PS4MCPSettings:
    token_sha256: str
    expires_at: int
    host_ids: frozenset[str]
    allowed_hosts: tuple[str, ...] = tuple(DEFAULT_MCP_ALLOWED_HOSTS)

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[0-9a-f]{64}", self.token_sha256):
            raise ValueError("invalid PS4 token hash")
        now = time.time()
        if type(self.expires_at) is not int or not 0 < self.expires_at <= now + _MAX_TTL:
            raise ValueError("PS4 credential expiry must be within 24 hours")
        if not self.host_ids or len(self.host_ids) > 64 or not all(
            isinstance(host, str) and _HOST_ID.fullmatch(host) for host in self.host_ids
        ):
            raise ValueError("PS4 requires an explicit nonempty host ID allowlist")
        if not self.allowed_hosts or any(
            not host or host == "*" or host.startswith("*") for host in self.allowed_hosts
        ):
            raise ValueError("PS4 requires explicit HTTP Host allowlist")

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> PS4MCPSettings | None:
        prefix = "SENTINEL_BS_PS4_MCP_"
        enabled = env.get(prefix + "ENABLED", "0")
        if enabled == "0":
            return None
        if enabled != "1":
            raise ValueError("invalid PS4 MCP enable flag")
        ids = env.get(prefix + "HOST_IDS", "").split(",")
        hosts = env.get(prefix + "ALLOWED_HOSTS", "").split(",")
        return cls(
            token_sha256=env.get(prefix + "TOKEN_SHA256", ""),
            expires_at=int(env.get(prefix + "EXPIRES_AT", "0")),
            host_ids=frozenset(item.strip() for item in ids),
            allowed_hosts=tuple(item.strip() for item in hosts),
        )


class PS4RejectOnAdminMiddleware:
    """A scoped PS4 bearer must never be treated as an admin credential."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and any(
            k.lower() == b"authorization" and v.lower().startswith(b"bearer ps4_")
            for k, v in scope.get("headers", [])
        ):
            await JSONResponse({"detail": "forbidden"}, status_code=403)(scope, receive, send)
            return
        await self.app(scope, receive, send)


class PS4BearerMiddleware:
    """Check the separate credential on every HTTP request, even from localhost."""

    def __init__(self, app: ASGIApp, settings: PS4MCPSettings) -> None:
        self.app = app
        self.settings = settings

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return
        headers = [v for k, v in scope.get("headers", []) if k.lower() == b"authorization"]
        match = _TOKEN.fullmatch(headers[0]) if len(headers) == 1 else None
        if not match or time.time() >= self.settings.expires_at or not hmac.compare_digest(
            hashlib.sha256(match.group(1)).hexdigest(), self.settings.token_sha256
        ):
            response = JSONResponse({"detail": "unauthorized"}, status_code=401,
                                    headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"})
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)


def build_ps4_mcp_server(
    settings: PS4MCPSettings, public_hosts: Callable[[], list[dict[str, Any]]]
) -> FastMCP:
    """Separate tool registry: no access to the job broker or admin MCP service."""
    server = FastMCP(
        "Sentinel_BS_PS4_ReadOnly",
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=list(settings.allowed_hosts),
            allowed_origins=[],
        ),
    )

    @server.tool()
    def hosts_list() -> dict[str, list[dict[str, Any]]]:
        """List permitted hosts with only their identity and runtime status."""
        fields = ("host_id", "hostname", "label", "status")
        return {"hosts": [
            {field: host.get(field) for field in fields}
            for host in public_hosts()
            if host.get("host_id") in settings.host_ids
            and host.get("status") not in {"disabled", "revoked"}
        ]}

    return server
