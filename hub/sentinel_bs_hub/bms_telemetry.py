from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from hmac import compare_digest

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from .enrollment import secret_hash
from .models import HostStatus
from .public_auth import single_ascii_header
from .storage import SQLiteStorage
from .registry import HostRegistry

BMS_SCOPE = "bms:telemetry:read"
BMS_FLEET_SCOPE = "bms:fleet:read"
_BMS_FLEET_PATH = "/api/bms/v1/fleet"
_BMS_FLEET_TOKEN = re.compile(r"bms_fleet_[A-Za-z0-9_-]{43}")
BMS_PROXY_PEER = "127.0.0.3"
_BMS_PREFIX = "/api/bms/v1/hosts/"
_BMS_TOKEN = re.compile(r"bms_[A-Za-z0-9_-]{43}")
_HOST_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_BMS_PATH = re.compile(rf"{_BMS_PREFIX}{_HOST_ID.pattern}/telemetry")
_NO_STORE = {"Cache-Control": "no-store"}


@dataclass(frozen=True)
class BmsTelemetrySettings:
    token_sha256: str
    host_ids: frozenset[str]

    @classmethod
    def from_values(
        cls, token_sha256: str, host_ids: str,
    ) -> BmsTelemetrySettings | None:
        if not token_sha256 and not host_ids:
            return None
        hosts = frozenset(item.strip() for item in host_ids.split(","))
        if not re.fullmatch(r"[0-9a-f]{64}", token_sha256) or not all(
            _HOST_ID.fullmatch(item) for item in hosts
        ):
            raise ValueError("BMS telemetry requires a SHA-256 digest and canonical host IDs")
        return cls(token_sha256, hosts)


@dataclass(frozen=True)
class BmsFleetSettings:
    token_sha256: str

    @classmethod
    def from_value(cls, token_sha256: str) -> BmsFleetSettings | None:
        if not token_sha256:
            return None
        if not re.fullmatch(r"[0-9a-f]{64}", token_sha256):
            raise ValueError("BMS fleet requires a SHA-256 digest")
        return cls(token_sha256)


class BmsFleetHost(BaseModel):
    host_id: str
    hostname: str
    label: str | None
    agent_version: str
    status: HostStatus
    last_seen_at: datetime | None


class BmsTelemetry(BaseModel):
    memory_total_bytes: int | None
    memory_available_bytes: int | None
    os_name: str | None
    telemetry_updated_at: datetime | None


class BmsCredentialBoundary:
    def __init__(self, app: ASGIApp, *, reserve_proxy_peer: bool) -> None:
        self.app = app
        self.reserve_proxy_peer = reserve_proxy_peer

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and not (
            _BMS_PATH.fullmatch(scope["path"]) or scope["path"] == _BMS_FLEET_PATH
        ):
            client = scope.get("client")
            if self.reserve_proxy_peer and client and client[0] == BMS_PROXY_PEER:
                await JSONResponse(
                    {"detail": "not found"}, status_code=404, headers=_NO_STORE,
                )(scope, receive, send)
                return
            bearer_tokens = (
                value.lower().split(None, 1)
                for name, value in scope["headers"]
                if name == b"authorization"
            )
            if any(
                len(parts) == 2 and parts[0] == b"bearer" and parts[1].startswith(b"bms_")
                for parts in bearer_tokens
            ):
                await JSONResponse(
                    {"detail": "insufficient scope"}, status_code=403, headers=_NO_STORE,
                )(scope, receive, send)
                return
        await self.app(scope, receive, send)


def build_bms_router(
    storage: SQLiteStorage, settings: BmsTelemetrySettings | None,
    fleet_settings: BmsFleetSettings | None = None, registry: HostRegistry | None = None,
) -> APIRouter:
    router = APIRouter()

    @router.get(_BMS_PREFIX + "{host_id}/telemetry", response_model=BmsTelemetry)
    def telemetry(host_id: str, request: Request, response: Response) -> BmsTelemetry:
        if settings is None:
            raise HTTPException(404, "not found", headers=_NO_STORE)
        peer = request.client.host if request.client else None
        if (
            peer != BMS_PROXY_PEER
            or single_ascii_header(request.scope, b"x-forwarded-proto") != "https"
        ):
            raise HTTPException(403, "HTTPS ingress required", headers=_NO_STORE)

        authorization = single_ascii_header(request.scope, b"authorization") or ""
        scheme, _, token = authorization.partition(" ")
        if (
            scheme.lower() != "bearer"
            or not _BMS_TOKEN.fullmatch(token)
            or not compare_digest(secret_hash(token), settings.token_sha256)
        ):
            raise HTTPException(401, "invalid telemetry credential", headers={
                **_NO_STORE, "WWW-Authenticate": f'Bearer realm="{BMS_SCOPE}"',
            })

        host = storage.get_host(host_id) if host_id in settings.host_ids else None
        if host is None or host.status in {HostStatus.REVOKED, HostStatus.DISABLED}:
            raise HTTPException(404, "not found", headers=_NO_STORE)

        sample = host.telemetry or {}
        response.headers.update(_NO_STORE)
        return BmsTelemetry(
            memory_total_bytes=sample.get("memory_total_bytes"),
            memory_available_bytes=sample.get("memory_available_bytes"),
            os_name=sample.get("os_name"),
            telemetry_updated_at=host.telemetry_updated_at,
        )

    @router.get(_BMS_FLEET_PATH, response_model=list[BmsFleetHost])
    def fleet(request: Request, response: Response) -> list[BmsFleetHost]:
        if fleet_settings is None or registry is None:
            raise HTTPException(404, "not found", headers=_NO_STORE)
        if (
            request.client is None or request.client.host != BMS_PROXY_PEER
            or single_ascii_header(request.scope, b"x-forwarded-proto") != "https"
        ):
            raise HTTPException(403, "HTTPS ingress required", headers=_NO_STORE)
        authorization = single_ascii_header(request.scope, b"authorization") or ""
        scheme, _, token = authorization.partition(" ")
        if (
            scheme.lower() != "bearer"
            or not _BMS_FLEET_TOKEN.fullmatch(token)
            or not compare_digest(secret_hash(token), fleet_settings.token_sha256)
        ):
            raise HTTPException(401, "invalid fleet credential", headers={
                **_NO_STORE, "WWW-Authenticate": f'Bearer realm="{BMS_FLEET_SCOPE}"',
            })
        if request.url.query:
            raise HTTPException(400, "query not supported", headers=_NO_STORE)
        hosts = registry.public_hosts()
        if len(hosts) > 1000:
            raise HTTPException(503, "fleet limit exceeded", headers=_NO_STORE)
        response.headers.update(_NO_STORE)
        return [BmsFleetHost.model_validate(host) for host in hosts]

    return router
