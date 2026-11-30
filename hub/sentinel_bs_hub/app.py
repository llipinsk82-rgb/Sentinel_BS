from __future__ import annotations

import contextlib
import hmac
import tempfile
from pathlib import Path

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, ValidationError

from sentinel_bs_shared.protocol import (
    CapabilitiesUpdatePayload,
    Envelope,
    HeartbeatPayload,
    HelloPayload,
    MessageType,
    PROTOCOL_VERSION,
)

from .broker import JobBroker, JobProtocolError
from .cloudflare_access import CloudflareAccessVerifier
from .enrollment import EnrollmentError, EnrollmentService, secret_hash
from .mcp_server import build_mcp_server
from .mcp_tools import MCPToolService
from .panel.auth import PanelAuthMiddleware, PanelAuthSettings
from .panel.routes import build_panel_app
from .public_auth import MCPPublicAuthMiddleware, PublicAuthSettings
from .ps4_mcp import PS4MCPSettings, PS4BearerMiddleware, build_ps4_mcp_server
from .registry import HostRegistry
from .sessions import AgentSessionRegistry, SessionAlreadyConnected, SessionHandle
from .storage import SQLiteStorage


class EnrollmentRequest(BaseModel):
    token: str
    hostname: str
    agent_version: str


class EnrollmentResponse(BaseModel):
    host_id: str
    credential: str


def create_app(
    storage: SQLiteStorage | None = None,
    *,
    mcp_allowed_hosts: list[str] | None = None,
    mcp_allowed_origins: list[str] | None = None,
    public_auth_settings: PublicAuthSettings | None = None,
    access_verifier: CloudflareAccessVerifier | None = None,
    panel_auth_settings: PanelAuthSettings | None = None,
    panel_access_verifier: CloudflareAccessVerifier | None = None,
    ps4_mcp_settings: PS4MCPSettings | None = None,
) -> FastAPI:
    temp_dir = None
    if storage is None:
        temp_dir = tempfile.TemporaryDirectory(prefix="sentinel-bs-hub-")
        storage = SQLiteStorage(Path(temp_dir.name) / "hub.db")
    storage.initialize()

    enrollment = EnrollmentService(storage)
    registry = HostRegistry(storage)
    sessions = AgentSessionRegistry()
    jobs = JobBroker(storage, sessions, registry=registry)
    resolved_panel_auth_settings = panel_auth_settings or PanelAuthSettings.from_values(mode="off")
    panel_app = build_panel_app(
        registry=registry,
        jobs=jobs,
        audit=jobs.audit,
        storage=storage,
    )
    if resolved_panel_auth_settings.mode == "cloudflare-access":
        panel_app = PanelAuthMiddleware(
            panel_app,
            resolved_panel_auth_settings,
            verifier=panel_access_verifier,
        )
    mcp_tools = MCPToolService(storage, registry, jobs)
    mcp_server = build_mcp_server(
        mcp_tools,
        allowed_hosts=mcp_allowed_hosts,
        allowed_origins=mcp_allowed_origins,
    )
    mcp_http_app = mcp_server.streamable_http_app()
    if public_auth_settings is not None and public_auth_settings.mode == "cloudflare-access":
        mcp_http_app = MCPPublicAuthMiddleware(
            mcp_http_app,
            public_auth_settings,
            verifier=access_verifier,
        )

    ps4_server = (
        build_ps4_mcp_server(ps4_mcp_settings, registry.public_hosts)
        if ps4_mcp_settings is not None else None
    )

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI):
        jobs.recover_nonfinal_after_restart()
        async with contextlib.AsyncExitStack() as stack:
            await stack.enter_async_context(mcp_server.session_manager.run())
            if ps4_server is not None:
                await stack.enter_async_context(ps4_server.session_manager.run())
            yield

    app = FastAPI(
        title="Sentinel_BS Hub",
        version="0.1.0",
        lifespan=lifespan,
    )
    if temp_dir is not None:
        app.state.temp_storage_dir = temp_dir
    app.state.storage = storage
    app.state.enrollment = enrollment
    app.state.registry = registry
    app.state.sessions = sessions
    app.state.jobs = jobs
    app.state.mcp_tools = mcp_tools
    app.state.mcp_server = mcp_server
    app.state.public_auth_settings = public_auth_settings
    app.state.panel_auth_settings = resolved_panel_auth_settings

    @app.get("/healthz")
    async def healthz() -> dict[str, object]:
        return {
            "ok": True,
            "service": "sentinel-bs-hub",
            "protocol_version": PROTOCOL_VERSION,
        }

    @app.get("/api/hosts")
    async def list_hosts() -> list[dict[str, object]]:
        return app.state.registry.public_hosts()

    @app.post("/api/enroll", response_model=EnrollmentResponse, status_code=201)
    async def enroll(request: EnrollmentRequest) -> EnrollmentResponse:
        try:
            result = app.state.enrollment.enroll(
                request.token, request.hostname, request.agent_version
            )
        except EnrollmentError as exc:
            raise HTTPException(status_code=401, detail="invalid enrollment token") from exc
        return EnrollmentResponse(host_id=result.host_id, credential=result.credential)

    @app.websocket("/agent/ws")
    async def agent_ws(websocket: WebSocket) -> None:
        await websocket.accept()
        connected_host_id: str | None = None
        session_handle: SessionHandle | None = None
        authorization = websocket.headers.get("authorization", "")
        credential = (
            authorization[len("Bearer ") :]
            if authorization.startswith("Bearer ")
            else None
        )
        try:
            while True:
                try:
                    message = Envelope.model_validate_json(await websocket.receive_text())
                except ValidationError:
                    await websocket.close(code=1008)
                    return

                if connected_host_id is None:
                    if message.message_type is not MessageType.HELLO:
                        await websocket.close(code=1008)
                        return
                    try:
                        hello = HelloPayload.model_validate(message.payload)
                    except ValidationError:
                        await websocket.close(code=1008)
                        return

                    host = app.state.storage.get_host(message.host_id)
                    if (
                        credential is None
                        or host is None
                        or not hmac.compare_digest(
                            secret_hash(credential), host.credential_hash
                        )
                    ):
                        await websocket.close(code=1008)
                        return

                    connected_host_id = message.host_id
                    try:
                        session_handle = app.state.sessions.connect(
                            connected_host_id, websocket
                        )
                    except SessionAlreadyConnected:
                        await websocket.close(code=1013)
                        return
                    app.state.registry.mark_online(connected_host_id, hello)
                    await websocket.send_text(
                        Envelope.new(
                            MessageType.PONG, host_id=connected_host_id
                        ).model_dump_json()
                    )
                    continue

                if message.host_id != connected_host_id:
                    await websocket.close(code=1008)
                    return

                if message.message_type is MessageType.CAPABILITIES_UPDATE:
                    try:
                        update = CapabilitiesUpdatePayload.model_validate(message.payload)
                    except ValidationError:
                        await websocket.close(code=1008)
                        return
                    app.state.registry.update_capabilities(connected_host_id, update)
                    continue

                if message.message_type is MessageType.HEARTBEAT:
                    try:
                        HeartbeatPayload.model_validate(message.payload)
                    except ValidationError:
                        await websocket.close(code=1008)
                        return
                    app.state.registry.heartbeat(connected_host_id)
                    continue

                if message.message_type is MessageType.JOB_ACK:
                    try:
                        app.state.jobs.handle_ack(message)
                    except JobProtocolError:
                        await websocket.close(code=1008)
                        return
                    continue

                if message.message_type is MessageType.JOB_RESULT:
                    try:
                        app.state.jobs.handle_result(message)
                    except JobProtocolError:
                        await websocket.close(code=1008)
                        return
                    continue

                if message.message_type is MessageType.PING:
                    await app.state.sessions.send(
                        connected_host_id,
                        Envelope.new(MessageType.PONG, host_id=connected_host_id),
                    )
                    continue

                await websocket.close(code=1008)
                return
        except WebSocketDisconnect:
            pass
        finally:
            if connected_host_id is not None and session_handle is not None:
                if app.state.sessions.disconnect(connected_host_id, session_handle):
                    app.state.registry.mark_reconnecting(connected_host_id)

    # Mount the read-only panel before the MCP catch-all so /panel remains
    # isolated from the MCP child application.
    app.mount("/panel", panel_app, name="panel")

    # Keep this catch-all mount last so FastAPI HTTP/WebSocket routes above
    # retain priority. The child itself owns the exact /mcp route, which avoids
    # Starlette's /mcp -> /mcp/ redirect behavior.
    if ps4_server is not None and ps4_mcp_settings is not None:
        app.mount(
            "/ps4",
            PS4BearerMiddleware(ps4_server.streamable_http_app(), ps4_mcp_settings),
            name="ps4-mcp",
        )
    app.mount("/", mcp_http_app, name="mcp")

    return app
