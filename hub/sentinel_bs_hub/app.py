from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hmac
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict, ValidationError, model_validator
from starlette.responses import JSONResponse

from sentinel_bs_shared.policy_crypto import SignatureEnvelopeV1
from sentinel_bs_shared.trust_rotation import parse_authority_rotation_token
from sentinel_bs_shared.protocol import (
    CapabilitiesUpdatePayload,
    Envelope,
    HeartbeatPayload,
    HelloAckPayloadV1,
    HelloPayload,
    MessageType,
    PolicyStateAttestationPayloadV1,
    PolicyApplyResultPayloadV1,
    RuntimeConfigPayloadV1,
    RuntimeConfigSaveResultPayloadV1,
    PROTOCOL_VERSION,
)

from .audit import AuditEvent
from .authority_keys import AuthorityKeyError, PolicyAuthorityKeyStore
from .authority_rotation import AuthorityRotationError, AuthorityRotationService
from .bms_telemetry import BmsCredentialBoundary, BmsFleetSettings, BmsTelemetrySettings, build_bms_router
from .auto_fleet_update import run_automatic_fleet_updates
from .broker import JobBroker, JobProtocolError
from .cloudflare_access import CloudflareAccessVerifier
from .enrollment import EnrollmentError, EnrollmentService, secret_hash
from .lifecycle import HostLifecycleService
from .fleet_update import FleetUpdateCoordinator
from .health_alerts import HealthMonitor
from .mcp_server import build_mcp_server
from .mcp_tools import MCPToolService
from .models import HostStatus
from .panel.auth import PanelAuthMiddleware, PanelAuthSettings
from .panel.agent_downloads import DEFAULT_ROOT, DownloadTickets, build_download_router
from .panel.policy_backend import HubPolicyPanelBackend
from .panel.policy_security import PolicyManagerSecuritySettings
from .panel.routes import build_panel_app
from .fleet_config import FleetConfigService
from .policy_control import PolicyControlService
from .public_auth import MCPPublicAuthMiddleware, PublicAuthSettings
from .registry import HostRegistry
from .sessions import AgentSessionRegistry, SessionAlreadyConnected, SessionHandle
from .storage import SQLiteStorage


_POLICY_RECOVERY_RETRY_DELAYS = (0.5, 2.0, 5.0)
_AGENT_HELLO_TIMEOUT_SECONDS = 10.0
_AGENT_HELLO_MAX_BYTES = 65536


async def _reconcile_policy_unknown_with_retries(
    policy_service: PolicyControlService,
    sessions: AgentSessionRegistry,
    host_id: str,
    session_handle: SessionHandle,
) -> None:
    for attempt in range(len(_POLICY_RECOVERY_RETRY_DELAYS) + 1):
        if (
            not sessions.is_current(host_id, session_handle)
            or not sessions.supports(host_id, "policy_manager_v1")
        ):
            return
        try:
            await policy_service.reconcile_unknown_for_host(host_id)
            return
        except asyncio.CancelledError:
            raise
        except Exception:
            if attempt >= len(_POLICY_RECOVERY_RETRY_DELAYS):
                return
            await asyncio.sleep(_POLICY_RECOVERY_RETRY_DELAYS[attempt])


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode_32(value: str) -> bytes:
    if not value or "=" in value:
        raise ValueError("invalid public key encoding")
    padding = "=" * ((4 - len(value) % 4) % 4)
    try:
        raw = base64.b64decode(value + padding, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid public key encoding") from exc
    if len(raw) != 32 or _b64u_encode(raw) != value:
        raise ValueError("invalid public key encoding")
    return raw


def _b64u_decode_64(value: str) -> bytes:
    if not value or "=" in value:
        raise ValueError("invalid signature encoding")
    padding = "=" * ((4 - len(value) % 4) % 4)
    try:
        raw = base64.b64decode(value + padding, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid signature encoding") from exc
    if len(raw) != 64 or _b64u_encode(raw) != value:
        raise ValueError("invalid signature encoding")
    return raw


class EnrollmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str
    hostname: str
    agent_version: str
    attestation_public_key_b64u: str | None = None
    attestation_key_id: str | None = None

    @model_validator(mode="after")
    def complete_attestation_binding(self) -> "EnrollmentRequest":
        if (self.attestation_public_key_b64u is None) != (self.attestation_key_id is None):
            raise ValueError("attestation binding must be complete")
        if self.attestation_public_key_b64u is not None:
            _b64u_decode_32(self.attestation_public_key_b64u)
        return self


class EnrollmentResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_id: str
    credential: str
    authority_public_key_b64u: str | None = None
    authority_key_id: str | None = None


class TrustMigrationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str
    host_id: str
    attestation_public_key_b64u: str
    attestation_key_id: str

    @model_validator(mode="after")
    def validate_public_key(self) -> "TrustMigrationRequest":
        _b64u_decode_32(self.attestation_public_key_b64u)
        return self


class TrustMigrationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    authority_public_key_b64u: str
    authority_key_id: str


class CredentialRecoveryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str
    host_id: str
    attestation_key_id: str
    signature_b64u: str

    @model_validator(mode="after")
    def validate_signature(self) -> "CredentialRecoveryRequest":
        _b64u_decode_64(self.signature_b64u)
        return self


class CredentialRecoveryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_id: str
    credential: str


class AttestationRotationMutationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str
    envelope: SignatureEnvelopeV1


class AttestationRotationStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rotation_id: str
    envelope: SignatureEnvelopeV1


class AttestationRotationStageResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rotation_id: str
    state: str
    expected_generation: int
    target_generation: int
    old_key_id: str
    new_key_id: str
    activation_nonce_b64u: str


class AttestationRotationStateResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rotation_id: str
    state: str
    expected_generation: int
    target_generation: int
    old_key_id: str
    new_key_id: str | None


class AuthorityRotationMutationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str
    envelope: SignatureEnvelopeV1


class AuthorityRotationStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rotation_id: str
    envelope: SignatureEnvelopeV1


class AuthorityRotationStageResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    authorization: SignatureEnvelopeV1


class AuthorityRotationStateResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rotation_id: str
    state: str
    expected_generation: int
    target_generation: int
    old_key_id: str
    new_key_id: str | None
    expires_at: str


class AuthorityRotationAcceptanceResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    acceptance: SignatureEnvelopeV1


def create_app(
    storage: SQLiteStorage | None = None,
    *,
    mcp_allowed_hosts: list[str] | None = None,
    mcp_allowed_origins: list[str] | None = None,
    public_auth_settings: PublicAuthSettings | None = None,
    access_verifier: CloudflareAccessVerifier | None = None,
    oauth_verifier=None,
    panel_auth_settings: PanelAuthSettings | None = None,
    panel_access_verifier: CloudflareAccessVerifier | None = None,
    policy_authority_public_key: bytes | None = None,
    policy_security: PolicyManagerSecuritySettings | None = None,
    project_memory_retention_days: int = 0,
    project_runner_sync: bool = False,
    bms_telemetry_settings: BmsTelemetrySettings | None = None,
    bms_fleet_settings: BmsFleetSettings | None = None,
    enable_local_inventory: bool = False,
    auto_fleet_config: Path | None = None,
) -> FastAPI:
    temp_dir = None
    if storage is None:
        temp_dir = tempfile.TemporaryDirectory(prefix="sentinel-bs-hub-")
        storage = SQLiteStorage(Path(temp_dir.name) / "hub.db")
    storage.initialize()

    resolved_panel_auth_settings = panel_auth_settings or PanelAuthSettings.from_values(
        mode="off"
    )
    resolved_policy_security = policy_security or PolicyManagerSecuritySettings.from_values(
        mode="off"
    )
    if resolved_policy_security.mode == "enabled":
        if resolved_panel_auth_settings.mode != "cloudflare-access":
            raise ValueError("Policy Manager requires panel Cloudflare Access")
        if resolved_policy_security.signing_key_file is None:
            raise ValueError("Policy Manager signing key unavailable")

    authority_key_store: PolicyAuthorityKeyStore | None = None
    authority_keyring_provider = None
    effective_authority_public_key = policy_authority_public_key
    signing_key_file = resolved_policy_security.signing_key_file
    if signing_key_file is not None:
        candidate_store = PolicyAuthorityKeyStore(signing_key_file)
        try:
            _current_public, current_key_id = candidate_store.current_public_binding()
        except AuthorityKeyError as exc:
            if resolved_policy_security.mode == "enabled":
                raise ValueError("Policy Manager signing key invalid") from exc
        else:
            try:
                if storage.get_authority_campaign_state() is None:
                    storage.ensure_authority_state(current_key_id)
                keyring = candidate_store.load(storage)
                canonical_public, _canonical_key_id = keyring.canonical_public_binding()
                if (
                    policy_authority_public_key is not None
                    and policy_authority_public_key != canonical_public
                ):
                    raise ValueError("Policy Manager authority key mismatch")
            except (AuthorityKeyError, ValueError) as exc:
                if isinstance(exc, ValueError) and str(exc) == "Policy Manager authority key mismatch":
                    raise
                raise ValueError("Policy Manager authority key state invalid") from exc
            authority_key_store = candidate_store
            effective_authority_public_key = canonical_public

            def authority_keyring_provider():
                assert authority_key_store is not None
                return authority_key_store.load(storage)

    if authority_keyring_provider is not None:
        enrollment = EnrollmentService(
            storage,
            authority_provider=lambda: authority_keyring_provider().canonical_public_binding(),
        )
    else:
        enrollment = EnrollmentService(
            storage,
            authority_public_key=effective_authority_public_key,
        )

    registry = HostRegistry(storage)
    sessions = AgentSessionRegistry()
    jobs = JobBroker(storage, sessions, registry=registry)
    health_monitor = HealthMonitor(
        storage, jobs.audit, registry, jobs=jobs.store,
        reconcile_jobs=jobs.reconcile_orphaned_jobs,
        project_retention_days=project_memory_retention_days,
    )
    lifecycle_disconnect_tasks: set[asyncio.Task[object]] = set()

    async def _retry_lifecycle_disconnect_finalization(
        host_id: str,
        job_ids: tuple[str, ...] | None,
        created_before: datetime,
    ) -> None:
        delay = 0.05
        while True:
            reconnect_ok = True
            if not sessions.is_connected(host_id):
                try:
                    registry.mark_reconnecting(host_id)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    reconnect_ok = False

            finalization_ok = True
            try:
                if job_ids is None:
                    jobs.fail_disconnect_sensitive_jobs(
                        host_id, created_before=created_before
                    )
                else:
                    jobs.fail_disconnect_sensitive_jobs(host_id, job_ids=job_ids)
            except asyncio.CancelledError:
                raise
            except Exception:
                finalization_ok = False

            if reconnect_ok and finalization_ok:
                return
            await asyncio.sleep(delay)
            delay = min(delay * 2, 5.0)

    def _consume_lifecycle_disconnect_retry(task: asyncio.Task[object]) -> None:
        lifecycle_disconnect_tasks.discard(task)
        if not task.cancelled():
            task.exception()

    def _on_agent_session_removed(host_id: str, _handle: SessionHandle) -> None:
        disconnect_cutoff = datetime.now(UTC)
        retry_needed = False
        try:
            registry.mark_reconnecting(host_id)
        except Exception:
            retry_needed = True

        try:
            job_ids = jobs.active_disconnect_sensitive_job_ids(host_id)
        except Exception:
            job_ids = None
            retry_needed = True
        else:
            if job_ids:
                try:
                    jobs.fail_disconnect_sensitive_jobs(host_id, job_ids=job_ids)
                except Exception:
                    retry_needed = True

        if not retry_needed:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        task = loop.create_task(
            _retry_lifecycle_disconnect_finalization(
                host_id, job_ids, disconnect_cutoff
            )
        )
        lifecycle_disconnect_tasks.add(task)
        task.add_done_callback(_consume_lifecycle_disconnect_retry)

    sessions.set_on_remove(_on_agent_session_removed)
    lifecycle = HostLifecycleService(storage, sessions, jobs.audit, jobs=jobs)
    fleet_update = FleetUpdateCoordinator(lifecycle, storage, jobs)
    policy_recovery_tasks: set[asyncio.Task[object]] = set()

    def _consume_policy_recovery(task: asyncio.Task[object]) -> None:
        policy_recovery_tasks.discard(task)
        if not task.cancelled():
            task.exception()

    if authority_keyring_provider is not None:
        policy_service = PolicyControlService(
            storage,
            sessions,
            None,
            authority_keyring_provider=authority_keyring_provider,
            audit=jobs.audit,
        )
    else:
        policy_service = None

    authority_rotation = (
        AuthorityRotationService(
            storage,
            authority_keyring_provider=authority_keyring_provider,
            policy_control=policy_service,
        )
        if authority_keyring_provider is not None
        else None
    )
    policy_backend = (
        HubPolicyPanelBackend(policy_service, registry)
        if policy_service is not None
        else None
    )
    fleet_config_service = FleetConfigService(storage, policy_service, sessions=sessions)
    download_tickets = DownloadTickets()
    if auto_fleet_config is not None:
        if not auto_fleet_config.is_absolute():
            raise ValueError("automatic OTA requires an absolute approval path")
        if resolved_panel_auth_settings.mode != "cloudflare-access":
            raise ValueError("automatic OTA requires the protected Agent download route")
    mcp_tools = MCPToolService(
        storage, registry, jobs,
        lifecycle=lifecycle,
        download_tickets=download_tickets,
    )
    panel_app = build_panel_app(
        registry=registry,
        jobs=jobs,
        audit=jobs.audit,
        storage=storage,
        policy_security=resolved_policy_security,
        policy_backend=policy_backend,
        fleet_config_service=fleet_config_service,
        operations_service=(
            mcp_tools if resolved_panel_auth_settings.mode == "cloudflare-access" else None
        ),
        lifecycle_service=(
            lifecycle if resolved_panel_auth_settings.mode == "cloudflare-access" else None
        ),
        fleet_update_service=(
            fleet_update if resolved_panel_auth_settings.mode == "cloudflare-access" else None
        ),
        enrollment_service=(
            enrollment if resolved_panel_auth_settings.mode == "cloudflare-access" else None
        ),
        panel_auth_mode=resolved_panel_auth_settings.mode,
        download_tickets=download_tickets,
        health_monitor=health_monitor,
    )
    if resolved_panel_auth_settings.mode == "cloudflare-access":
        panel_app = PanelAuthMiddleware(
            panel_app,
            resolved_panel_auth_settings,
            verifier=panel_access_verifier,
        )
    mcp_server = build_mcp_server(
        mcp_tools,
        allowed_hosts=mcp_allowed_hosts,
        allowed_origins=mcp_allowed_origins,
    )
    mcp_http_app = mcp_server.streamable_http_app()
    if public_auth_settings is not None and public_auth_settings.mode in {"cloudflare-access", "oauth"}:
        mcp_http_app = MCPPublicAuthMiddleware(
            mcp_http_app,
            public_auth_settings,
            verifier=access_verifier,
            oauth_verifier=oauth_verifier,
        )

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI):
        jobs.recover_nonfinal_after_restart()
        storage.recover_inflight_policy_applies()
        health_task = asyncio.create_task(health_monitor.run())
        auto_fleet_task = (
            asyncio.create_task(run_automatic_fleet_updates(
                auto_fleet_config, fleet_update, registry, jobs.audit, download_tickets, DEFAULT_ROOT,
            )) if auto_fleet_config is not None else None
        )
        runner_task = None
        if project_runner_sync:
            from .runner_sync import RunnerSync
            runner_task = asyncio.create_task(RunnerSync(storage, mcp_tools.with_actor("hub:runner-sync"), []).run())
        try:
            async with mcp_server.session_manager.run():
                yield
        finally:
            health_task.cancel()
            if auto_fleet_task is not None:
                auto_fleet_task.cancel()
                await asyncio.gather(auto_fleet_task, return_exceptions=True)
            if runner_task is not None:
                runner_task.cancel()
                await asyncio.gather(runner_task, return_exceptions=True)
            await asyncio.gather(health_task, return_exceptions=True)
            for task in tuple(lifecycle_disconnect_tasks):
                task.cancel()
            if lifecycle_disconnect_tasks:
                await asyncio.gather(*tuple(lifecycle_disconnect_tasks), return_exceptions=True)
            await jobs.cancel_terminal_retries()

    app = FastAPI(
        title="Sentinel_BS Hub",
        version="0.1.0",
        lifespan=lifespan,
        openapi_url=None,
        docs_url=None,
        redoc_url=None,
    )
    app.add_middleware(
        BmsCredentialBoundary, reserve_proxy_peer=(bms_telemetry_settings is not None or bms_fleet_settings is not None),
    )
    app.include_router(build_bms_router(storage, bms_telemetry_settings, bms_fleet_settings, registry))

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        if request.url.path.startswith("/api/"):
            return JSONResponse(
                {"detail": "invalid request"},
                status_code=422,
                headers={"Cache-Control": "no-store"},
            )
        return await request_validation_exception_handler(request, exc)

    app.state.health_monitor = health_monitor
    if temp_dir is not None:
        app.state.temp_storage_dir = temp_dir
    app.state.storage = storage
    app.state.enrollment = enrollment
    app.state.registry = registry
    app.state.sessions = sessions
    app.state.jobs = jobs
    app.state.lifecycle = lifecycle
    app.state.fleet_update = fleet_update
    app.state.mcp_tools = mcp_tools
    app.state.mcp_server = mcp_server
    app.state.public_auth_settings = public_auth_settings
    app.state.oauth_verifier = oauth_verifier
    app.state.panel_auth_settings = resolved_panel_auth_settings
    app.state.policy_security = resolved_policy_security
    app.state.fleet_config_service = fleet_config_service
    app.state.policy_service = policy_service
    app.state.policy_backend = policy_backend
    app.state.authority_key_store = authority_key_store
    app.state.authority_rotation = authority_rotation

    if resolved_panel_auth_settings.mode == "cloudflare-access":
        app.include_router(build_download_router(download_tickets))

    @app.get("/healthz")
    async def healthz() -> dict[str, object]:
        return {
            "ok": True,
            "service": "sentinel-bs-hub",
            "protocol_version": PROTOCOL_VERSION,
        }

    @app.get("/.well-known/oauth-protected-resource/mcp")
    async def oauth_protected_resource_metadata() -> dict[str, object]:
        settings = app.state.public_auth_settings
        if settings is None or settings.mode != "oauth":
            raise HTTPException(status_code=404, detail="not found")
        assert settings.oauth_resource_url is not None
        assert settings.oauth_issuer_url is not None
        return {
            "resource": settings.oauth_resource_url,
            "authorization_servers": [settings.oauth_issuer_url],
            "scopes_supported": list(settings.oauth_scopes),
            "bearer_methods_supported": ["header"],
        }

    @app.get("/api/hosts")
    async def list_hosts(request: Request, response: Response) -> list[dict[str, object]]:
        headers = {"Cache-Control": "no-store"}
        if (
            not enable_local_inventory
            or request.client is None
            or request.client.host not in {"127.0.0.1", "::1"}
        ):
            raise HTTPException(404, "not found", headers=headers)
        response.headers.update(headers)
        return app.state.registry.public_hosts()

    @app.post("/api/enroll", response_model=EnrollmentResponse, status_code=201)
    async def enroll(request: EnrollmentRequest, response: Response) -> EnrollmentResponse:
        try:
            attestation_public_key = (
                _b64u_decode_32(request.attestation_public_key_b64u)
                if request.attestation_public_key_b64u is not None
                else None
            )
            result = app.state.enrollment.enroll(
                request.token,
                request.hostname,
                request.agent_version,
                attestation_public_key=attestation_public_key,
                attestation_key_id=request.attestation_key_id,
            )
        except EnrollmentError as exc:
            raise HTTPException(status_code=401, detail="invalid enrollment token",
                                headers={"Cache-Control": "no-store"}) from exc
        response.headers["Cache-Control"] = "no-store"
        return EnrollmentResponse(
            host_id=result.host_id,
            credential=result.credential,
            authority_public_key_b64u=(
                _b64u_encode(result.authority_public_key)
                if result.authority_public_key is not None
                else None
            ),
            authority_key_id=result.authority_key_id,
        )

    @app.post("/api/trust/migrate", response_model=TrustMigrationResponse)
    async def migrate_trust(request: TrustMigrationRequest) -> TrustMigrationResponse:
        started = time.monotonic()
        now = datetime.now(UTC)
        job_id = f"trust-migrate-{uuid4()}"
        correlation_id = str(uuid4())
        authority_key_id = app.state.enrollment.authority_key_id

        def audit_migration(connection) -> None:
            app.state.jobs.audit.append_in_transaction(
                connection,
                AuditEvent(
                    timestamp=now.isoformat(),
                    actor="root:trust-migration",
                    host_id=request.host_id,
                    operation="trust_migrate",
                    args_summary={
                        "attestation_key_id": request.attestation_key_id,
                        "authority_key_id": authority_key_id,
                    },
                    job_id=job_id,
                    result="success",
                    duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                    correlation_id=correlation_id,
                ),
            )

        try:
            app.state.enrollment.bind_existing_host_trust(
                request.token,
                request.host_id,
                attestation_public_key=_b64u_decode_32(
                    request.attestation_public_key_b64u
                ),
                attestation_key_id=request.attestation_key_id,
                audit_callback=audit_migration,
            )
        except EnrollmentError as exc:
            raise HTTPException(
                status_code=401,
                detail="invalid trust migration token",
            ) from exc
        authority_public_key = app.state.enrollment.authority_public_key
        authority_key_id = app.state.enrollment.authority_key_id
        if authority_public_key is None or authority_key_id is None:
            raise HTTPException(status_code=503, detail="policy authority unavailable")
        return TrustMigrationResponse(
            authority_public_key_b64u=_b64u_encode(authority_public_key),
            authority_key_id=authority_key_id,
        )

    @app.post("/api/credential/recover", response_model=CredentialRecoveryResponse)
    async def recover_credential(
        request: CredentialRecoveryRequest,
        response: Response,
    ) -> CredentialRecoveryResponse:
        started = time.monotonic()
        now = datetime.now(UTC)
        job_id = f"lifecycle-{uuid4()}"
        correlation_id = str(uuid4())

        def audit_recovery(connection) -> None:
            app.state.jobs.audit.append_in_transaction(
                connection,
                AuditEvent(
                    timestamp=now.isoformat(),
                    actor=f"host-root-proof:{request.attestation_key_id}",
                    host_id=request.host_id,
                    operation="credential_recover",
                    args_summary={"attestation_key_id": request.attestation_key_id},
                    job_id=job_id,
                    result="success",
                    duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                    correlation_id=correlation_id,
                ),
            )

        try:
            result = app.state.enrollment.recover_credential(
                request.token,
                request.host_id,
                attestation_key_id=request.attestation_key_id,
                signature=_b64u_decode_64(request.signature_b64u),
                audit_callback=audit_recovery,
            )
        except (EnrollmentError, ValueError) as exc:
            raise HTTPException(
                status_code=401,
                detail="invalid credential recovery",
            ) from exc
        session_closed = await app.state.sessions.close(request.host_id, code=1008)
        if session_closed:
            app.state.registry.mark_reconnecting(request.host_id)
        response.headers["Cache-Control"] = "no-store"
        return CredentialRecoveryResponse(
            host_id=result.host_id,
            credential=result.credential,
        )

    def _trust_rotation_audit_event(
        operation: str, record, envelope: SignatureEnvelopeV1, started: float
    ) -> AuditEvent:
        return AuditEvent(
            timestamp=datetime.now(UTC).isoformat(),
            actor=f"host-root-proof:{envelope.key_id}",
            host_id=record.host_id,
            operation=operation,
            args_summary={
                "rotation_id": record.rotation_id,
                "expected_generation": record.expected_generation,
                "target_generation": record.target_generation,
                "old_key_id": record.expected_key_id,
                "new_key_id": record.target_key_id,
            },
            job_id=f"lifecycle-{uuid4()}",
            result="success",
            duration_ms=max(0, int((time.monotonic() - started) * 1000)),
            correlation_id=record.rotation_id,
        )

    def _trust_rotation_audit_callback(
        operation: str, envelope: SignatureEnvelopeV1, started: float
    ):
        def append(connection, record) -> None:
            app.state.jobs.audit.append_in_transaction(
                connection,
                _trust_rotation_audit_event(operation, record, envelope, started),
            )

        return append

    @app.post("/api/trust/attestation/stage", response_model=AttestationRotationStageResponse)
    async def stage_attestation_rotation(
        request: AttestationRotationMutationRequest,
    ) -> AttestationRotationStageResponse:
        started = time.monotonic()
        try:
            record = app.state.enrollment.stage_attestation_rotation(
                request.token,
                request.envelope,
                audit_callback=_trust_rotation_audit_callback(
                    "trust_rotate_attestation_stage", request.envelope, started
                ),
            )
        except (EnrollmentError, ValueError) as exc:
            raise HTTPException(status_code=401, detail="invalid attestation rotation") from exc
        if record.target_key_id is None or record.activation_nonce is None:
            raise HTTPException(status_code=409, detail="attestation rotation state conflict")
        return AttestationRotationStageResponse(
            rotation_id=record.rotation_id,
            state=record.state,
            expected_generation=record.expected_generation,
            target_generation=record.target_generation,
            old_key_id=record.expected_key_id,
            new_key_id=record.target_key_id,
            activation_nonce_b64u=_b64u_encode(record.activation_nonce),
        )

    @app.post("/api/trust/attestation/activate", response_model=AttestationRotationStateResponse)
    async def activate_attestation_rotation(
        request: AttestationRotationMutationRequest,
    ) -> AttestationRotationStateResponse:
        started = time.monotonic()
        try:
            record = app.state.enrollment.activate_attestation_rotation(
                request.token,
                request.envelope,
                audit_callback=_trust_rotation_audit_callback(
                    "trust_rotate_attestation_activate", request.envelope, started
                ),
            )
        except (EnrollmentError, ValueError) as exc:
            raise HTTPException(status_code=401, detail="invalid attestation rotation") from exc
        return AttestationRotationStateResponse(
            rotation_id=record.rotation_id,
            state=record.state,
            expected_generation=record.expected_generation,
            target_generation=record.target_generation,
            old_key_id=record.expected_key_id,
            new_key_id=record.target_key_id,
        )

    @app.post("/api/trust/attestation/abort", response_model=AttestationRotationStateResponse)
    async def abort_attestation_rotation(
        request: AttestationRotationMutationRequest,
    ) -> AttestationRotationStateResponse:
        started = time.monotonic()
        try:
            record = app.state.enrollment.abort_attestation_rotation(
                request.token,
                request.envelope,
                audit_callback=_trust_rotation_audit_callback(
                    "trust_rotate_abort", request.envelope, started
                ),
            )
        except (EnrollmentError, ValueError) as exc:
            raise HTTPException(status_code=401, detail="invalid attestation rotation") from exc
        return AttestationRotationStateResponse(
            rotation_id=record.rotation_id,
            state=record.state,
            expected_generation=record.expected_generation,
            target_generation=record.target_generation,
            old_key_id=record.expected_key_id,
            new_key_id=record.target_key_id,
        )

    @app.post("/api/trust/attestation/status", response_model=AttestationRotationStateResponse)
    async def attestation_rotation_status(
        request: AttestationRotationStatusRequest,
    ) -> AttestationRotationStateResponse:
        try:
            record = app.state.enrollment.attestation_rotation_status(
                request.rotation_id, request.envelope
            )
        except (EnrollmentError, ValueError) as exc:
            raise HTTPException(status_code=401, detail="invalid attestation rotation") from exc
        return AttestationRotationStateResponse(
            rotation_id=record.rotation_id,
            state=record.state,
            expected_generation=record.expected_generation,
            target_generation=record.target_generation,
            old_key_id=record.expected_key_id,
            new_key_id=record.target_key_id,
        )

    @app.post("/api/trust/authority/stage", response_model=AuthorityRotationStageResponse)
    async def stage_authority_rotation(
        request: AuthorityRotationMutationRequest,
        response: Response,
    ) -> AuthorityRotationStageResponse:
        started = time.monotonic()
        response.headers["Cache-Control"] = "no-store"
        try:
            if app.state.authority_rotation is None:
                raise AuthorityRotationError("invalid authority rotation")
            rotation_id, _ = parse_authority_rotation_token(request.token)
            authorization = app.state.authority_rotation.stage(
                request.token,
                request.envelope,
                audit_callback=_trust_rotation_audit_callback(
                    "trust_rotate_authority_stage", request.envelope, started
                ),
            )
            record = app.state.storage.get_authority_rotation(rotation_id)
            if record is None:
                raise AuthorityRotationError("invalid authority rotation")
        except (AuthorityRotationError, ValueError) as exc:
            raise HTTPException(
                status_code=401,
                detail="invalid authority rotation",
                headers={"Cache-Control": "no-store"},
            ) from exc
        return AuthorityRotationStageResponse(authorization=authorization)

    @app.post("/api/trust/authority/activate", response_model=AuthorityRotationStateResponse)
    async def activate_authority_rotation(
        request: AuthorityRotationMutationRequest,
        response: Response,
    ) -> AuthorityRotationStateResponse:
        started = time.monotonic()
        response.headers["Cache-Control"] = "no-store"
        try:
            if app.state.authority_rotation is None:
                raise AuthorityRotationError("invalid authority rotation")
            record = app.state.authority_rotation.activate(
                request.token,
                request.envelope,
                audit_callback=_trust_rotation_audit_callback(
                    "trust_rotate_authority_activate", request.envelope, started
                ),
            )
        except (AuthorityRotationError, ValueError) as exc:
            raise HTTPException(
                status_code=401,
                detail="invalid authority rotation",
                headers={"Cache-Control": "no-store"},
            ) from exc
        return AuthorityRotationStateResponse(
            rotation_id=record.rotation_id,
            state=record.state,
            expected_generation=record.expected_generation,
            target_generation=record.target_generation,
            old_key_id=record.expected_key_id,
            new_key_id=record.target_key_id,
            expires_at=record.expires_at.isoformat(),
        )

    @app.post("/api/trust/authority/abort", response_model=AuthorityRotationStateResponse)
    async def abort_authority_rotation(
        request: AuthorityRotationMutationRequest,
        response: Response,
    ) -> AuthorityRotationStateResponse:
        started = time.monotonic()
        response.headers["Cache-Control"] = "no-store"
        try:
            if app.state.authority_rotation is None:
                raise AuthorityRotationError("invalid authority rotation")
            record = app.state.authority_rotation.abort(
                request.token,
                request.envelope,
                audit_callback=_trust_rotation_audit_callback(
                    "trust_rotate_abort", request.envelope, started
                ),
            )
        except (AuthorityRotationError, ValueError) as exc:
            raise HTTPException(
                status_code=401,
                detail="invalid authority rotation",
                headers={"Cache-Control": "no-store"},
            ) from exc
        return AuthorityRotationStateResponse(
            rotation_id=record.rotation_id,
            state=record.state,
            expected_generation=record.expected_generation,
            target_generation=record.target_generation,
            old_key_id=record.expected_key_id,
            new_key_id=record.target_key_id,
            expires_at=record.expires_at.isoformat(),
        )

    @app.post("/api/trust/authority/status", response_model=AuthorityRotationStateResponse)
    async def authority_rotation_status(
        request: AuthorityRotationStatusRequest,
        response: Response,
    ) -> AuthorityRotationStateResponse:
        response.headers["Cache-Control"] = "no-store"
        try:
            if app.state.authority_rotation is None:
                raise AuthorityRotationError("invalid authority rotation")
            record = app.state.authority_rotation.status(
                request.rotation_id, request.envelope
            )
        except (AuthorityRotationError, ValueError) as exc:
            raise HTTPException(
                status_code=401,
                detail="invalid authority rotation",
                headers={"Cache-Control": "no-store"},
            ) from exc
        return AuthorityRotationStateResponse(
            rotation_id=record.rotation_id,
            state=record.state,
            expected_generation=record.expected_generation,
            target_generation=record.target_generation,
            old_key_id=record.expected_key_id,
            new_key_id=record.target_key_id,
            expires_at=record.expires_at.isoformat(),
        )

    @app.post("/api/trust/authority/accept", response_model=AuthorityRotationAcceptanceResponse)
    async def authority_rotation_accept(
        request: AuthorityRotationStatusRequest,
        response: Response,
    ) -> AuthorityRotationAcceptanceResponse:
        response.headers["Cache-Control"] = "no-store"
        try:
            if app.state.authority_rotation is None:
                raise AuthorityRotationError("invalid authority rotation")
            acceptance = await app.state.authority_rotation.accept(
                request.rotation_id, request.envelope
            )
        except (AuthorityRotationError, ValueError) as exc:
            raise HTTPException(
                status_code=401,
                detail="invalid authority rotation",
                headers={"Cache-Control": "no-store"},
            ) from exc
        return AuthorityRotationAcceptanceResponse(acceptance=acceptance)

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
                    if connected_host_id is None:
                        raw = await asyncio.wait_for(
                            websocket.receive_text(), timeout=_AGENT_HELLO_TIMEOUT_SECONDS
                        )
                        if len(raw.encode("utf-8")) > _AGENT_HELLO_MAX_BYTES:
                            await websocket.close(code=1008)
                            return
                    else:
                        raw = await websocket.receive_text()
                    message = Envelope.model_validate_json(raw)
                except (TimeoutError, ValidationError):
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
                        or host.status in {HostStatus.DISABLED, HostStatus.REVOKED}
                        or not hmac.compare_digest(
                            secret_hash(credential), host.credential_hash
                        )
                    ):
                        await websocket.close(code=1008)
                        return

                    connected_host_id = message.host_id
                    offered = tuple(hello.control_features)
                    offered_set = frozenset(offered)
                    negotiated_features = frozenset()

                    linux_allowed = frozenset({
                        "policy_manager_v1",
                        "lifecycle_download_v1",
                    })
                    if (
                        offered
                        and offered[0] == "policy_manager_v1"
                        and len(offered) == len(offered_set)
                        and offered_set <= linux_allowed
                    ):
                        negotiated_features = frozenset({"policy_manager_v1"})
                        if hello.runtime_config_read:
                            negotiated_features |= {
                                "runtime_config_read_v1",
                                "runtime_config_save_v1",
                            }
                        if (
                            "lifecycle_download_v1" in offered_set
                            and "lifecycle_update" in hello.capabilities
                        ):
                            negotiated_features |= {"lifecycle_download_v1"}
                        if hello.job_progress:
                            negotiated_features |= {"job_progress_v1"}

                    windows_allowed = frozenset({
                        "windows_runtime_config_v1",
                        "windows_runtime_config_save_v1",
                        "lifecycle_download_v1",
                    })
                    if (
                        offered
                        and offered[0] == "windows_runtime_config_v1"
                        and len(offered) == len(offered_set)
                        and offered_set <= windows_allowed
                    ):
                        negotiated_features = frozenset({
                            "windows_runtime_config_v1",
                            "runtime_config_read_v1",
                        })
                        if hello.windows_managed_config:
                            negotiated_features |= {"windows_managed_config_v1"}
                        if "windows_runtime_config_save_v1" in offered_set:
                            negotiated_features |= {"runtime_config_save_v1"}
                        if (
                            "lifecycle_download_v1" in offered_set
                            and "lifecycle_update" in hello.capabilities
                        ):
                            negotiated_features |= {"lifecycle_download_v1"}
                        if hello.job_progress:
                            negotiated_features |= {"job_progress_v1"}
                    if hello.host_admin_support and negotiated_features.intersection(
                        {"policy_manager_v1", "windows_managed_config_v1"}
                    ):
                        negotiated_features |= {"host_admin_v1"}
                    try:
                        session_handle = app.state.sessions.connect(
                            connected_host_id,
                            websocket,
                            control_features=negotiated_features,
                        )
                    except SessionAlreadyConnected:
                        await websocket.close(code=1013)
                        return
                    app.state.registry.mark_online(connected_host_id, hello)
                    if "policy_manager_v1" in negotiated_features:
                        ack_features = ["policy_manager_v1"]
                        if "job_progress_v1" in negotiated_features:
                            ack_features.append("job_progress_v1")
                        pong_payload = HelloAckPayloadV1(
                            control_features=ack_features
                        ).model_dump(mode="json")
                    elif "windows_runtime_config_v1" in negotiated_features:
                        pong_payload = {"windows_runtime_config_v1": True}
                        if "windows_managed_config_v1" in negotiated_features:
                            pong_payload["windows_managed_config_v1"] = True
                        if "job_progress_v1" in negotiated_features:
                            pong_payload["job_progress_v1"] = True
                    else:
                        pong_payload = {}
                    await websocket.send_text(
                        Envelope.new(
                            MessageType.PONG,
                            host_id=connected_host_id,
                            payload=pong_payload,
                        ).model_dump_json()
                    )
                    if "policy_manager_v1" in negotiated_features and app.state.policy_service is not None:
                        assert session_handle is not None
                        recovery = asyncio.create_task(
                            _reconcile_policy_unknown_with_retries(
                                app.state.policy_service,
                                app.state.sessions,
                                connected_host_id,
                                session_handle,
                            )
                        )
                        policy_recovery_tasks.add(recovery)
                        recovery.add_done_callback(_consume_policy_recovery)
                    continue

                current_host = app.state.storage.get_host(connected_host_id)
                if (
                    current_host is None
                    or current_host.status in {HostStatus.DISABLED, HostStatus.REVOKED}
                ):
                    await websocket.close(code=1008)
                    return

                # A Hub-side send failure can fence the session registry before the
                # peer observes the transport close. Never let that orphaned socket
                # continue mutating heartbeat, telemetry or job state.
                if (
                    session_handle is None
                    or not app.state.sessions.is_current(
                        connected_host_id, session_handle
                    )
                ):
                    await websocket.close(code=1008)
                    return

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
                        heartbeat = HeartbeatPayload.model_validate(message.payload)
                    except ValidationError:
                        await websocket.close(code=1008)
                        return
                    app.state.registry.heartbeat(connected_host_id, heartbeat)
                    continue

                if message.message_type is MessageType.JOB_ACK:
                    try:
                        app.state.jobs.handle_ack(message)
                    except JobProtocolError:
                        await websocket.close(code=1008)
                        return
                    continue

                if message.message_type is MessageType.JOB_PROGRESS:
                    if (
                        session_handle is None
                        or not app.state.sessions.supports(
                            connected_host_id, "job_progress_v1"
                        )
                    ):
                        await websocket.close(code=1008)
                        return
                    try:
                        app.state.jobs.handle_progress(message)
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

                if message.message_type is MessageType.POLICY_APPLY_RESULT:
                    if session_handle is None or not app.state.sessions.supports(
                        connected_host_id, "policy_manager_v1"
                    ):
                        await websocket.close(code=1008); return
                    try:
                        result = PolicyApplyResultPayloadV1.model_validate(message.payload)
                    except ValidationError:
                        await websocket.close(code=1008); return
                    if not app.state.sessions.resolve_policy_apply(connected_host_id, session_handle, result):
                        await websocket.close(code=1008); return
                    continue

                if message.message_type is MessageType.POLICY_STATE_ATTESTATION:
                    if session_handle is None or not app.state.sessions.supports(
                        connected_host_id, "policy_manager_v1"
                    ):
                        await websocket.close(code=1008)
                        return
                    try:
                        attestation = PolicyStateAttestationPayloadV1.model_validate(
                            message.payload
                        )
                    except ValidationError:
                        await websocket.close(code=1008)
                        return
                    if not app.state.sessions.resolve_policy_state(
                        connected_host_id, session_handle, attestation
                    ):
                        await websocket.close(code=1008)
                        return
                    continue

                if message.message_type is MessageType.RUNTIME_CONFIG:
                    if session_handle is None or not app.state.sessions.supports(
                        connected_host_id, "runtime_config_read_v1"
                    ):
                        await websocket.close(code=1008)
                        return
                    try:
                        runtime_config = RuntimeConfigPayloadV1.model_validate(message.payload)
                    except ValidationError:
                        await websocket.close(code=1008)
                        return
                    if not app.state.sessions.resolve_runtime_config(
                        connected_host_id, session_handle, runtime_config
                    ):
                        await websocket.close(code=1008)
                        return
                    continue

                if message.message_type is MessageType.RUNTIME_CONFIG_SAVE_RESULT:
                    if session_handle is None or not app.state.sessions.supports(
                        connected_host_id, "runtime_config_save_v1"
                    ):
                        await websocket.close(code=1008)
                        return
                    try:
                        runtime_config_save = RuntimeConfigSaveResultPayloadV1.model_validate(message.payload)
                    except ValidationError:
                        await websocket.close(code=1008)
                        return
                    if not app.state.sessions.resolve_runtime_config_save(
                        connected_host_id, session_handle, runtime_config_save
                    ):
                        await websocket.close(code=1008)
                        return
                    continue

                await websocket.close(code=1008)
                return
        except WebSocketDisconnect:
            pass
        finally:
            if connected_host_id is not None and session_handle is not None:
                app.state.sessions.disconnect(connected_host_id, session_handle)

    # Mount the read-only panel before the MCP catch-all so /panel remains
    # isolated from the MCP child application.
    app.mount("/panel", panel_app, name="panel")

    # Keep this catch-all mount last so FastAPI HTTP/WebSocket routes above
    # retain priority. The child itself owns the exact /mcp route, which avoids
    # Starlette's /mcp -> /mcp/ redirect behavior.
    app.mount("/", mcp_http_app, name="mcp")

    return app
