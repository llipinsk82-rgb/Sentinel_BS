from __future__ import annotations

import json
import hashlib
import asyncio
import logging
import secrets
import yaml
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol, Sequence
from urllib.parse import parse_qsl

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError
from starlette.templating import Jinja2Templates

from sentinel_bs_shared.policy_control import AgentConfigV1, PolicyDocumentV1, normalize_posix_path, sha256_digest
from sentinel_bs_shared.lifecycle import LifecycleDownloadV1

from ..audit import AuditEvent
from ..broker import JobDispatchError
from ..fleet_config import FleetConfigService, HostOverrides, WindowsHostOverrides, compile_config
from ..host_update import HostUpdateError, prepare_host_update, package_download
from ..fleet_update import FleetUpdateError, FleetUpdateItem
from ..update_verification import verify_update
from datetime import UTC, datetime
from ..jobs import JobRecord, JobStatus
from ..mcp_tools import MCPToolError
from ..policy_control import PolicyControlUnavailable, PolicyRollbackCompatibilityError
from ..sessions import SessionUnavailable
from .agent_downloads import DEFAULT_ROOT, DownloadTickets, install_command, load_packages, published_release_id, staged_linux_archive_sha256, staged_windows_bundle_sha256, verified
from .config_editor import (
    ConfigEditorError,
    build_config_summary,
    parse_config_yaml,
    render_annotated_config,
)
from .policy_security import (
    PolicyManagerSecuritySettings,
    PolicySecurityError,
    issue_csrf_token,
    verify_csrf_request,
    verify_origin_request,
)
from .operations import (
    MUTATING_OPERATIONS,
    OPERATION_CAPABILITIES,
    OPERATION_EXAMPLES,
    OPERATIONS,
    PanelOperationsError,
    build_typed_payload,
    dispatch_operation,
    is_mutating_operation,
    issue_operations_csrf,
    parse_payload,
    verify_operations_csrf,
)
from sentinel_bs_shared.protocol import WindowsRuntimeConfigV1, WindowsManagedRuntimeConfigV1
from sentinel_bs_shared.windows_config import parse_windows_config_yaml, render_windows_config_yaml, windows_config_digest

from .editor_review import (
    complete_windows_draft, editor_diff, editor_profile_templates,
    editor_token, full_config_overrides, verify_editor_token,
    editor_profile_key, editor_profile_label,
)

from .policy_views import (
    POLICY_DOMAINS,
    PolicyApplyView,
    PolicyPanelSnapshot,
    PolicyReviewView,
)
from .views import build_activity_rows, build_audit_rows, build_dashboard_view, build_host_view, build_job_rows

_PANEL_DIR = Path(__file__).resolve().parent


def _template_context(request: Request) -> dict[str, object]:
    return {
        "panel_base": request.scope.get("root_path", "").rstrip("/"),
        "operations_enabled": getattr(request.app.state, "operations_service", None) is not None,
        "policy_available": getattr(request.app.state, "policy_backend", None) is not None,
        "lifecycle_available": getattr(request.app.state, "lifecycle_service", None) is not None,
        "enrollment_available": getattr(request.app.state, "enrollment_service", None) is not None,
        "health_alerts_available": getattr(request.app.state, "health_monitor", None) is not None,
    }


_TEMPLATES = Jinja2Templates(
    directory=_PANEL_DIR / "templates",
    context_processors=[_template_context],
)
_HOST_OPERATION_SECTIONS: dict[str, tuple[str, ...]] = {
    "operations": ("host_capabilities", "host_exec", "host_script_run"),
    "files": ("host_read", "host_edit"),
    "services": ("host_service",),
    "git": ("host_git",),
}
_HOST_OPERATION_TITLES = {
    "operations": "Operations",
    "files": "Files",
    "services": "Services",
    "git": "Git",
}
_TRUSTED_OPERATION_SECTIONS = {
    "host_read": "files",
    "host_edit": "files",
    "host_service": "services",
    "host_git": "git",
}


@dataclass(frozen=True, slots=True)
class ScopedPolicyConstraints:
    available: bool
    reason: str | None = None
    file_paths: tuple[tuple[str, str], ...] = ()
    service_rules: tuple[tuple[str, str, tuple[str, ...]], ...] = ()
    git_actions: tuple[str, ...] = ()

    @property
    def service_actions(self) -> tuple[str, ...]:
        return tuple(sorted({action for _, _, actions in self.service_rules for action in actions}))


def _agent_restart_alias(host: dict) -> str:
    telemetry = host.get("telemetry")
    if isinstance(telemetry, dict) and str(telemetry.get("os_name") or "").casefold() == "windows":
        return "sentinelbs"
    return "sentinel-agent"


def _host_has_active_jobs(jobs, host_id: str) -> bool:
    reader = getattr(jobs, "host_has_active_jobs", None)
    return bool(reader(host_id)) if callable(reader) else False


_ALLOWED_AUDIT_OPERATIONS = frozenset({"job_cancel", "health_alert", "exec", "script_run", "read", "edit", "service", "git", "host_revoke", "lifecycle_update", "fleet_auto_update", "credential_recover", "trust_rotate_attestation_stage", "trust_rotate_attestation_activate", "trust_rotate_abort", "policy_apply", "policy_reconcile_unknown", "policy_acknowledge_reconciled", "policy_resolve_reconciled_conflict"})
_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
        "base-uri 'self'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}
logger = logging.getLogger(__name__)


def _with_security_headers(response):
    for name, value in _SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response


class RegistryReader(Protocol):
    def public_hosts(self) -> list[dict[str, object]]: ...


class JobReader(Protocol):
    def list_recent(self, *, host_id: str | None = None, limit: int = 50) -> list[JobRecord]: ...
    def progress_history(self, job_id: str, *, limit: int = 32): ...
    async def cancel(self, job_id: str): ...


class AuditReader(Protocol):
    def append(self, event: AuditEvent) -> None: ...

    def recent(
        self,
        *,
        host_id: str | None = None,
        operation: str | None = None,
        limit: int = 100,
    ) -> list[AuditEvent]: ...


class EnrollmentIssuer(Protocol):
    def create_token(self, ttl_seconds: int = 600) -> str: ...


class HostLifecycle(Protocol):
    async def revoke_host(self, host_id: str, *, actor: str) -> bool: ...

    def supports_download(self, host_id: str) -> bool: ...

    async def update_host(
        self,
        host_id: str,
        *,
        release_id: str,
        archive_sha256: str,
        actor: str,
        download: LifecycleDownloadV1 | None = None,
    ): ...


class PolicyPanelBackend(Protocol):
    async def snapshot(
        self, host_id: str, *, allow_runtime_config: bool = False
    ) -> PolicyPanelSnapshot: ...

    async def review(
        self,
        host_id: str,
        desired: PolicyDocumentV1,
        actor: str,
    ) -> PolicyReviewView: ...

    async def get_review(self, review_id: str) -> PolicyReviewView | None: ...

    async def apply(
        self,
        host_id: str,
        review_id: str,
        actor: str,
        *,
        confirmation_token: str | None = None,
    ) -> PolicyApplyView: ...

    async def acknowledge(self, host_id: str, apply_id: str, actor: str) -> bool: ...


def _request_subject(request: Request) -> str:
    value = request.scope.get("sentinel_bs.panel_subject")
    return value if isinstance(value, str) else ""


def _editor_proxmox(host: dict[str, object] | None) -> bool:
    return bool(host and _fleet_platform_for_host(host) == "linux"
                and str(host.get("label") or "").casefold() == "proxmox")


def _fleet_platform_for_host(host: dict[str, object]) -> str | None:
    telemetry = host.get("telemetry")
    if not isinstance(telemetry, dict):
        return None
    os_name = telemetry.get("os_name")
    if not isinstance(os_name, str) or not os_name.strip():
        return None
    normalized = os_name.casefold()
    if normalized.startswith("windows"):
        return "windows"
    if "linux" in normalized:
        return "linux"
    return None


def _owner_actions_allowed(request: Request) -> bool:
    subject = _request_subject(request)
    if not subject:
        return False
    try:
        request.app.state.policy_security.require_owner(subject)
    except PolicySecurityError:
        return False
    return True


def _origin_headers(request: Request) -> list[bytes]:
    return [value for key, value in request.scope.get("headers", []) if key.lower() == b"origin"]


async def _urlencoded_fields(request: Request) -> dict[str, list[str]]:
    content_type = request.headers.get("content-type", "")
    if not content_type.lower().startswith("application/x-www-form-urlencoded"):
        raise HTTPException(status_code=400, detail="invalid form")
    body = await request.body()
    if len(body) > 1_048_576:
        raise HTTPException(status_code=413, detail="form too large")
    try:
        text = body.decode("utf-8", "strict")
        pairs = parse_qsl(
            text,
            keep_blank_values=True,
            strict_parsing=False,
            max_num_fields=64,
            encoding="utf-8",
            errors="strict",
        )
    except (UnicodeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="invalid form") from exc
    fields: dict[str, list[str]] = {}
    for key, value in pairs:
        fields.setdefault(key, []).append(value)
    return fields


def _one_field(fields: dict[str, list[str]], name: str, *, required: bool = True) -> str:
    values = fields.get(name, [])
    if len(values) != 1 or (required and not values[0]):
        raise HTTPException(status_code=400, detail="invalid form")
    return values[0]


def _mutation_actor(
    request: Request,
    fields: dict[str, list[str]],
    security: PolicyManagerSecuritySettings,
) -> str:
    subject = _request_subject(request)
    try:
        verify_csrf_request(
            security,
            subject=subject,
            origins=_origin_headers(request),
            tokens=fields.get("csrf_token", []),
        )
        return security.require_owner(subject)
    except PolicySecurityError as exc:
        raise HTTPException(status_code=403, detail="forbidden") from exc


def _owner_mutation_actor(
    request: Request, security: PolicyManagerSecuritySettings
) -> str:
    subject = _request_subject(request)
    try:
        verify_origin_request(security, origins=_origin_headers(request))
        return security.require_owner(subject)
    except PolicySecurityError as exc:
        raise HTTPException(status_code=403, detail="forbidden") from exc


def _clamped_limit(request: Request, *, default: int = 100) -> int:
    raw = request.query_params.get("limit")
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="invalid limit") from exc
    return max(1, min(value, 500))


def _host_names(hosts: Sequence[dict[str, object]]) -> dict[str, str]:
    names: dict[str, str] = {}
    for host in hosts:
        host_id = str(host.get("host_id") or "")
        label = host.get("label")
        hostname = str(host.get("hostname") or host_id)
        names[host_id] = str(label) if label not in {None, ""} else hostname
    return names


def _find_host(hosts: Sequence[dict[str, object]], host_id: str) -> dict[str, object] | None:
    return next((host for host in hosts if host.get("host_id") == host_id), None)


def _job_rows(
    jobs: JobReader,
    hosts: Sequence[dict[str, object]],
    *,
    host_id: str | None,
    status: str | None,
    limit: int,
):
    if status is not None and status not in {item.value for item in JobStatus}:
        raise HTTPException(status_code=400, detail="unsupported job status")
    records = jobs.list_recent(host_id=host_id, limit=limit)
    if status is not None:
        records = [record for record in records if record.status.value == status]
    batch_reader = getattr(jobs, "progress_histories", None)
    progress_reader = getattr(jobs, "progress_history", None)
    if callable(batch_reader):
        progress = batch_reader(
            [record.job_id for record in records], limit_per_job=32
        )
    else:
        progress = {
            record.job_id: (
                progress_reader(record.job_id, limit=32)
                if callable(progress_reader)
                else []
            )
            for record in records
        }
    return build_job_rows(records, _host_names(hosts), progress_by_job=progress)


def _audit_rows(
    audit: AuditReader,
    hosts: Sequence[dict[str, object]],
    *,
    host_id: str | None,
    operation: str | None,
    limit: int,
):
    if operation is not None and operation not in _ALLOWED_AUDIT_OPERATIONS:
        raise HTTPException(status_code=400, detail="unsupported audit operation")
    events = audit.recent(host_id=host_id, operation=operation, limit=limit)
    return build_audit_rows(events, _host_names(hosts))


def _activity_failures_only(request: Request) -> bool:
    raw = request.query_params.get("failures")
    if raw in {None, "", "0"}:
        return False
    if raw == "1":
        return True
    raise HTTPException(status_code=400, detail="invalid failures filter")


def _activity_rows(
    jobs: JobReader,
    audit: AuditReader,
    hosts: Sequence[dict[str, object]],
    *,
    host_id: str | None,
    failures_only: bool,
    limit: int,
):
    records = jobs.list_recent(host_id=host_id, limit=limit)
    events = audit.recent(host_id=host_id, operation=None, limit=limit)
    return build_activity_rows(
        records,
        events,
        _host_names(hosts),
        failures_only=failures_only,
    )[:limit]


def _host_capabilities(host: dict[str, object]) -> frozenset[str]:
    raw = host.get("capabilities")
    if not isinstance(raw, list):
        return frozenset()
    return frozenset(value for value in raw if isinstance(value, str))


def _windows_config_mode(backend, host_id: str) -> str | None:
    """Display live, negotiated runtime config support; never grant access."""
    sessions = getattr(getattr(backend, "service", None), "sessions", None)
    supports = getattr(sessions, "supports", None)
    if not callable(supports) or not supports(host_id, "windows_runtime_config_v1"):
        return None
    return "write" if supports(host_id, "runtime_config_save_v1") else "read"


def _nav_policy_features(snapshot: PolicyPanelSnapshot | None) -> frozenset[str]:
    if snapshot is None or snapshot.policy is None:
        return frozenset()
    return frozenset(
        feature
        for feature in ("files", "services", "git")
        if bool(getattr(snapshot.policy.features, feature))
    )


def _policy_constraints(snapshot: PolicyPanelSnapshot | None, section: str) -> ScopedPolicyConstraints | None:
    if section == "operations":
        return None
    if snapshot is None or snapshot.policy is None:
        reason = (
            snapshot.read_only_reason
            if snapshot is not None and snapshot.read_only_reason
            else "Trusted policy state unavailable"
        )
        return ScopedPolicyConstraints(available=False, reason=reason)
    policy = snapshot.policy
    if section in {"files", "services", "git"} and not bool(getattr(policy.features, section)):
        return ScopedPolicyConstraints(
            available=False,
            reason=f"{_HOST_OPERATION_TITLES[section]} disabled by trusted policy",
        )
    paths = tuple((rule.path, rule.access) for rule in policy.file_ops.paths)
    services = tuple(
        (name, rule.unit, tuple(rule.actions))
        for name, rule in sorted(policy.services.items())
    )
    git_actions = ("status", "diff", "log", "rev-parse")
    if any(access == "rw" for _, access in paths):
        git_actions += ("add", "commit", "apply-patch")
    return ScopedPolicyConstraints(
        available=True,
        file_paths=paths,
        service_rules=services,
        git_actions=git_actions,
    )


def _host_section_operations(
    host: dict[str, object],
    section: str,
    *,
    constraints: ScopedPolicyConstraints | None = None,
) -> tuple[str, ...]:
    candidates = _HOST_OPERATION_SECTIONS.get(section)
    if candidates is None:
        raise HTTPException(status_code=404, detail="unknown host section")
    capabilities = _host_capabilities(host)
    operations = tuple(
        operation
        for operation in candidates
        if OPERATION_CAPABILITIES.get(operation) is None
        or OPERATION_CAPABILITIES[operation] in capabilities
    )
    if section == "operations":
        return operations
    if constraints is None or not constraints.available:
        return ()
    if section == "files":
        has_paths = bool(constraints.file_paths)
        has_write = any(access == "rw" for _, access in constraints.file_paths)
        return tuple(
            operation
            for operation in operations
            if (operation == "host_read" and has_paths)
            or (operation == "host_edit" and has_write)
        )
    if section == "services":
        return operations if constraints.service_rules else ()
    if section == "git":
        return operations if constraints.git_actions and constraints.file_paths else ()
    return operations


def _path_matches_policy(
    value: object,
    paths: tuple[tuple[str, str], ...],
    *,
    write: bool,
) -> bool:
    if not isinstance(value, str):
        return False
    try:
        candidate = normalize_posix_path(value)
    except ValueError:
        return False
    for root, access in paths:
        if write and access != "rw":
            continue
        prefix = root.rstrip("/")
        if root == "/" or candidate == root or candidate.startswith(prefix + "/"):
            return True
    return False


def _validate_scoped_payload(
    *,
    section: str,
    operation: str,
    payload: dict[str, object],
    constraints: ScopedPolicyConstraints | None,
) -> None:
    if section == "operations":
        return
    if constraints is None or not constraints.available:
        raise HTTPException(status_code=400, detail="trusted policy state unavailable")
    if section == "files":
        path = payload.get("path")
        if operation == "host_read":
            if not _path_matches_policy(path, constraints.file_paths, write=False):
                raise HTTPException(status_code=400, detail="operation outside trusted policy")
            return
        if operation == "host_edit":
            edit_mode = payload.get("operation")
            source_requires_write = edit_mode != "copy"
            if not _path_matches_policy(
                path, constraints.file_paths, write=source_requires_write
            ):
                raise HTTPException(status_code=400, detail="operation outside trusted policy")
            if edit_mode in {"copy", "move"}:
                if not _path_matches_policy(
                    payload.get("destination"), constraints.file_paths, write=True
                ):
                    raise HTTPException(status_code=400, detail="operation outside trusted policy")
            if edit_mode == "delete":
                if not _path_matches_policy(
                    payload.get("backup_path"), constraints.file_paths, write=True
                ):
                    raise HTTPException(status_code=400, detail="operation outside trusted policy")
            return
        raise HTTPException(status_code=400, detail="operation outside trusted policy")
    if section == "services":
        service = payload.get("service")
        action = payload.get("action")
        allowed = {name: set(actions) for name, _, actions in constraints.service_rules}
        if not isinstance(service, str) or not isinstance(action, str) or action not in allowed.get(service, set()):
            raise HTTPException(status_code=400, detail="operation outside trusted policy")
        return
    if section == "git":
        action = payload.get("operation")
        if not isinstance(action, str) or action not in constraints.git_actions:
            raise HTTPException(status_code=400, detail="operation outside trusted policy")
        read_only = action in {"status", "diff", "log", "rev-parse"}
        if not _path_matches_policy(
            payload.get("path"), constraints.file_paths, write=not read_only
        ):
            raise HTTPException(status_code=400, detail="operation outside trusted policy")


def build_panel_app(
    *,
    registry: RegistryReader,
    jobs: JobReader,
    audit: AuditReader,
    storage,
    policy_security: PolicyManagerSecuritySettings | None = None,
    policy_backend: PolicyPanelBackend | None = None,
    operations_service=None,
    lifecycle_service: HostLifecycle | None = None,
    fleet_update_service=None,
    fleet_config_service: FleetConfigService | None = None,
    enrollment_service: EnrollmentIssuer | None = None,
    panel_auth_mode: str = "off",
    agent_download_root: Path = DEFAULT_ROOT,
    download_tickets: DownloadTickets | None = None,
    health_monitor=None,
) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.registry = registry
    app.state.jobs = jobs
    app.state.audit = audit
    app.state.storage = storage
    app.state.health_monitor = health_monitor
    app.state.policy_security = policy_security or PolicyManagerSecuritySettings.from_values(mode="off")
    app.state.policy_backend = policy_backend
    app.state.operations_service = operations_service
    app.state.lifecycle_service = lifecycle_service
    app.state.fleet_update_service = fleet_update_service
    app.state.fleet_config_service = fleet_config_service
    app.state.enrollment_service = enrollment_service
    app.state.fleet_update_tasks = set()
    app.state.fleet_update_last = None
    def agent_release_id():
        return published_release_id(load_packages(agent_download_root))

    tickets = download_tickets if download_tickets is not None else DownloadTickets()
    app.state.panel_auth_mode = panel_auth_mode
    app.state.operations_csrf_secret = secrets.token_bytes(32) if operations_service is not None else b""
    app.state.lifecycle_csrf_secret = secrets.token_bytes(32) if lifecycle_service is not None else b""
    app.state.enrollment_csrf_secret = secrets.token_bytes(32) if enrollment_service is not None else b""
    app.mount("/static", StaticFiles(directory=_PANEL_DIR / "static"), name="static")

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response = _with_security_headers(response)
        if not request.url.path.startswith("/static/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(404)
    async def not_found(request: Request, exc):
        response = _TEMPLATES.TemplateResponse(
            request,
            "error.html",
            {"title": "Not found", "message": "Host not found" if "/hosts/" in request.url.path else "Page not found"},
            status_code=404,
        )
        return _with_security_headers(response)

    @app.exception_handler(400)
    async def bad_request(request: Request, exc):
        response = _TEMPLATES.TemplateResponse(
            request,
            "error.html",
            {"title": "Bad request", "message": "Invalid panel filter"},
            status_code=400,
        )
        return _with_security_headers(response)

    @app.exception_handler(Exception)
    async def server_error(request: Request, exc):
        logger.exception("panel request failed")
        response = _TEMPLATES.TemplateResponse(
            request,
            "error.html",
            {"title": "Error", "message": "Panel data is temporarily unavailable"},
            status_code=500,
        )
        return _with_security_headers(response)

    async def _v6_dashboard_context(request: Request) -> dict[str, object]:
        # Inspect only the selected host's trusted policy, never grant tools
        # from untrusted agent-advertised capabilities alone.
        hosts = registry.public_hosts()
        packages = load_packages(agent_download_root)
        view = build_dashboard_view(hosts, jobs.list_recent(limit=100), packages=packages)
        requested = request.query_params.get("host", "")
        focus = next((h for h in view.hosts if h.host_id == requested), None)
        if focus is None:
            focus = next((h for h in view.hosts if h.status == "online"), None)
        if focus is None and view.hosts:
            focus = view.hosts[0]
        owner = _owner_actions_allowed(request)
        operations_enabled = owner and app.state.operations_service is not None
        trusted_features: frozenset[str] = frozenset()
        if operations_enabled and focus is not None:
            trusted_features = _nav_policy_features(
                await _trusted_policy_snapshot(focus.host_id)
            )
        raw_focus = _find_host(hosts, focus.host_id) if focus else None
        selected_detail = (
            build_host_view(
                raw_focus,
                jobs.list_recent(host_id=focus.host_id, limit=20),
                audit.recent(host_id=focus.host_id, limit=20),
                windows_config_mode=_windows_config_mode(app.state.policy_backend, focus.host_id),
                packages=packages,
            ) if raw_focus is not None and focus is not None and focus.telemetry_state == "fresh" else None
        )
        fleet_target = published_release_id(packages)
        fleet_candidates = 0
        fleet_blocked_hosts: list[tuple[str, str]] = []
        if (
            owner
            and app.state.fleet_update_service is not None
            and app.state.lifecycle_service is not None
        ):
            for raw_host in hosts:
                telemetry = raw_host.get("telemetry")
                platform = (
                    "windows"
                    if isinstance(telemetry, dict)
                    and str(telemetry.get("os_name") or "").casefold() == "windows"
                    else "linux"
                )
                package = packages.get(platform)
                capabilities = raw_host.get("capabilities")
                observed = telemetry.get("release_id") if isinstance(telemetry, dict) else None
                status = raw_host.get("status")
                if status in {"disabled", "revoked"}:
                    continue
                reason = None
                if fleet_target is not None and observed == fleet_target and status == "online":
                    continue
                if status != "online":
                    reason = "Agent reconnecting" if status == "reconnecting" else "Agent offline"
                elif _host_has_active_jobs(jobs, raw_host["host_id"]):
                    reason = "Active jobs — wait before updating"
                elif not isinstance(capabilities, list) or "lifecycle_update" not in capabilities:
                    reason = "Agent does not advertise OTA support"
                elif package is None or package.release_id != fleet_target:
                    reason = "Matching release package unavailable"
                elif not app.state.lifecycle_service.supports_download(raw_host["host_id"]):
                    reason = "Verified download unavailable"
                elif observed not in package.upgrade_from:
                    reason = "Agent release is outside the verified upgrade path"
                if reason is not None:
                    name = str(raw_host.get("label") or raw_host.get("hostname") or raw_host["host_id"])
                    fleet_blocked_hosts.append((name, reason))
                elif observed != fleet_target:
                    fleet_candidates += 1
        fleet_running = getattr(app.state.fleet_update_service, "running", False) or any(
            not task.done() for task in app.state.fleet_update_tasks
        )
        return {
            "view": view,
            "selected_detail": selected_detail,
            "owner_actions": owner,
            "operations_enabled": operations_enabled,
            "nav_policy_features": trusted_features,
            "fleet_can_update": fleet_candidates > 0 and not fleet_running,
            "fleet_candidate_count": fleet_candidates,
            "fleet_blocked_hosts": fleet_blocked_hosts,
            "fleet_running": fleet_running,
            "fleet_release_id": fleet_target,
            "fleet_csrf_token": (
                issue_operations_csrf(app.state.lifecycle_csrf_secret, _request_subject(request))
                if fleet_candidates > 0 and owner else ""
            ),
            "fleet_last": app.state.fleet_update_last,
        }

    @app.get("/", response_class=HTMLResponse)
    async def dashboard(request: Request):
        return _TEMPLATES.TemplateResponse(
            request, "dashboard.html", await _v6_dashboard_context(request)
        )

    @app.post("/fleet/update")
    async def fleet_update(request: Request):
        service = app.state.fleet_update_service
        lifecycle = app.state.lifecycle_service
        if service is None or lifecycle is None:
            raise HTTPException(status_code=404, detail="fleet update unavailable")
        subject = _request_subject(request)
        if not subject:
            raise HTTPException(status_code=403, detail="forbidden")
        actor = _owner_mutation_actor(request, app.state.policy_security)
        fields = await _urlencoded_fields(request)
        try:
            verify_operations_csrf(
                app.state.lifecycle_csrf_secret,
                subject,
                _one_field(fields, "fleet_csrf_token"),
            )
        except PanelOperationsError as exc:
            raise HTTPException(status_code=403, detail="forbidden") from exc
        if _one_field(fields, "confirmation") != "UPDATE FLEET":
            raise HTTPException(status_code=400, detail="confirmation required")
        release_id = agent_release_id()
        if (
            release_id is None
            or _one_field(fields, "release_id") != release_id
        ):
            raise HTTPException(status_code=409, detail="release changed; reload before updating")
        if getattr(service, "running", False) or any(not task.done() for task in app.state.fleet_update_tasks):
            raise HTTPException(status_code=409, detail="fleet update already running")

        packages = load_packages(agent_download_root)
        digest_cache: dict[str, str] = {}
        packages_by_host = {}
        items: list[FleetUpdateItem] = []
        for host in registry.public_hosts():
            telemetry = host.get("telemetry")
            capabilities = host.get("capabilities")
            platform = (
                "windows"
                if isinstance(telemetry, dict)
                and str(telemetry.get("os_name") or "").casefold() == "windows"
                else "linux"
            )
            package = packages.get(platform)
            observed = telemetry.get("release_id") if isinstance(telemetry, dict) else None
            if not (
                host.get("status") == "online"
                and isinstance(capabilities, list)
                and "lifecycle_update" in capabilities
                and observed != release_id
                and package is not None
                and package.release_id == release_id
                and observed in package.upgrade_from
                and lifecycle.supports_download(host["host_id"])
                and not _host_has_active_jobs(jobs, host["host_id"])
            ):
                continue
            if platform not in digest_cache:
                reader = (
                    staged_windows_bundle_sha256
                    if platform == "windows"
                    else staged_linux_archive_sha256
                )
                try:
                    digest_cache[platform] = await asyncio.to_thread(reader, package)
                except ValueError as exc:
                    raise HTTPException(
                        status_code=503, detail="published release integrity failure"
                    ) from exc
            packages_by_host[host["host_id"]] = package
            items.append(
                FleetUpdateItem(
                    host_id=host["host_id"],
                    release_id=release_id,
                    archive_sha256=digest_cache[platform],
                )
            )
        if not items:
            raise HTTPException(status_code=409, detail="no eligible hosts for fleet update")
        if agent_release_id() != release_id:
            raise HTTPException(status_code=409, detail="release changed; reload before updating")

        def fresh_download(item: FleetUpdateItem) -> LifecycleDownloadV1:
            package = packages_by_host.get(item.host_id)
            if package is None:
                raise RuntimeError("fleet package disappeared")
            current = load_packages(agent_download_root).get(package.platform)
            if current != package or current.release_id != item.release_id:
                raise RuntimeError("fleet package changed")
            live = _find_host(registry.public_hosts(), item.host_id)
            telemetry = (live or {}).get("telemetry") or {}
            if telemetry.get("release_id") not in package.upgrade_from:
                raise RuntimeError("fleet source release changed")
            return package_download(package, tickets)

        task = asyncio.create_task(
            service.rollout(
                tuple(items),
                actor=actor,
                download_provider=fresh_download,
            )
        )
        app.state.fleet_update_tasks.add(task)

        def consume_fleet(done):
            app.state.fleet_update_tasks.discard(done)
            try:
                result = done.result()
                app.state.fleet_update_last = {
                    "status": "success",
                    "updated": len(result.updated),
                    "skipped": len(result.skipped),
                }
            except FleetUpdateError as exc:
                app.state.fleet_update_last = {
                    "status": "failed",
                    "host_id": exc.host_id,
                    "code": exc.code,
                    "completed": len(exc.completed),
                }
            except asyncio.CancelledError:
                app.state.fleet_update_last = {"status": "cancelled"}
            except Exception:
                app.state.fleet_update_last = {"status": "failed", "code": "internal"}

        task.add_done_callback(consume_fleet)
        return RedirectResponse(
            url=f"{request.scope.get('root_path', '').rstrip('/')}/",
            status_code=303,
        )

    @app.get("/enroll", response_class=HTMLResponse)
    async def enrollment_page(request: Request):
        service = app.state.enrollment_service
        if service is None:
            raise HTTPException(status_code=404, detail="enrollment unavailable")
        subject = _request_subject(request)
        try:
            app.state.policy_security.require_owner(subject)
        except PolicySecurityError as exc:
            raise HTTPException(status_code=403, detail="forbidden") from exc
        csrf_token = issue_operations_csrf(
            app.state.enrollment_csrf_secret, subject
        )
        return _TEMPLATES.TemplateResponse(
            request,
            "enroll.html",
            {
                "enrollment_csrf_token": csrf_token,
                "enrollment_token": None,
                "packages": load_packages(agent_download_root),
                "platform": None,
                "hub_http_url": app.state.policy_security.public_origin or "",
            },
        )

    @app.post("/enroll", response_class=HTMLResponse)
    async def enrollment_create(request: Request):
        service = app.state.enrollment_service
        if service is None:
            raise HTTPException(status_code=404, detail="enrollment unavailable")
        subject = _request_subject(request)
        if not subject:
            raise HTTPException(status_code=403, detail="forbidden")
        _owner_mutation_actor(request, app.state.policy_security)
        fields = await _urlencoded_fields(request)
        token = _one_field(fields, "enrollment_csrf_token")
        try:
            verify_operations_csrf(
                app.state.enrollment_csrf_secret, subject, token
            )
        except PanelOperationsError as exc:
            raise HTTPException(status_code=403, detail="forbidden") from exc

        packages = load_packages(agent_download_root)
        platform = _one_field(fields, "platform") if "platform" in fields else "legacy"
        if platform != "legacy" and platform not in packages:
            raise HTTPException(status_code=400, detail="agent package unavailable")
        if platform == "legacy" and packages:
            raise HTTPException(status_code=400, detail="choose an agent platform")
        # New panel-managed installations use the single administrator workflow.
        # Never silently upgrade a legacy form or an existing limited agent.
        profile = _one_field(fields, "profile") if "profile" in fields else "administrator"
        if platform in packages and profile != "administrator":
            raise HTTPException(status_code=400, detail="new installations require the Administrator workflow; reload Add host")
        if platform in packages and fields.get("confirm_admin") != ["yes"]:
            raise HTTPException(status_code=400, detail="explicit administrator confirmation required")
        if platform in packages and not await asyncio.to_thread(verified, packages[platform]):
            raise HTTPException(status_code=503, detail="agent package integrity failure")
        enrollment_token = service.create_token(ttl_seconds=600)
        next_csrf = issue_operations_csrf(
            app.state.enrollment_csrf_secret, subject
        )
        return _TEMPLATES.TemplateResponse(
            request,
            "enroll.html",
            {
                "enrollment_csrf_token": next_csrf,
                "enrollment_token": enrollment_token,
                "install_command": install_command(packages[platform], tickets.issue(packages[platform]), profile) if platform in packages else None,
                "profile": profile,
                "packages": packages,
                "platform": platform,
                "hub_http_url": app.state.policy_security.public_origin or "",
            },
        )

    @app.get("/enroll/download/{platform}")
    async def enrollment_download(request: Request, platform: str):
        if app.state.enrollment_service is None:
            raise HTTPException(status_code=404, detail="enrollment unavailable")
        if not _owner_actions_allowed(request):
            raise HTTPException(status_code=403, detail="forbidden")
        package = load_packages(agent_download_root).get(platform)
        if package is None:
            raise HTTPException(status_code=404, detail="agent package unavailable")
        if not await asyncio.to_thread(verified, package):
            raise HTTPException(status_code=503, detail="agent package integrity failure")
        return FileResponse(
            package.path, filename=package.path.name,
            media_type="application/octet-stream",
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/hosts/{host_id}", response_class=HTMLResponse)
    async def host_detail(request: Request, host_id: str):
        hosts = registry.public_hosts()
        host = _find_host(hosts, host_id)
        if host is None:
            raise HTTPException(status_code=404, detail="unknown host")
        view = build_host_view(
            host,
            jobs.list_recent(host_id=host_id, limit=20),
            audit.recent(host_id=host_id, limit=20),
            windows_config_mode=_windows_config_mode(app.state.policy_backend, host_id),
            packages=load_packages(agent_download_root),
        )
        lifecycle_csrf_token = ""
        lifecycle_can_revoke = False
        lifecycle_can_update = False
        lifecycle_can_download = False
        restart_csrf_token = ""
        restart_can_run = False
        lifecycle_update_release_id = agent_release_id()
        subject = _request_subject(request)
        owner_actions = _owner_actions_allowed(request)
        active_host = str(host.get("status") or "") not in {"disabled", "revoked"}
        capabilities = host.get("capabilities")
        host_busy = _host_has_active_jobs(jobs, host_id)

        if (
            owner_actions
            and active_host
            and host.get("status") == "online"
            and not host_busy
            and app.state.operations_service is not None
            and isinstance(capabilities, list)
            and "services" in capabilities
        ):
            restart_can_run = True
            restart_csrf_token = issue_operations_csrf(
                app.state.operations_csrf_secret, subject
            )

        if owner_actions and active_host and app.state.lifecycle_service is not None:
            lifecycle_can_revoke = True
            lifecycle_csrf_token = issue_operations_csrf(
                app.state.lifecycle_csrf_secret, subject
            )
            telemetry = host.get("telemetry")
            observed_release_id = (
                telemetry.get("release_id") if isinstance(telemetry, dict) else None
            )
            package_platform = (
                "windows"
                if isinstance(telemetry, dict)
                and str(telemetry.get("os_name") or "").casefold() == "windows"
                else "linux"
            )
            package = load_packages(agent_download_root).get(package_platform)
            lifecycle_can_update = (
                host.get("status") == "online"
                and not host_busy
                and isinstance(capabilities, list)
                and "lifecycle_update" in capabilities
                and lifecycle_update_release_id is not None
                and package is not None
                and package.release_id == lifecycle_update_release_id
                and observed_release_id != lifecycle_update_release_id
            )
            lifecycle_can_download = lifecycle_can_update and bool(
                getattr(app.state.lifecycle_service, "supports_download", lambda _host: False)(host_id)
            )
            if package_platform == "windows":
                lifecycle_can_update = lifecycle_can_update and lifecycle_can_download
        return _TEMPLATES.TemplateResponse(
            request,
            "host_detail.html",
            {
                "view": view,
                "update_verification": verify_update(host, getattr(jobs, "latest_lifecycle_update", lambda _id: None)(host_id), now=datetime.now(UTC)),
                "owner_actions": owner_actions,
                "nav_policy_features": (
                    _nav_policy_features(await _trusted_policy_snapshot(host_id))
                    if owner_actions and app.state.operations_service is not None
                    else frozenset()
                ),
                "operations_enabled": (
                    owner_actions and app.state.operations_service is not None
                ),
                "lifecycle_can_revoke": lifecycle_can_revoke,
                "lifecycle_can_update": lifecycle_can_update,
                "lifecycle_can_download": lifecycle_can_download,
                "lifecycle_update_release_id": lifecycle_update_release_id,
                "lifecycle_csrf_token": lifecycle_csrf_token,
                "restart_can_run": restart_can_run,
                "host_busy": host_busy,
                "restart_csrf_token": restart_csrf_token,
            },
        )

    @app.post("/hosts/{host_id}/restart-agent")
    async def host_restart_agent(request: Request, host_id: str):
        service = app.state.operations_service
        if service is None:
            raise HTTPException(status_code=404, detail="operations unavailable")
        subject = _request_subject(request)
        if not subject:
            raise HTTPException(status_code=403, detail="forbidden")
        actor = _owner_mutation_actor(request, app.state.policy_security)
        fields = await _urlencoded_fields(request)
        token = _one_field(fields, "restart_csrf_token")
        try:
            verify_operations_csrf(app.state.operations_csrf_secret, subject, token)
        except PanelOperationsError as exc:
            raise HTTPException(status_code=403, detail="forbidden") from exc

        host = _find_host(registry.public_hosts(), host_id)
        if host is None:
            raise HTTPException(status_code=404, detail="unknown host")
        capabilities = host.get("capabilities")
        if (
            host.get("status") != "online"
            or not isinstance(capabilities, list)
            or "services" not in capabilities
        ):
            raise HTTPException(status_code=409, detail="agent restart unavailable")

        if _host_has_active_jobs(jobs, host_id):
            raise HTTPException(status_code=409, detail="active jobs; wait before restarting agent")
        try:
            await service.with_actor(actor).host_service(
                host_id,
                _agent_restart_alias(host),
                "restart",
                operation_key=f"panel-restart-{secrets.token_hex(12)}",
            )
        except (MCPToolError, KeyError, ValueError, JobDispatchError) as exc:
            raise HTTPException(status_code=409, detail="agent restart failed") from exc

        return RedirectResponse(
            url=f"{request.scope.get('root_path', '').rstrip('/')}/hosts/{host_id}",
            status_code=303,
        )

    @app.post("/hosts/{host_id}/revoke")
    async def host_revoke(request: Request, host_id: str):
        service = app.state.lifecycle_service
        if service is None:
            raise HTTPException(status_code=404, detail="lifecycle unavailable")
        subject = _request_subject(request)
        if not subject:
            raise HTTPException(status_code=403, detail="forbidden")
        actor = _owner_mutation_actor(request, app.state.policy_security)
        fields = await _urlencoded_fields(request)
        token = _one_field(fields, "lifecycle_csrf_token")
        try:
            verify_operations_csrf(app.state.lifecycle_csrf_secret, subject, token)
        except PanelOperationsError as exc:
            raise HTTPException(status_code=403, detail="forbidden") from exc
        confirmation = _one_field(fields, "confirmation")
        if confirmation != f"REVOKE {host_id}":
            raise HTTPException(status_code=400, detail="confirmation required")
        try:
            await service.revoke_host(host_id, actor=actor)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="unknown host") from exc
        return RedirectResponse(
            url=f"{request.scope.get('root_path', '').rstrip('/')}/hosts/{host_id}",
            status_code=303,
        )

    @app.post("/hosts/{host_id}/update")
    async def host_update(request: Request, host_id: str):
        service = app.state.lifecycle_service
        if service is None:
            raise HTTPException(status_code=404, detail="lifecycle unavailable")
        subject = _request_subject(request)
        if not subject:
            raise HTTPException(status_code=403, detail="forbidden")
        actor = _owner_mutation_actor(request, app.state.policy_security)
        fields = await _urlencoded_fields(request)
        token = _one_field(fields, "lifecycle_csrf_token")
        try:
            verify_operations_csrf(app.state.lifecycle_csrf_secret, subject, token)
        except PanelOperationsError as exc:
            raise HTTPException(status_code=403, detail="forbidden") from exc
        confirmation = _one_field(fields, "confirmation")
        if confirmation != f"UPDATE {host_id}":
            raise HTTPException(status_code=400, detail="confirmation required")
        requested_release = _one_field(fields, "release_id")
        release_id = agent_release_id()
        if release_id is None or requested_release != release_id:
            raise HTTPException(status_code=409, detail="release changed; reload before updating")
        host = _find_host(registry.public_hosts(), host_id)
        if host is None:
            raise HTTPException(status_code=404, detail="unknown host")
        try:
            kwargs = await prepare_host_update(
                host, lifecycle=service, jobs=jobs,
                expected_release_id=release_id,
                package_reader=lambda: load_packages(agent_download_root),
                tickets=tickets,
                source=_one_field(fields, "update_source") if "update_source" in fields else None,
            )
            await service.update_host(host_id, actor=actor, **kwargs)
        except HostUpdateError as exc:
            code = str(exc)
            status = 503 if code == "published_release_integrity_failure" else 409
            if code == "invalid_update_source":
                status = 400
            if code == "host_already_current":
                raise HTTPException(status_code=409, detail="lifecycle update unavailable") from exc
            detail = "active jobs; wait before updating agent" if code == "host_busy" else code
            raise HTTPException(status_code=status, detail=detail) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="unknown host") from exc
        except JobDispatchError as exc:
            detail = "active jobs; wait before updating agent" if exc.code == "host_busy" else "host unavailable for update"
            raise HTTPException(status_code=409, detail=detail) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="invalid lifecycle update") from exc
        return RedirectResponse(
            url=f"{request.scope.get('root_path', '').rstrip('/')}/hosts/{host_id}",
            status_code=303,
        )

    @app.get("/alerts", response_class=HTMLResponse)
    async def alerts_page(request: Request):
        monitor = app.state.health_monitor
        if monitor is None:
            raise HTTPException(status_code=404, detail="alerts unavailable")
        hosts = registry.public_hosts()
        names = {h["host_id"]: h.get("label") or h.get("hostname") or h["host_id"] for h in hosts}
        return _TEMPLATES.TemplateResponse(request, "alerts.html", {
            "alerts": monitor.active(), "host_names": names,
            "rows": build_audit_rows(audit.recent(operation="health_alert",limit=50),names),
            "update_failures": build_audit_rows([
                event for event in audit.recent(operation="lifecycle_update",limit=50)
                if event.result in {"failed","timed_out","cancelled"}
            ],names),
        })

    @app.get("/activity", response_class=HTMLResponse)
    async def activity_page(request: Request):
        hosts = registry.public_hosts()
        host_id = request.query_params.get("host_id") or None
        if host_id is not None and _find_host(hosts, host_id) is None:
            raise HTTPException(status_code=404, detail="unknown host")
        failures_only = _activity_failures_only(request)
        limit = _clamped_limit(request)
        rows = _activity_rows(
            jobs,
            audit,
            hosts,
            host_id=host_id,
            failures_only=failures_only,
            limit=limit,
        )
        return _TEMPLATES.TemplateResponse(
            request,
            "activity.html",
            {
                "rows": rows,
                "hosts": hosts,
                "selected_host": host_id,
                "failures_only": failures_only,
                "limit": limit,
                "scoped_host": None,
            },
        )

    @app.get("/hosts/{host_id}/activity", response_class=HTMLResponse)
    async def host_activity_page(request: Request, host_id: str):
        hosts = registry.public_hosts()
        host = _find_host(hosts, host_id)
        if host is None:
            raise HTTPException(status_code=404, detail="unknown host")
        failures_only = _activity_failures_only(request)
        limit = _clamped_limit(request)
        rows = _activity_rows(
            jobs,
            audit,
            hosts,
            host_id=host_id,
            failures_only=failures_only,
            limit=limit,
        )
        return _TEMPLATES.TemplateResponse(
            request,
            "activity.html",
            {
                "rows": rows,
                "hosts": hosts,
                "selected_host": host_id,
                "failures_only": failures_only,
                "limit": limit,
                "scoped_host": host,
                "nav_policy_features": _nav_policy_features(
                    await _trusted_policy_snapshot(host_id)
                ),
            },
        )

    @app.get("/jobs", response_class=HTMLResponse)
    async def jobs_page(request: Request):
        hosts = registry.public_hosts()
        host_id = request.query_params.get("host_id") or None
        status = request.query_params.get("status") or None
        limit = _clamped_limit(request)
        rows = _job_rows(jobs, hosts, host_id=host_id, status=status, limit=limit)
        subject = _request_subject(request)
        owner_actions = _owner_actions_allowed(request)
        cancel_csrf_token = (
            issue_operations_csrf(app.state.operations_csrf_secret, subject)
            if owner_actions and app.state.operations_service is not None
            else ""
        )
        return _TEMPLATES.TemplateResponse(
            request,
            "jobs.html",
            {
                "rows": rows,
                "hosts": hosts,
                "selected_host": host_id,
                "selected_status": status,
                "limit": limit,
                "owner_actions": owner_actions,
                "cancel_csrf_token": cancel_csrf_token,
            },
        )

    @app.post("/jobs/{job_id}/cancel")
    async def cancel_job(request: Request, job_id: str):
        if app.state.operations_service is None:
            raise HTTPException(status_code=404, detail="operations unavailable")
        subject = _request_subject(request)
        if not subject:
            raise HTTPException(status_code=403, detail="forbidden")
        _owner_mutation_actor(request, app.state.policy_security)
        fields = await _urlencoded_fields(request)
        try:
            verify_operations_csrf(
                app.state.operations_csrf_secret,
                subject,
                _one_field(fields, "cancel_csrf_token"),
            )
        except PanelOperationsError as exc:
            raise HTTPException(status_code=403, detail="forbidden") from exc
        try:
            await jobs.cancel(job_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="unknown job") from exc
        except JobDispatchError as exc:
            raise HTTPException(status_code=409, detail=exc.code) from exc
        return RedirectResponse(
            url=f"{request.scope.get('root_path', '').rstrip('/')}/jobs",
            status_code=303,
        )

    @app.get("/audit", response_class=HTMLResponse)
    async def audit_page(request: Request):
        hosts = registry.public_hosts()
        host_id = request.query_params.get("host_id") or None
        operation = request.query_params.get("operation") or None
        limit = _clamped_limit(request)
        rows = _audit_rows(audit, hosts, host_id=host_id, operation=operation, limit=limit)
        return _TEMPLATES.TemplateResponse(
            request,
            "audit.html",
            {"rows": rows, "hosts": hosts, "selected_host": host_id, "selected_operation": operation, "limit": limit},
        )


    def _scoped_operations_response(
        request: Request,
        *,
        host: dict[str, object],
        section: str,
        subject: str,
        result=None,
        selected_operation: str | None = None,
        payload_mode: str = "typed",
        form_values: dict[str, str] | None = None,
        payload_json: str = "{}",
        policy_constraints: ScopedPolicyConstraints | None = None,
        nav_policy_features: frozenset[str] = frozenset(),
    ):
        scoped_operations = _host_section_operations(
            host, section, constraints=policy_constraints
        )
        default_operation = selected_operation or (scoped_operations[0] if scoped_operations else "")
        host_id = str(host.get("host_id") or "")
        values = dict(form_values or {})
        values.setdefault("typed_operation_key", f"panel-{secrets.token_hex(12)}")
        return _TEMPLATES.TemplateResponse(
            request,
            "operations.html",
            {
                "hosts": [host],
                "operations": scoped_operations,
                "mutating_operations": MUTATING_OPERATIONS,
                "operation_capabilities": OPERATION_CAPABILITIES,
                "operation_examples": OPERATION_EXAMPLES,
                "csrf_token": issue_operations_csrf(app.state.operations_csrf_secret, subject),
                "result": result,
                "selected_host": host_id,
                "selected_operation": default_operation,
                "payload_mode": payload_mode,
                "form_values": values,
                "payload_json": payload_json,
                "scoped_host": host,
                "host_context": section,
                "section_title": _HOST_OPERATION_TITLES[section],
                "section_unavailable": not scoped_operations,
                "section_unavailable_reason": (
                    policy_constraints.reason
                    if policy_constraints is not None and not policy_constraints.available
                    else None
                ),
                "policy_constraints": policy_constraints,
                "nav_policy_features": nav_policy_features,
            },
        )

    async def _trusted_policy_snapshot(host_id: str) -> PolicyPanelSnapshot | None:
        backend = app.state.policy_backend
        if backend is None:
            return None
        try:
            return await backend.snapshot(host_id)
        except PolicyControlUnavailable:
            return None

    async def _trusted_scoped_constraints(
        host_id: str,
        section: str,
        *,
        snapshot: PolicyPanelSnapshot | None = None,
    ) -> ScopedPolicyConstraints | None:
        if section == "operations":
            return None
        resolved = snapshot if snapshot is not None else await _trusted_policy_snapshot(host_id)
        if resolved is None:
            return ScopedPolicyConstraints(
                available=False, reason="Trusted policy state unavailable"
            )
        return _policy_constraints(resolved, section)

    async def _host_operations_page(request: Request, host_id: str, section: str):
        service = app.state.operations_service
        if service is None:
            raise HTTPException(status_code=404, detail="operations unavailable")
        subject = _request_subject(request)
        if not subject:
            raise HTTPException(status_code=403, detail="forbidden")
        host = _find_host(registry.public_hosts(), host_id)
        if host is None:
            raise HTTPException(status_code=404, detail="unknown host")
        snapshot = await _trusted_policy_snapshot(host_id)
        constraints = await _trusted_scoped_constraints(
            host_id, section, snapshot=snapshot
        )
        return _scoped_operations_response(
            request,
            host=host,
            section=section,
            subject=subject,
            policy_constraints=constraints,
            nav_policy_features=_nav_policy_features(snapshot),
        )

    @app.get("/hosts/{host_id}/operations", response_class=HTMLResponse)
    async def host_operations_page(request: Request, host_id: str):
        return await _host_operations_page(request, host_id, "operations")

    @app.get("/hosts/{host_id}/files", response_class=HTMLResponse)
    async def host_files_page(request: Request, host_id: str):
        return await _host_operations_page(request, host_id, "files")

    @app.get("/hosts/{host_id}/services", response_class=HTMLResponse)
    async def host_services_page(request: Request, host_id: str):
        return await _host_operations_page(request, host_id, "services")

    @app.get("/hosts/{host_id}/git", response_class=HTMLResponse)
    async def host_git_page(request: Request, host_id: str):
        return await _host_operations_page(request, host_id, "git")

    @app.get("/operations", response_class=HTMLResponse)
    async def operations_page(request: Request):
        service = app.state.operations_service
        if service is None:
            raise HTTPException(status_code=404, detail="operations unavailable")
        subject = _request_subject(request)
        if not subject:
            raise HTTPException(status_code=403, detail="forbidden")
        hosts = registry.public_hosts()
        token = issue_operations_csrf(app.state.operations_csrf_secret, subject)
        default_operation_key = f"panel-{secrets.token_hex(12)}"
        return _TEMPLATES.TemplateResponse(
            request,
            "operations.html",
            {
                "hosts": hosts,
                "operations": OPERATIONS,
                "mutating_operations": MUTATING_OPERATIONS,
                "operation_capabilities": OPERATION_CAPABILITIES,
                "operation_examples": OPERATION_EXAMPLES,
                "csrf_token": token,
                "result": None,
                "selected_host": "",
                "selected_operation": "hosts_list",
                "payload_mode": "typed",
                "form_values": {"typed_operation_key": default_operation_key},
                "payload_json": "{}",
                "scoped_host": None,
                "host_context": None,
                "section_title": "Operations",
                "section_unavailable": False,
                "section_unavailable_reason": None,
                "policy_constraints": None,
            },
        )

    @app.post("/operations/run", response_class=HTMLResponse)
    async def operations_run(request: Request):
        service = app.state.operations_service
        if service is None:
            raise HTTPException(status_code=404, detail="operations unavailable")
        subject = _request_subject(request)
        if not subject:
            raise HTTPException(status_code=403, detail="forbidden")
        fields = await _urlencoded_fields(request)
        token = _one_field(fields, "csrf_token")
        try:
            verify_operations_csrf(app.state.operations_csrf_secret, subject, token)
        except PanelOperationsError as exc:
            raise HTTPException(status_code=403, detail="forbidden") from exc
        operation = _one_field(fields, "operation")
        host_id = _one_field(fields, "host_id", required=False) if "host_id" in fields else ""
        host_context = _one_field(fields, "host_context", required=False) if "host_context" in fields else ""
        context_host_id = (
            _one_field(fields, "context_host_id", required=False)
            if "context_host_id" in fields
            else ""
        )
        scoped_host = None
        scoped_constraints = None
        trusted_section = _TRUSTED_OPERATION_SECTIONS.get(operation)
        trusted_host = None
        trusted_constraints = None
        trusted_snapshot = None
        if trusted_section is not None:
            if not host_id:
                raise HTTPException(status_code=400, detail="host required")
            trusted_host = _find_host(registry.public_hosts(), host_id)
            if trusted_host is None:
                raise HTTPException(status_code=404, detail="unknown host")
            trusted_snapshot = await _trusted_policy_snapshot(host_id)
            trusted_constraints = await _trusted_scoped_constraints(
                host_id, trusted_section, snapshot=trusted_snapshot
            )
            if operation not in _host_section_operations(
                trusted_host, trusted_section, constraints=trusted_constraints
            ):
                raise HTTPException(status_code=400, detail="operation outside trusted policy")
        if host_context or context_host_id:
            if host_context not in _HOST_OPERATION_SECTIONS or not host_id or context_host_id != host_id:
                raise HTTPException(status_code=400, detail="invalid host context")
            scoped_host = _find_host(registry.public_hosts(), host_id)
            if scoped_host is None:
                raise HTTPException(status_code=404, detail="unknown host")
            if trusted_section is not None and host_context != trusted_section:
                raise HTTPException(status_code=400, detail="invalid host context")
            scoped_constraints = (
                trusted_constraints
                if trusted_section == host_context
                else await _trusted_scoped_constraints(host_id, host_context)
            )
            if operation not in _host_section_operations(
                scoped_host, host_context, constraints=scoped_constraints
            ):
                raise HTTPException(status_code=400, detail="operation outside host context")
        mode_values = fields.get("payload_mode", [])
        if not mode_values:
            payload_mode = "advanced"
        elif len(mode_values) == 1 and mode_values[0] in {"typed", "advanced"}:
            payload_mode = mode_values[0]
        else:
            raise HTTPException(status_code=400, detail="invalid operation")
        try:
            if payload_mode == "typed":
                payload = build_typed_payload(operation, fields)
                raw_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
            else:
                raw_payload = (
                    _one_field(fields, "payload_json", required=False)
                    if "payload_json" in fields
                    else "{}"
                )
                payload = parse_payload(raw_payload)
        except PanelOperationsError as exc:
            raise HTTPException(status_code=400, detail="invalid operation") from exc
        if trusted_section is not None:
            _validate_scoped_payload(
                section=trusted_section,
                operation=operation,
                payload=payload,
                constraints=trusted_constraints,
            )
        elif scoped_host is not None:
            _validate_scoped_payload(
                section=host_context,
                operation=operation,
                payload=payload,
                constraints=scoped_constraints,
            )
        if is_mutating_operation(operation, payload):
            _owner_mutation_actor(request, app.state.policy_security)
            confirmation = _one_field(fields, "confirmation", required=False) if "confirmation" in fields else ""
            if confirmation != "CONFIRM":
                raise HTTPException(status_code=400, detail="confirmation required")
        try:
            result = await dispatch_operation(
                service,
                actor=f"panel:{subject}",
                operation=operation,
                host_id=host_id,
                payload=payload,
            )
        except PanelOperationsError as exc:
            raise HTTPException(status_code=400, detail="invalid operation") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="operation rejected") from exc
        hosts = registry.public_hosts()
        next_token = issue_operations_csrf(app.state.operations_csrf_secret, subject)
        form_values = {key: values[0] for key, values in fields.items() if len(values) == 1}
        form_values.setdefault("typed_operation_key", f"panel-{secrets.token_hex(12)}")
        if scoped_host is not None:
            return _scoped_operations_response(
                request,
                host=scoped_host,
                section=host_context,
                subject=subject,
                result=result,
                selected_operation=operation,
                payload_mode=payload_mode,
                form_values=form_values,
                payload_json=raw_payload,
                policy_constraints=scoped_constraints,
                nav_policy_features=_nav_policy_features(
                    trusted_snapshot
                    if trusted_snapshot is not None
                    else await _trusted_policy_snapshot(host_id)
                ),
            )
        return _TEMPLATES.TemplateResponse(
            request,
            "operations.html",
            {
                "hosts": hosts,
                "operations": OPERATIONS,
                "mutating_operations": MUTATING_OPERATIONS,
                "operation_capabilities": OPERATION_CAPABILITIES,
                "operation_examples": OPERATION_EXAMPLES,
                "csrf_token": next_token,
                "result": result,
                "selected_host": host_id,
                "selected_operation": operation,
                "payload_mode": payload_mode,
                "form_values": form_values,
                "payload_json": raw_payload,
                "scoped_host": None,
                "host_context": None,
                "section_title": "Operations",
                "section_unavailable": False,
                "section_unavailable_reason": None,
                "policy_constraints": None,
            },
        )

    @app.get("/operations/jobs/{job_id}", response_class=HTMLResponse)
    async def operations_job_fragment(request: Request, job_id: str):
        service = app.state.operations_service
        if service is None:
            raise HTTPException(status_code=404, detail="operations unavailable")
        subject = _request_subject(request)
        if not subject:
            raise HTTPException(status_code=403, detail="forbidden")
        if not job_id or len(job_id) > 128:
            raise HTTPException(status_code=400, detail="invalid job id")
        job = service.with_actor(f"panel:{subject}").job_get(job_id)
        return _TEMPLATES.TemplateResponse(
            request,
            "partials/operation_job.html",
            {"job": job},
        )

    async def _config_page_context(
        request: Request,
        host_id: str,
        *,
        editing: bool,
    ) -> dict[str, object]:
        hosts = registry.public_hosts()
        host = _find_host(hosts, host_id)
        if host is None:
            raise HTTPException(status_code=404, detail="unknown host")

        security = app.state.policy_security
        backend = app.state.policy_backend
        display_name = str(host.get("label") or host.get("hostname") or host_id)
        if backend is None:
            snapshot = PolicyPanelSnapshot(
                host_id=host_id,
                display_name=display_name,
                policy=None,
                config_digest=None,
                config_revision=int(host.get("config_revision") or 0) or None,
                editable=False,
                read_only_reason=(
                    "Policy Manager is disabled"
                    if security.mode == "off"
                    else "Policy state is unavailable"
                ),
                state="read_only" if security.mode == "off" else "error",
            )
            owner = False
        else:
            subject = _request_subject(request)
            try:
                security.require_owner(subject)
                owner = security.mode == "enabled"
            except PolicySecurityError:
                owner = False
            snapshot = await backend.snapshot(host_id, allow_runtime_config=owner)
            if security.mode == "off":
                owner = False
                snapshot = replace(
                    snapshot,
                    editable=False,
                    read_only_reason="Policy Manager is disabled",
                    state="read_only",
                )
            else:
                if snapshot.editable and not owner:
                    snapshot = replace(
                        snapshot,
                        editable=False,
                        read_only_reason="Your account has read-only access",
                        state="read_only",
                    )

        fleet = app.state.fleet_config_service
        fleet_state = fleet.get_state(host_id) if fleet is not None else None
        fleet_platform = _fleet_platform_for_host(host)
        try:
            security.require_owner(_request_subject(request))
            fleet_mutable = (
                fleet is not None
                and security.mode == "enabled"
                and fleet_platform is not None
            )
        except PolicySecurityError:
            fleet_mutable = False
        fleet_csrf_token = (
            issue_csrf_token(security, _request_subject(request)) if fleet_mutable else None
        )
        csrf_token = None
        if (
            security.mode == "enabled"
            and owner
            and (
                snapshot.editable
                or snapshot.state in {
                    "applied_after_unknown_awaiting_owner_ack",
                    "conflict_after_unknown_awaiting_owner_resolution",
                }
            )
        ):
            csrf_token = issue_csrf_token(security, _request_subject(request))

        windows_config = isinstance(snapshot.config, WindowsRuntimeConfigV1)
        annotated_config = snapshot.config.yaml_text if windows_config else (
            render_annotated_config(snapshot.config)
            if snapshot.config is not None
            else ""
        )
        current = snapshot.config
        if windows_config:
            try:
                current = parse_windows_config_yaml(snapshot.config.yaml_text)
            except (ValueError, yaml.YAMLError, RecursionError):
                current = None
        active_label = "Unknown" if current is None else "Custom"
        if (fleet_state and fleet_state.profile and current is not None
                and fleet_state.platform == fleet_platform and fleet_state.desired_config == current):
            active_label = editor_profile_label(fleet_state.profile)
        sessions = getattr(getattr(backend, "service", None), "sessions", None)
        admin_supported = bool(sessions and sessions.supports(host_id, "host_admin_v1"))
        editor_profiles = []
        editor_profile_unavailable = None
        if snapshot.editable and fleet_mutable and current is not None:
            if snapshot.runtime_config_unattested:
                sessions = getattr(getattr(backend, "service", None), "sessions", None)
                if windows_config and sessions is not None and all(
                    sessions.supports(host_id, feature) for feature in (
                        "windows_managed_config_v1", "runtime_config_read_v1", "runtime_config_save_v1",
                    )
                ):
                    editor_profiles = editor_profile_templates("windows", current=current)
                else:
                    editor_profile_unavailable = "Managed profiles require a compatible agent. Current configuration can still be reviewed."
            elif fleet_platform == "linux":
                editor_profiles = editor_profile_templates("linux", current=current, proxmox=_editor_proxmox(host))
        config_summary = (
            build_config_summary(snapshot.config)
            if snapshot.config is not None and not windows_config
            else None
        )
        return {
            "fleet_state": fleet_state,
            "fleet_platform": fleet_platform or "unknown",
            "fleet_csrf_token": fleet_csrf_token,
            "fleet_overrides_yaml": (
                yaml.safe_dump(fleet_state.overrides.model_dump(mode="json", exclude_none=True), sort_keys=True)
                if fleet_state and fleet_state.overrides.model_dump(exclude_none=True) else ""
            ),
            "windows_config": windows_config,
            "editor_profiles": editor_profiles,
            "admin_supported": admin_supported,
            "active_label": active_label,
            "active_document": current,
            "fleet_sync": ("drifted" if fleet_state and fleet_state.profile
                           and snapshot.config_digest and snapshot.config_digest != fleet_state.desired_digest
                           and fleet_state.status == "in_sync" else fleet_state.status if fleet_state else None),
            "editor_current_label": editor_profile_label(fleet_state.profile if fleet_state else None),
            "editor_profile_unavailable": editor_profile_unavailable,
            "host": host,
            "snapshot": snapshot,
            "editing": editing,
            "csrf_token": csrf_token,
            "annotated_config": annotated_config,
            "config_summary": config_summary,
            "policy_enabled": security.mode == "enabled",
        }

    @app.get("/hosts/{host_id}/config", response_class=HTMLResponse)
    async def config_view(request: Request, host_id: str):
        context = await _config_page_context(request, host_id, editing=False)
        return _TEMPLATES.TemplateResponse(request, "config_view.html", context)

    @app.get("/hosts/{host_id}/config/edit", response_class=HTMLResponse)
    async def config_edit(request: Request, host_id: str):
        context = await _config_page_context(request, host_id, editing=True)
        return _TEMPLATES.TemplateResponse(request, "config_edit.html", context)

    @app.post("/hosts/{host_id}/config/fleet")
    async def fleet_assign(request: Request, host_id: str):
        fields = await _urlencoded_fields(request)
        actor = _mutation_actor(request, fields, app.state.policy_security)
        host = _find_host(registry.public_hosts(), host_id)
        if host is None:
            raise HTTPException(status_code=404, detail="unknown host")
        fleet = app.state.fleet_config_service
        if fleet is None:
            raise HTTPException(status_code=503, detail="Fleet configuration unavailable")
        profile = _one_field(fields, "profile")
        raw = _one_field(fields, "overrides_yaml", required=False)
        platform = _fleet_platform_for_host(host)
        if platform is None:
            raise HTTPException(status_code=409, detail="Host platform is not verified")
        try:
            payload = yaml.safe_load(raw)
            if payload is None:
                payload = {}
            if not isinstance(payload, dict):
                raise ValueError("overrides must be a mapping")
            override_type = WindowsHostOverrides if platform == "windows" else HostOverrides
            overrides = override_type.model_validate(payload)
            previous = fleet.get_state(host_id)
            state = fleet.assign(host_id, profile, platform, overrides)
        except (ValueError, yaml.YAMLError, RecursionError):
            raise HTTPException(status_code=422, detail="Invalid fleet profile or overrides") from None
        event_id = secrets.token_hex(16)
        audit.append(AuditEvent(
            timestamp=datetime.now(UTC).isoformat(), actor=actor, host_id=host_id,
            operation="fleet_config_assign", args_summary={
                "profile": state.profile, "platform": state.platform,
                "desired_revision": state.desired_revision, "desired_digest": state.desired_digest,
                "status": state.status,
                "semantic_config_changed": previous.desired_digest != state.desired_digest,
            }, job_id=event_id, result="assigned", duration_ms=0, correlation_id=event_id,
        ))
        return RedirectResponse(
            url=f"{request.scope.get('root_path', '').rstrip('/')}/hosts/{host_id}/config/edit",
            status_code=303,
        )

    @app.post("/hosts/{host_id}/config/fleet/apply")
    async def fleet_windows_apply(request: Request, host_id: str):
        fields = await _urlencoded_fields(request)
        actor = _mutation_actor(request, fields, app.state.policy_security)
        host = _find_host(registry.public_hosts(), host_id)
        if host is None:
            raise HTTPException(status_code=404, detail="unknown host")
        fleet = app.state.fleet_config_service
        if fleet is None:
            raise HTTPException(status_code=503, detail="Fleet configuration unavailable")
        desired = fleet.get_state(host_id)
        if _fleet_platform_for_host(host) != "windows" or desired.platform != "windows":
            raise HTTPException(status_code=409, detail="Windows fleet assignment required")
        unavailable = False
        try:
            state = await fleet.apply_windows(host_id)
        except PolicyControlUnavailable:
            unavailable = True
            state = fleet.get_state(host_id)
        event_id = secrets.token_hex(16)
        audit.append(AuditEvent(
            timestamp=datetime.now(UTC).isoformat(), actor=actor, host_id=host_id,
            operation="fleet_config_windows_apply", args_summary={
                "desired_revision": desired.desired_revision, "desired_digest": desired.desired_digest,
                "status": state.status,
            }, job_id=event_id, result="unavailable" if unavailable else state.status,
            duration_ms=0, correlation_id=event_id,
        ))
        if unavailable:
            raise HTTPException(status_code=503, detail="Windows fleet apply unavailable")
        if state.status != "in_sync":
            raise HTTPException(status_code=409, detail="Windows fleet desired state was not verified; reload before retrying")
        return RedirectResponse(
            url=f"{request.scope.get('root_path', '').rstrip('/')}/hosts/{host_id}/config/edit",
            status_code=303,
        )

    @app.post("/hosts/{host_id}/config/fleet/review", response_class=HTMLResponse)
    async def fleet_review(request: Request, host_id: str):
        fields = await _urlencoded_fields(request)
        actor = _mutation_actor(request, fields, app.state.policy_security)
        if _find_host(registry.public_hosts(), host_id) is None:
            raise HTTPException(status_code=404, detail="unknown host")
        fleet = app.state.fleet_config_service
        if fleet is None:
            raise HTTPException(status_code=503, detail="Fleet configuration unavailable")
        if fleet.get_state(host_id).platform == "windows":
            raise HTTPException(status_code=409, detail="Windows uses runtime fleet apply, not signed policy review")
        backend = app.state.policy_backend
        if backend is None:
            raise HTTPException(status_code=503, detail="Fleet policy review unavailable")
        if not (await backend.snapshot(host_id)).editable:
            raise HTTPException(status_code=409, detail="Policy mutation currently unavailable")
        try:
            result = await fleet.review(host_id, actor)
        except PolicyControlUnavailable:
            raise HTTPException(status_code=503, detail="Fleet policy review unavailable") from None
        except ValueError:
            raise HTTPException(status_code=422, detail="Fleet desired configuration cannot be reviewed") from None
        review = await backend.get_review(result.review_id)
        if review is None:
            raise HTTPException(status_code=503, detail="Fleet policy review unavailable")
        return _TEMPLATES.TemplateResponse(request, "partials/policy_review.html", {
            "review": review,
            "apply_state": None,
            "csrf_token": issue_csrf_token(app.state.policy_security, _request_subject(request)),
        })

    @app.get("/policy")
    async def policy_index(request: Request):
        hosts = registry.public_hosts()
        if not hosts:
            raise HTTPException(status_code=404, detail="no hosts")
        host_id = str(hosts[0].get("host_id") or "")
        return RedirectResponse(
            url=f"{request.scope.get('root_path', '').rstrip('/')}/hosts/{host_id}/config/edit",
            status_code=307,
        )

    @app.get("/policy/{host_id}/{domain}", response_class=HTMLResponse)
    async def policy_page(request: Request, host_id: str, domain: str):
        if domain not in POLICY_DOMAINS:
            raise HTTPException(status_code=404, detail="unknown policy domain")
        if _find_host(registry.public_hosts(), host_id) is None:
            raise HTTPException(status_code=404, detail="unknown host")
        return RedirectResponse(
            url=f"{request.scope.get('root_path', '').rstrip('/')}/hosts/{host_id}/config/edit",
            status_code=307,
        )

    def _editor_profile_choice(host_id, fields, snapshot, *, allow_profiles):
        fleet = app.state.fleet_config_service
        state = fleet.get_state(host_id) if fleet is not None else None
        revision = state.desired_revision if state is not None else 0
        requested = _one_field(fields, "editor_profile")
        host = _find_host(registry.public_hosts(), host_id)
        platform = _fleet_platform_for_host(host) if host is not None else None
        if requested == "current":
            profile = state.profile if state is not None and state.platform == platform and allow_profiles else None
        elif requested == "custom" and (not allow_profiles or fleet is None or platform is None):
            profile = None
        else:
            if not allow_profiles or fleet is None or platform is None:
                raise HTTPException(status_code=409, detail="Managed profiles require a compatible agent")
            try:
                profile = editor_profile_key(requested, platform, proxmox=_editor_proxmox(host))
            except ValueError:
                raise HTTPException(status_code=422, detail="Invalid profile for host") from None
        if profile is not None:
            try:
                compile_config(profile, platform)
            except ValueError:
                raise HTTPException(status_code=422, detail="Invalid profile for host platform") from None
        return profile, revision, platform

    async def _record_editor_profile(host_id, actor, profile, revision, platform, config):
        """Record the exact verified config, not an unconfirmed draft."""
        fleet = app.state.fleet_config_service
        if profile is None or fleet is None:
            return None
        try:
            previous = fleet.get_state(host_id)
            if previous.desired_revision != revision:
                return "Host applied; profile assignment changed concurrently and was not overwritten."
            if profile != "custom" and config.features.host_admin_v1 != (
                profile in ("super-admin", "proxmox-super-admin")
            ):
                profile = "custom"
            overrides = full_config_overrides(config)
            if compile_config(profile, platform, overrides) != config:
                return "Host applied; profile compilation could not reproduce the verified configuration."
            state = fleet.assign(host_id, profile, platform, overrides)
            event_id = secrets.token_hex(16)
            audit.append(AuditEvent(
                timestamp=datetime.now(UTC).isoformat(), actor=actor, host_id=host_id,
                operation="fleet_config_assign", args_summary={
                    "profile": state.profile, "platform": state.platform,
                    "desired_revision": state.desired_revision, "desired_digest": state.desired_digest,
                    "status": state.status,
                    "semantic_config_changed": previous.desired_digest != state.desired_digest,
                }, job_id=event_id, result="assigned", duration_ms=0, correlation_id=event_id,
            ))
            verified = await fleet.reconcile(host_id)
            if verified.status == "in_sync":
                return f"Profile {editor_profile_label(profile)} - desired/effective revision {verified.effective_revision} verified."
            return "Host applied; profile recorded but effective revision is not verified."
        except Exception:
            logger.warning("Verified editor apply could not reconcile fleet profile")
            return "Host applied; fleet profile assignment or verification requires attention."

    if app.state.policy_security.mode == "enabled":

        @app.post("/policy/{host_id}/ack")
        async def policy_ack(request: Request, host_id: str):
            hosts = registry.public_hosts()
            if _find_host(hosts, host_id) is None:
                raise HTTPException(status_code=404, detail="unknown host")
            backend = app.state.policy_backend
            if backend is None:
                raise HTTPException(status_code=503, detail="policy backend unavailable")
            fields = await _urlencoded_fields(request)
            actor = _mutation_actor(request, fields, app.state.policy_security)
            apply_id = _one_field(fields, "apply_id")
            snapshot = await backend.snapshot(host_id)
            if (
                snapshot.state not in {
                    "applied_after_unknown_awaiting_owner_ack",
                    "conflict_after_unknown_awaiting_owner_resolution",
                }
                or snapshot.active_apply_id != apply_id
            ):
                raise HTTPException(status_code=409, detail="policy acknowledgement unavailable")
            if not await backend.acknowledge(host_id, apply_id, actor):
                raise HTTPException(status_code=409, detail="policy acknowledgement unavailable")
            panel_base = request.scope.get("root_path", "").rstrip("/")
            return RedirectResponse(
                url=f"{panel_base}/hosts/{host_id}/config/edit",
                status_code=303,
            )

        @app.post("/policy/{host_id}/review", response_class=HTMLResponse)
        async def policy_review(request: Request, host_id: str):
            hosts = registry.public_hosts()
            if _find_host(hosts, host_id) is None:
                raise HTTPException(status_code=404, detail="unknown host")
            backend = app.state.policy_backend
            if backend is None:
                raise HTTPException(status_code=503, detail="policy backend unavailable")
            snapshot = await backend.snapshot(host_id)
            if not snapshot.editable:
                raise HTTPException(
                    status_code=409,
                    detail=snapshot.read_only_reason or "policy mutation unavailable",
                )
            fields = await _urlencoded_fields(request)
            actor = _mutation_actor(request, fields, app.state.policy_security)
            full_config_yaml = "desired_config_yaml" in fields
            full_config_json = "desired_config_json" in fields
            full_config_review = full_config_yaml or full_config_json
            unified_editor = fields.get("editor_mode") == ["unified"]
            editor_profile = None
            editor_fleet_rev = 0
            if unified_editor:
                if not full_config_yaml or snapshot.runtime_config_unattested:
                    raise HTTPException(status_code=409, detail="Full root-attested config review required")
                expected = _one_field(fields, "expected_config_digest")
                if snapshot.config_digest is None or expected != snapshot.config_digest:
                    raise HTTPException(status_code=409, detail="Config changed on host; reload before reviewing")
                editor_profile, editor_fleet_rev, _ = _editor_profile_choice(
                    host_id, fields, snapshot, allow_profiles=True,
                )
            try:
                if full_config_yaml:
                    raw_config = _one_field(fields, "desired_config_yaml")
                    desired_config = parse_config_yaml(raw_config)
                elif full_config_json:
                    raw_config = _one_field(fields, "desired_config_json")
                    desired_config = AgentConfigV1.model_validate_json(raw_config)
                else:
                    raw_policy = _one_field(fields, "desired_policy_json")
                    desired = PolicyDocumentV1.model_validate_json(raw_policy)
            except (ValidationError, ValueError) as exc:
                if full_config_yaml and request.headers.get("HX-Request", "").lower() == "true":
                    error_message = "Invalid config"
                    error_path = None
                    if isinstance(exc, ConfigEditorError):
                        error_message = exc.public_message
                        error_path = exc.path
                    return _TEMPLATES.TemplateResponse(
                        request,
                        "partials/config_validation.html",
                        {"error_message": error_message, "error_path": error_path},
                        status_code=422,
                        headers={
                            "HX-Retarget": "#config-validation",
                            "HX-Reswap": "innerHTML",
                        },
                    )
                detail = "invalid config" if full_config_review else "invalid policy"
                raise HTTPException(status_code=422, detail=detail) from exc
            try:
                if full_config_review:
                    sessions = getattr(getattr(backend, "service", None), "sessions", None)
                    if desired_config.features.host_admin_v1 and not (
                        sessions and sessions.supports(host_id, "host_admin_v1")
                    ):
                        raise HTTPException(status_code=409, detail="Superadmin requires an agent update")
                    review = await backend.review_config(host_id, desired_config, actor)
                else:
                    review = await backend.review(host_id, desired, actor)
            except PolicyRollbackCompatibilityError as exc:
                raise HTTPException(
                    status_code=422,
                    detail="policy not compatible with supported rollback target",
                ) from exc
            token = issue_csrf_token(app.state.policy_security, _request_subject(request))
            review_token = None
            if unified_editor:
                if review.base_config_digest != expected:
                    raise HTTPException(status_code=409, detail="Config changed during review; reload")
                review_token = editor_token(app.state.policy_security.csrf_secret, [
                    "policy", actor, host_id, review.review_id, review.desired_config_digest,
                    editor_profile or "", editor_fleet_rev,
                ])
            return _TEMPLATES.TemplateResponse(
                request,
                "partials/policy_review.html",
                {
                    "review": review,
                    "apply_state": None,
                    "csrf_token": token,
                    "unified_editor": unified_editor,
                    "editor_profile": editor_profile,
                    "editor_display_profile": editor_profile_label(editor_profile) if editor_profile else "Custom",
                    "editor_fleet_rev": editor_fleet_rev,
                    "editor_token": review_token,
                    "editor_requested": _one_field(fields, "editor_profile") if unified_editor else None,
                },
            )

        def _editor_validation(request, message, *, path=None, status=422):
            return _TEMPLATES.TemplateResponse(
                request, "partials/config_validation.html",
                {"error_message": message, "error_path": path}, status_code=status,
                headers={"HX-Retarget": "#config-validation", "HX-Reswap": "innerHTML"},
            )

        async def _runtime_editor_inputs(request, host_id, fields):
            backend = app.state.policy_backend
            if backend is None or _find_host(registry.public_hosts(), host_id) is None:
                raise HTTPException(status_code=404, detail="Config unavailable")
            snapshot = await backend.snapshot(host_id, allow_runtime_config=True)
            if not snapshot.editable or not snapshot.runtime_config_unattested or snapshot.config is None:
                raise HTTPException(status_code=409, detail="Runtime configuration cannot be edited")
            expected = _one_field(fields, "expected_config_digest")
            if snapshot.config_digest is None or expected != snapshot.config_digest:
                raise HTTPException(status_code=409, detail="Config changed on host; reload before reviewing")
            sessions = getattr(getattr(backend, "service", None), "sessions", None)
            if sessions is None:
                raise HTTPException(status_code=503, detail="Config save unavailable")
            raw = _one_field(fields, "desired_config_yaml").replace("\r\n", "\n").replace("\r", "\n")
            windows = isinstance(snapshot.config, WindowsRuntimeConfigV1)
            if windows:
                typed = sessions.supports(host_id, "windows_managed_config_v1")
                can_assign = typed and all(sessions.supports(host_id, feature) for feature in (
                    "runtime_config_read_v1", "runtime_config_save_v1",
                ))
                active, desired = complete_windows_draft(raw, snapshot.config.yaml_text)
                if typed:
                    transport = WindowsManagedRuntimeConfigV1(config=desired)
                    target_digest = windows_config_digest(render_windows_config_yaml(desired))
                else:
                    transport = WindowsRuntimeConfigV1(yaml_text=raw)
                    target_digest = windows_config_digest(raw)
            else:
                can_assign = False
                active = snapshot.config
                desired = parse_config_yaml(raw)
                transport = desired
                target_digest = sha256_digest(desired)
            if desired.features.host_admin_v1 and not (
                windows and can_assign and sessions.supports(host_id, "host_admin_v1")
            ):
                raise HTTPException(status_code=409, detail="Superadmin requires an agent update")
            profile, revision, platform = _editor_profile_choice(
                host_id, fields, snapshot, allow_profiles=can_assign,
            )
            return snapshot, sessions, raw, desired, transport, expected, target_digest, profile, revision, platform, editor_diff(active, desired)

        def _runtime_editor_binding(actor, host_id, expected, raw, profile, revision):
            return ["runtime", actor, host_id, expected, hashlib.sha256(raw.encode("utf-8")).hexdigest(),
                    profile or "", revision]

        @app.post("/hosts/{host_id}/config/runtime/review", response_class=HTMLResponse)
        async def runtime_editor_review(request: Request, host_id: str):
            fields = await _urlencoded_fields(request)
            actor = _mutation_actor(request, fields, app.state.policy_security)
            try:
                snapshot, sessions, raw, desired, transport, expected, target, profile, revision, platform, diff = await _runtime_editor_inputs(request, host_id, fields)
            except ConfigEditorError as exc:
                return _editor_validation(request, exc.public_message, path=exc.path)
            except (ValidationError, ValueError, yaml.YAMLError, RecursionError):
                return _editor_validation(request, "Invalid configuration")
            except HTTPException as exc:
                if exc.status_code in (409, 422, 503):
                    return _editor_validation(request, exc.detail, status=exc.status_code)
                raise
            review_token = editor_token(app.state.policy_security.csrf_secret,
                                        _runtime_editor_binding(actor, host_id, expected, raw, profile, revision))
            return _TEMPLATES.TemplateResponse(request, "partials/editor_runtime_review.html", {
                "snapshot": snapshot, "grants_admin": desired.features.host_admin_v1, "selected_profile": profile, "editor_display_profile": editor_profile_label(profile) if profile else "Custom", "fleet_revision": revision,
                "editor_requested": _one_field(fields, "editor_profile"),
                "expected_digest": expected, "desired_yaml": raw, "diff": diff,
                "rewrite_required": target != expected,
                "csrf_token": issue_csrf_token(app.state.policy_security, _request_subject(request)),
                "review_token": review_token,
            })

        @app.post("/hosts/{host_id}/config/runtime/confirm", response_class=HTMLResponse)
        async def runtime_editor_confirm(request: Request, host_id: str):
            fields = await _urlencoded_fields(request)
            actor = _mutation_actor(request, fields, app.state.policy_security)
            try:
                snapshot, sessions, raw, desired, transport, expected, target, profile, revision, platform, diff = await _runtime_editor_inputs(request, host_id, fields)
            except ConfigEditorError as exc:
                return _editor_validation(request, exc.public_message, path=exc.path)
            except (ValidationError, ValueError, yaml.YAMLError, RecursionError):
                return _editor_validation(request, "Invalid configuration")
            except HTTPException as exc:
                if exc.status_code in (409, 422, 503):
                    return _editor_validation(request, exc.detail, status=exc.status_code)
                raise
            if _one_field(fields, "editor_fleet_rev") != str(revision) or not verify_editor_token(
                app.state.policy_security.csrf_secret, _one_field(fields, "editor_token"),
                _runtime_editor_binding(actor, host_id, expected, raw, profile, revision),
            ):
                return _editor_validation(request, "Review expired or changed; review again", status=409)
            outcome = "unknown"
            message = "The active configuration could not be verified; inspect the host before retrying."
            observed = None
            try:
                result = None
                if target != expected:
                    result = await sessions.save_runtime_config(host_id, expected_config_digest=expected, config=transport)
                backend = app.state.policy_backend
                observed = await backend.snapshot(host_id, allow_runtime_config=True)
                if result is not None and result.status == "conflict":
                    outcome = "conflict"
                    message = "Host configuration changed. No reviewed write was accepted."
                elif result is not None and result.status != "saved":
                    outcome = "failed"
                    message = ("Host rejected the change; previous configuration verified unchanged."
                               if observed.config_digest == expected
                               else "Host rejected the change; previous configuration could not be verified.")
                elif observed.config_digest == target:
                    outcome = "applied"
                    message = ("Fresh host observation matches the reviewed configuration."
                               if result is not None else "Active configuration verified; no host write needed.")
            except (SessionUnavailable, TimeoutError, asyncio.TimeoutError, PolicyControlUnavailable):
                pass
            if outcome == "applied" and profile is not None:
                assignment = await _record_editor_profile(host_id, actor, profile, revision, platform, desired)
                if assignment:
                    message += " " + assignment
            event_id = secrets.token_hex(16)
            audit.append(AuditEvent(
                timestamp=datetime.now(UTC).isoformat(), actor=actor, host_id=host_id,
                operation="runtime_config_editor_apply", args_summary={
                    "base_digest": expected, "desired_digest": target,
                    "profile": profile, "result": outcome,
                }, job_id=event_id, result=outcome, duration_ms=0, correlation_id=event_id,
            ))
            return _TEMPLATES.TemplateResponse(request, "partials/editor_runtime_review.html", {
                "snapshot": observed or snapshot, "selected_profile": profile, "editor_display_profile": editor_profile_label(profile) if profile else "Custom", "diff": diff,
                "outcome": outcome, "message": message,
            })

        @app.post("/hosts/{host_id}/config/save", response_class=HTMLResponse)
        async def runtime_config_save(request: Request, host_id: str):
            if _find_host(registry.public_hosts(), host_id) is None:
                raise HTTPException(status_code=404, detail="unknown host")
            backend = app.state.policy_backend
            if backend is None:
                raise HTTPException(status_code=503, detail="policy backend unavailable")
            fields = await _urlencoded_fields(request)
            _mutation_actor(request, fields, app.state.policy_security)
            sessions = getattr(backend.service, "sessions", None)
            if sessions is None:
                raise HTTPException(status_code=503, detail="config save unavailable")
            try:
                raw = _one_field(fields, "desired_config_yaml")
                windows = sessions.supports(host_id, "windows_runtime_config_v1") if hasattr(sessions, "supports") else False
                if windows and sessions.supports(host_id, "windows_managed_config_v1"):
                    desired = WindowsManagedRuntimeConfigV1(config=parse_windows_config_yaml(raw))
                else:
                    desired = WindowsRuntimeConfigV1(yaml_text=raw) if windows else parse_config_yaml(raw)
                if isinstance(desired, WindowsManagedRuntimeConfigV1) and desired.config.features.host_admin_v1:
                    raise ConfigEditorError("Review host administration changes before applying.")
                expected = _one_field(fields, "expected_config_digest")
                if len(expected) != 64 or any(char not in "0123456789abcdef" for char in expected):
                    raise ValueError("invalid digest")
            except (ConfigEditorError, ValidationError, ValueError, yaml.YAMLError) as exc:
                message = exc.public_message if isinstance(exc, ConfigEditorError) else "Invalid config"
                return _TEMPLATES.TemplateResponse(request, "partials/config_validation.html", {"error_message": message, "error_path": getattr(exc, "path", None)}, status_code=422, headers={"HX-Retarget": "#config-validation", "HX-Reswap": "innerHTML"})
            try:
                result = await sessions.save_runtime_config(host_id, expected_config_digest=expected, config=desired)
            except (SessionUnavailable, TimeoutError, asyncio.TimeoutError) as exc:
                raise HTTPException(status_code=503, detail="config save unavailable") from exc
            if result.status == "conflict":
                return _TEMPLATES.TemplateResponse(request, "partials/config_validation.html", {"error_message": "Config changed on host; reload before saving.", "error_path": None}, status_code=409, headers={"HX-Retarget": "#config-validation", "HX-Reswap": "innerHTML"})
            if result.status == "failed" and getattr(result, "safe_error_code", None) == "invalid_config":
                return _TEMPLATES.TemplateResponse(request, "partials/config_validation.html", {"error_message": "Host rejected the Windows YAML or could not verify its save.", "error_path": None}, status_code=422, headers={"HX-Retarget": "#config-validation", "HX-Reswap": "innerHTML"})
            if result.status != "saved":
                return _TEMPLATES.TemplateResponse(request, "partials/config_validation.html", {"error_message": "Host could not save config.", "error_path": None}, status_code=502, headers={"HX-Retarget": "#config-validation", "HX-Reswap": "innerHTML"})
            panel_base = request.scope.get("root_path", "").rstrip("/")
            return _TEMPLATES.TemplateResponse(request, "partials/config_save_success.html", {}, headers={"HX-Redirect": f"{panel_base}/hosts/{host_id}/config/edit"})

        @app.post("/policy/{host_id}/rollback/review", response_class=HTMLResponse)
        async def policy_rollback_review(request: Request, host_id: str):
            hosts = registry.public_hosts()
            if _find_host(hosts, host_id) is None:
                raise HTTPException(status_code=404, detail="unknown host")
            backend = app.state.policy_backend
            if backend is None:
                raise HTTPException(status_code=503, detail="policy backend unavailable")
            snapshot = await backend.snapshot(host_id)
            if not snapshot.editable:
                raise HTTPException(
                    status_code=409,
                    detail=snapshot.read_only_reason or "policy mutation unavailable",
                )
            fields = await _urlencoded_fields(request)
            actor = _mutation_actor(request, fields, app.state.policy_security)
            source_review_id = _one_field(fields, "source_review_id")
            try:
                review = await backend.review_rollback(host_id, source_review_id, actor)
            except PolicyControlUnavailable as exc:
                raise HTTPException(status_code=409, detail="policy rollback unavailable") from exc
            token = issue_csrf_token(app.state.policy_security, _request_subject(request))
            return _TEMPLATES.TemplateResponse(
                request,
                "partials/policy_review.html",
                {
                    "review": review,
                    "apply_state": None,
                    "csrf_token": token,
                },
            )

        @app.post("/policy/{host_id}/apply", response_class=HTMLResponse)
        async def policy_apply(request: Request, host_id: str):
            hosts = registry.public_hosts()
            if _find_host(hosts, host_id) is None:
                raise HTTPException(status_code=404, detail="unknown host")
            backend = app.state.policy_backend
            if backend is None:
                raise HTTPException(status_code=503, detail="policy backend unavailable")
            snapshot = await backend.snapshot(host_id)
            if not snapshot.editable:
                raise HTTPException(
                    status_code=409,
                    detail=snapshot.read_only_reason or "policy mutation unavailable",
                )
            fields = await _urlencoded_fields(request)
            actor = _mutation_actor(request, fields, app.state.policy_security)
            review_id = _one_field(fields, "review_id")
            review = await backend.get_review(review_id)
            if review is None or review.host_id != host_id:
                raise HTTPException(status_code=404, detail="unknown policy review")
            unified_editor = fields.get("editor_mode") == ["unified"]
            editor_profile = None
            editor_fleet_rev = 0
            editor_platform = None
            editor_config = None
            if unified_editor:
                editor_profile, editor_fleet_rev, editor_platform = _editor_profile_choice(
                    host_id, fields, snapshot, allow_profiles=True,
                )
                if _one_field(fields, "editor_fleet_rev") != str(editor_fleet_rev) or not verify_editor_token(
                    app.state.policy_security.csrf_secret, _one_field(fields, "editor_token"),
                    ["policy", actor, host_id, review.review_id, review.desired_config_digest,
                     editor_profile or "", editor_fleet_rev],
                ):
                    raise HTTPException(status_code=409, detail="Review expired or changed; review again")
                if editor_profile is not None:
                    fleet = app.state.fleet_config_service
                    record = fleet.storage.get_policy_review(review_id)
                    try:
                        if record is None or record.host_id != host_id or not record.desired_config_json:
                            raise ValueError("missing reviewed document")
                        editor_config = AgentConfigV1.model_validate_json(record.desired_config_json)
                        if sha256_digest(editor_config) != review.desired_config_digest:
                            raise ValueError("reviewed document mismatch")
                    except (ValidationError, ValueError):
                        raise HTTPException(status_code=409, detail="Reviewed configuration is unavailable") from None
            confirmation = (
                _one_field(fields, "confirmation", required=False)
                if "confirmation" in fields
                else ""
            )
            confirmation_token = (
                _one_field(fields, "confirmation_token")
                if "confirmation_token" in fields
                else None
            )
            if review.risk != "no_expansion":
                if confirmation != "confirmed" or not confirmation_token:
                    raise HTTPException(status_code=400, detail="confirmation required")
            elif confirmation_token is not None:
                raise HTTPException(status_code=400, detail="unexpected confirmation")
            try:
                apply_state = await backend.apply(
                    host_id,
                    review_id,
                    actor,
                    confirmation_token=confirmation_token,
                )
            finally:
                fleet = app.state.fleet_config_service
                if fleet is not None:
                    try:
                        if fleet.get_state(host_id).profile is not None:
                            await fleet.reconcile(host_id)
                    except Exception:
                        # Reconciliation must never replace the signed apply result.
                        logger.warning("Fleet reconciliation unavailable after policy apply")
            assignment_message = None
            if unified_editor and editor_profile is not None and apply_state.status == "applied":
                if apply_state.observed_config_digest == review.desired_config_digest:
                    assignment_message = await _record_editor_profile(
                        host_id, actor, editor_profile, editor_fleet_rev, editor_platform, editor_config,
                    )
                else:
                    assignment_message = "Profile assignment withheld: applied digest not verified."
            token = issue_csrf_token(app.state.policy_security, _request_subject(request))
            return _TEMPLATES.TemplateResponse(
                request,
                "partials/policy_review.html",
                {
                    "review": review,
                    "apply_state": apply_state,
                    "csrf_token": token,
                    "unified_editor": unified_editor,
                    "editor_profile": editor_profile,
                    "editor_display_profile": editor_profile_label(editor_profile) if editor_profile else "Custom",
                    "editor_assignment_message": assignment_message,
                },
            )

    @app.get("/fragments/dashboard", response_class=HTMLResponse)
    async def dashboard_fragment(request: Request):
        return _TEMPLATES.TemplateResponse(
            request, "partials/dashboard.html", await _v6_dashboard_context(request)
        )

    @app.get("/fragments/jobs", response_class=HTMLResponse)
    async def jobs_fragment(request: Request):
        hosts = registry.public_hosts()
        host_id = request.query_params.get("host_id") or None
        status = request.query_params.get("status") or None
        rows = _job_rows(jobs, hosts, host_id=host_id, status=status, limit=_clamped_limit(request))
        subject = _request_subject(request)
        owner_actions = _owner_actions_allowed(request)
        cancel_csrf_token = (
            issue_operations_csrf(app.state.operations_csrf_secret, subject)
            if owner_actions and app.state.operations_service is not None
            else ""
        )
        return _TEMPLATES.TemplateResponse(
            request,
            "partials/jobs_table.html",
            {
                "rows": rows,
                "owner_actions": owner_actions,
                "cancel_csrf_token": cancel_csrf_token,
            },
        )

    @app.get("/fragments/hosts/{host_id}", response_class=HTMLResponse)
    async def host_fragment(request: Request, host_id: str):
        hosts = registry.public_hosts()
        host = _find_host(hosts, host_id)
        if host is None:
            raise HTTPException(status_code=404, detail="unknown host")
        view = build_host_view(
            host,
            jobs.list_recent(host_id=host_id, limit=20),
            audit.recent(host_id=host_id, limit=20),
            windows_config_mode=_windows_config_mode(app.state.policy_backend, host_id),
            packages=load_packages(agent_download_root),
        )
        return _TEMPLATES.TemplateResponse(request, "partials/host_jobs.html", {
            "view": view, "update_verification": verify_update(host, getattr(jobs, "latest_lifecycle_update", lambda _id: None)(host_id), now=datetime.now(UTC)),
        })

    @app.get("/fragments/activity", response_class=HTMLResponse)
    async def activity_fragment(request: Request):
        hosts = registry.public_hosts()
        host_id = request.query_params.get("host_id") or None
        if host_id is not None and _find_host(hosts, host_id) is None:
            raise HTTPException(status_code=404, detail="unknown host")
        rows = _activity_rows(
            jobs,
            audit,
            hosts,
            host_id=host_id,
            failures_only=_activity_failures_only(request),
            limit=_clamped_limit(request),
        )
        return _TEMPLATES.TemplateResponse(request, "partials/activity_list.html", {"rows": rows})

    @app.get("/fragments/audit", response_class=HTMLResponse)
    async def audit_fragment(request: Request):
        hosts = registry.public_hosts()
        host_id = request.query_params.get("host_id") or None
        operation = request.query_params.get("operation") or None
        rows = _audit_rows(audit, hosts, host_id=host_id, operation=operation, limit=_clamped_limit(request))
        return _TEMPLATES.TemplateResponse(request, "partials/audit_table.html", {"rows": rows})

    return app
