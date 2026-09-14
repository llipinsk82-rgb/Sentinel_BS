from __future__ import annotations

import logging
from pathlib import Path
from typing import Protocol, Sequence

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates

from ..audit import AuditEvent
from ..jobs import JobRecord, JobStatus
from .views import build_audit_rows, build_dashboard_view, build_host_view, build_job_rows

_PANEL_DIR = Path(__file__).resolve().parent


def _template_context(request: Request) -> dict[str, str]:
    return {"panel_base": request.scope.get("root_path", "").rstrip("/")}


_TEMPLATES = Jinja2Templates(
    directory=_PANEL_DIR / "templates",
    context_processors=[_template_context],
)
_ALLOWED_AUDIT_OPERATIONS = frozenset({"exec", "script_run", "read", "edit", "service", "git"})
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


class AuditReader(Protocol):
    def recent(
        self,
        *,
        host_id: str | None = None,
        operation: str | None = None,
        limit: int = 100,
    ) -> list[AuditEvent]: ...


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
    return build_job_rows(records, _host_names(hosts))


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


def build_panel_app(*, registry: RegistryReader, jobs: JobReader, audit: AuditReader, storage) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.registry = registry
    app.state.jobs = jobs
    app.state.audit = audit
    app.state.storage = storage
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

    @app.get("/", response_class=HTMLResponse)
    async def dashboard(request: Request):
        hosts = registry.public_hosts()
        view = build_dashboard_view(hosts, jobs.list_recent(limit=100))
        return _TEMPLATES.TemplateResponse(request, "dashboard.html", {"view": view})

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
        )
        return _TEMPLATES.TemplateResponse(request, "host_detail.html", {"view": view})

    @app.get("/jobs", response_class=HTMLResponse)
    async def jobs_page(request: Request):
        hosts = registry.public_hosts()
        host_id = request.query_params.get("host_id") or None
        status = request.query_params.get("status") or None
        limit = _clamped_limit(request)
        rows = _job_rows(jobs, hosts, host_id=host_id, status=status, limit=limit)
        return _TEMPLATES.TemplateResponse(
            request,
            "jobs.html",
            {"rows": rows, "hosts": hosts, "selected_host": host_id, "selected_status": status, "limit": limit},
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

    @app.get("/fragments/dashboard", response_class=HTMLResponse)
    async def dashboard_fragment(request: Request):
        hosts = registry.public_hosts()
        view = build_dashboard_view(hosts, jobs.list_recent(limit=100))
        return _TEMPLATES.TemplateResponse(request, "partials/dashboard.html", {"view": view})

    @app.get("/fragments/jobs", response_class=HTMLResponse)
    async def jobs_fragment(request: Request):
        hosts = registry.public_hosts()
        host_id = request.query_params.get("host_id") or None
        status = request.query_params.get("status") or None
        rows = _job_rows(jobs, hosts, host_id=host_id, status=status, limit=_clamped_limit(request))
        return _TEMPLATES.TemplateResponse(request, "partials/jobs_table.html", {"rows": rows})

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
        )
        return _TEMPLATES.TemplateResponse(request, "partials/host_jobs.html", {"view": view})

    @app.get("/fragments/audit", response_class=HTMLResponse)
    async def audit_fragment(request: Request):
        hosts = registry.public_hosts()
        host_id = request.query_params.get("host_id") or None
        operation = request.query_params.get("operation") or None
        rows = _audit_rows(audit, hosts, host_id=host_id, operation=operation, limit=_clamped_limit(request))
        return _TEMPLATES.TemplateResponse(request, "partials/audit_table.html", {"rows": rows})

    return app
