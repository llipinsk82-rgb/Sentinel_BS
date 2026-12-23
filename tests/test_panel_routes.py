from __future__ import annotations

from datetime import UTC, datetime
import html
import re

import pytest
from fastapi.testclient import TestClient

from sentinel_bs_hub.audit import AuditEvent, AuditLog
from sentinel_bs_hub.jobs import JobStatus, JobStore
from sentinel_bs_hub.models import HostRecord, HostStatus
from sentinel_bs_hub.panel.policy_security import PolicyManagerSecuritySettings
from sentinel_bs_hub.panel.routes import build_panel_app
from sentinel_bs_hub.registry import HostRegistry
from sentinel_bs_hub.storage import SQLiteStorage


@pytest.fixture()
def panel_fixture(tmp_path):
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    registry = HostRegistry(storage)
    host_id = "host-alpha"
    storage.create_host(
        HostRecord(
            host_id=host_id,
            hostname="alpha.blackserv.eu",
            label="Alpha",
            agent_version="0.11.18",
            credential_hash="fixture-hash",
            status=HostStatus.OFFLINE,
            last_seen_at=datetime(2026, 9, 14, 20, 0, tzinfo=UTC),
            capabilities=["exec", "read"],
            capabilities_hash="caps",
            config_revision=7,
            telemetry={
                "os_name": "Debian GNU/Linux",
                "os_version": "12",
                "kernel_release": "6.8.12-amd64",
                "architecture": "x86_64",
                "cpu_count": 8,
                "memory_total_bytes": 8 * 1024**3,
                "memory_available_bytes": 3 * 1024**3,
                "storage_total_bytes": 100 * 1024**3,
                "storage_free_bytes": 40 * 1024**3,
                "uptime_seconds": 12345,
                "config": {
                    "config_digest": "ab" * 32,
                    "allowed_command_count": 7,
                    "allowed_path_count": 4,
                    "allowed_service_count": 3,
                    "policy_manager_compatible": True,
                },
                "service_health": {
                    "services": [
                        {"name": "sentinel-agent", "state": "failed"},
                        {"name": "nginx", "state": "active"},
                    ],
                    "truncated": False,
                },
            },
            telemetry_updated_at=datetime(2026, 9, 14, 20, 0, tzinfo=UTC),
        )
    )
    storage.set_host_status(host_id, HostStatus.ONLINE)

    jobs = JobStore(storage)
    jobs.initialize()
    job = jobs.create(
        host_id=host_id,
        operation="exec",
        args_summary={"command": "echo"},
        actor="test",
        timeout_seconds=30,
        job_id="job-1",
        correlation_id="corr-1",
    )
    jobs.transition(job.job_id, JobStatus.DISPATCHED)
    jobs.transition(
        job.job_id,
        JobStatus.FAILED,
        exit_code=1,
        stdout="<script>alert(1)</script>",
        stderr="boom",
        duration_ms=1200,
        error_code="exit_nonzero",
    )

    audit = AuditLog(storage)
    audit.initialize()
    audit.append(
        AuditEvent(
            timestamp="2026-09-14T20:01:00+00:00",
            actor="mcp:internal",
            host_id=host_id,
            operation="exec",
            args_summary={"command": "echo"},
            job_id="job-1",
            result="failed",
            duration_ms=1200,
            correlation_id="corr-1",
        )
    )

    app = build_panel_app(registry=registry, jobs=jobs, audit=audit, storage=storage)
    return TestClient(app), host_id


def test_dashboard_renders_host_and_security_headers(panel_fixture):
    client, _ = panel_fixture
    response = client.get("/")
    assert response.status_code == 200
    assert "Alpha" in response.text
    assert "status-online" in response.text
    assert "Debian GNU/Linux 12 · x86_64" not in response.text
    assert "8 CPU · 3.0 GiB free RAM · 40.0 GiB free disk" not in response.text
    assert "Telemetry stale" in response.text
    assert "2 warnings" in response.text
    assert "default-src 'self'" in response.headers["content-security-policy"]
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["cache-control"] == "no-store"



def test_v6_stylesheet_is_local_and_selected_host_survives_refresh(panel_fixture):
    client, host_id = panel_fixture
    page = client.get(f"/?host={host_id}")
    assert page.status_code == 200
    assert '<link rel="stylesheet" href="/static/panel-v6.css?v=20261215-profiles4">' in page.text
    assert f'hx-get="/fragments/dashboard?host={host_id}"' in page.text
    css = client.get("/static/panel-v6.css")
    assert css.status_code == 200
    assert ".v6-command-center" in css.text
    assert "@media (max-width:1020px)" in css.text
    fragment = client.get(f"/fragments/dashboard?host={host_id}")
    assert fragment.status_code == 200
    assert 'aria-current="true"' in fragment.text
    assert f'hx-get="/fragments/dashboard?host={host_id}"' in fragment.text

def test_host_detail_and_unknown_host(panel_fixture):
    client, host_id = panel_fixture
    response = client.get(f"/hosts/{host_id}")
    assert response.status_code == 200
    assert host_id in response.text
    assert "exec" in response.text
    assert "Debian GNU/Linux 12" in response.text
    assert "6.8.12-amd64" in response.text
    assert "3.0 GiB free / 8.0 GiB" in response.text
    assert "40.0 GiB free / 100.0 GiB" in response.text
    assert "3h 25m" in response.text
    assert "abababababab" in response.text
    assert "7 commands · 4 paths · 3 services" in response.text
    assert "protocol v1 compatible" in response.text
    assert "Telemetry is stale" in response.text
    assert "Agent version is below the supported minimum" not in response.text
    assert "1/2 active · 1 attention" in response.text
    assert "sentinel-agent: failed" in response.text
    assert "nginx: active" in response.text
    assert "Service sentinel-agent is failed" in response.text

    missing = client.get("/hosts/missing-host")
    assert missing.status_code == 404
    assert "Host not found" in missing.text


def test_jobs_filters_and_output_is_escaped(panel_fixture):
    client, host_id = panel_fixture
    response = client.get(f"/jobs?host_id={host_id}&status=failed&limit=999")
    assert response.status_code == 200
    assert "job-1" in response.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in response.text
    assert "<script>alert(1)</script>" not in response.text

    invalid = client.get("/jobs?status=totally-invalid")
    assert invalid.status_code == 400


def test_audit_filters_validate_operation(panel_fixture):
    client, host_id = panel_fixture
    response = client.get(f"/audit?host_id={host_id}&operation=exec&limit=5000")
    assert response.status_code == 200
    assert "mcp:internal" in response.text
    assert "corr-1" in response.text

    for operation in ("policy_apply", "policy_reconcile_unknown"):
        policy_response = client.get(f"/audit?operation={operation}")
        assert policy_response.status_code == 200
        assert f'value="{operation}"' in policy_response.text

    invalid = client.get("/audit?operation=drop_database")
    assert invalid.status_code == 400


def test_fragment_routes_return_partial_html(panel_fixture):
    client, host_id = panel_fixture
    for path in (
        "/fragments/dashboard",
        "/fragments/jobs",
        f"/fragments/hosts/{host_id}",
        "/fragments/audit",
    ):
        response = client.get(path)
        assert response.status_code == 200
        assert "<html" not in response.text.lower()


def test_panel_has_no_mutation_routes(panel_fixture):
    client, host_id = panel_fixture
    for method in ("post", "put", "patch", "delete"):
        response = getattr(client, method)(f"/hosts/{host_id}")
        assert response.status_code in {404, 405}


def test_panel_static_assets_work_when_mounted_under_panel(panel_fixture):
    child_client, _ = panel_fixture
    from fastapi import FastAPI

    parent = FastAPI()
    parent.mount("/panel", child_client.app, name="panel")
    with TestClient(parent, raise_server_exceptions=False) as client:
        page = client.get("/panel/")
        assert page.status_code == 200
        assert '/panel/static/htmx.min.js' in page.text
        assert '/panel/static/panel.css' in page.text
        asset = client.get("/panel/static/htmx.min.js")
        assert asset.status_code == 200
        assert "htmx" in asset.text.lower()


def test_data_exception_is_generic_logged_and_keeps_security_headers(caplog):
    class EmptyRegistry:
        def public_hosts(self):
            return []

    class ExplodingJobs:
        def list_recent(self, *, host_id=None, limit=50):
            raise RuntimeError("database fixture failure")

    class EmptyAudit:
        def recent(self, *, host_id=None, operation=None, limit=100):
            return []

    app = build_panel_app(
        registry=EmptyRegistry(),
        jobs=ExplodingJobs(),
        audit=EmptyAudit(),
        storage=None,
    )
    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/")

    assert response.status_code == 500
    assert "Panel data is temporarily unavailable" in response.text
    assert "database fixture failure" not in response.text
    assert "panel request failed" in caplog.text
    assert response.headers["content-security-policy"].startswith("default-src 'self'")
    assert response.headers["x-content-type-options"] == "nosniff"


def test_activity_routes_merge_job_and_audit_and_escape_output(panel_fixture):
    client, host_id = panel_fixture

    response = client.get("/activity")
    assert response.status_code == 200
    assert "Activity" in response.text
    assert 'aria-current="page">Activity</a>' in response.text
    assert "job-1" in response.text
    assert "exec" in response.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in response.text
    assert "<script>alert(1)</script>" not in response.text

    failures = client.get("/activity?failures=1")
    assert failures.status_code == 200
    assert "job-1" in failures.text

    scoped = client.get(f"/hosts/{host_id}/activity")
    assert scoped.status_code == 200
    assert "Alpha" in scoped.text
    assert "Back to Hosts" in scoped.text
    assert ">Overview<" not in scoped.text
    assert 'class="host-nav"' not in scoped.text
    assert "job-1" in scoped.text

    missing = client.get("/hosts/missing-host/activity")
    assert missing.status_code == 404


def test_activity_fragment_is_partial_and_rejects_invalid_failures_filter(panel_fixture):
    client, host_id = panel_fixture

    fragment = client.get(f"/fragments/activity?host_id={host_id}&failures=1")
    assert fragment.status_code == 200
    assert "<html" not in fragment.text.lower()
    assert "job-1" in fragment.text

    invalid = client.get("/activity?failures=maybe")
    assert invalid.status_code == 400


def test_v6_hosts_landing_shows_selected_real_host_without_untrusted_tools(panel_fixture):
    client, host_id = panel_fixture
    response = client.get(f"/?host={host_id}")
    assert response.status_code == 200
    assert "Hosts" in response.text
    assert "Activity" in response.text
    assert "Settings" not in response.text
    assert 'class="v6-command-center"' in response.text
    assert "v6-selected" in response.text
    assert f'/?host={host_id}' in response.text
    assert f"/hosts/{host_id}/config" in response.text
    assert f"/hosts/{host_id}/config" in response.text
    assert f'aria-current="page">Hosts</a>' in response.text
    assert f"/policy/{host_id}/commands" not in response.text
    assert "View config" in response.text
    assert "Edit config" not in response.text
    for feature in ("operations", "files", "services", "git"):
        assert f"/hosts/{host_id}/{feature}" not in response.text  # no trusted policy
    assert "3.0 GiB" not in response.text
    assert "40.0 GiB" not in response.text
    assert "abababababab" not in response.text
    assert "Telemetry stale" in response.text


def test_host_detail_marks_retained_telemetry_as_stale(panel_fixture):
    client, host_id = panel_fixture
    response = client.get(f"/hosts/{host_id}")
    assert response.status_code == 200
    assert "Telemetry stale" in response.text
    assert "telemetry-stale" in response.text


def test_v6_operator_contract_keeps_workspace_and_real_telemetry(panel_fixture):
    client, host_id = panel_fixture
    hosts = client.get("/")
    assert hosts.status_code == 200
    assert 'class="v6-command-center"' in hosts.text
    assert "v6-host-list" in hosts.text
    assert "v6-console" in hosts.text
    assert "v6-metric-grid" in hosts.text
    assert "Quick access" not in hosts.text
    assert "v6-fleet-health" in hosts.text
    assert "cpu_percent" not in hosts.text
    assert 'class="fleet-policy"' not in hosts.text

    detail = client.get(f"/hosts/{host_id}")
    assert detail.status_code == 200
    assert 'class="v6-host-page"' in detail.text
    assert 'class="host-workspace-header"' in detail.text
    assert 'class="host-overview-metrics"' in detail.text
    assert 'class="host-overview-grid"' in detail.text
    assert 'class="recent-activity-card"' in detail.text


def test_settings_route_is_retired(panel_fixture):
    client, _ = panel_fixture
    response = client.get("/settings")
    assert response.status_code == 404
    assert "Page not found" in response.text


class _EnrollmentIssuer:
    def __init__(self, token: str = "tok-secret-once") -> None:
        self.token = token
        self.ttls: list[int] = []

    def create_token(self, ttl_seconds: int = 600) -> str:
        self.ttls.append(ttl_seconds)
        return self.token


class _EmptyRegistry:
    def public_hosts(self):
        return []


class _EmptyJobs:
    def list_recent(self, *, host_id=None, limit=50):
        return []


class _EmptyAudit:
    def recent(self, *, host_id=None, operation=None, limit=100):
        return []


class _PanelSubjectMiddleware:
    def __init__(self, app, subject: str | None):
        self.app = app
        self.subject = subject

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and self.subject is not None:
            scope = dict(scope)
            scope["sentinel_bs.panel_subject"] = self.subject
        await self.app(scope, receive, send)


def _enroll_client(
    *,
    subject: str | None = "owner-sub",
    default_origin: bool = True,
    issuer: _EnrollmentIssuer | None = None,
    agent_download_root=None,
    download_tickets=None,
):
    issuer = issuer or _EnrollmentIssuer()
    security = PolicyManagerSecuritySettings(
        mode="enabled",
        public_origin="https://hub.example",
        owner_subjects=frozenset({"owner-sub"}),
        csrf_secret=b"c" * 32,
        signing_key_file=None,
    )
    app = build_panel_app(
        registry=_EmptyRegistry(),
        jobs=_EmptyJobs(),
        audit=_EmptyAudit(),
        storage=None,
        policy_security=security,
        enrollment_service=issuer,
        download_tickets=download_tickets,
        **({"agent_download_root": agent_download_root} if agent_download_root is not None else {}),
    )
    client = TestClient(
        _PanelSubjectMiddleware(app, subject),
        headers={"Origin": "https://hub.example"} if default_origin else {},
    )
    return client, issuer


def _enrollment_csrf(text: str) -> str:
    match = re.search(r'name="enrollment_csrf_token" value="([^"]+)"', text)
    assert match is not None
    return html.unescape(match.group(1))


def test_enroll_get_never_mints_secret() -> None:
    client, issuer = _enroll_client()

    hosts = client.get("/")
    response = client.get("/enroll")

    assert hosts.status_code == 200
    assert "+ Add host" in hosts.text
    assert response.status_code == 200
    assert "Generate enrollment token" in response.text
    assert issuer.token not in response.text
    assert issuer.ttls == []


def test_enroll_post_requires_owner_origin_and_csrf() -> None:
    client, issuer = _enroll_client()
    token = _enrollment_csrf(client.get("/enroll").text)

    bad_csrf = client.post(
        "/enroll",
        data={"enrollment_csrf_token": "bad"},
    )
    assert bad_csrf.status_code == 403

    no_origin, _ = _enroll_client(
        issuer=issuer,
        default_origin=False,
    )
    no_origin_token = _enrollment_csrf(no_origin.get("/enroll").text)
    bad_origin = no_origin.post(
        "/enroll",
        data={"enrollment_csrf_token": no_origin_token},
    )
    assert bad_origin.status_code == 403

    reader, _ = _enroll_client(subject="reader-sub", issuer=issuer)
    blocked = reader.post(
        "/enroll",
        data={"enrollment_csrf_token": token},
    )
    assert blocked.status_code == 403
    assert issuer.ttls == []


def test_enroll_post_mints_one_short_lived_token_without_url_leak() -> None:
    client, issuer = _enroll_client()
    csrf = _enrollment_csrf(client.get("/enroll").text)

    response = client.post(
        "/enroll",
        data={"enrollment_csrf_token": csrf},
    )

    assert response.status_code == 200
    assert issuer.ttls == [600]
    assert issuer.token in response.text
    assert response.text.count(issuer.token) == 1
    assert "10 minutes" in response.text
    assert "--token-stdin" in response.text
    assert "read -rsp" in response.text
    assert "$SENTINEL_BS_TOKEN" in response.text
    assert f"--token {issuer.token}" not in response.text
    assert issuer.token not in str(response.request.url)
    assert response.headers["cache-control"] == "no-store"


def test_v63_fresh_host_renders_embedded_details_and_resource_dials(panel_fixture, monkeypatch):
    from sentinel_bs_hub.panel import views

    client, host_id = panel_fixture
    monkeypatch.setattr(views, "_telemetry_freshness", lambda host, *, now: ("fresh", "Telemetry fresh"))
    response = client.get(f"/?host={host_id}")
    assert response.status_code == 200
    assert 'aria-label="Host information and recent activity"' in response.text
    assert 'class="v6-host-toolbar"' in response.text
    assert 'class="v6-usage-ring v6-memory-ring"' in response.text
    assert 'v6-storage-ring' in response.text
    assert "System information" in response.text
    assert "Policy summary" in response.text
    assert "Recent activity" in response.text
    assert "40.0 GiB" in response.text


@pytest.fixture
def agent_catalog(tmp_path):
    import hashlib
    import json

    release = "a" * 40
    packages = {
        "windows": tmp_path / f"sentinel-bs-{release[:12]}-windows-x86_64.zip",
        "linux": tmp_path / f"sentinel-bs-{release[:12]}-linux-x86_64.tar.gz",
    }
    hashes = {}
    for platform, path in packages.items():
        path.write_bytes(("fixture-" + platform).encode())
        hashes[platform] = hashlib.sha256(path.read_bytes()).hexdigest()
    (tmp_path / "catalog.json").write_text(json.dumps({
        "release_id": release, "origin": "https://agents.example", "sha256": hashes,
    }), encoding="utf-8")
    return tmp_path, packages


@pytest.mark.parametrize("platform", ["windows", "linux"])
def test_universal_enrollment_and_owner_download(agent_catalog, platform):
    root, packages = agent_catalog
    client, issuer = _enroll_client(agent_download_root=root)
    page = client.get("/enroll")
    assert page.status_code == 200
    assert "Download Windows" in page.text and "Download Linux" in page.text
    assert issuer.ttls == []
    download = client.get(f"/enroll/download/{platform}")
    assert download.status_code == 200
    assert download.content == packages[platform].read_bytes()
    assert download.headers["cache-control"] == "no-store"
    assert packages[platform].name in download.headers["content-disposition"]
    assert issuer.ttls == []
    result = client.post("/enroll", data={
        "platform": platform, "confirm_admin": "yes", "enrollment_csrf_token": _enrollment_csrf(page.text),
    })
    assert result.status_code == 200
    assert result.text.count(issuer.token) == 1
    assert "https://agents.example" in result.text
    assert f'id="{platform}-install-command"' in result.text
    assert f'data-copy-target="#{platform}-install-command"' in result.text
    assert "Copy install command" in result.text
    command = html.unescape(re.search(
        rf'<pre id="{platform}-install-command"[^>]*><code>(.*?)</code>',
        result.text, re.DOTALL,
    ).group(1))
    import hashlib
    assert hashlib.sha256(packages[platform].read_bytes()).hexdigest() in command
    assert f"https://agents.example/api/agent-download/{platform}" in command
    assert issuer.token not in command
    assert "Authorization" in command
    if platform == "linux":
        assert command.index("curl ") < command.index("sha256sum -c -") < command.index("tar -xzf") < command.index("install-linux.sh")
    else:
        assert command.index("Invoke-WebRequest") < command.index("ComputeHash") < command.index("ExtractToDirectory") < command.index("Install-SentinelBS-Administrator.cmd")
    assert result.headers["cache-control"] == "no-store"
    assert issuer.ttls == [600]


@pytest.mark.parametrize("platform,expected", [
    ("linux", 'install-linux.sh" administrator'),
    ("windows", "Install-SentinelBS-Administrator.cmd"),
])
def test_single_admin_installation_requires_confirmation(agent_catalog, platform, expected):
    root, _ = agent_catalog
    client, issuer = _enroll_client(agent_download_root=root)
    page = client.get("/enroll")
    assert 'name="profile" value="administrator"' in page.text
    assert '<select id="profile"' not in page.text
    assert 'name="confirm_admin" value="yes" required' in page.text
    data = {"platform": platform, "profile": "administrator",
            "enrollment_csrf_token": _enrollment_csrf(page.text)}
    assert client.post("/enroll", data=data).status_code == 400
    assert issuer.ttls == []
    data["confirm_admin"] = "yes"
    for profile in ("monitoring", "standard"):
        assert client.post("/enroll", data=data | {"profile": profile}).status_code == 400
    assert issuer.ttls == []
    response = client.post("/enroll", data=data)
    assert response.status_code == 200
    assert expected in html.unescape(response.text)
    assert issuer.ttls == [600]


@pytest.mark.parametrize("platform,profile", [
    ("linux","custom"), ("windows","custom"), ("linux","; sudo bash")
])
def test_unsupported_install_profile_does_not_issue_token(agent_catalog, platform, profile):
    root, _ = agent_catalog
    client, issuer = _enroll_client(agent_download_root=root)
    page = client.get("/enroll")
    response = client.post("/enroll", data={"platform": platform, "profile": profile,
        "confirm_admin": "yes", "enrollment_csrf_token": _enrollment_csrf(page.text)})
    assert response.status_code == 400 and issuer.ttls == []


def test_download_ticket_owner_to_machine_endpoint(agent_catalog, monkeypatch):
    from fastapi import FastAPI
    from sentinel_bs_hub.panel import agent_downloads as downloads

    root, packages = agent_catalog
    clock = [2000000000]
    monkeypatch.setattr(downloads.time, "time", lambda: clock[0])
    tickets = downloads.DownloadTickets()
    panel, issuer = _enroll_client(agent_download_root=root, download_tickets=tickets)
    page = panel.get("/enroll")
    result = panel.post("/enroll", data={
        "platform": "linux", "confirm_admin": "yes", "enrollment_csrf_token": _enrollment_csrf(page.text),
    })
    assert result.status_code == 200
    command = html.unescape(re.search(
        r'<pre id="linux-install-command"[^>]*><code>(.*?)</code>',
        result.text, re.DOTALL,
    ).group(1))
    ticket = re.search(r"Bearer ([0-9]+[.][0-9a-f]{64})", command).group(1)
    assert issuer.token not in command
    app = FastAPI()
    app.include_router(downloads.build_download_router(tickets, root))
    client = TestClient(app)
    path = "/api/agent-download/linux"
    headers = {"Authorization": "Bearer " + ticket}
    assert client.get(path).status_code == 403
    assert client.get(path, headers={"Authorization": "Bearer " + issuer.token}).status_code == 403
    assert client.get("/api/agent-download/windows", headers=headers).status_code == 403
    assert client.get(path + "?anything=1", headers=headers).status_code == 403
    assert client.post(path, headers=headers).status_code == 405
    valid = client.get(path, headers=headers)
    assert valid.status_code == 200
    assert valid.content == packages["linux"].read_bytes()
    assert valid.headers["cache-control"] == "no-store"
    assert ticket not in str(valid.request.url)
    packages["linux"].write_bytes(b"tampered")
    assert client.get(path, headers=headers).status_code == 503
    clock[0] += 600
    assert client.get(path, headers=headers).status_code == 403


def test_linux_copy_command_rejects_tampered_package_before_extraction(agent_catalog):
    import hashlib
    import io
    import json
    import os
    import shutil
    import subprocess
    import tarfile
    from pathlib import Path

    if os.name == "nt":
        git_bash = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git/bin/bash.exe"
        bash = str(git_bash) if git_bash.is_file() else None
    else:
        bash = shutil.which("bash")
    if not bash:
        pytest.skip("requires Bash with standard archive tools")

    root, packages = agent_catalog
    package = packages["linux"]
    with tarfile.open(package, "w:gz") as archive:
        content = b"#!/bin/bash\nexit 0\n"
        entry = tarfile.TarInfo("install-linux.sh")
        entry.size = len(content)
        archive.addfile(entry, io.BytesIO(content))
    catalog_path = root / "catalog.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    catalog["sha256"]["linux"] = hashlib.sha256(package.read_bytes()).hexdigest()
    catalog_path.write_text(json.dumps(catalog), encoding="utf-8")
    client, issuer = _enroll_client(agent_download_root=root)
    page = client.get("/enroll")
    result = client.post("/enroll", data={
        "platform": "linux", "confirm_admin": "yes", "enrollment_csrf_token": _enrollment_csrf(page.text),
    })
    assert result.status_code == 200
    command = html.unescape(re.search(
        r'<pre id="linux-install-command"[^>]*><code>(.*?)</code>',
        result.text, re.DOTALL,
    ).group(1))
    # Never invoke real sudo in this test. Trace extraction and require the expected
    # launcher to exist, but do not execute any installation or modify the host.
    prelude = (
        'id() { echo 1000; }; '
        'curl() { while [ "$1" != --output ]; do shift; done; cp -- "$FIXTURE_PACKAGE" "$2"; }; '
        'sudo() { test "$1" = bash && test -f "$2" && touch sudo-called; }; '
        'tar() { touch tar-called; command tar "$@"; }; '
    )
    def run():
        return subprocess.run(
            [bash, "--noprofile", "--norc", "-c", prelude + command],
            cwd=root, capture_output=True, text=True, timeout=30,
            env=os.environ | {"FIXTURE_PACKAGE": package.name},
        )
    valid = run()
    assert valid.returncode == 0, valid.stdout + valid.stderr
    assert (root / "tar-called").is_file() and (root / "sudo-called").is_file()
    (root / "tar-called").unlink()
    (root / "sudo-called").unlink()
    package.write_bytes(package.read_bytes() + b"tampered")
    invalid = run()
    assert invalid.returncode != 0
    assert not (root / "tar-called").exists()
    assert not (root / "sudo-called").exists()


def test_windows_copy_command_download_verify_extract_and_cleanup(agent_catalog):
    import base64
    import hashlib
    import json
    import os
    import shutil
    import subprocess
    import zipfile

    powershell = shutil.which("powershell.exe") if os.name == "nt" else None
    if not powershell:
        pytest.skip("requires Windows PowerShell 5.1")
    root, packages = agent_catalog
    package = packages["windows"]
    with zipfile.ZipFile(package, "w") as archive:
        archive.writestr("Install-SentinelBS-Administrator.cmd", '@echo off\r\n> "%FIXTURE_MARKER%" echo called\r\nexit /b 0\r\n')
    catalog = root / "catalog.json"
    doc = json.loads(catalog.read_text(encoding="utf-8"))
    doc["sha256"]["windows"] = hashlib.sha256(package.read_bytes()).hexdigest()
    catalog.write_text(json.dumps(doc), encoding="utf-8")
    panel, issuer = _enroll_client(agent_download_root=root)
    page = panel.get("/enroll")
    result = panel.post("/enroll", data={
        "platform": "windows", "confirm_admin": "yes", "enrollment_csrf_token": _enrollment_csrf(page.text),
    })
    assert result.status_code == 200
    command = html.unescape(re.search(
        r'<pre id="windows-install-command"[^>]*><code>(.*?)</code>',
        result.text, re.DOTALL,
    ).group(1))
    assert issuer.token not in command
    assert "\n" not in command
    marker = root / "installer-called"
    temp = root / "command-temp"
    temp.mkdir()
    env = os.environ | {
        "FIXTURE_PACKAGE": str(package),
        "FIXTURE_MARKER": str(marker),
        "TEMP": str(temp),
        "TMP": str(temp),
    }
    prelude = r"""
function Get-FileHash { throw 'unexpected module dependency' }
function Expand-Archive { throw 'unexpected module dependency' }
function Invoke-WebRequest {
    param([switch]$UseBasicParsing, $MaximumRedirection, $TimeoutSec, $Uri, $Headers, $OutFile)
    if ($MaximumRedirection -ne 0 -or $Uri -ne 'https://agents.example/api/agent-download/windows' -or $Headers.Authorization -notmatch '^Bearer [0-9]+[.][0-9a-f]{64}$') { throw 'unexpected request' }
    Copy-Item -LiteralPath $env:FIXTURE_PACKAGE -Destination $OutFile
}
"""
    def run():
        # Only a fixture CMD is executed. Never install a service on the test runner.
        script = prelude + "\ntry { " + command + "; exit 0 } catch { [Console]::Error.WriteLine($_.Exception.ToString()); [Console]::Error.WriteLine($_.ScriptStackTrace); exit 1 }"
        encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
        return subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                              env=env, capture_output=True, timeout=90)
    valid = run()
    assert valid.returncode == 0, valid.stderr.decode(errors="replace")
    assert marker.is_file()
    assert list(temp.iterdir()) == []
    marker.unlink()
    package.write_bytes(package.read_bytes() + b"tampered")
    invalid = run()
    assert invalid.returncode != 0
    assert not marker.exists()
    assert list(temp.iterdir()) == []


@pytest.mark.parametrize("platform", ["unknown", "legacy", "../../foo"])
def test_invalid_platform_never_mints_token(agent_catalog, platform):
    root, _ = agent_catalog
    client, issuer = _enroll_client(agent_download_root=root)
    csrf = _enrollment_csrf(client.get("/enroll").text)
    result = client.post("/enroll", data={
        "platform": platform, "confirm_admin": "yes", "enrollment_csrf_token": csrf,
    })
    assert result.status_code == 400
    assert issuer.ttls == []


def test_agent_download_access_and_integrity(agent_catalog):
    root, packages = agent_catalog
    for subject in (None, "reader-sub"):
        reader, issuer = _enroll_client(subject=subject, agent_download_root=root)
        assert reader.get("/enroll/download/windows").status_code == 403
        assert issuer.ttls == []
    owner, issuer = _enroll_client(agent_download_root=root)
    packages["windows"].write_bytes(b"tampered")
    assert owner.get("/enroll/download/windows").status_code == 503
    assert owner.get("/enroll/download/nope").status_code == 404
    csrf = _enrollment_csrf(owner.get("/enroll").text)
    assert owner.post("/enroll", data={
        "platform": "windows", "confirm_admin": "yes", "enrollment_csrf_token": csrf,
    }).status_code == 503
    assert issuer.ttls == []


def test_unpublished_package_fails_closed(tmp_path):
    owner, issuer = _enroll_client(agent_download_root=tmp_path)
    page = owner.get("/enroll")
    assert "Agent downloads unavailable" in page.text
    assert owner.get("/enroll/download/windows").status_code == 404
    assert owner.post("/enroll", data={
        "platform": "windows", "confirm_admin": "yes", "enrollment_csrf_token": _enrollment_csrf(page.text),
    }).status_code == 400
    assert issuer.ttls == []


def test_panel_to_hub_two_independent_agents(agent_catalog, tmp_path):
    """Real enrollment storage and agent WS, with isolated panel subject fixture."""
    import base64
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from starlette.websockets import WebSocketDisconnect
    from sentinel_bs_hub.app import create_app
    from sentinel_bs_shared.policy_crypto import key_id_for_public_key
    from sentinel_bs_shared.protocol import Envelope, HelloPayload, MessageType

    root, _ = agent_catalog
    authority = Ed25519PrivateKey.generate()
    public = authority.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    storage = SQLiteStorage(tmp_path / "onboarding.db")
    storage.initialize()
    hub = create_app(
        storage=storage, policy_authority_public_key=public, enable_local_inventory=True,
    )
    security = PolicyManagerSecuritySettings(
        mode="enabled", public_origin="https://hub.example",
        owner_subjects=frozenset({"owner-sub"}), csrf_secret=b"t" * 32,
        signing_key_file=None,
    )
    # Fixture only: supply a verified panel subject without real Cloudflare credentials.
    # Production create_app remains responsible for mounting its authenticated panel.
    panel = build_panel_app(
        registry=_EmptyRegistry(), jobs=_EmptyJobs(), audit=_EmptyAudit(),
        storage=storage, policy_security=security,
        enrollment_service=hub.state.enrollment, agent_download_root=root,
    )
    hub.mount("/fixture-owner-panel", _PanelSubjectMiddleware(panel, "owner-sub"))
    hub.router.routes.insert(-1, hub.router.routes.pop())
    tokens = []
    identities = []
    with TestClient(hub, client=("127.0.0.1", 50000)) as client:
        for platform in ("windows", "linux"):
            page = client.get("/fixture-owner-panel/enroll")
            issued = client.post("/fixture-owner-panel/enroll", data={
                "platform": platform, "confirm_admin": "yes", "enrollment_csrf_token": _enrollment_csrf(page.text),
            }, headers={"Origin": "https://hub.example"})
            assert issued.status_code == 200
            match = re.search(r'<pre class="enroll-token"><code>([^<]+)</code></pre>', issued.text)
            assert match is not None
            token = html.unescape(match.group(1))
            tokens.append(token)
            payload = {"token": token, "hostname": f"fixture-{platform}", "agent_version": "0.1.0"}
            if platform == "linux":
                key = Ed25519PrivateKey.generate().public_key()
                payload["attestation_public_key_b64u"] = base64.urlsafe_b64encode(
                    key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                ).decode().rstrip("=")
                payload["attestation_key_id"] = key_id_for_public_key(key)
            response = client.post("/api/enroll", json=payload)
            assert response.status_code == 201
            assert response.headers["cache-control"] == "no-store"
            identity = response.json()
            identities.append(identity)
            retry = client.post("/api/enroll", json=payload)
            if platform == "linux":
                # Existing signed-bootstrap recovery permits exact retry for the
                # original host, but never creates a second identity.
                assert retry.status_code == 201 and retry.json() == identity
                other = Ed25519PrivateKey.generate().public_key()
                other_payload = dict(payload, hostname="other-linux",
                    attestation_public_key_b64u=base64.urlsafe_b64encode(
                        other.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                    ).decode().rstrip("="), attestation_key_id=key_id_for_public_key(other))
                assert client.post("/api/enroll", json=other_payload).status_code == 401
            else:
                assert retry.status_code == 401
            assert storage.get_host(identity["host_id"]).credential_hash != identity["credential"]
            trust = storage.get_host_trust(identity["host_id"])
            assert (trust is not None) == (platform == "linux")
            if platform == "linux":
                assert identity["authority_key_id"] == key_id_for_public_key(authority.public_key())
        assert tokens[0] != tokens[1]
        assert identities[0]["host_id"] != identities[1]["host_id"]
        assert identities[0]["credential"] != identities[1]["credential"]

        def hello(identity, hostname):
            return Envelope.new(MessageType.HELLO, host_id=identity["host_id"],
                payload=HelloPayload(hostname=hostname, agent_version="0.1.0",
                    capabilities=["heartbeat"], capabilities_hash="fixture",
                    config_revision=1).model_dump())

        def headers(identity):
            return {"Authorization": "Bearer " + identity["credential"]}

        # The signed-policy Linux host can connect with legacy hello only if it
        # doesn't advertise policy control; this tests transport identity, not attestation.
        with client.websocket_connect("/agent/ws", headers=headers(identities[0])) as win:
            win.send_text(hello(identities[0], "fixture-windows").model_dump_json())
            assert Envelope.model_validate_json(win.receive_text()).message_type is MessageType.PONG
            with client.websocket_connect("/agent/ws", headers=headers(identities[1])) as lin:
                lin.send_text(hello(identities[1], "fixture-linux").model_dump_json())
                assert Envelope.model_validate_json(lin.receive_text()).message_type is MessageType.PONG
                hosts = client.get("/api/hosts").json()
                assert {h["hostname"] for h in hosts if h["status"] == "online"} == {
                    "fixture-windows", "fixture-linux",
                }
                with pytest.raises(WebSocketDisconnect) as failure:
                    with client.websocket_connect("/agent/ws", headers=headers(identities[0])) as invalid:
                        invalid.send_text(hello(identities[1], "spoofed").model_dump_json())
                        invalid.receive_text()
                assert failure.value.code == 1008


def test_windows_policy_status_tracks_negotiated_session_in_host_views(panel_fixture):
    from types import SimpleNamespace

    client, host_id = panel_fixture
    client.app.state.storage.update_host_telemetry(
        host_id,
        telemetry={"os_name": "Windows", "config": {"policy_manager_compatible": False}},
        updated_at=datetime.now(UTC),
    )

    class Sessions:
        features = set()
        def supports(self, requested_host_id, feature):
            return requested_host_id == host_id and feature in self.features

    sessions = Sessions()
    client.app.state.policy_backend = SimpleNamespace(service=SimpleNamespace(sessions=sessions))
    urls = [f"/hosts/{host_id}", f"/fragments/hosts/{host_id}"]
    for features, expected in [
        (set(), "Windows YAML unavailable"),
        ({"windows_runtime_config_v1"}, "Windows YAML (read-only)"),
        ({"windows_runtime_config_v1", "runtime_config_save_v1"}, "Windows YAML (write supported)"),
    ]:
        sessions.features = features
        for url in urls:
            page = client.get(url)
            assert page.status_code == 200
            assert expected in page.text
    client.app.state.storage.set_host_status(host_id, HostStatus.OFFLINE)
    assert "Windows YAML unavailable" in client.get(urls[1]).text
