# Sentinel_BS M5A Web Panel Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship the first production, owner-only, read-only Sentinel_BS web panel at `https://hub.blackserv.eu` without changing Agent/MCP contracts.

**Architecture:** The existing FastAPI Hub mounts a focused `/panel` sub-application that renders Jinja2 templates, serves local HTMX/CSS/JS assets, and reads only from existing `HostRegistry`, `JobBroker/JobStore`, `AuditLog`, and `SQLiteStorage`. A dedicated panel Cloudflare Access verifier and middleware protects only the mounted panel surface; the existing `/mcp`, `/agent/ws`, `/api`, `/healthz`, and enrollment flows remain unchanged.

**Tech Stack:** Python 3.12+, FastAPI/Starlette, Jinja2, vendored HTMX 2.0.10, existing SQLite WAL, pytest, existing deterministic portable release tooling, Nginx + Cloudflare Access for production.

**Spec:** `docs/superpowers/specs/2026-09-14-m5a-web-panel-design.md`

## Global Constraints

- M5A is read-only: no browser mutation endpoint may exist.
- No React/Vue/Svelte, Node/npm, SPA, second backend service, or new public JSON API.
- Existing 10-tool MCP schema and Agent protocol must not change.
- Panel auth uses a separate Cloudflare Access app/AUD from MCP.
- Raw TCP peer trust only; never trust forwarded IP headers.
- Uvicorn remains `proxy_headers=False`.
- Jinja autoescape stays enabled; stdout/stderr/audit data are never marked safe.
- Public Nginx proxies only `/panel*`; all unrelated Hub routes stay private.
- `main` remains the last stable milestone until full M5A live acceptance passes.
- All source/release gates must pass on Python 3.12 and 3.13 before publication.

---

### Task 1: Pure panel view models and formatting

**Files:**
- Create: `hub/sentinel_bs_hub/panel/__init__.py`
- Create: `hub/sentinel_bs_hub/panel/views.py`
- Test: `tests/test_panel_views.py`

**Interfaces:**
- Consumes: public host dictionaries from `HostRegistry.public_hosts()`, `JobRecord`, `AuditEvent`.
- Produces:
  - `build_dashboard_view(hosts, jobs) -> DashboardView`
  - `build_host_view(host, jobs, audit_events) -> HostDetailView`
  - `build_job_rows(jobs, host_names) -> list[JobRowView]`
  - `build_audit_rows(events, host_names) -> list[AuditRowView]`
  - centralized timestamp/duration/status helpers.

- [x] **Step 1: Write failing tests**

Create tests covering status priority (`offline`, `reconnecting`, `online`, `disabled`, `revoked`), fallback label/hostname ordering, UTC timestamp format `YYYY-MM-DD HH:MM:SSZ`, `—` missing-value rendering, duration formatting, capability counts, dashboard counts, and escaping-friendly plain strings.

```python
def test_dashboard_sorts_status_then_name():
    hosts = [
        {"host_id": "a", "hostname": "z", "label": None, "status": "online", "last_seen_at": None,
         "agent_version": "0.1.0", "capabilities": [], "config_revision": 1},
        {"host_id": "b", "hostname": "a", "label": "alpha", "status": "offline", "last_seen_at": None,
         "agent_version": "0.1.0", "capabilities": ["exec"], "config_revision": 2},
    ]
    view = build_dashboard_view(hosts, [])
    assert [row.host_id for row in view.hosts] == ["b", "a"]
    assert view.total_hosts == 2
    assert view.offline_hosts == 1
```

- [x] **Step 2: Run target tests and confirm RED**

Run: `PYTHONPATH=. .venv/bin/python -m pytest -q tests/test_panel_views.py`
Expected: import/module failure because `panel.views` does not exist.

- [x] **Step 3: Implement minimal immutable dataclasses/helpers**

Use `@dataclass(frozen=True, slots=True)` view models. Explicit status CSS allowlist:

```python
_STATUS_CLASS = {
    "online": "status-online",
    "reconnecting": "status-reconnecting",
    "offline": "status-offline",
    "disabled": "status-disabled",
    "revoked": "status-revoked",
}
```

Unknown values render class `status-unknown` and sort last.

- [x] **Step 4: Run target + full regression**

Run target test, then `./RUN_TESTS.sh`.
Expected: target PASS; existing suite remains green.

- [x] **Step 5: Commit**

Commit: `feat: add panel view models`

---

### Task 2: Dedicated panel Cloudflare Access auth

**Files:**
- Create: `hub/sentinel_bs_hub/panel/auth.py`
- Test: `tests/test_panel_auth.py`
- Reuse: `hub/sentinel_bs_hub/cloudflare_access.py`

**Interfaces:**
- Produces `PanelAuthSettings.from_values(...)` and `PanelAuthMiddleware(app, settings, verifier=None)`.
- Settings fields: `mode`, `trusted_proxy_networks`, `team_domain`, `audience`.
- `mode=off` passes through for local/private rollout; `cloudflare-access` accepts only trusted proxy peers with exactly one valid `Cf-Access-Jwt-Assertion`.

- [x] **Step 1: Write RED tests**

Cover:
- `off` pass-through,
- invalid mode,
- malformed/empty CIDR items,
- Cloudflare mode requires HTTPS Team Domain + non-empty AUD,
- trusted proxy + valid JWT passes,
- trusted proxy + missing/duplicate/invalid JWT is fixed 403,
- untrusted raw peer is fixed 403,
- `X-Forwarded-For`/`Forwarded` never changes trust decision,
- error body contains no token/reason details.

- [x] **Step 2: Confirm RED**

Run: `PYTHONPATH=. .venv/bin/python -m pytest -q tests/test_panel_auth.py`
Expected initial RED: module/import failure because auth did not exist.

- [x] **Step 3: Implement minimal middleware**

Do not reuse MCP AUD/settings. Reuse only `CloudflareAccessVerifier` protocol behavior. Parse peer from `scope["client"]`; lifecycle/non-HTTP behavior remains pass-through.

- [x] **Step 4: Run target + full regression + security review**

Final evidence: target `22 passed`; full Python 3.12 regression `234 passed`, 2 known upstream warnings. Security regression verifies fixed 403 body and no assertion/verifier reason leakage to response or logs.

- [x] **Step 5: Commit**

Commit: `3cac021` — `feat: add panel access auth`

---

### Task 3: Panel sub-application, routes, templates, HTMX and static assets

**Files:**
- Create: `hub/sentinel_bs_hub/panel/routes.py`
- Create templates under `hub/sentinel_bs_hub/panel/templates/`
- Create static files under `hub/sentinel_bs_hub/panel/static/`
- Modify: `pyproject.toml`
- Test: `tests/test_panel_routes.py`
- Test: `tests/test_panel_templates.py`

**Interfaces:**
- Produces `build_panel_app(*, registry, jobs, audit, storage) -> Starlette/FastAPI ASGI app`.
- Mounted at `/panel` by Task 4.
- Routes inside the sub-app:
  - `GET /` dashboard
  - `GET /hosts/{host_id}`
  - `GET /jobs`
  - `GET /audit`
  - fragment GETs under `/fragments/...`
  - static under `/static/...`

- [ ] **Step 1: Add rendering dependency/package data with RED packaging test**

Add `Jinja2>=3.1,<4` runtime dependency and package data:

```toml
[tool.setuptools.package-data]
sentinel_bs_hub = [
  "panel/templates/*.html",
  "panel/templates/partials/*.html",
  "panel/static/*",
]
```

Vendor official HTMX `2.0.10` minified asset locally as `htmx.min.js`; no CDN references are allowed in templates.

- [ ] **Step 2: Write RED route/template tests**

Use `TestClient` against the panel sub-app with temporary SQLite data. Verify dashboard 200, representative states, host 200/404, jobs/audit filters, `limit` clamp, unsupported status/operation 400, fragment responses exclude full `<html>`, and hostile stdout such as `<script>alert(1)</script>` is HTML-escaped.

- [ ] **Step 3: Implement routes/templates/static**

Routes must call existing data services only. Filters are validated before store calls. Jobs page obtains recent jobs then filters status in memory after bounded store retrieval if necessary; no schema migration in M5A.

Base template includes only local assets:

```html
<link rel="stylesheet" href="{{ url_for('static', path='panel.css') }}">
<script src="{{ url_for('static', path='htmx.min.js') }}" defer></script>
<script src="{{ url_for('static', path='panel.js') }}" defer></script>
```

- [ ] **Step 4: Implement HTMX polling**

Dashboard summary/table and jobs table use `hx-get` + `hx-trigger="every 5s"`; host detail uses 10s; audit supports manual refresh plus 10s polling. `panel.js` listens for HTMX response errors and toggles one non-modal `.refresh-warning` element.

- [ ] **Step 5: Implement compact responsive CSS**

Narrow fixed/collapsible sidebar, dense status cards/table, responsive single-column mobile layout, explicit accessible focus states. No decorative dashboard widgets without operational value.

- [ ] **Step 6: Run target + full regression**

Expected all route/template/view tests PASS and previous suite remains green.

- [ ] **Step 7: Commit**

Commit: `feat: add read-only web panel`

---

### Task 4: Wire panel into Hub without MCP/Agent regressions

**Files:**
- Modify: `hub/sentinel_bs_hub/app.py`
- Modify: `hub/sentinel_bs_hub/main.py`
- Test: `tests/test_panel_integration.py`
- Test/extend: `tests/test_hub_cli.py`, `tests/test_mcp_transport.py`, `tests/test_m4b_auth_integration.py`

**Interfaces:**
- `create_app(...)` gains optional `panel_auth_settings` and `panel_access_verifier`.
- `main.py` reads only dedicated panel env vars:
  - `SENTINEL_BS_PANEL_AUTH_MODE`
  - `SENTINEL_BS_PANEL_CF_TEAM_DOMAIN`
  - `SENTINEL_BS_PANEL_CF_ACCESS_AUD`
  - `SENTINEL_BS_PANEL_TRUSTED_PROXY_CIDRS`

- [ ] **Step 1: Write RED integration tests**

Verify `/panel/` works with auth off; Cloudflare panel mode denies missing/invalid and allows valid JWT; `/mcp` still exposes exactly 10 tools; `/healthz`, `/api/enroll`, `/agent/ws` behavior is unchanged; panel AUD does not accept MCP-audience JWT and vice versa.

- [ ] **Step 2: Implement sub-app mount before MCP catch-all**

Pseudo-shape:

```python
panel_app = build_panel_app(registry=registry, jobs=jobs, audit=jobs.audit, storage=storage)
if panel_auth_settings.mode == "cloudflare-access":
    panel_app = PanelAuthMiddleware(panel_app, panel_auth_settings, verifier=panel_access_verifier)
app.mount("/panel", panel_app, name="panel")
app.mount("/", mcp_http_app, name="mcp")
```

- [ ] **Step 3: Wire env parsing/verifier creation**

Panel and MCP settings/verifiers are constructed independently. Keep `uvicorn.run(... proxy_headers=False)` exactly unchanged.

- [ ] **Step 4: Run focused integration then full suite**

Expected panel tests PASS; existing MCP/Agent tests PASS unchanged.

- [ ] **Step 5: Commit**

Commit: `feat: mount panel in hub`

---

### Task 5: Installer, release assets and production Nginx contract

**Files:**
- Modify: `tools/install.py`
- Modify: installer tests
- Create: `deploy/nginx/hub.blackserv.eu.conf`
- Extend release/package tests

**Interfaces:**
- Installer accepts and persists dedicated panel auth values; defaults keep panel auth `off`.
- Nginx contract exposes only `/panel*` and redirects `/` to `/panel/`.

- [ ] **Step 1: Write RED installer tests**

Assert `hub.env` contains panel defaults and explicit values with mode `0640`, no credentials, no reuse of MCP AUD.

- [ ] **Step 2: Implement installer flags/env**

Add CLI flags:

```text
--panel-auth-mode
--panel-cf-team-domain
--panel-cf-access-aud
--panel-trusted-proxy-cidrs
```

Persist corresponding `SENTINEL_BS_PANEL_*` env keys.

- [ ] **Step 3: Add closed Nginx vhost asset and tests**

Contract:
- HTTP: ACME only + redirect `/` as needed after TLS readiness; otherwise closed.
- HTTPS: Cloudflare source allowlist include; `/` -> 302 `/panel/`; `/panel` and `/panel/*` proxy to CT103 preserving Host and explicitly forwarding `Cf-Access-Jwt-Assertion`; all other paths 404.
- Streaming special cases are unnecessary for panel HTML; normal proxy buffering may remain enabled.
- Add CSP, `nosniff`, `no-referrer`, `DENY` headers.

- [ ] **Step 4: Release/package tests**

Build wheel and assert templates/static files are present. Extract deterministic release and verify assets survive manifest generation/verification and offline installation.

- [ ] **Step 5: Full suite + `git diff --check`**

Expected green.

- [ ] **Step 6: Commit**

Commit: `build: package web panel assets`

---

### Task 6: M5A source/release acceptance gate

**Files:**
- Update: `docs/HANDOFF.md`
- Update this plan checkboxes.

- [ ] **Step 1: Python 3.12 gate**

Run canonical `./RUN_TESTS.sh`, `pip check`, compileall. Expected zero failures.

- [ ] **Step 2: Python 3.13 gate**

Use isolated `.venv313`, run `PYTHONPATH=. python -m pytest -q`, `pip check`, compileall. Expected same full suite PASS.

- [ ] **Step 3: Static/security gates**

Run `git diff --check`, placeholder scan, search templates for CDN URLs, unsafe `|safe`, POST/PUT/PATCH/DELETE panel routes, and secret-bearing env/log output. Expected clean.

- [ ] **Step 4: Fresh independent Codex review**

Review only M5A diff for route isolation, XSS, auth fail-open paths, proxy/header trust, package-data/release correctness and accidental mutation endpoints. Fix any BLOCKER/IMPORTANT findings with TDD and re-run gates.

- [ ] **Step 5: Deterministic release**

Build twice from exact clean SHA using portable Python 3.12 runtime; archive SHA-256 and manifest SHA-256 must match byte-for-byte. Offline install + manifest verification + Hub startup with `panel_auth=off` must pass.

- [ ] **Step 6: Commit release-candidate HANDOFF checkpoint**

Do not move `main` yet.

---

### Task 7: Controlled live rollout of read-only panel

**Systems:** CT103 Hub, os2 Nginx, Cloudflare zone `blackserv.eu`, hostname `hub.blackserv.eu`.

- [ ] **Step 1: Preflight + backups**

Backup CT103 DB/config/current release and os2 Nginx. Verify 4 agents online, private MCP 10/10, SentinelX operational, Franek Bridge active, existing os2 vhosts healthy.

- [ ] **Step 2: Deploy Hub privately with panel auth off**

Install exact M5A release on CT103. Verify `/healthz`, four agents, private MCP 10/10, and private `/panel/` rendering while panel auth is off.

- [ ] **Step 3: Prepare `hub.blackserv.eu` edge**

Create HTTP-only ACME vhost, obtain/verify certificate, install HTTPS vhost with Cloudflare-only source allowlist but upstream closed until Access app exists. `nginx -t` before every reload.

- [ ] **Step 4: Create/read back dedicated Cloudflare Access app**

Self-hosted app `Sentinel_BS Panel`, hostname `hub.blackserv.eu`, owner-only policy using the verified owner identity. Standard browser Access only; Managed OAuth is not required. Read back App ID, AUD, policy and proxied DNS; never store credentials in Git/HANDOFF.

- [ ] **Step 5: Configure real panel AUD and open only panel routes**

Update CT103 `hub.env` using installer/config contract, restart Hub, verify private MCP remains healthy, then enable Nginx `/panel*`. Direct-origin access from non-Cloudflare source must be 403.

- [ ] **Step 6: Browser live acceptance**

Verify Access login then Dashboard, one Host detail, Jobs, Audit, HTMX refresh and mobile-width rendering. Verify no mutation controls/endpoints exist.

- [ ] **Step 7: Negative/regression live gate**

Missing/invalid panel assertion 403; `/mcp`, `/api`, `/healthz`, `/agent/ws`, `/api/enroll` are not exposed by `hub.blackserv.eu`; `mcp.blackserv.eu` public OAuth still exposes exactly 10 tools; four agents online; SentinelX/Bridge healthy; existing os2 vhosts remain <500 where expected.

- [ ] **Step 8: Publication**

Update HANDOFF with exact release SHA, artifact hash, backup paths, Access app ID/AUD and live evidence. Push feature; fast-forward `main` without force only if remote `main` is still the M4B ancestor. Save continuity checkpoint. Leave `/loop` enabled.

---

## Execution decision

Owner delegated CTO execution. Use inline execution in this isolated worktree for speed, with independent Codex review at Task 6. Do not pause for routine technical choices; stop only for a real production/data-loss/irreversible-risk emergency.
