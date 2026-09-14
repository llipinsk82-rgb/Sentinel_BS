# Sentinel_BS M5A Web Panel — Design

## Status

Approved direction in chat on 2026-09-14: same Hub process, server-rendered UI, compact operations-first design, Cloudflare Access in front, no separate SPA/backend service. This document is the implementation source of truth for M5A.

## Goal

Add the first production web operator interface for Sentinel_BS without changing the existing Agent/MCP contracts. M5A is deliberately read-only: it exposes fleet state, host detail, jobs and audit in a compact browser UI. Enrollment, disable/re-enable/revoke and other mutations are deferred to M5B so the first panel can ship with a smaller security surface.

## Non-goals

M5A does not add React/Vue/Svelte, a Node build pipeline, a second backend service, a new public JSON API, YAML/profile editing, terminal controls, enrollment-token creation, host mutations, multi-user RBAC, changes to the 10-tool MCP schema, changes to Agent WebSocket/enrollment protocol, or removal of SentinelX/Franek Bridge.

## Architecture

The panel runs inside the existing `sentinel-bs-hub` FastAPI process on CT103 and reads directly from existing Hub services: `HostRegistry`, `JobStore`, `AuditLog`, and `SQLiteStorage`. Browser rendering uses Jinja2 templates plus a small locally packaged HTMX asset and minimal vanilla JavaScript/CSS. There is no browser-to-MCP bridge and no browser-side access to agent credentials.

Production path:

```text
Browser
  -> https://hub.blackserv.eu
  -> Cloudflare Access (owner-only browser SSO)
  -> Cloudflare proxy
  -> os2 Nginx (Cloudflare-source allowlist)
  -> CT103 sentinel-bs-hub :8780
  -> /panel/* routes only
  -> registry/jobs/audit/storage
```

The existing public MCP path remains unchanged:

```text
Codex/ChatGPT -> mcp.blackserv.eu -> Cloudflare Managed OAuth -> os2 -> CT103 /mcp
```

The two surfaces have separate Cloudflare Access applications/AUD values and separate Hub auth configuration. Panel changes must not alter MCP auth behavior.

## Route isolation

All Hub panel routes live under `/panel` and are registered before the existing catch-all MCP mount.

Public Nginx for `hub.blackserv.eu` proxies only `/panel`, `/panel/`, and `/panel/*`. `/` on `hub.blackserv.eu` returns 302 to `/panel/` at Nginx. The public panel vhost must not proxy `/mcp`, `/api`, `/healthz`, `/agent/ws`, `/api/enroll`, or any other Hub route.

The existing private CT103 interfaces remain unchanged.

## Panel authentication

M5A uses standard Cloudflare Access browser authentication, not Managed OAuth. A dedicated self-hosted application protects `hub.blackserv.eu` with an owner-only policy and the existing Cloudflare identity provider.

The Hub also verifies Cloudflare Access at the application layer; Nginx protection alone is not sufficient. Reuse the existing Cloudflare JWKS/JWT verifier implementation but configure a separate panel AUD.

Production panel auth rules:

- raw TCP peer from os2 (`192.168.1.100/32`) is the only trusted public proxy,
- requests from that proxy require exactly one `Cf-Access-Jwt-Assertion`,
- JWT must pass signature, issuer, AUD, `exp` and optional `nbf`,
- forwarded IP headers are never used to decide trust,
- Uvicorn remains `proxy_headers=False`,
- invalid/missing assertion returns fixed 403,
- no token or verifier detail is emitted in error bodies/logs.

For local/unit tests, panel auth can be explicitly disabled. Production fails closed when panel publishing is enabled but Team Domain/AUD is incomplete.

Separate environment variables:

```text
SENTINEL_BS_PANEL_AUTH_MODE=off|cloudflare-access
SENTINEL_BS_PANEL_CF_TEAM_DOMAIN=https://<team>.cloudflareaccess.com
SENTINEL_BS_PANEL_CF_ACCESS_AUD=<panel-app-aud>
SENTINEL_BS_PANEL_TRUSTED_PROXY_CIDRS=192.168.1.100/32
```

MCP and panel audiences must never be silently reused for each other.

## Technology stack

- Python 3.12+ existing project baseline,
- FastAPI/Starlette existing Hub,
- Jinja2 as the only new Python rendering dependency,
- locally packaged HTMX 2.x asset; no CDN dependency,
- minimal local CSS and vanilla JS,
- no npm/node/build step,
- existing SQLite WAL data stores.

Static/template files must be included in the portable release via setuptools package data and verified by release/manifest tests.

## Package/module boundaries

Create a focused panel package under the Hub:

```text
hub/sentinel_bs_hub/panel/
  __init__.py
  auth.py
  routes.py
  views.py
  templates/
    base.html
    dashboard.html
    host_detail.html
    jobs.html
    audit.html
    partials/
      dashboard_summary.html
      host_table.html
      host_jobs.html
      jobs_table.html
      audit_table.html
  static/
    panel.css
    panel.js
    htmx.min.js
```

`routes.py` stays presentation-oriented; data access remains in current registry/jobs/audit/storage classes. `views.py` is pure and performs no database access.

## UI information architecture

The panel is compact and operations-first (“BMW, not Boeing”). Desktop gets a narrow sidebar and dense main content; mobile collapses navigation without duplicating views.

Navigation: Dashboard, Hosts, Jobs, Audit.

M5A has no working mutation buttons. M5B controls may be absent or visibly disabled, but no fake action may suggest an operation works.

### Dashboard `/panel/`

Top summary row shows total hosts, online hosts, reconnecting/offline hosts, and running/failed recent jobs.

Main host table shows status, label, hostname, agent version, last seen, capability count, and config revision. Rows link to host detail. Default sort is status priority (`offline`, `reconnecting`, `online`, then `disabled`/`revoked`) followed by label/hostname.

Dashboard fragments refresh through HTMX every 5 seconds with server-rendered partial HTML.

### Host detail `/panel/hosts/{host_id}`

Shows label/hostname/host_id, status/last seen, agent version, config revision, capabilities, last 20 jobs, and last 20 audit events. Unknown host returns a panel-styled 404.

### Jobs `/panel/jobs`

Read-only recent jobs, default limit 100. Filters: optional `host_id`, optional `status`, and `limit` clamped to `1..500`.

Columns: created time, host, operation, status, duration, exit code/error code, correlation ID. Stdout/stderr appear in an expandable server-rendered section. Output is Jinja-escaped and never marked safe.

Jobs fragments refresh every 5 seconds.

### Audit `/panel/audit`

Read-only existing redacted audit records. Filters: optional `host_id`, optional `operation`, `limit` clamped to `1..500`.

Columns: timestamp, actor, host, operation, result, duration, job ID, correlation ID, redacted argument summary. The panel never introduces raw secret-bearing payloads.

## View models

Templates receive explicit view models rather than raw DB rows. Required pure helpers:

- `build_dashboard_view(hosts, jobs) -> DashboardView`
- `build_host_view(host, jobs, audit_events) -> HostDetailView`
- `build_job_rows(jobs, host_names) -> list[JobRowView]`
- `build_audit_rows(events, host_names) -> list[AuditRowView]`

Formatting rules are centralized: timestamps use UTC `YYYY-MM-DD HH:MM:SSZ`, missing values render as `—`, durations use ms below 1000 and seconds above, and status CSS classes come from an explicit allowlist.

## HTMX/polling behavior

HTMX is used only for idempotent GET fragment refreshes in M5A. There are no HTMX POST/PUT/DELETE requests.

- dashboard summary/table: every 5 s,
- jobs table: every 5 s,
- host detail recent jobs/audit: every 10 s,
- audit page: manual refresh plus optional 10 s polling.

No WebSocket/SSE panel channel is added in M5A. On fragment failure, existing content remains visible and a small non-modal refresh-failed indicator is shown.

## Security headers and browser behavior

Nginx or Hub emits at least:

```text
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
X-Frame-Options: DENY
```

M5A has no panel session cookie and no mutation routes, so custom CSRF state is not required yet. M5B must add CSRF before the first state-changing browser action.

Jinja autoescape remains enabled. Agent/job/audit content is never marked safe.

## Error handling

- auth failure: fixed 403 with no verifier detail,
- unknown host: panel 404,
- invalid filter: unsupported status/operation returns 400; numeric limit is safely clamped,
- data/read exception: generic 500 page and server-side log only,
- fragment failure: generic fragment error indicator; no stack trace.

## Observability

Panel GETs are access-logged but do not create operational audit events because they do not mutate hosts. Cloudflare Access supplies operator identity at the edge. M5B adds explicit panel actor/audit entries for mutations.

No Cloudflare assertion, OAuth token, agent credential, enrollment token, or private key may appear in logs.

## Tests

M5A requires all existing 206 tests to remain green plus tests for:

1. view-model formatting/sorting,
2. dashboard rendering representative host states,
3. host detail 200/404,
4. jobs/audit filters and safe escaping,
5. HTMX fragments return partial content only,
6. panel auth missing/invalid JWT deny and valid JWT allow,
7. spoofed forwarding headers do not affect peer trust,
8. panel AUD is separate from MCP AUD,
9. clean release contains templates/static assets,
10. `/mcp`, `/agent/ws`, `/healthz`, `/api/enroll` remain unchanged,
11. Python 3.12 and 3.13 full-suite gates,
12. `git diff --check`, `pip check`, release manifest/offline smoke.

## Production rollout

1. Build deterministic release from clean Git SHA.
2. Backup CT103 Hub config/DB and os2 Nginx.
3. Deploy Hub privately with panel auth disabled; verify private MCP and four agents.
4. Create `hub.blackserv.eu` certificate and closed Nginx vhost.
5. Create separate owner-only Cloudflare Access app for `hub.blackserv.eu`.
6. Read back panel AUD and configure panel auth on CT103.
7. Enable only `/panel*` proxy; `/` redirects to `/panel/`, all other paths return 404.
8. Verify direct-origin bypass denial and public Access login.
9. Live smoke Dashboard/Host/Jobs/Audit.
10. Re-run MCP 10/10 acceptance and four-agent health.
11. Update HANDOFF and fast-forward `main` only after all gates pass.

Rollback closes public access first: disable/close `hub.blackserv.eu`, restore previous CT103 release/config, verify MCP/agents, then alter Cloudflare panel config only if needed.

## Acceptance criteria

M5A is complete only when:

- `https://hub.blackserv.eu` is owner-only Cloudflare Access protected,
- direct origin cannot bypass Access,
- Dashboard shows current four-host state,
- host detail/jobs/audit render from live Hub state,
- HTMX refresh works without full reload,
- no panel mutation endpoint exists,
- public MCP still exposes exactly 10 tools and passes OAuth read-only acceptance,
- four agents remain online,
- SentinelX and Franek Bridge remain healthy,
- 3.12/3.13 test gates and release smoke pass,
- HANDOFF records release SHA, backups, Access app ID/AUD (no credentials), live acceptance evidence, and next milestone M5B.

## Next milestone

M5B adds controlled browser mutations: enrollment-token creation, disable/re-enable/revoke, explicit confirmation UX, CSRF protection, operator actor attribution, and mutation audit. It must not broaden agent policy or MCP schema merely for convenience.
