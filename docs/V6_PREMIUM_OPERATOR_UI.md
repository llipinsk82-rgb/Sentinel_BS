# Sentinel_BS v6 — Premium Operator Console

Status: **design and code on a separate feature branch**. Not deployed to `hub.blackserv.eu` / CT103 production.

## Objective

Replace the host-by-host full-width list with a compact, task-oriented operator console. Preserve the existing FastAPI/Jinja/HTMX backend, MCP endpoint, Cloudflare Access security, YAML policy manager, job audit, and lifecycle confirmations.

## Implemented

- Desktop split layout: left rail with selectable host fleet (URL-backed `?host=`), main operator workspace, actual telemetry/resource cards, tool shortcuts, policy overview, warnings, fleet activity.
- Mobile responsive layout: horizontal host picker, stacked cards and shortcuts, no hard dependency on external fonts, libraries or image services.
- True resource values: processor **allocation** (not invented CPU utilization), RAM percent only when fresh, storage percent only when fresh. One compact storage ring. No invented trend/history.
- Host selection preserved during HTMX polling (`/fragments/dashboard?host=...`). Offline/stale resource data is not displayed as live.
- Existing per-host detail page now has a focused operator sidebar, compact three-resource summary, policy/service strip, existing service-state and activity sections.
- Scoped specialist links Files/Services/Git are shown **only to owner operators** and **only after a trusted policy snapshot** for the selected host. Agent-advertised capability alone cannot authorize new links. When trusted policy is unavailable, Activity and Host workspace stay accessible.
- Existing lifecycle/mutation links retain status restrictions and owner gating; revoked/disabled hosts cannot expose restart/update/revoke shortcuts.
- Existing CSRF, confirmed-operation UI, config edit, server routes and native MCP tool definitions are untouched.
- New CSS served as a local package asset: `panel-v6.css`. Original `panel.css` is retained for rollback and compatibility.

## Key paths

- `hub/sentinel_bs_hub/panel/templates/dashboard.html`
- `hub/sentinel_bs_hub/panel/templates/partials/dashboard.html`
- `hub/sentinel_bs_hub/panel/templates/host_detail.html`
- `hub/sentinel_bs_hub/panel/templates/partials/host_jobs.html`
- `hub/sentinel_bs_hub/panel/templates/base.html`
- `hub/sentinel_bs_hub/panel/static/panel-v6.css`
- `hub/sentinel_bs_hub/panel/routes.py` (only context for a selected trusted policy)
- Panel tests updated to assert new behavior and preserve security boundaries.

## Acceptance and rollout policy

1. Run all non-environment-dependent panel tests and verify local CSS is served successfully.
2. Keep root-only authority-key test fixtures in a dedicated isolated/root-owned test environment; do **not** relax their permission rules on production.
3. Visually review at desktop widths 1440, 1024 and mobile 390 with real seven-host data on a non-production server.
4. Verify selected host, stale/offline telemetry, non-owner, revoked host, owner trusted-policy links, fragment refresh, services/files/git routes, config review, confirm/CSRF, and HTMX refresh failures.
5. Deploy only as an explicitly approved Hub release with backup + health + rollback. Do not change `/opt/sentinel-bs/current` on CT103 as a side effect of developing the frontend.

## Open UX improvements after acceptance

- CPU load history and job trends require a verified time-series store, not fabricated sparkline data.
- Context-specific actions by host role (Stalwart MX1, VM/CT Proxmox, Franek developer tools, Panel OSCam) can be added once allowed operations and trusted policies are present.
- User-configurable favorites and host groups can follow, without adding more top-level pages.
