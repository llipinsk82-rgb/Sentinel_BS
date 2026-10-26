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

## 2026-10-23 CTO continuation — integration and release gate

- Source branch: `feature/sentinel-bs-v6-premium-ui`, originally GitHub `7c66f0f`; separate Proxmox worktree `/opt/bs-sandbox/Sentinel_BS-v6-ui`.
- Reproduced invalid host-detail structure: two `</div>` tags were embedded in `{% block title %}`, while v6 layout containers were left open in `{% block content %}`. Regression test failed before fix, then passed after moving both closing tags into content.
- Panel-focused tests on Python 3.13: **91 passed, 2 dependency warnings**. Template-only tests: **28 passed** (from 27 baseline).
- Integrated current Sentinel_BS source Agent changes by merging commit `575c07c3b987458e9b8e68f19b69e5f61a0205e2`; merge completed without conflicts. No Hub/Agent service or production symlink changed.
- Full source suite with correct working directory/PYTHONPATH, Python 3.13: **1127 passed, 5 failed, 2 dependency warnings**. Failing tests: `test_agent_config::test_production_profiles_include_operator_guidance_without_fetch_authority`, `test_breakglass::test_breakglass_entrypoint_has_executable_python_shebang`, `test_m6_production_profiles::test_core_v1_profiles_enable_development_without_unrestricted_sudo`, `test_m7_product_acceptance::test_m7_intentional_nonparity_is_reflected_in_production_policy`, `test_production_profiles::test_vm_production_profiles_have_expected_safe_control_plane[franek-franek]`. These reflect pre-existing trusted-operator profile / fixture expectations; do not relax installed owner policy to placate stale tests. The initial 15 failures included 10 path-dependent nginx tests from an incorrect cwd; corrected run leaves 5.
- **NOT DEPLOY READY:** PR is intentionally draft. Pending isolated/browser visual QA at 1440/1024/390px; real seven-host owner/non-owner/disabled/stale paths; HTMX refresh/error and action/CSRF smoke; packaging and CT103 backup/rollback. No production deployment authorized or performed.
- Connection for validation: SentinelX host `host_e174a7a41f23328d` → physical Proxmox `blackserv`; CT103 is the production Hub (inspect using `sudo /usr/sbin/pct exec 103 -- ...` only after verifying host/role). VM102 is a separate Agent canary; never deploy Hub UI there.

### 2026-10-23 isolated preview smoke (no public staging endpoint)

- No separate staging CT exists: Proxmox `pct list` showed CT103 Hub, CT104 reverse proxy, CT105 mail. Avoid reusing any production service or Search test hostname.
- Used the repository's `panel_fixture` via a temporary TestClient/SQLite fixture on physical Proxmox; no permanent listener, published URL or live credentials created.
- HTTP **200** on `/`, `/?host=host-alpha`, `/hosts/host-alpha`, `/fragments/dashboard?host=host-alpha`, `/static/panel-v6.css`.
- Checked selected-host `aria-current`, corrected host-page `<title>`, three mobile/tablet CSS media breakpoints 1020/700/420: **PASS**.
- Production CT103 verified **unchanged**: `sentinel-bs-hub` active and `/opt/sentinel-bs/current` still release `ef053dd0e0053dd6ed4b14459242238c5cc0d227`.
- This is isolated functional smoke, **not real-browser visual QA** and not a staging deployment. To let the owner view v6 over the Internet, arrange a separately authenticated staging route or tunnel with explicit scope/rollback; do not make an unauthenticated admin preview public.
