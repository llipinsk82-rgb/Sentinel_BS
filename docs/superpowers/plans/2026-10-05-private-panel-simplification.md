# Private Sentinel_BS Panel Simplification Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Reduce Sentinel_BS to the private-owner product surface approved in the spec: `Hosts | Activity`, a SentinelX-like host list, readable config summary, one YAML editor, minimal enrollment, and only real low-frequency lifecycle actions.

**Architecture:** Keep the existing FastAPI/Jinja/HTMX app and backend safety systems. Remove Settings and specialist tools from normal navigation instead of replacing MCP/backend primitives. Split config view/edit responsibilities, reuse the current Policy review/apply backend, and keep lifecycle mutations behind existing owner/Origin/CSRF checks; host-card overflow navigates to focused lifecycle actions rather than embedding dangerous mutations in the fleet list.

**Tech Stack:** FastAPI, Jinja2, HTMX 2.0.10, vanilla JS/CSS, pytest/httpx TestClient, existing Policy/Operations/Lifecycle services.

**Spec:** `docs/superpowers/specs/2026-10-05-private-sentinelbs-simplification-design.md`

**Dependency:** Implement and verify `docs/superpowers/plans/2026-10-05-simple-command-policy.md` first.

## Global Constraints

- Persistent navigation is exactly `Hosts | Activity`.
- There is no normal Settings page.
- Hosts is the home screen and exposes Enroll host, View activity, View config, Edit config, and a small overflow.
- Overflow v1 contains only real actions: Restart agent, Update agent when available, Revoke host.
- There is no fake Disable/Enable or Uninstall.
- Separate Operations, Files, Services, Git and Policy Manager pages are not part of normal navigation/workflow; backend/MCP capabilities remain.
- Config edit is one YAML editor with `Review changes` and `Cancel`.
- View config shows only useful effective commands, file paths, services and playbooks; default limits/features/security do not dominate the page.
- Owner/Origin/CSRF, validation, semantic review, CAS, audit, rollback and reconciliation remain authoritative.
- No direct host-card destructive mutation.
- UI remains truthful: no fake telemetry, charts or status.
- WCAG 2.2 AA baseline; no native `alert/confirm/prompt`.
- No production fleet rollout until live Hub canary receives fresh owner visual acceptance.

## Review Focus

- A non-owner/read-only request must never gain Edit, Enroll, Restart, Update or Revoke mutation capability; Tasks 1–4 pin owner checks.
- Offline/stale hosts must keep truthful status and must not invent fresh resource/activity state; Task 2 pins existing freshness behavior.
- Restart denied by trusted host policy must fail closed with no success claim; Task 2 pins the failure path.
- Enrollment tokens must never enter URLs, logs or persistent browser storage and must be shown only in the POST response that created them; Task 4 pins secret handling.
- Keyboard/narrow-screen users must retain Hosts/Activity navigation, host actions, overflow, config editor/review and lifecycle forms; Task 5 covers browser verification.

---

### Task 1: Reconcile durable UI contracts and reduce global navigation

**Files:**
- Modify: `DESIGN.md`
- Modify: `UX-CONTRACT.md`
- Modify: `hub/sentinel_bs_hub/panel/templates/base.html`
- Modify: `hub/sentinel_bs_hub/panel/routes.py`
- Delete: `hub/sentinel_bs_hub/panel/templates/settings.html`
- Test: `tests/test_panel_templates.py`
- Test: `tests/test_panel_integration.py`
- Test: `tests/test_panel_routes.py`

**Interfaces:**
- Produces: canonical global shell `Hosts | Activity`.
- Preserves: canonical routes for host Activity and config.
- Retires: `GET /settings` from the product; it returns the normal app-owned 404.

- [ ] **Step 1: Write failing shell/route tests**

Update template/integration tests to assert:

```python
assert ">Hosts<" in base
assert ">Activity<" in base
assert ">Settings<" not in base
assert client.get("/settings").status_code == 404
```

Also assert the shell contains no global Operations/Files/Services/Git/Policy navigation.

- [ ] **Step 2: Run focused tests RED**

```bash
PYTHONPATH=shared:hub:agent python -m pytest   tests/test_panel_templates.py tests/test_panel_integration.py tests/test_panel_routes.py -q
```

Expected: failures on Settings presence/route.

- [ ] **Step 3: Update `DESIGN.md` and `UX-CONTRACT.md` in the same change**

Replace stale `Hosts | Activity | Settings` and specialist-surface contracts with the accepted product contract:

- global nav `Hosts | Activity`;
- specialist pages are internal/compatibility only and are not linked from the product;
- config view = readable summary; config edit = one compact YAML editor;
- lifecycle menu = Restart/Update/Revoke only;
- Enroll belongs on Hosts;
- backend safety remains unchanged.

Do not change the approved color/type/token identity unless the runtime code requires it.

- [ ] **Step 4: Remove Settings from the shell and route**

Delete the Settings link/template and `/settings` route. Remove now-unused `build_settings_view` presentation code only if no other caller remains.

Keep the app-owned 404 page/chrome.

- [ ] **Step 5: Run contract lint and focused tests GREEN**

Run the official DESIGN.md lint:

```bash
npx -p @google/design.md designmd lint DESIGN.md
```

Then rerun the focused pytest command. Expected: 0 design lint errors and PASS.

- [ ] **Step 6: Commit**

```bash
git add DESIGN.md UX-CONTRACT.md hub/sentinel_bs_hub/panel tests/test_panel_templates.py   tests/test_panel_integration.py tests/test_panel_routes.py
git commit -m "refactor(panel): reduce global navigation"
```

---

### Task 2: Make Hosts the complete small-fleet home screen

**Files:**
- Modify: `hub/sentinel_bs_hub/panel/templates/dashboard.html`
- Modify: `hub/sentinel_bs_hub/panel/templates/partials/dashboard.html`
- Modify: `hub/sentinel_bs_hub/panel/templates/host_detail.html`
- Modify: `hub/sentinel_bs_hub/panel/routes.py`
- Modify: `hub/sentinel_bs_hub/panel/static/panel.css`
- Test: `tests/test_panel_templates.py`
- Test: `tests/test_panel_lifecycle.py`
- Test: `tests/test_panel_views.py`

**Interfaces:**
- Produces: host primary actions `View activity`, `View config`, `Edit config`.
- Produces: dashboard context boolean `owner_actions`; mutation affordances render only when it is true, while backend authorization remains authoritative.
- Produces: overflow navigation labels `Restart agent`, `Update agent`, `Revoke host`.
- Produces: `POST /hosts/{host_id}/restart-agent` for owner-only restart through the existing Operations/MCP service.
- Preserves: existing `POST /hosts/{host_id}/update` and `/revoke` endpoints and their confirmations.

- [ ] **Step 1: Write failing host-card tests**

Add `test_hosts_card_is_minimal_operator_surface` and `test_non_owner_host_card_hides_mutation_affordances`. Require the card to show:

- status + display name;
- host ID;
- Agent/release;
- last seen;
- OS;
- truthful CPU/RAM/disk values already available;
- primary links: `View activity`, `View config`, `Edit config`;
- overflow labels only for Restart/Update/Revoke when their backend/capability prerequisites exist.

Assert the card no longer shows Policy digest/cap-count/revision blocks and has no Operations/Files/Services/Git/Host details/Manage host links.

- [ ] **Step 2: Run template/view tests RED**

Run:

```bash
PYTHONPATH=shared:hub:agent python -m pytest   tests/test_panel_templates.py tests/test_panel_views.py -q
```

Expected: current dense Policy block and specialist overflow fail new assertions.

- [ ] **Step 3: Simplify host-card markup/CSS**

Keep one compact card with identity/status and real resource facts. Remove policy telemetry from the fleet card; it remains available to backend/config workflows.

Use text labels, native links/buttons, visible focus, no decorative chart or fake trend.

`Edit config` may link to the canonical edit route unconditionally; the edit page itself remains fail-closed/read-only for non-owner or incompatible state.

- [ ] **Step 4: Write failing restart lifecycle tests**

Add `test_restart_agent_requires_owner_origin_and_csrf` and `test_restart_agent_dispatches_only_sentinel_agent_restart`. Add cases:

- unauthenticated/non-owner restart => 403;
- wrong Origin or CSRF => 403;
- missing operations backend => 404/controlled unavailable;
- allowed owner restart dispatches exactly `host_service(host_id, service="sentinel-agent", action="restart", operation_key=...)`;
- policy/backend denial is rendered/returned as failure, never as success.

- [ ] **Step 5: Implement owner-only restart route**

Use the existing Operations service and actor attribution; do not call systemd from the Hub process.

Use a dedicated host-action CSRF token derived from the existing Operations CSRF secret. Enforce the same exact Origin/owner path already used by panel mutations.

On success redirect back to the host detail page/activity evidence; do not claim success before the broker accepts the operation.

- [ ] **Step 6: Wire overflow to focused host-detail anchors**

- Restart agent -> `/hosts/{id}#agent-restart` when Operations + services capability exist.
- Update agent -> `#lifecycle` only when lifecycle backend/capability makes update meaningful.
- Revoke host -> `#decommission` when lifecycle backend exists.

The card contains navigation only; typed/high-impact confirmations remain on the focused detail surface.

- [ ] **Step 7: Run lifecycle/host tests GREEN**

```bash
PYTHONPATH=shared:hub:agent python -m pytest   tests/test_panel_templates.py tests/test_panel_views.py tests/test_panel_lifecycle.py -q
```

Expected: PASS.

- [ ] **Step 8: Commit**

```bash
git add hub/sentinel_bs_hub/panel/templates/dashboard.html   hub/sentinel_bs_hub/panel/templates/partials/dashboard.html   hub/sentinel_bs_hub/panel/templates/host_detail.html   hub/sentinel_bs_hub/panel/routes.py hub/sentinel_bs_hub/panel/static/panel.css   tests/test_panel_templates.py tests/test_panel_views.py tests/test_panel_lifecycle.py
git commit -m "refactor(panel): make hosts the operator home"
```

---

### Task 3: Split Config View from the minimal YAML editor

**Files:**
- Create: `hub/sentinel_bs_hub/panel/templates/config_view.html`
- Create: `hub/sentinel_bs_hub/panel/templates/config_edit.html`
- Delete: `hub/sentinel_bs_hub/panel/templates/config.html`
- Modify: `hub/sentinel_bs_hub/panel/config_editor.py`
- Modify: `hub/sentinel_bs_hub/panel/routes.py`
- Modify: `hub/sentinel_bs_hub/panel/static/panel.css`
- Modify: `hub/sentinel_bs_hub/panel/static/panel.js`
- Test: `tests/test_panel_config_editor.py`
- Test: `tests/test_panel_templates.py`
- Test: `tests/test_policy_panel_routes.py`

**Interfaces:**
- Consumes: `render_minimal_agent_config()` / simple command rendering from the command-policy plan.
- Produces: read-only config summary model containing commands, paths, services and playbooks.
- Preserves: existing Policy review/apply HTMX endpoints, validation region, dirty guard and high-risk confirmation.

- [ ] **Step 1: Write failing View Config tests**

Add `test_view_config_renders_human_summary_without_default_noise`. Assert the read-only route renders:

- human command chips/rows such as `sudo cp`;
- file paths + `read` or `read / write`;
- managed services + allowed actions;
- playbook name + short description;
- `Edit config` link when the owner can edit.

Assert it does not dump default feature/limit/security sections as the primary view.

- [ ] **Step 2: Write failing Edit Config tests**

Add `test_edit_config_is_one_yaml_surface_with_review_and_cancel`. Require exactly one `textarea[name="desired_config_yaml"]`, plus:

- Back to Hosts;
- `Edit config — <host>`;
- one concise explanatory line;
- `Review changes`;
- `Cancel`;
- inline validation target;
- dirty-navigation guard.

Assert there is no config metadata strip, policy-tab/rule-builder UI, section-banner commentary, or specialist nav.

- [ ] **Step 3: Run config tests RED**

```bash
PYTHONPATH=shared:hub:agent python -m pytest   tests/test_panel_config_editor.py tests/test_panel_templates.py tests/test_policy_panel_routes.py -q
```

Expected: current single template/read-only YAML layout fails.

- [ ] **Step 4: Implement separate View/Edit templates**

`GET /hosts/{id}/config` -> `config_view.html`.

`GET /hosts/{id}/config/edit` -> `config_edit.html`.

Build view-summary data server-side; templates do not parse YAML in JavaScript.

Keep all unsafe/read-only reasons visible, but concise.

- [ ] **Step 5: Reduce editor CSS/JS without weakening behavior**

Keep one natural-document textarea, visible focus, no nested viewport trap, and the existing app-owned dirty dialog.

Remove JS/CSS that exists only for retired config UI. Do not touch Policy review/apply semantics.

- [ ] **Step 6: Run config/policy route tests GREEN**

Run the focused command from Step 3 plus:

```bash
PYTHONPATH=shared:hub:agent python -m pytest tests/test_policy_panel_security.py -q
```

Expected: PASS.

- [ ] **Step 7: Commit**

```bash
git add hub/sentinel_bs_hub/panel/templates/config_view.html   hub/sentinel_bs_hub/panel/templates/config_edit.html   hub/sentinel_bs_hub/panel/templates/config.html   hub/sentinel_bs_hub/panel/config_editor.py hub/sentinel_bs_hub/panel/routes.py   hub/sentinel_bs_hub/panel/static/panel.css hub/sentinel_bs_hub/panel/static/panel.js   tests/test_panel_config_editor.py tests/test_panel_templates.py tests/test_policy_panel_routes.py
git commit -m "refactor(panel): simplify config view and edit"
```

---

### Task 4: Add a minimal owner-only Enroll host flow

**Files:**
- Create: `hub/sentinel_bs_hub/panel/templates/enroll.html`
- Modify: `hub/sentinel_bs_hub/panel/routes.py`
- Modify: `hub/sentinel_bs_hub/app.py`
- Modify: `hub/sentinel_bs_hub/panel/templates/dashboard.html`
- Modify: `hub/sentinel_bs_hub/panel/static/panel.css`
- Test: `tests/test_panel_routes.py`
- Test: `tests/test_panel_auth.py`
- Test: `tests/test_enrollment.py`

**Interfaces:**
- Adds to `build_panel_app(...)`: `enrollment_service: EnrollmentIssuer | None = None`.
- `EnrollmentIssuer.create_token(ttl_seconds: int = 600) -> str`.
- Produces: `GET /enroll` (no secret) and owner-only `POST /enroll` (creates one token).
- Token TTL: 600 seconds.

- [ ] **Step 1: Write failing enrollment-panel tests**

Add `test_enroll_get_never_mints_secret`, `test_enroll_post_requires_owner_origin_and_csrf`, and `test_enroll_post_mints_one_short_lived_token_without_url_leak`. Assert:

- Hosts contains `Enroll host` linking to `/enroll`;
- GET never creates or displays a token;
- POST by non-owner, bad Origin or bad CSRF is rejected;
- valid owner POST calls `create_token(ttl_seconds=600)` exactly once;
- token appears only in that no-store response and never in the URL;
- page tells the operator the token is one-time/10-minute and uses `--token-stdin`, not a command-line `--token <secret>`.

- [ ] **Step 2: Run enrollment tests RED**

Run:

```bash
PYTHONPATH=shared:hub:agent python -m pytest   tests/test_panel_routes.py tests/test_panel_auth.py tests/test_enrollment.py -q
```

Expected: no panel enrollment route/button exists.

- [ ] **Step 3: Pass the existing EnrollmentService into the authenticated panel**

In `app.py`, pass the already-created Hub `EnrollmentService` only for the Cloudflare-Access panel mode. Do not create a second storage/service instance.

Define the narrow `EnrollmentIssuer` Protocol in panel routes.

- [ ] **Step 4: Implement the minimal page**

GET shows one action: `Generate enrollment token`.

POST shows:

- the one-time token;
- expiry = 10 minutes;
- a copyable `sentinel-bs-agent enroll ... --token-stdin` example for a host where the release is already installed/staged;
- explicit note that this enrolls identity/trust and does not magically transfer the release binary.

No secret in query params, localStorage, cookies or audit args.

- [ ] **Step 5: Run enrollment/auth tests GREEN**

Rerun Step 2. Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add hub/sentinel_bs_hub/panel/templates/enroll.html   hub/sentinel_bs_hub/panel/templates/dashboard.html   hub/sentinel_bs_hub/panel/routes.py hub/sentinel_bs_hub/app.py   hub/sentinel_bs_hub/panel/static/panel.css   tests/test_panel_routes.py tests/test_panel_auth.py tests/test_enrollment.py
git commit -m "feat(panel): add minimal host enrollment"
```

---

### Task 5: Retire specialist UI affordances and finish Activity consistency

**Files:**
- Modify: `hub/sentinel_bs_hub/panel/templates/activity.html`
- Modify: `hub/sentinel_bs_hub/panel/templates/partials/activity_list.html`
- Modify: `hub/sentinel_bs_hub/panel/static/panel.css`
- Modify: `hub/sentinel_bs_hub/panel/static/panel.js`
- Modify: `tests/test_panel_templates.py`
- Modify: `tests/test_panel_integration.py`
- Modify: `tests/test_panel_operations.py` only to delete/replace user-facing page expectations that are no longer canonical.

**Interfaces:**
- Preserves: global and per-host chronological Activity routes and backend provenance.
- Retires from normal UI: Operations/Files/Services/Git links and typed-operation page affordances.
- Preserves: internal Operations/MCP dispatch code needed by ChatGPT and the Restart-agent route.

- [ ] **Step 1: Write failing no-specialist-surface tests**

Add `test_normal_panel_has_no_specialist_tool_navigation` and keep `test_activity_is_one_chronological_operator_list_with_deferred_evidence`. Assert normal rendered Hosts/Activity/config/enroll pages contain no links or navigation labels for Operations, Files, Services, Git or Policy Manager.

Assert Activity still shows time, operation, host, status, duration and actor, with technical evidence deferred under a disclosure.

- [ ] **Step 2: Run focused tests RED**

Run:

```bash
PYTHONPATH=shared:hub:agent python -m pytest   tests/test_panel_templates.py tests/test_panel_integration.py tests/test_panel_operations.py -q
```

Expected: old specialist-page expectations and JS/CSS references fail.

- [ ] **Step 3: Remove dead normal-UI hooks**

Delete host-card/shell links and JS/CSS that are used only by the retired specialist browser workflow.

Do **not** delete MCP tools, Operations service dispatch, trusted-policy constraints or audit plumbing.

Direct legacy specialist URLs may remain compatibility-only during this release if removing them would couple unrelated backend work; they must have no normal navigation entry. Record any retained compatibility routes in `UX-CONTRACT.md` as internal/retiring, not canonical.

- [ ] **Step 4: Keep Activity as one compact chronological list**

No KPI dashboard, charts or duplicated cards. Preserve filters only when they change the operator's result set. Keep escaped stdout/stderr, truncation warning and real provenance.

- [ ] **Step 5: Run focused tests GREEN**

Rerun Step 2. Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add hub/sentinel_bs_hub/panel tests/test_panel_templates.py   tests/test_panel_integration.py tests/test_panel_operations.py
git commit -m "refactor(panel): retire specialist ui surfaces"
```

---

### Task 6: Full product verification and release gate

**Files:**
- No planned feature mutation; fix only verified regressions.

**Interfaces:**
- Produces: one release candidate eligible for Hub-only canary.
- Does **not** authorize Agent rollout or Policy migration.

- [ ] **Step 1: Run Frontend Design Premium static audit**

Resolve the installed `frontend-design-premium` skill directory and run:

```bash
python "$FRONTEND_PREMIUM_SKILL_DIR/scripts/audit_project.py" . --mode strict --no-write
```

Expected: exit 0.

Search changed UI for the premium anti-pattern catalog: native dialogs, non-semantic clickable elements, hidden scrollbars, stale duplicate controls, and screen-local behavior duplication. Fix every blocking match.

- [ ] **Step 2: Run all panel/policy/lifecycle suites**

```bash
PYTHONPATH=shared:hub:agent python -m pytest   tests/test_panel_auth.py   tests/test_panel_config_editor.py   tests/test_panel_integration.py   tests/test_panel_lifecycle.py   tests/test_panel_operations.py   tests/test_panel_routes.py   tests/test_panel_templates.py   tests/test_panel_views.py   tests/test_policy_panel_routes.py   tests/test_policy_panel_security.py -q
```

Expected: PASS.

- [ ] **Step 3: Run complete Python 3.12 and 3.13 suites + dependency checks**

For each supported environment:

```bash
PYTHONPATH=shared:hub:agent python -m pytest -q
python -m pip check
```

Expected: all tests PASS; no broken requirements.

- [ ] **Step 4: Build and verify a deterministic release artifact**

Use the existing canonical `tools/build_release.py` process twice from the exact same commit. Require byte-identical output SHA256, manifest verification, zero bundled bytecode, packaged Hub CLI PASS and packaged Agent CLI PASS before considering the RC valid.

Do not transfer PASS evidence from an older SHA.

- [ ] **Step 5: Hub-only canary**

Back up CT103 config/database, stage/hash-verify the exact RC, and upgrade **Hub only** through the official packaged `install.py upgrade --role hub` path.

Verify:

- exact current release SHA;
- service active;
- `NRestarts=0`;
- healthz 200;
- SQLite integrity `ok`;
- all Agents reconnect/online;
- zero nonfinal jobs;
- zero active Policy applies;
- config/secret hashes unchanged;
- no warning/error journal regression.

- [ ] **Step 6: Real-browser UX matrix**

Through the owner browser/Cloudflare Access, verify:

- Hosts normal, empty/offline/stale representations;
- Activity global and per-host;
- View config summary;
- Edit config validation, dirty guard, Review changes and Cancel;
- overflow keyboard access;
- restart unavailable/available behavior;
- Enroll GET + token POST without URL leakage;
- narrow viewport/reflow;
- keyboard focus;
- no layout jump from refresh/error banner.

Capture fresh screenshots of Hosts, Activity, View config and Edit config.

- [ ] **Step 7: Stop at the human visual gate**

Report the Hub canary SHA and screenshots. Wait for explicit `visual PASS` / `wygląd OK`.

Plain `/go` does not authorize Agent rollout.

Only after visual PASS create/execute a separate rollout checklist for `os1 -> os2 -> Franek -> Proxmox`, then a separate genuine owner-browser Policy migration. Do not combine those mutations with this implementation plan.
