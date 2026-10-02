# Sentinel_BS Host-Centric Panel Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Rebuild the existing Sentinel_BS web panel into the approved compact host-centric operator UI while preserving the existing security, operations, Policy Manager, lifecycle, audit, and release contracts.

**Architecture:** Keep the current FastAPI/Jinja2/HTMX/vanilla-JS stack and existing backend services. Add truthful host-card/activity/settings view models, recompose current routes into a `Hosts / Activity / Settings` shell, and make host-scoped pages preserve selected-host context while reusing the current typed operations and Policy Manager flows. No Agent/MCP protocol change is planned.

**Tech Stack:** Python 3.12/3.13, FastAPI/Starlette, Jinja2, HTMX, vanilla JavaScript, CSS, pytest.

**Spec:** `docs/superpowers/specs/2026-10-03-host-centric-panel-design.md`

## Global Constraints

- Production target is a small 4-host fleet with practical headroom for a fifth host; no hyperscale UI patterns.
- Global navigation is `Hosts / Activity / Settings`; host-local navigation is `Overview / Operations / Files / Services / Git / Policy / Activity` when capability-supported.
- Existing Cloudflare Access, owner, CSRF, Origin, digest/CAS, attestation, confirmation, idempotency, lifecycle, and rollback boundaries must not be weakened.
- No SPA/framework migration; use existing FastAPI + Jinja2 + HTMX + local CSS/JS.
- Every displayed metric/action must come from current Sentinel_BS data/capabilities. No CPU usage percentage, fake charts, invented users, or placeholder Settings controls.
- Policy Manager remains structured-first with `Advanced` YAML as expert mode and keeps semantic diff/risk/review/apply/rollback behavior.
- Legacy `/jobs`, `/audit`, `/operations`, and `/policy/...` routes may remain for compatibility while no longer being primary navigation.
- Do not clean/reset the existing untracked backup files in this worktree.
- Full verification must run through the existing root-readable environment (`sudo -n .venv312/...` / `.venv313/...`) because the current worktree contains root-owned release fixtures.

## Review Focus

- Offline/stale hosts: the new card and host shell must preserve useful last-known state without presenting stale telemetry as current.
- Capability mismatch: Files/Services/Git/Policy actions must not appear as working controls when the selected host cannot support them.
- Host-context preservation: operations submitted from a host-scoped page must remain visibly associated with that host and must not silently switch targets.
- Unified Activity correlation: jobs and audit evidence may be visually associated only by real job/correlation IDs; duplicate or unjoinable records must remain truthful independent entries.
- Mutation safety after UI recompose: owner/CSRF/Origin/CONFIRM and Policy Manager risk gates must still fail closed after route/template changes.

---

### Task 1: Truthful Host-Card View Model + Canonical Contracts

**Files:**
- Modify: `DESIGN.md`
- Modify: `UX-CONTRACT.md`
- Modify: `hub/sentinel_bs_hub/panel/views.py`
- Test: `tests/test_panel_views.py`

**Interfaces:**
- Consumes: existing host registry dictionaries and telemetry/config summary fields already used by `build_dashboard_view()`.
- Produces: extended `HostRowView` fields for exact release/policy posture and derived RAM/disk usage, used by Task 3 templates.

- [ ] **Step 1: Write failing host-card view-model tests**

Add tests proving that a host with telemetry exposes: short running release, policy counts, trusted config digest summary, integer RAM-used percentage derived from total/available bytes, integer disk-used percentage derived from total/free bytes, and `None`/`—`-safe values when totals are missing or zero. Assert no CPU utilization field exists or is synthesized.

- [ ] **Step 2: Run the focused tests and verify RED**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_views.py -q`
Expected: FAIL because the new HostRowView fields/derivations do not exist.

- [ ] **Step 3: Extend `HostRowView` and `_host_row()` minimally**

Add exact fields needed by host cards, deriving only from current telemetry/config data. Keep existing fields for compatibility with old templates/tests during migration.

- [ ] **Step 4: Update `DESIGN.md` and `UX-CONTRACT.md`**

Make the approved host-centric navigation, truthful-metric rule, top shell, small-fleet geometry, unified Activity, and unchanged Policy Manager safety flow canonical. Remove statements that make the old sidebar/global Operations/Jobs/Audit IA canonical.

- [ ] **Step 5: Verify GREEN and commit**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_views.py -q`
Expected: PASS.

Commit: `feat(panel): add truthful host card view model`

---

### Task 2: Unified Activity View Model and Routes

**Files:**
- Modify: `hub/sentinel_bs_hub/panel/views.py`
- Modify: `hub/sentinel_bs_hub/panel/routes.py`
- Create: `hub/sentinel_bs_hub/panel/templates/activity.html`
- Create: `hub/sentinel_bs_hub/panel/templates/partials/activity_list.html`
- Modify: `tests/test_panel_views.py`
- Modify: `tests/test_panel_routes.py`

**Interfaces:**
- Consumes: `JobRecord`, `AuditEvent`, host-name mapping, current jobs/audit readers.
- Produces: `ActivityRowView`, `build_activity_rows(...)`, `/activity`, `/hosts/{host_id}/activity`, and `/fragments/activity` used by Tasks 3 and 4.

- [ ] **Step 1: Write failing Activity view-model tests**

Add tests that merge a job and audit event into deterministic newest-first rows, preserve actor/host/operation/status/duration/job/correlation/output safely, and do not fabricate correlation when IDs differ. Add a failure-only filter test.

- [ ] **Step 2: Verify view-model RED**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_views.py -q`
Expected: FAIL because `ActivityRowView/build_activity_rows` are absent.

- [ ] **Step 3: Implement the minimal Activity model**

Use real timestamps for sort order and explicit `source`/IDs for provenance. Deduplicate/associate only when a job ID or correlation ID genuinely matches; preserve unpaired evidence as separate rows.

- [ ] **Step 4: Write failing route tests**

Add route tests for `/activity`, `/activity?failures=1`, `/hosts/{host_id}/activity`, invalid/missing host, and partial `/fragments/activity`. Assert hostile stdout/audit text stays escaped.

- [ ] **Step 5: Verify route RED**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_routes.py -q`
Expected: FAIL because the routes/templates are absent.

- [ ] **Step 6: Implement routes/templates**

Reuse existing job/audit readers, existing filter clamping, and HTMX bounded refresh. Keep `/jobs` and `/audit` unchanged as compatibility routes.

- [ ] **Step 7: Verify GREEN and commit**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_views.py tests/test_panel_routes.py -q`
Expected: PASS.

Commit: `feat(panel): add unified activity view`

---

### Task 3: New Global Shell and Real 4–5 Host Cards

**Files:**
- Modify: `hub/sentinel_bs_hub/panel/templates/base.html`
- Modify: `hub/sentinel_bs_hub/panel/templates/dashboard.html`
- Modify: `hub/sentinel_bs_hub/panel/templates/partials/dashboard.html`
- Modify: `hub/sentinel_bs_hub/panel/static/panel.css`
- Modify: `hub/sentinel_bs_hub/panel/static/panel.js` only if needed for responsive/global-nav behavior
- Modify: `tests/test_panel_routes.py`
- Modify: `tests/test_panel_templates.py`

**Interfaces:**
- Consumes: extended `HostRowView` from Task 1 and `/activity` from Task 2.
- Produces: canonical top shell `Hosts / Activity / Settings` and compact host-card landing screen.

- [ ] **Step 1: Write failing shell/Hosts rendering tests**

Assert the landing page title is `Hosts`, old sidebar labels are absent from primary navigation, top nav contains `Hosts`, `Activity`, `Settings`, and representative host cards contain real state/OS/release/policy/warning/RAM/disk fields. Assert the card links only real actions: `Open host`, `Activity`, `View config`, and `Edit config` only when truthfully available from route context.

- [ ] **Step 2: Verify RED**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_routes.py tests/test_panel_templates.py -q`
Expected: FAIL on old sidebar/table markup.

- [ ] **Step 3: Implement new `base.html` shell**

Replace the fixed desktop sidebar with a compact top bar. Keep `panel_base` mount safety, CSP-compatible local assets, refresh warning, keyboard focus, and mobile navigation semantics.

- [ ] **Step 4: Implement host-card landing screen**

Render 4–5 compact cards without invented data. RAM/disk bars use derived percentages; CPU remains count only. Offline/stale state must remain explicit.

- [ ] **Step 5: Add CSS for exact approved geometry**

Use existing color tokens and small radii. Do not add gradients/glass/decorative charts. Target 1920x1080 with 4–5 compact cards and clean narrow/mobile stacking.

- [ ] **Step 6: Verify GREEN and commit**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_routes.py tests/test_panel_templates.py tests/test_panel_views.py -q`
Expected: PASS.

Commit: `feat(panel): make hosts the primary operator surface`

---

### Task 4: Host-Centric Detail and Scoped Operations Surfaces

**Files:**
- Modify: `hub/sentinel_bs_hub/panel/routes.py`
- Modify: `hub/sentinel_bs_hub/panel/templates/host_detail.html`
- Modify: `hub/sentinel_bs_hub/panel/templates/partials/host_jobs.html`
- Modify: `hub/sentinel_bs_hub/panel/templates/operations.html`
- Modify: `hub/sentinel_bs_hub/panel/static/panel.js`
- Modify: `hub/sentinel_bs_hub/panel/static/panel.css`
- Modify: `tests/test_panel_operations.py`
- Modify: `tests/test_panel_routes.py`

**Interfaces:**
- Consumes: current `OPERATIONS`, `OPERATION_CAPABILITIES`, `dispatch_operation`, existing CSRF/owner/CONFIRM logic.
- Produces: host-local nav and host-scoped GET surfaces for `operations`, `files`, `services`, `git`; POSTs still traverse the existing validated dispatcher.

- [ ] **Step 1: Write failing host-scope route tests**

Add tests for `/hosts/{host_id}/operations`, `/files`, `/services`, `/git`. Assert host selector is fixed/hidden, selected host identity is visible, only the appropriate operation group is offered, and unsupported host capability returns a truthful unavailable state rather than a working false affordance.

- [ ] **Step 2: Verify RED**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_operations.py tests/test_panel_routes.py -q`
Expected: FAIL because host-scoped routes do not exist.

- [ ] **Step 3: Add a shared host-scoped operations renderer**

Route mapping: general Operations -> `host_capabilities`, `host_exec`, `host_script_run`; Files -> `host_read`, `host_edit`; Services -> `host_service`; Git -> `host_git`. Preserve capability filtering and reuse typed fields/payload builder.

- [ ] **Step 4: Preserve host context on submit**

Add a bounded host-context field accepted only when it exactly matches submitted host ID and a known section. Re-render the same scoped surface after dispatch. Do not weaken CSRF/owner/confirmation validation or allow the context field to select a different host.

- [ ] **Step 5: Rebuild host Overview and local navigation**

Render `Overview / Operations / Files / Services / Git / Policy / Activity`, hiding only capability-impossible sections. Move update/revoke into a low-frequency lifecycle area/overflow-style section, not primary quick actions.

- [ ] **Step 6: Verify mutation fail-closed regression tests**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_operations.py tests/test_panel_lifecycle.py tests/test_panel_routes.py -q`
Expected: PASS, including invalid CSRF, non-owner mutation, origin, and confirmation tests.

- [ ] **Step 7: Commit**

Commit: `feat(panel): preserve host context across operations`

---

### Task 5: Integrate Policy/Config into the Host-Centric Shell

**Files:**
- Modify: `hub/sentinel_bs_hub/panel/templates/policy.html`
- Modify: `hub/sentinel_bs_hub/panel/templates/partials/policy_editor.html` only if shell integration requires markup hooks
- Modify: `hub/sentinel_bs_hub/panel/templates/partials/policy_review.html` only if shell integration requires markup hooks
- Modify: `hub/sentinel_bs_hub/panel/static/panel.css`
- Modify: `tests/test_policy_panel_routes.py`

**Interfaces:**
- Consumes: existing Policy Manager routes/snapshot/security/diff/risk/apply/rollback contract unchanged.
- Produces: host-local shell around existing policy domains and truthful `View config / Edit config` experience.

- [ ] **Step 1: Write failing policy-shell tests**

Assert a policy page shows selected host identity + host-local navigation, keeps all eight domains (`commands`, `paths`, `services`, `capabilities`, `limits`, `playbooks`, `security`, `advanced`), keeps trusted policy version visible, and continues to expose review/apply/rollback only under existing rules.

- [ ] **Step 2: Verify RED**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_policy_panel_routes.py -q`
Expected: FAIL on missing host-centric shell/navigation assertions.

- [ ] **Step 3: Integrate without changing mutation semantics**

Update presentation/routes only as necessary. `Advanced` remains full YAML; structured editor remains default. No Policy Manager backend/security changes unless a failing existing test proves a presentation bug.

- [ ] **Step 4: Verify full Policy Manager GREEN**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_policy_panel_routes.py tests/test_policy_panel_security.py tests/test_policy_apply_integration.py -q`
Expected: PASS.

- [ ] **Step 5: Commit**

Commit: `feat(panel): integrate policy into host shell`

---

### Task 6: Real Settings/System Surface

**Files:**
- Modify: `hub/sentinel_bs_hub/panel/views.py`
- Modify: `hub/sentinel_bs_hub/panel/routes.py`
- Create: `hub/sentinel_bs_hub/panel/templates/settings.html`
- Modify: `tests/test_panel_views.py`
- Modify: `tests/test_panel_routes.py`

**Interfaces:**
- Consumes: Hub version/release identity, configured Policy Manager mode, operations availability, and safe panel auth mode already present in app state.
- Produces: `/settings` with only real non-secret system facts.

- [ ] **Step 1: Write failing Settings tests**

Assert `/settings` shows Hub version/release, Policy Manager enabled/read-only state, operations availability, and non-secret auth mode; assert it does not expose AUD, JWTs, subjects, key paths/contents, CSRF/signing secrets, fake accounts, billing, theme controls, or imaginary integrations.

- [ ] **Step 2: Verify RED**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_views.py tests/test_panel_routes.py -q`
Expected: FAIL because `/settings` is absent.

- [ ] **Step 3: Implement minimal Settings view/route/template**

Read already-configured safe app state; do not add a new persistence/settings subsystem.

- [ ] **Step 4: Verify GREEN and commit**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_views.py tests/test_panel_routes.py -q`
Expected: PASS.

Commit: `feat(panel): add truthful system settings view`

---

### Task 7: Product Polish, Compatibility, Full Verification, and HANDOFF

**Files:**
- Modify: `hub/sentinel_bs_hub/panel/static/panel.css`
- Modify: `hub/sentinel_bs_hub/panel/static/panel.js` as required by verified UI states
- Modify: `docs/HANDOFF.md`
- Modify: `docs/M7_DAILY_MATRIX.md` only if the implementation changes an M7 browser acceptance row
- Test: existing full suite

**Interfaces:**
- Consumes: all previous tasks.
- Produces: finished branch evidence and a recoverable handoff checkpoint; no production deploy in this task.

- [ ] **Step 1: Run focused panel suite**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_views.py tests/test_panel_routes.py tests/test_panel_templates.py tests/test_panel_operations.py tests/test_panel_lifecycle.py tests/test_policy_panel_routes.py tests/test_policy_panel_security.py tests/test_policy_apply_integration.py -q`
Expected: PASS.

- [ ] **Step 2: Run complete Python 3.12 suite**

Run: `sudo -n .venv312/bin/python -m pytest -q`
Expected: `1018 + new tests` PASS, zero failures/errors.

- [ ] **Step 3: Run complete Python 3.13 suite**

Run: `sudo -n .venv313/bin/python -m pytest -q`
Expected: same test count PASS, zero failures/errors.

- [ ] **Step 4: Run hygiene gates**

Run: `git -c safe.directory=$PWD diff --check`
Expected: no output.

Run: `sudo -n .venv312/bin/python -m pip check && sudo -n .venv313/bin/python -m pip check`
Expected: no broken requirements.

- [ ] **Step 5: Perform static premium UX audit**

Check desktop 1920x1080 geometry, narrow/mobile layout, keyboard focus, stale/offline/warning states, capability-unavailable states, output escaping, and absence of fake metrics/actions. If a screenshot-capable browser path is available without weakening auth, capture a real rendered panel screenshot for comparison with the approved mockup; otherwise record screenshot validation as `NOT_VERIFIED`, not PASS.

- [ ] **Step 6: Update HANDOFF**

Record branch/HEAD, exact commits, test evidence, what remains not verified, no production deploy claim, and the next controlled rollout step. Preserve the existing production release truth (`31c4...`) until a new exact-source release is actually built/deployed.

- [ ] **Step 7: Final review and commit**

Run whole-branch review against the spec. Critical/Important findings get one TDD fix pass; minor polish is ledgered if deferred.

Commit: `docs: checkpoint host-centric panel implementation`

