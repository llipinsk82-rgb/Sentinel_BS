# Sentinel_BS SentinelX-Style Simple Panel Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the current tab-heavy Sentinel_BS operator UI with the approved SentinelX-style small-fleet flow: simple host cards, a few direct actions, specialist tools under overflow, and one annotated YAML configuration editor while preserving all existing security and release gates.

**Architecture:** Keep the current FastAPI/Jinja2/HTMX/vanilla-JS stack and existing Policy/operations/lifecycle backends. Add one isolated annotated-config codec, expose canonical read/edit config routes that feed the existing review/apply pipeline, then simplify navigation/templates around those routes without changing authorization, attestation, diff/risk, reconciliation, rollback, or operation-dispatch semantics.

**Tech Stack:** Python 3.12/3.13, FastAPI/Starlette, Jinja2, HTMX, vanilla JavaScript, CSS, PyYAML, Pydantic, pytest.

**Spec:** `docs/superpowers/specs/2026-10-04-sentinelx-simple-panel-redesign.md`

## Global Constraints

- Optimize for the real 4-host fleet with practical headroom for a fifth host; no hyperscale IA or dashboard filler.
- Persistent global navigation is exactly `Hosts / Activity / Settings`; no permanent host-local tab strip is part of the normal flow.
- Config editing is one full `AgentConfigV1` YAML document with deterministic commented examples; no structured Policy-domain editor is primary UI.
- User-facing canonical config routes are `/hosts/{host_id}/config` and `/hosts/{host_id}/config/edit`; legacy `/policy/{host_id}/{domain}` GET routes redirect to canonical Edit config.
- Existing Cloudflare Access/owner, CSRF, Origin, root-attested `config_digest`, semantic review/diff/risk, high-risk confirmation, conflict, uncertain-outcome reconciliation, audit, rollback, operations confirmation, and lifecycle boundaries must not be weakened.
- No direct host-card mutation, no auto-save, no force overwrite, no new frontend/editor dependency, and no fake telemetry/KPI/history.
- Specialist Operations/Files/Services/Git routes remain backend-compatible and are reached from host overflow, not a permanent tab row.
- Do not remove Agent/MCP capability solely to simplify navigation; this project is UI/view-model simplification.
- Preserve mount safety under `/panel`, local-only assets/CSP, output escaping, keyboard focus, and mobile reachability.
- Work on `feature/m5b-policy-manager` in the existing isolated worktree; do not clean/reset historical untracked backup files.
- Verification uses the existing root-readable environments: `sudo -n .venv312/bin/python ...` and `sudo -n .venv313/bin/python ...`.
- Production sequence is Hub canary first. Agents remain unchanged until explicit owner visual acceptance of the new live Hub UI.

## Review Focus

- Invalid, duplicate-key, oversized, or schema-invalid YAML must fail closed while preserving the textarea draft and giving a concise operator error; existing non-HTMX mutation contracts must keep their expected status behavior.
- Comment-only edits must parse to the same semantic `AgentConfigV1` and must not create a privilege/risk diff or alter trusted digest semantics.
- Non-owner, Policy-disabled, legacy, stale/offline, and reconciliation-hold hosts must remain readable and must never expose a working mutation path that bypasses the existing safety state.
- Capability/policy mismatch must not create dead primary controls: overflow entries are capability-derived and specialist routes still apply trusted-policy constraints before offering/dispatching actions.
- Root-path/deep-link compatibility must survive `/panel` mounting, legacy Policy redirects, browser back/forward, HTMX refreshes, and owner acknowledgement/rollback redirects.

---

### Task 1: Isolated Annotated YAML Codec

**Files:**
- Create: `hub/sentinel_bs_hub/panel/config_editor.py`
- Create: `tests/test_panel_config_editor.py`
- Modify: `hub/sentinel_bs_hub/panel/routes.py`

**Interfaces:**
- Consumes: `sentinel_bs_shared.policy_control.AgentConfigV1`, PyYAML, Pydantic validation.
- Produces: `render_annotated_config(config: AgentConfigV1) -> str` and `parse_config_yaml(raw: str) -> AgentConfigV1`; parsing raises `ConfigEditorError` with a safe public message and optional validation path. `routes.py` stops owning the YAML duplicate-key loader/parser.

- [ ] **Step 1: Write failing codec tests**

Add tests named `test_annotated_config_round_trips_authoritative_agent_config`, `test_annotated_config_is_deterministic_and_contains_all_section_markers`, `test_commented_examples_are_semantically_inert`, `test_uncommented_valid_example_enters_semantic_config`, `test_parse_config_yaml_rejects_duplicate_keys`, `test_parse_config_yaml_rejects_more_than_one_mib`, and `test_schema_error_reports_safe_field_path_when_available`. Use the real `AgentConfigV1` fields `agent`, `allowed_commands`, `file_ops`, `services`, `features`, `limits`, `playbooks`, and `security`.

- [ ] **Step 2: Run the focused tests and verify RED**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_config_editor.py -q`
Expected: FAIL because `config_editor.py` and its interfaces do not exist.

- [ ] **Step 3: Implement `ConfigEditorError`, `render_annotated_config`, and `parse_config_yaml`**

Move the current unique-key loader and 1 MiB size guard out of `routes.py`. Render real model data in a fixed top-level section order and append deterministic `# Example - remove # to enable:` blocks without changing the parsed document. Use `AgentConfigV1.model_validate()` as the only semantic authority; never invent a second config schema.

- [ ] **Step 4: Replace route-local YAML parsing with the codec**

`routes.py` imports `parse_config_yaml`; existing `/policy/{host_id}/review` behavior for non-HTMX invalid YAML remains `422 invalid config` so current security/integration contracts stay intact.

- [ ] **Step 5: Verify GREEN and commit**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_config_editor.py tests/test_policy_panel_routes.py -q`
Expected: PASS.

Commit: `feat(panel): add annotated config yaml codec`

---

### Task 2: Canonical View/Edit Config Routes and Single Editor

**Files:**
- Modify: `hub/sentinel_bs_hub/panel/routes.py`
- Create: `hub/sentinel_bs_hub/panel/templates/config.html`
- Create: `hub/sentinel_bs_hub/panel/templates/partials/config_validation.html`
- Modify: `hub/sentinel_bs_hub/panel/static/panel.js`
- Modify: `tests/test_policy_panel_routes.py`
- Modify: `tests/test_panel_templates.py`

**Interfaces:**
- Consumes: `render_annotated_config()` / `parse_config_yaml()` from Task 1 and the existing `PolicyPanelBackend.snapshot/review_config/apply/acknowledge` contract.
- Produces: GET `/hosts/{host_id}/config`, GET `/hosts/{host_id}/config/edit`, compatibility redirects from every `POLICY_DOMAINS` GET route, and one config form posting `desired_config_yaml` through the existing `/policy/{host_id}/review` safety pipeline.

- [ ] **Step 1: Write failing canonical-route tests**

Add route tests asserting: View config renders read-only annotated YAML; Edit config renders one large `textarea[name="desired_config_yaml"]`; trusted Policy version and runtime revision remain distinct; owner gets `Review changes`; non-owner/disabled/legacy states remain read-only with the existing reason; all legacy domain GETs redirect to `/hosts/{host_id}/config/edit`; `/policy` redirects to the first host canonical Edit config.

- [ ] **Step 2: Write failing editor/template tests**

Assert there is no visible `Commands / Paths / Services / Capabilities / Limits / Playbooks / Security / Advanced` Policy tab strip on canonical config pages, and there is exactly one YAML editing surface plus `Review changes` and `Cancel`.

- [ ] **Step 3: Run the route/template tests and verify RED**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_policy_panel_routes.py tests/test_panel_templates.py -q`
Expected: FAIL on missing canonical routes/template and legacy redirects.

- [ ] **Step 4: Add a shared config-page context helper in `routes.py`**

Implement `async def _config_page_context(request: Request, host_id: str, *, editing: bool) -> dict[str, object]` by extracting the existing host lookup, Policy snapshot, owner/read-only gating, CSRF issuance, and trusted-version logic from the old Policy GET page. It must return the exact authoritative snapshot plus `render_annotated_config(snapshot.config)`; it must not perform a mutation.

- [ ] **Step 5: Implement `config.html`**

Use the approved structure: back link, `View config — {host}` or `Edit config — {host}`, compact host/release/Policy-version metadata, one security warning on edit, one large monospaced YAML surface, and one review slot. Keep existing app-owned dirty-navigation dialog semantics, renamed to generic config selectors rather than domain-editor selectors.

- [ ] **Step 6: Preserve invalid YAML drafts for HTMX review**

When `/policy/{host_id}/review` receives `desired_config_yaml` from an HTMX request and parsing/validation fails, return `partials/config_validation.html` as a non-successful semantic result without replacing the textarea; keep the submitted YAML in the DOM. Non-HTMX callers retain the existing `422` contract. Add only the minimal `panel.js` handling needed for the config dirty guard and inline validation response.

- [ ] **Step 7: Redirect legacy GET/ack destinations and verify GREEN**

Legacy `/policy/{host_id}/{domain}` GETs redirect to canonical Edit config; owner acknowledgement returns to canonical Edit config rather than a Policy domain. Mutation endpoints and review/apply fragment templates stay unchanged.

Run: `sudo -n .venv312/bin/python -m pytest tests/test_policy_panel_routes.py tests/test_policy_panel_security.py tests/test_panel_templates.py -q`
Expected: PASS.

Commit: `feat(panel): make yaml config editor canonical`

---

### Task 3: SentinelX-Style Host Cards and Native Overflow

**Files:**
- Modify: `hub/sentinel_bs_hub/panel/views.py`
- Modify: `hub/sentinel_bs_hub/panel/routes.py`
- Modify: `hub/sentinel_bs_hub/panel/templates/dashboard.html`
- Modify: `hub/sentinel_bs_hub/panel/templates/partials/dashboard.html`
- Modify: `hub/sentinel_bs_hub/panel/static/panel.css`
- Modify: `tests/test_panel_views.py`
- Modify: `tests/test_panel_routes.py`
- Modify: `tests/test_panel_templates.py`

**Interfaces:**
- Consumes: registry host capabilities, existing truthful telemetry/release/config summaries, canonical config routes from Task 2.
- Produces: `HostRowView.capabilities: tuple[str, ...]` for presentation-only capability-derived overflow; host cards with primary `Activity / View config / Edit config / …` actions.

- [ ] **Step 1: Write failing host-card contract tests**

Update tests so `Open host` is not a primary action; `Activity`, `View config`, and `Edit config` target canonical routes; a native overflow control exists; no raw exec/revoke/update button is a peer primary action; CPU stays count-only and stale telemetry stays explicit.

- [ ] **Step 2: Write failing capability-overflow tests**

For representative capability sets, assert overflow includes Operations for `exec|script_run`, Files for `files`, Services for `services`, Git for `git`, and omits capability-impossible specialist links. When lifecycle service exists, expose low-frequency management links to the compatibility host page/anchors rather than embedding mutation forms on the card.

- [ ] **Step 3: Verify RED**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_views.py tests/test_panel_routes.py tests/test_panel_templates.py -q`
Expected: FAIL on old `Open host` action and missing overflow/capability data.

- [ ] **Step 4: Extend `HostRowView` minimally and render the new cards**

Carry the sorted capability tuple already supplied by the registry; do not derive permission from UI data. Use native `<details>/<summary>` for `…` so no menu library is introduced. Specialist routes remain responsible for trusted-policy enforcement.

- [ ] **Step 5: Simplify host-card visual density**

Reduce nested boxes/columns, keep truthful release/last-seen/OS/resource facts, and use restrained semantic status colors. Match the supplied SentinelX reference in hierarchy rather than copying branding.

- [ ] **Step 6: Verify GREEN and commit**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_views.py tests/test_panel_routes.py tests/test_panel_templates.py -q`
Expected: PASS.

Commit: `feat(panel): simplify host cards and actions`

---

### Task 4: Remove Permanent Host Tabs from Detail and Specialist Tools

**Files:**
- Modify: `hub/sentinel_bs_hub/panel/templates/host_detail.html`
- Modify: `hub/sentinel_bs_hub/panel/templates/operations.html`
- Modify: `hub/sentinel_bs_hub/panel/templates/activity.html`
- Modify: `hub/sentinel_bs_hub/panel/static/panel.css`
- Modify: `tests/test_panel_operations.py`
- Modify: `tests/test_panel_lifecycle.py`
- Modify: `tests/test_panel_routes.py`
- Modify: `tests/test_panel_templates.py`

**Interfaces:**
- Consumes: existing host-scoped Operations/Files/Services/Git routes and their trusted-policy/CSRF/owner/confirmation enforcement.
- Produces: a compact shared host context pattern with `Back to Hosts` plus the current tool title; no permanent `Overview / Operations / Files / Services / Git / Policy / Activity` row.

- [ ] **Step 1: Write failing no-tab tests**

Assert `/hosts/{id}`, `/operations`, `/files`, `/services`, `/git`, and scoped `/activity` do not include `partials/host_nav.html` or a seven-tab navigation row. Assert host identity remains visible and there is an obvious link back to Hosts.

- [ ] **Step 2: Write lifecycle compatibility tests**

Keep update/revoke owner/CSRF/confirmation forms on the compatibility host-detail page, add stable `#lifecycle` / `#decommission` anchors where applicable, and prove non-owner/unavailable lifecycle still fails closed exactly as before.

- [ ] **Step 3: Verify RED**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_operations.py tests/test_panel_lifecycle.py tests/test_panel_routes.py tests/test_panel_templates.py -q`
Expected: FAIL because current templates include `host_nav.html`.

- [ ] **Step 4: Recompose the host-detail and specialist headers**

Remove the tab include from rendered pages. Keep specialist route behavior and typed-operation forms intact; this task changes reachability/presentation, not dispatch semantics.

- [ ] **Step 5: Run mutation safety regression**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_operations.py tests/test_panel_lifecycle.py tests/test_policy_panel_security.py -q`
Expected: PASS including non-owner, bad Origin, bad CSRF, invalid host context, policy-scope, and explicit confirmation cases.

- [ ] **Step 6: Commit**

Commit: `feat(panel): remove permanent host tab navigation`

---

### Task 5: Simplify Activity Without Changing Provenance

**Files:**
- Modify: `hub/sentinel_bs_hub/panel/templates/activity.html`
- Modify: `hub/sentinel_bs_hub/panel/templates/partials/activity_list.html`
- Modify: `hub/sentinel_bs_hub/panel/static/panel.css`
- Modify: `tests/test_panel_routes.py`
- Modify: `tests/test_panel_templates.py`
- Modify: `tests/test_panel_views.py` only if presentation needs an additional truthful field already present in source data

**Interfaces:**
- Consumes: existing `ActivityRowView` / `build_activity_rows()` pairing and current global/scoped activity routes.
- Produces: one SentinelX-like chronological operator list emphasizing time, operation, host, result, duration, and actor/source with expandable technical evidence.

- [ ] **Step 1: Write failing Activity presentation tests**

Assert global Activity has no invented KPI cards, host-scoped Activity uses the same list with host filtering, failed rows remain obvious, hostile output remains escaped, truncated output remains labeled, and real job/correlation provenance is still present in expanded detail.

- [ ] **Step 2: Verify RED**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_routes.py tests/test_panel_templates.py tests/test_panel_views.py -q`
Expected: FAIL on the old host-tab/scattered presentation markers being removed/replaced.

- [ ] **Step 3: Simplify markup/CSS only**

Do not change Jobs/Audit storage or association rules. Keep bounded HTMX refresh and current failure-only/host filtering; use disclosure rows/details for technical evidence rather than a second product-like page.

- [ ] **Step 4: Verify GREEN and commit**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_routes.py tests/test_panel_templates.py tests/test_panel_views.py -q`
Expected: PASS.

Commit: `feat(panel): simplify operator activity view`

---

### Task 6: Remove Dead Structured-Policy Frontend and Update Canonical Design Contracts

**Files:**
- Modify: `hub/sentinel_bs_hub/panel/static/panel.js`
- Modify or remove if no route references remain: `hub/sentinel_bs_hub/panel/templates/policy.html`
- Modify or remove if no route references remain: `hub/sentinel_bs_hub/panel/templates/partials/policy_editor.html`
- Modify or remove if no route references remain: `hub/sentinel_bs_hub/panel/templates/partials/host_nav.html`
- Keep: `hub/sentinel_bs_hub/panel/templates/partials/policy_review.html`
- Modify: `DESIGN.md`
- Modify: `UX-CONTRACT.md`
- Modify: `tests/test_panel_templates.py`
- Modify: `tests/test_policy_panel_routes.py`

**Interfaces:**
- Consumes: canonical config/editor routes from Task 2 and specialist navigation from Tasks 3–4.
- Produces: one maintained config-editor JS path and design docs that no longer require the superseded multi-tab IA.

- [ ] **Step 1: Write failing dead-frontend tests**

Assert normal rendered pages have no structured Policy-domain controls (`data-policy-add`, domain tabs, structured command/path/service editors) while `policy_review.html` still contains the existing review/apply/high-risk/rollback controls. Assert config dirty-guard behavior remains app-owned and no browser `confirm()/prompt()/alert()` is introduced.

- [ ] **Step 2: Verify RED**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_templates.py tests/test_policy_panel_routes.py -q`
Expected: FAIL while old structured editor JS/templates are still canonical or referenced.

- [ ] **Step 3: Remove only code proven unreachable by the new routes**

Delete structured-draft serialization/add/remove/domain-edit handlers from `panel.js` after grep/tests prove no live template uses them. Remove legacy presentation templates only if no route/test/package contract references them; otherwise leave a minimal compatibility shell with no visible domain navigation. Do not touch backend Policy models/services.

- [ ] **Step 4: Rewrite `DESIGN.md` and `UX-CONTRACT.md`**

Make the approved SentinelX-style simplicity canonical: Hosts/Activity/Settings, host-card direct actions + overflow, canonical YAML View/Edit config, no permanent host tabs, no Policy domain tabs, unchanged security/review/apply/rollback invariants.

- [ ] **Step 5: Verify GREEN and commit**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_templates.py tests/test_policy_panel_routes.py tests/test_policy_panel_security.py -q`
Expected: PASS.

Commit: `refactor(panel): retire structured policy navigation`

---

### Task 7: Full Regression, Deterministic Release, and HANDOFF Checkpoint

**Files:**
- Modify: `docs/HANDOFF.md`
- Modify: this plan checkbox state as tasks complete
- No product-code changes unless a regression demonstrates a real defect

**Interfaces:**
- Consumes: Tasks 1–6 complete on one clean tracked source commit.
- Produces: exact verified source SHA, deterministic release archive/hash/manifest, updated rollback/HANDOFF evidence, and a Hub-only release candidate ready for canary.

- [ ] **Step 1: Run focused panel/Policy safety gate on Python 3.12**

Run: `sudo -n .venv312/bin/python -m pytest tests/test_panel_config_editor.py tests/test_panel_views.py tests/test_panel_routes.py tests/test_panel_templates.py tests/test_panel_operations.py tests/test_panel_lifecycle.py tests/test_policy_panel_routes.py tests/test_policy_panel_security.py tests/test_policy_apply_integration.py tests/test_policy_apply_root.py -q`
Expected: PASS.

- [ ] **Step 2: Run the complete suite on both supported runtimes**

Run: `sudo -n .venv312/bin/python -m pytest -q`
Expected: all PASS.

Run: `sudo -n .venv313/bin/python -m pytest -q`
Expected: all PASS.

- [ ] **Step 3: Run packaging/static sanity gates**

Run: `sudo -n .venv312/bin/python -m pip check` and `sudo -n .venv313/bin/python -m pip check`.
Expected: `No broken requirements found.`

Run the project’s existing external-cache `compileall`, `git diff --check`, template/package, and fake-data/unsafe-selector guards used for the current `824422f` release line.
Expected: PASS; no new tracked bytecode or generated cache files.

- [ ] **Step 4: Commit final source/doc checkpoint and build the deterministic archive twice**

Use the existing release builder and compare A/B SHA-256 byte-for-byte. Verify embedded manifest, fresh extraction, Hub/Agent CLI smoke, and strict installed-manifest behavior before production staging. Record exact source SHA, archive path, SHA-256, size, manifest SHA/counts, symlink count, and bytecode count in `docs/HANDOFF.md`.

- [ ] **Step 5: Commit/push HANDOFF checkpoint**

Commit: `docs: checkpoint simple panel release candidate`

---

### Task 8: Hub Canary, Owner Visual Gate, Then Fleet Alignment

**Files:**
- Production only after Task 7 PASS; no source changes expected
- Update: `docs/HANDOFF.md` after verified production checkpoints

**Interfaces:**
- Consumes: exact deterministic archive from Task 7 and the already verified official `install.py upgrade`/rollback procedures.
- Produces: Hub canary evidence; only after explicit owner visual acceptance, 5/5 exact release alignment; then the separate os1 Policy migration may resume.

- [ ] **Step 1: Take a fresh CT103 backup and verify rollback chain before mutation**

Record DB/config backup hashes and `integrity_check=ok`. Verify the currently running and immediate rollback releases with the existing break-glass verifier before upgrading.

- [ ] **Step 2: Upgrade CT103 Hub only through the official installer**

Stage and SHA-verify the exact RC, run `install.py upgrade --role hub`, then verify exact current release, service active/running, `NRestarts=0`, local `/healthz=200`, SQLite integrity, fleet `4/4 online`, nonfinal jobs `0`, active Policy applies `0`, clean warning-level Hub journal, and expected Cloudflare Access behavior.

- [ ] **Step 3: Stop at the owner visual gate**

Owner inspects the real live Hosts page, one config View/Edit page, one overflow specialist page, and Activity through Cloudflare Access. Plain `/go` is not visual acceptance. Required continuation signal is explicit `visual PASS`, `wygląd OK`, or equivalent evidence.

- [ ] **Step 4: Only after visual PASS align Agents one at a time**

Use the existing official `install.py upgrade --role agent` path in order `os1 -> os2 -> Franek -> Proxmox`. After each host verify exact release, service active, `NRestarts=0`, reconnect/registry release, zero nonfinal jobs, and zero active Policy applies. Final target: Hub + four Agents = 5/5 exact new release.

- [ ] **Step 5: Resume the separate os1 Policy migration gate**

Only after 5/5 release alignment, return to the already-defined genuine owner-browser Review -> high-risk confirm -> Apply flow for os1. Do not combine the UI rollout with the Policy mutation.

- [ ] **Step 6: Update HANDOFF with exact final state**

Record source/docs HEAD, live Hub/Agent release IDs, backups/rollback evidence, visual acceptance, and the exact next gate. Commit/push the checkpoint.

---

## Self-Review Result

- Spec coverage: every acceptance criterion maps to Tasks 1–8; no Agent/MCP protocol feature was added.
- Step scan: each task has a RED test, one bounded implementation deliverable, GREEN verification, and a commit/checkpoint.
- Type/interface consistency: Tasks 2+ depend only on the two config codec functions from Task 1 and existing Policy backend interfaces; no duplicate config schema is introduced.
- Review Focus coverage: YAML failure/draft behavior is Task 1–2; comment semantics Task 1; read-only/security states Task 2/7; capability mismatch Task 3–4; root-path/deep-link behavior Task 2/7.
- Proportion: the plan specifies interfaces/tests/gates, not function bodies; existing security/release procedures are referenced rather than rewritten.
