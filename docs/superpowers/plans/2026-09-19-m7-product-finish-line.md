# M7 Sentinel_BS Product Finish Line Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Finish Sentinel_BS as a production-complete daily operator product that can replace SentinelX and unblock FRANEK.

**Architecture:** Extend the existing strict canonical agent config instead of creating a parallel policy store. Reuse the existing Hub/Agent broker, privileged helper, policy attestation, jobs/audit, panel auth and release machinery. Add missing product primitives and UI as typed, policy-bound layers over those foundations.

**Tech Stack:** Python 3.12/3.13, FastAPI, Pydantic v2, SQLite, WebSocket Agent transport, Jinja2/HTMX, systemd, Ed25519 policy trust, pytest.

**Spec:** `docs/superpowers/specs/2026-09-19-m7-product-finish-line-design.md`

## Global Constraints

- SentinelX remains fallback/reference until M7.9 passes.
- FRANEK migration remains blocked until M7.9 passes.
- `/etc/sentinel-bs/config.yaml` is the only runtime host-policy source of truth.
- No unrestricted root shell/sudo escape hatch.
- Structured UI is primary; raw YAML/JSON is expert/advanced mode.
- Existing auth, CSRF, actor attribution, idempotency, root attestation, audit, break-glass and deterministic-release invariants remain fail-closed.
- Codex reviews PR #1 in parallel throughout implementation.

## Review Focus

1. Legacy configs lacking new optional sections must load identically and preserve canonical digest semantics for existing fields.
2. A playbook/help entry must never grant authority or reference an operation unavailable to the host.
3. Structured and Advanced YAML editors must converge to the exact same strict canonical config and conflict on stale revision.
4. Root-required file/service mutations must fail closed outside policy even if helper is reachable.
5. Operations forms must not weaken type validation compared with MCP schemas/direct service calls.

---

### Task 1: Canonical config v2 + full maintained example

**Files:**
- Modify: `shared/sentinel_bs_shared/policy_control.py`
- Modify: `agent/sentinel_bs_agent/config.py`
- Modify: `agent/sentinel_bs_agent/policy.py`
- Create: `config/examples/full.yaml`
- Modify: `config/production/*.yaml`
- Test: `tests/test_policy_control_models.py`
- Test: `tests/test_agent_config.py`

**Interfaces:**
- Produces strict `PlaybookV1`, `SecurityPolicyV1`, optional help/log models only when runtime-owned, and `AgentConfigV1` round-trip/canonical digest compatibility.
- Existing configs remain valid with empty/default new sections.

- [ ] Write RED tests for playbook/security strict validation, legacy config compatibility, canonical bytes stability, duplicate/oversized values, and example-profile parse.
- [ ] Run focused tests on Python 3.12 and confirm failures are only missing v2 sections.
- [ ] Implement minimal strict models and runtime parsing/publication.
- [ ] Add `config/examples/full.yaml` with grouped commands/services/paths/playbooks/security comments and safe defaults.
- [ ] Update production profiles only with sections required for maintained playbooks/operator parity; do not broaden privilege merely for parity.
- [ ] Run focused tests on 3.12 and 3.13, then full suites, pip check, compileall and diff-check.
- [ ] Commit/push; update HANDOFF/Asana; request Codex review while starting Task 2.

### Task 2: Capabilities/help contract + maintained playbooks

**Files:**
- Modify: `agent/sentinel_bs_agent/runtime.py`
- Modify: `agent/sentinel_bs_agent/config.py`
- Modify: `shared/sentinel_bs_shared/protocol.py`
- Modify: `hub/sentinel_bs_hub/mcp_tools.py`
- Create or modify focused help module under `hub/sentinel_bs_hub/`
- Test: capabilities/protocol/MCP integration tests.

- [ ] RED: bounded capabilities summary, full detail, help index, single playbook lookup, missing-reference validation.
- [ ] Implement config-backed publication without adding authority.
- [ ] Add initial playbooks from the spec and validate referenced service/command/tool names.
- [ ] Full dual-runtime gate; commit/push; parallel Codex review.

### Task 3: Structured admin primitives parity

**Files:**
- Modify: agent executor/runtime/policy modules.
- Modify: Hub broker/tool service modules.
- Modify public MCP surface only through an explicitly versioned/product decision; preserve compatibility contract and document any tool-count change before release.
- Tests: dedicated unit + real Hub/Agent integration per primitive.

- [x] Inventory current primitive coverage and pin parity matrix tests.
- [x] Add list/search/project snapshot read-only primitives.
- [x] Add copy/move/delete-with-backup/chmod/chown typed mutations.
- [x] Add upload/download/host-to-host transfer and media read only where supported by policy and bounded size/security rules. Dedicated host-to-host/media primitives are intentionally omitted because bounded binary download -> upload already covers the justified small-transfer/media-read case without a new coordinator/retry surface.
- [x] Expand service status/is-enabled semantics and git diff/apply-patch/project orientation.
- [x] Verify every root-required mutation traverses structured helper request and policy revalidation.
- [x] Dual-runtime/full integration gates; commit/push by independently reviewable slices.
- [ ] Fresh independent Codex review for the current exact head/slices. BLOCKED externally by Codex code-review quota; local self-review/tests are not a substitute for the independent release gate.

### Task 4: Policy Manager v2 authoritative config editor

**Files:**
- Modify: `hub/sentinel_bs_hub/panel/policy_backend.py`
- Modify: `hub/sentinel_bs_hub/panel/policy_views.py`
- Modify: `hub/sentinel_bs_hub/panel/routes.py`
- Modify/create policy templates/static JS/CSS.
- Modify policy control/storage where new domains need durable review metadata.

- [x] RED: managed valid config always renders authoritative revision instead of unavailable state.
- [x] Add Playbooks/Security domains and Advanced YAML full-document editor.
- [x] Ensure structured and YAML drafts validate through the same strict model and produce same digest.
- [x] Add review/diff/risk/apply/backup/rollback UX for new domains.
- [x] Exercise stale-revision, unknown/conflict/ACK, invalid YAML, invalid runtime semantics, expansion and rollback tests.
- [ ] Live disabled-mode smoke first; then controlled reversible restrictive pilot before enabling production mutations. Current branch has not been rolled out; Policy Manager remains OFF in production.
- [x] Dual-runtime/full source gates; implementation committed/pushed. Fresh current-branch PM focused gate is 95/95 PASS on Python 3.12 and 95/95 PASS on Python 3.13; current full branch gate is 728/728 PASS x2.
- [ ] Fresh independent Codex review for the current exact head. BLOCKED externally by Codex code-review quota; required before production pilot/release.

### Task 5: Operations Console v2

**Files:**
- Modify: `hub/sentinel_bs_hub/panel/operations.py`
- Modify: `hub/sentinel_bs_hub/panel/templates/operations.html`
- Modify panel CSS/JS as needed.
- Test: operations unit/integration/browser-contract tests.

- [x] RED stable form contract for every operation category.
- [x] Implement operation-aware forms and capability-derived choices.
- [x] Keep Advanced JSON secondary with exact same server-side validation.
- [x] Add mutation confirmation, job progress/result, copyable output, audit correlation and retry-safe operation-key presentation.
- [x] Verify ChatGPT Work browser selectors remain stable and auth/CSRF fail closed.
- [x] Dual-runtime/full source gate: final Operations Console candidate `732/732 PASS` on Python 3.12 and `732/732 PASS` on Python 3.13; affected panel/browser/package gate `31/31 PASS` x2; pip/compileall/systemd/diff hygiene PASS.
- [ ] Hub-only rollout, live harmless read + reversible mutation test. Production remains untouched while independent review gate is blocked.
- [ ] Fresh independent Codex review for the current exact head. BLOCKED externally by Codex code-review quota; required before rollout/release.

### Task 6: Dashboard + Host Detail telemetry

**Files:**
- Modify panel view models/routes/templates.
- Add bounded host telemetry publication/storage only where missing.
- Tests: telemetry freshness/redaction/offline/degraded rendering.

- [x] RED compact operator telemetry contract.
- [x] Publish/store bounded OS/kernel/arch/CPU/RAM/storage/uptime/release/policy summary.
  - [x] Slice 6A: bounded strict OS/kernel/arch/CPU/RAM/root-storage/uptime telemetry is published in HELLO + HEARTBEAT, persisted in host storage, exposed through the safe public host view, and rendered compactly on Dashboard/Host Detail. Legacy/no-telemetry hosts render `—` and remain compatible.
  - [x] Slice 6B1: heartbeat telemetry adds a bounded reported-config summary from the existing `AgentConfigSnapshot`: canonical config digest plus allowed command/path/service counts and Policy Manager compatibility. Dashboard/Host Detail compare Agent package version with Hub package version and expose deterministic freshness/resource/version warnings. This is reported state only, not root-attested Policy Manager state and not an update action.
  - [x] Slice 6B2: heartbeat telemetry adds bounded read-only health for at most 16 policy-listed services that explicitly allow `is-active`. Checks reuse `OperationExecutor`; privileged rules traverse the existing `UnixPrivilegedClient` and root-owned helper reauthorization. Remaining services are represented by `truncated=true`. Actual update availability/action/rollback remains Task 7.
- [x] Render recent jobs/audit/service summary/update state and warnings.
  - [x] Existing recent jobs/audit remain rendered; Slice 6A adds telemetry freshness timestamp and compact system/resources views.
  - [x] Slice 6B1 adds compact reported-config/release alignment plus stale telemetry (>30s online), low available RAM (<10%), low free root storage (<10%) and Agent/Hub version mismatch warnings.
  - [x] Slice 6B2 adds compact service active/attention summary, bounded service-state chips and per-service non-active warnings.
- [x] Task 6 telemetry transport remains fixed-schema/extra-forbid and does not publish process data, environment, interfaces, mounts, credentials, service stderr/output or arbitrary host fields.
- [x] Slice 6A full source gate: `740/740 PASS` x2; affected `69/69 PASS` x2; hygiene PASS.
- [x] Slice 6B1 full source gate: `743/743 PASS` on Python 3.12 and `743/743 PASS` on Python 3.13; affected protocol/config/runtime/storage/panel/package gate `81/81 PASS` x2 in the required root read-context; pip/compileall/systemd/diff hygiene PASS.
- [x] Slice 6B2 full source gate: `747/747 PASS` on Python 3.12 and `747/747 PASS` on Python 3.13; affected protocol/Agent/runtime/helper/Hub/storage/panel/package gate `94/94 PASS` x2; pip/compileall/systemd/diff hygiene PASS.
- [x] Task 6 source implementation complete; live 4-host browser acceptance and Hub/Agent rollout remain blocked by the independent exact-head review/release gate.


### Task 7: Lifecycle/update/enrollment completion

**Files:** installer/CLI/enrollment/trust/panel lifecycle modules + tests.

- [x] Pin install/enroll/update/rollback/decommission/rotation/recovery state machine in tests.
  - [x] Slice 7A: host terminal lifecycle is fail-closed. `DISABLED`/`REVOKED` credentials cannot authenticate or revive runtime state; already-connected sessions are fenced on every subsequent message. Revoke atomically tombstones the credential and consumes outstanding trust-migration tokens.
  - [x] Slice 7C1: maintenance-only Agent credential recovery is source-complete. Existing root attestation proof is required; host/trust identity stays fixed; only credential hash rotates atomically. Exact retry is bounded by original TTL and terminal hosts fail closed. Full source `804/804 PASS` x2; focused/affected/hygiene PASS.
  - [x] Slice 7C2a: per-host root attestation-key rotation is source-complete. Old key signs stage, new key proves activation, `attestation_generation` advances exactly `+1`, revoke invalidates pending rotations, signed status handles crash/lost-response recovery, and old key is rejected for ordinary policy after cutover. Full source `854/854 PASS` x2; focused `46/46 PASS` x2; affected `193/193 PASS` x2; hygiene PASS; public MCP remains exactly 10 tools.
  - [x] Slice 7C2b: staged Hub policy-authority rotation campaign is source-complete. Per-host monotonic authority generations, bounded current+next keyring, per-host signer selection, apply/activation CAS fencing, crash-safe DB-first campaign promotion, root-safe Agent pin cutover, explicit previous-key retirement, dynamic gen2 enrollment/trust migration and mixed-fleet/offline-safe promotion gates are pinned. Final source `898/898 PASS` x2; focused `36/36 PASS` x2; affected `359/359 PASS` x2; hygiene PASS; public MCP remains exactly 10 tools.
- [x] Add version/update visibility and safe config-preserving update action.
  - [x] Slice 7B1: exact runtime release SHA visibility is implemented from the canonical release layout. Agent telemetry publishes strict optional `release_id`; panel compares exact running Agent/Hub release SHA when available and falls back to package version only when SHA is unavailable.
  - [x] Slice 7B2: controlled Agent update activation is source-complete. `features.lifecycle_update` is strict/default OFF/high-risk; owner-only Host Detail submits an idempotent internal lifecycle job targeting the running Hub SHA. Root helper rereads policy, verifies a pre-staged deterministic root-owned `0600` archive/hash/manifest/layout, serializes installs, reuses config-preserving installer upgrade, sends success before helper shutdown and Agent `execv`, and never adds an MCP tool or arbitrary shell/fetch path. Source verification: focused `179/179 PASS` x2, affected `257/257 PASS` x2, full `794/794 PASS` x2, hygiene PASS. Artifact pre-staging/transport and live rollout remain release-pipeline acceptance concerns.
- [x] Add host decommission/remove and trust rotation/recovery workflows with audit.
  - [x] Slice 7A: owner-only soft decommission/revoke is available on Host Detail with subject-bound CSRF and literal `REVOKE <host_id>` confirmation. Revocation closes the live session and emits `host_revoke` audit evidence. Physical DB deletion is intentionally not used so historical jobs/audit/host identity remain available; explicit purge/remove remains open only if the product spec requires destructive erasure.
  - [x] Slice 7C1: credential recovery/rotation source workflow complete with root attestation proof and redacted audit.
  - [x] Slice 7C2a: host attestation trust rotation source workflow complete with staged activation, monotonic generation, crash recovery and redacted audit.
  - [x] Slice 7C2b: Hub policy-authority rotation source workflow is complete with staged per-host activation, bounded signer overlap, monotonic authority generation, crash/restart recovery, redacted audit and promotion/retirement fences. Trust rotation source work is now globally complete; remaining Task 7 items are independent break-glass/release and A/B/offline lifecycle acceptance plus controlled rollout.
- [x] Verify break-glass can recover a bad Hub/Agent release without SentinelX. Standalone root-only `/usr/local/lib/sentinel-bs-breakglass` rejects a corrupted current manifest, verifies an exact installed previous release, atomically reactivates it and passes post-recovery check for Hub and a bad-but-intact Agent release without Hub/MCP/SentinelX/network dependence. Acceptance `1/1 PASS` x2 per role; break-glass file `9/9 PASS` x2; affected `116/116 PASS` x2; full source `900/900 PASS` x2. Physically destroyed Agent current runtime remains intentionally fail-closed because current-runtime file-policy validation is a rollback safety boundary.
- [x] Deterministic A/B + offline install/upgrade/rollback gates. Agent and Hub acceptance pin A→B upgrade, rollback to A, deterministic reactivation of B, preservation of persistent config/identity/trust or Hub DB state, and retention of both exact releases. Focused `2/2 PASS` x2; affected release/install/break-glass bundle `145/145 PASS` x2; full source `902/902 PASS` x2; pip/compileall/systemd/diff hygiene PASS.
- [x] Slice 7A verification: focused lifecycle/panel gate `14/14 PASS` x2; affected auth/enrollment/storage/session/broker/panel/package gate `216/216 PASS` x2 in required root read-context; full source `761/761 PASS` on Python 3.12 and `761/761 PASS` on Python 3.13; pip/compileall/systemd/diff hygiene PASS.

### Task 8: Whole-product acceptance + continuous Codex closure

**Files:** `tests/test_m7_product_acceptance.py`, docs/runbooks/HANDOFF.

- [x] Build one exact parity matrix against SentinelX reference config/features and mark each row PASS/INTENTIONAL-NONPARITY with rationale. Canonical matrix: `docs/M7_SENTINELX_PARITY.md`; pinned by `tests/test_m7_product_acceptance.py`. Live reference snapshot: SentinelX 149 command patterns, `/` `rw`, services nginx/docker/sentinelx-cloud-core and 13 playbooks. Matrix has only final `PASS` / `INTENTIONAL-NONPARITY` dispositions; focused `4/4 PASS` x2, full source `906/906 PASS` x2, pip/compileall/systemd/diff hygiene PASS.
- [ ] Run real Hub+4-agent daily matrix including config mutation/rollback and Work UI flows. Read-only preflight is complete in `docs/M7_DAILY_MATRIX.md`: production is healthy 4/4 but runs old releases (`e1513975...` / `54f6ae02...`), current Hub DB predates telemetry, live persistent configs require deliberate migration, and Policy Manager enable prerequisites are not yet provisioned. Do not count old-release operations as current-head acceptance; controlled rollout remains gated by independent exact-head review.
- [ ] Resolve every current Codex BLOCKER/IMPORTANT; request fresh whole-branch review while release build runs. Exact-`deb39e014...` review found one new current initial trust-migration audit atomicity P1; it is reproduced, fixed, replied and resolved in exact source `48663297a3c9705141d158e383eb8e9592f39f41`. Fresh source verification: focused trust-migration `8/8 PASS` x2, affected `88/88 PASS` x2, full source `940/940 PASS` x2; hygiene PASS. Deterministic exact-source RC A/B is byte-identical, size `49,501,943`, SHA-256 `75a213faea5ab5e37d0b1536ab784ce5ba567a9594ce0d308eeb16626525ce5d`; strict manifest/offline packaged Hub+CLI smoke PASS. This checkbox remains OPEN until one fresh whole-branch review of the new final docs/source HEAD reports no current BLOCKER/IMPORTANT. Exact-`b6aaa787...` review then found one further lifecycle disconnect-finalization audit-failure P1; it is TDD-closed in source `58ce773a4fcc957ae56342f56f8e30ec89177712` with focused `5/5 PASS` x2, affected `66/66 PASS` x2 and full `941/941 PASS` x2. A new deterministic RC is verified; this checkbox remains OPEN pending one fresh whole-branch review of the resulting final docs/source HEAD.
- [x] Require clean full Python 3.12/3.13 suites, pip, compileall, diff, package, deterministic A/B, offline smoke and static/security gates. Current exact release source `5044f9d8f2175561f4f9f874854410f91411e2ae`: full `938/938 PASS` x2; pip check x2, external-cache compileall x2, systemd verify and diff PASS. Deterministic clean-clone A/B archives are byte-identical, size `49,501,738` bytes, SHA-256 `c7082acb709db8c76f119bdcd2b696dd5e3fa4ad274d76c6db1e5fb2eb8045d8`; clean archive manifest verify PASS with exact release id, 4775 entries and zero bundled bytecode; manifest SHA-256 `5c93ed6d1354ca42f9efe717640d321c0ab9222d3fc069c81b7b20a15421bacf`; packaged Hub/Agent CLI smoke and offline Hub install with PM OFF PASS. `9c7c45c...`, `6e86dfc...`, `8d59916...`, `fa7c43cb...` and earlier artifacts are superseded and must not be deployed.

### Task 9: SentinelX-off production cutover and FRANEK unblock

- [ ] Take pre-cutover backups and verify independent break-glass.
- [ ] Disable SentinelX from normal request/control path without deleting rollback evidence.
- [ ] Run full daily operator matrix through Sentinel_BS only.
- [ ] Observe stable production window across Proxmox/os1/os2/Franek and review audit/jobs/reconnects.
- [ ] If any required workflow fails, re-enable fallback and reopen owning M7 task; do not waive.
- [ ] On PASS, archive/remove SentinelX integration/agent as appropriate, mark Sentinel_BS system-of-record, close Asana M7, update HANDOFF/main/release docs, and explicitly mark FRANEK UNBLOCKED.
