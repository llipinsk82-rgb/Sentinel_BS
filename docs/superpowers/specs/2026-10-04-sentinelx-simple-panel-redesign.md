# Sentinel_BS — SentinelX-style simple panel redesign

Date: 2026-10-04
Status: design approved in chat; written-spec review pending
Branch: `feature/m5b-policy-manager`

## Purpose

Simplify the Sentinel_BS web panel so it feels and behaves like the SentinelX UI the owner uses as the reference: a small-fleet dashboard, very few visible navigation choices, and one large YAML configuration editor instead of many policy forms and sub-tabs.

This redesign is primarily subtraction. It must preserve Sentinel_BS backend capability, authorization, auditability, root-attested policy versioning, review/apply risk gates, rollback, and existing operational routes while removing UI complexity that does not help the owner operate a fleet of roughly 4–5 hosts.

## Product outcome

The default operator flow becomes:

1. `Hosts`
2. choose a direct host action from the host card
3. use `Activity`, `View config`, `Edit config`, or the overflow menu
4. for configuration changes, edit one YAML document
5. `Review changes`
6. inspect semantic diff and risk
7. `Apply`

The panel should feel closer to SentinelX than to a multi-module enterprise admin console.

## Design principles

- Small-fleet first. Optimize for 4–5 hosts, not hyperscale.
- One obvious surface per job.
- Hide infrequent tools instead of giving every backend capability a permanent tab.
- YAML is the primary configuration UI.
- Comments and examples teach the configuration in place.
- Keep real data only. No fake utilization, histories, KPIs, or decorative telemetry.
- Keep security gates even when the UI becomes simpler.
- Preserve deep links and backend capability where practical, but compatibility must not dictate the visible information architecture.

## Global shell

The only persistent top-level navigation is:

- `Hosts`
- `Activity`
- `Settings`

No second permanent host-local navigation row is shown.

The global shell remains dark, compact, and technical. Existing Sentinel_BS visual tokens may be reused, but layout density and hierarchy should follow the SentinelX reference: wide content area, few controls, low visual noise, and restrained status color.

## Hosts page

`Hosts` is the main landing page.

Each host is represented by one wide compact card/row containing truthful current/last-known data:

- online/offline/attention state
- display name / hostname
- host ID
- Agent version
- release
- last seen
- real CPU count
- real RAM/disk facts when available
- concise policy/config summary when useful

Primary actions are intentionally limited to:

- `Activity`
- `View config`
- `Edit config`
- `…` overflow

`Open host` is removed as a required primary action. The card itself does not need to lead to a large dashboard page.

The overflow menu contains infrequent or specialist functions, capability-derived when applicable:

- Operations / command execution
- Files
- Services
- Git
- update/recovery actions when enabled
- decommission/revoke

These functions remain available, but they do not occupy permanent navigation space.

## Host detail compatibility page

The existing `/hosts/{host_id}` route may remain for deep links and diagnostics, but it is no longer the primary navigation hub.

If retained, it must be reduced to a simple host summary plus direct actions. It must not reintroduce a persistent `Overview / Operations / Files / Services / Git / Policy / Activity` tab bar.

Existing specialist routes can remain functional and linked from the host overflow menu.

## Configuration information architecture

The existing Policy UI with domains such as:

- Commands
- Paths
- Services
- Capabilities
- Limits
- Playbooks
- Security
- Advanced

is removed from the visible navigation.

The canonical configuration experience is one full-document YAML surface.

Two direct routes/surfaces are provided conceptually:

- `View config` — read-only YAML
- `Edit config` — editable YAML

Implementation may reuse current Policy backend routes internally, but the user-facing wording is `config`, not a forest of policy-domain editors.

## Edit config page

The page structure is deliberately simple:

- `← Back`
- `Edit config — {host}`
- small host/release/policy-version metadata
- one concise security warning
- one large monospaced YAML editor
- `Review changes`
- `Cancel`

No policy-domain tabs appear above the editor.

The editor should use most of the useful vertical and horizontal workspace, similar to the SentinelX configuration editor.

## Annotated YAML document

The editor presents the authoritative active configuration plus deterministic commented examples.

The document is organized with clear comment separators, for example:

```yaml
# ============================================================
# COMMANDS
# ============================================================
allowed_commands:
  - command: systemctl
    allowed_subcommands:
      - status
    privileged: false

# Example - remove # to enable:
#  - command: journalctl
#    allowed_subcommands:
#      - "-u sentinel-agent"
#    privileged: false

# ============================================================
# FILE ACCESS
# ============================================================
file_ops:
  paths:
    - path: /var/log
      access: r

# Example - remove # to enable:
#    - path: /opt/blackserv
#      access: rw
```

Equivalent sections are provided for the configuration domains supported by the Agent model, including commands, file access, services, capabilities/features, limits, playbooks, and security.

### Comment/example semantics

Commented examples are instructional only and do not affect policy until the owner removes the comment markers and the resulting YAML validates.

The review/apply pipeline operates on the parsed semantic configuration, not on comments. Therefore:

- comment-only edits do not widen or reduce privileges
- comment-only edits do not create a semantic policy diff
- examples may be regenerated deterministically when the page is loaded
- security digest/CAS logic remains based on the authoritative semantic configuration expected by the existing backend contract

The UI must not imply that comments themselves are part of the trusted policy version if the backend digest excludes them.

## Review and apply

Simplifying the editor does **not** simplify away the safety workflow.

`Review changes` must continue to perform strict server-side parsing and validation using the Agent configuration model.

The review surface shows:

- base trusted Policy version
- current freshly attested Policy version
- semantic changes grouped clearly
- access/risk classification
- validation failures, if any

Apply remains pessimistic and revision/digest guarded.

Existing protections remain authoritative:

- owner authorization / Cloudflare Access boundary
- CSRF protection
- root-attested `config_digest` as trusted Policy version
- stale-version conflict detection
- no silent force overwrite
- permission-expansion warning/confirmation
- stronger confirmation for high-risk expansion
- durable audit trail
- reconciliation for uncertain apply outcomes
- rollback review and apply

No direct production file edit bypass is introduced.

## Activity

`Activity` is one simple operator history surface inspired by SentinelX.

It combines current Jobs/Audit evidence into a single list without changing backend provenance or storage.

The list should prioritize:

- time
- operation
- host
- result
- duration when known
- actor/source when useful

Rows may expand for technical details. Failed operations must remain obvious. Search/filtering may remain only where it materially helps the existing dataset.

Host-card `Activity` opens the same surface already filtered to that host.

## Specialist tools

Operations, Files, Services, and Git remain separate specialist pages because they perform different actions and already have backend contracts.

However:

- they are reached from the host overflow menu, not a permanent tab strip
- each page uses the same compact host context header
- each page exposes only the controls needed for that tool
- returning to `Hosts` or the host overflow flow is obvious
- no page should attempt to look like a separate product

This preserves capability without making the default UI look complicated.

## Settings

`Settings` remains minimal and truthful.

It may show real Hub/panel/system settings and non-secret state already supported by the product. It must not invent accounts, billing, themes, integrations, or fleet-management features merely to fill the page.

## Compatibility and routing

Existing deep links should continue to resolve where practical.

Policy-domain GET routes such as `/policy/{host_id}/commands`, `/paths`, `/services`, `/capabilities`, `/limits`, `/playbooks`, `/security`, and `/advanced` should either:

1. redirect to the canonical config view/edit route, or
2. render the canonical YAML configuration surface while preserving required backend state.

Mutation/review/apply endpoints may remain unchanged internally if that reduces risk.

Existing specialist host routes for Operations, Files, Services, Git, and Activity remain functional.

No backend capability should be removed solely because its permanent navigation entry is removed.

## View-model and backend changes

The redesign should prefer frontend/view-model simplification over domain rewrites.

Expected backend/view-model work is limited to what is needed to support:

- direct `View config` and `Edit config` flows
- deterministic annotated YAML generation
- parsing posted YAML into the existing strict AgentConfig model
- semantic diff/risk review through existing Policy Manager logic
- capability-derived overflow actions
- compatibility redirects/routes

Existing config validation, attestation, apply, reconciliation, audit, and rollback domain logic should be reused rather than replaced.

## CSS and interaction

The new UI should use the existing dark theme but move closer to the SentinelX reference:

- wider calm page canvas
- fewer bordered boxes
- one clear hierarchy per page
- compact host cards
- minimal button count
- no nested tab bars
- no gradients/glass/neon
- semantic status colors only
- mono text for IDs, digests, commands, paths, and YAML
- large practical textarea/editor surface

No new frontend framework or editor dependency is required for the first implementation. A well-sized `<textarea>` with good monospace styling, tab handling if already supported safely, and server validation is sufficient.

## Mobile behavior

Mobile remains functional but follows the same simplified information architecture.

- global nav stays accessible
- host cards stack cleanly
- primary host actions remain reachable
- overflow exposes specialist tools
- YAML editor uses horizontal scroll rather than corrupting indentation
- Review/Apply controls remain reachable
- trusted Policy version and risk state are not hidden

## Error handling

- Invalid YAML: stay on Edit config, preserve the submitted draft, show concise parse/validation error.
- Semantic config validation failure: preserve draft and identify the relevant field/path where possible.
- Fresh Policy version differs from base: preserve draft, disable Apply, show conflict workflow.
- Apply result uncertain: use existing reconciliation state; never blindly retry.
- Host offline/stale: config can remain readable where authoritative data exists; mutation controls reflect the existing safety contract.
- Specialist tool unavailable by capability/policy: omit it from overflow or show a clear disabled reason; never show a dead primary tab.

## Security invariants

The redesign must not weaken any existing security invariant.

In particular:

- UI visibility is not authorization.
- Backend authorization remains authoritative.
- Trusted Policy version remains root-attested `config_digest`, not runtime config revision.
- Review is mandatory before Apply.
- High-risk expansion remains explicitly confirmed.
- Apply remains tied to the expected trusted version.
- No auto-save.
- No force overwrite.
- No hidden raw command execution from host cards.
- No secret material is rendered into activity, HTML attributes, or copied success messages.

## Testing strategy

### Rendering/navigation tests

Add/update tests to prove:

- global nav is only Hosts / Activity / Settings
- host cards expose Activity / View config / Edit config / overflow
- permanent host-local tab strip is absent from the normal flow
- Policy domain tab strip is absent
- specialist routes remain reachable through overflow where capability allows
- compatibility policy-domain routes resolve to the canonical config experience

### YAML editor tests

Prove:

- current authoritative config renders as valid YAML
- deterministic commented examples appear in the correct sections
- examples remain comments until explicitly uncommented
- uncommented valid examples enter the parsed semantic config
- comment-only edits produce no semantic policy change
- malformed YAML is rejected with draft preserved
- strict AgentConfig validation remains authoritative

### Security regression tests

Existing Policy Manager tests remain mandatory for:

- root-attested Policy version
- review diff
- risk classification
- high-risk confirmation
- CSRF / owner authorization
- conflict handling
- uncertain-outcome reconciliation
- rollback
- audit evidence

### Full regression

Run the complete Python test suite in both supported runtimes currently used by the project and retain `pip check`, compile, template/route, and release verification gates used by the current branch.

## Migration sequence

1. Lock tests describing the new simplified navigation and config experience.
2. Add canonical config view/edit route behavior and annotated YAML generation.
3. Reuse current review/apply backend for full-document YAML.
4. Replace visible Policy domain tabs with the single YAML editor.
5. Replace host-local permanent navigation with host-card direct actions + overflow.
6. Simplify host detail and specialist page headers.
7. Simplify Activity presentation without changing evidence provenance.
8. Update `DESIGN.md` and `UX-CONTRACT.md` so they no longer require the superseded multi-tab information architecture.
9. Run focused and full test gates.
10. Build deterministic release artifact and deploy Hub canary only.
11. Owner visual acceptance against the SentinelX reference.
12. Only after visual acceptance, align Agents one host at a time using the existing controlled release procedure.

## Superseded UI requirements

After this spec is approved, it supersedes the following **UI-only** requirements from earlier Sentinel_BS design documents:

- permanent selected-host navigation containing Overview / Operations / Files / Services / Git / Policy / Activity
- Policy domain navigation containing Commands / Paths / Services / Capabilities / Limits / Playbooks / Security / Advanced
- the statement that raw/full YAML must not be the default configuration editor
- the requirement to make structured per-domain forms the primary Policy editing experience

It does **not** supersede backend/security requirements for validation, authorization, attestation, review, risk classification, apply, reconciliation, audit, rollback, or deterministic release handling.

## Acceptance criteria

The redesign is accepted when all of the following are true:

1. The default Hosts page visually and behaviorally resembles the simplicity of the provided SentinelX reference rather than the previous Sentinel_BS tab-heavy UI.
2. A host presents only a few primary actions, with specialist tools moved to overflow.
3. There is no permanent host-local seven-tab navigation in the normal flow.
4. Config editing is one large YAML document with clear sections and commented examples that can be enabled by uncommenting.
5. There is no visible eight-tab Policy-domain navigation.
6. Review/Apply still uses semantic validation, diff, risk gates, trusted Policy version, conflict handling, audit, and rollback.
7. Activity is one understandable operator history surface.
8. No backend capability is silently removed merely to simplify navigation.
9. No fake telemetry or decorative dashboard data is introduced.
10. Focused tests and the full regression suite pass before release.
11. Hub canary passes technical health checks.
12. The owner gives explicit visual acceptance before fleet-wide Agent alignment.

## Non-goals

- No new frontend framework.
- No CodeMirror/Monaco dependency in the first pass unless a later implementation finding proves plain textarea editing inadequate.
- No new backend command/service/file/git capability.
- No change to Sentinel_BS trust model.
- No auto-save.
- No hyperscale fleet UX.
- No visual clone of SentinelX branding; the goal is its simplicity and interaction model, not copying its identity.
