# Sentinel_BS — SentinelX-style simple panel redesign

Date: 2026-10-04
Status: design approved in chat; written-spec review pending
Branch: `feature/m5b-policy-manager`

## Purpose

Simplify the Sentinel_BS web panel so it follows the SentinelX interaction model the owner supplied as the reference: a small-fleet dashboard, very few visible navigation choices, and one large YAML configuration editor instead of many policy forms and sub-tabs.

This redesign is primarily subtraction. It preserves Sentinel_BS backend capability, authorization, auditability, root-attested Policy versioning, review/apply risk gates, reconciliation, rollback, and specialist operational routes.

## Product outcome

The normal operator flow becomes:

1. `Hosts`
2. choose a direct action on a host card
3. use `Activity`, `View config`, `Edit config`, or `…`
4. for a config change, edit one YAML document
5. `Review changes`
6. inspect semantic diff and risk
7. `Apply`

The panel should feel closer to SentinelX than to a multi-module enterprise admin console.

## Principles

- Small-fleet first: optimize for roughly 4–5 hosts.
- One obvious surface per job.
- Hide infrequent tools instead of giving every backend capability a permanent tab.
- YAML is the primary configuration UI.
- Comments/examples teach the configuration in place.
- Real data only; no fake utilization, histories, KPIs, or decorative telemetry.
- Simplify the frontend without removing safety gates.
- Preserve deep links and backend capability where practical, but compatibility does not dictate visible information architecture.

## Global shell

The only persistent top-level navigation is:

- `Hosts`
- `Activity`
- `Settings`

There is no second permanent host-local navigation row.

The shell remains dark, compact, and technical. Reuse existing Sentinel_BS visual tokens where useful, but follow the SentinelX reference for density and hierarchy: wide content area, few controls, low visual noise, restrained status color.

## Hosts page

`Hosts` is the main landing page.

Each host is one wide compact card/row with truthful current/last-known facts:

- online/offline/attention state
- display name / hostname
- host ID
- Agent version
- release
- last seen
- real CPU count
- real RAM/disk facts when available
- concise config/policy summary when useful

Primary actions are limited to:

- `Activity`
- `View config`
- `Edit config`
- `…` overflow

`Open host` is not a required primary action.

The overflow contains infrequent/specialist functions, capability-derived when applicable:

- Operations / command execution
- Files
- Services
- Git
- update/recovery when enabled
- decommission/revoke

These capabilities remain available but do not occupy permanent navigation space.

## Host detail compatibility page

The existing `/hosts/{host_id}` route remains for deep links and diagnostics, but is no longer the main navigation hub.

It is reduced to a simple host summary plus direct actions. It must not reintroduce a permanent `Overview / Operations / Files / Services / Git / Policy / Activity` tab bar.

Existing specialist routes remain functional and are linked from the host overflow.

## Canonical config routes

The user-facing configuration routes are:

- `/panel/hosts/{host_id}/config` — read-only YAML
- `/panel/hosts/{host_id}/config/edit` — editable YAML when allowed; otherwise the same document rendered read-only with the existing reason/state

The visible word is `config`, not a set of Policy domains.

The existing Policy UI domains are removed from visible navigation:

- Commands
- Paths
- Services
- Capabilities
- Limits
- Playbooks
- Security
- Advanced

All legacy Policy-domain GET routes (`/policy/{host_id}/commands`, `/paths`, `/services`, `/capabilities`, `/limits`, `/playbooks`, `/security`, `/advanced`) redirect to `/panel/hosts/{host_id}/config/edit`.

Existing review/apply/ack/rollback mutation endpoints may remain internally unchanged if that reduces risk.

## View config

`View config` shows the same canonical annotated YAML document in read-only form plus compact host/release/Policy-version metadata.

It has one obvious action: `Edit config` when editing is allowed.

## Edit config

The page is deliberately simple:

- `← Back`
- `Edit config — {host}`
- compact host/release/Policy-version metadata
- one concise security warning
- one large monospaced YAML editor
- `Review changes`
- `Cancel`

No policy-domain tabs appear above the editor.

The editor uses most of the useful viewport, matching the practical feel of the supplied SentinelX editor.

## Annotated YAML document

The editor presents the authoritative active configuration plus deterministic commented examples.

Example structure:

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

Equivalent sections cover the Agent model domains, including commands, file access, services, capabilities/features, limits, playbooks, and security.

### Comment/example semantics

Commented examples are instructional only. They become active only when uncommented and the resulting YAML validates.

Review/apply operates on the parsed semantic configuration, not comments:

- comment-only edits do not widen/reduce privileges
- comment-only edits do not create a semantic Policy diff
- examples are regenerated deterministically when the document is rendered
- user-authored comments are not guaranteed to persist across reload/apply in this first version
- trusted digest/CAS remains based on the semantic authoritative configuration expected by the backend contract

The UI must not imply that editor comments are part of the trusted Policy version when the backend digest excludes them.

## Review and apply

`Review changes` performs strict server-side YAML parsing and AgentConfig validation.

The review surface shows:

- base trusted Policy version
- freshly attested current Policy version
- semantic changes grouped clearly
- access/risk classification
- validation failures, if any

Apply remains pessimistic and digest guarded.

Existing protections remain authoritative:

- owner authorization / Cloudflare Access boundary
- CSRF protection
- root-attested `config_digest` as trusted Policy version
- stale-version conflict detection
- no force overwrite
- permission-expansion confirmation
- stronger confirmation for high-risk expansion
- durable audit trail
- uncertain-outcome reconciliation
- rollback review/apply

No direct production file-edit bypass is introduced.

## Activity

`Activity` is one simple operator-history surface inspired by SentinelX.

It composes existing Jobs/Audit evidence without changing provenance or storage. The list prioritizes:

- time
- operation
- host
- result
- duration when known
- actor/source when useful

Rows may expand for technical detail. Failures remain obvious. Host-card `Activity` opens this surface already filtered to that host.

## Specialist tools

Operations, Files, Services, and Git remain separate specialist pages because they perform different actions and already have backend contracts.

They are reached from `…`, not a permanent tab strip.

Each uses the same compact host context header, exposes only controls needed for that tool, and provides an obvious way back to `Hosts`. No specialist page should look like a separate product.

## Settings

`Settings` remains minimal and truthful. It may show real non-secret Hub/panel/system state already supported by the product. It must not invent accounts, billing, themes, integrations, or fleet features just to fill the page.

## View-model/backend scope

Prefer frontend/view-model simplification over domain rewrites.

Expected work is limited to:

- canonical config view/edit route behavior
- deterministic annotated YAML generation
- parsing posted YAML through the existing strict AgentConfig model
- existing semantic diff/risk review pipeline
- capability-derived host overflow actions
- compatibility redirects

Reuse current config validation, attestation, review, apply, reconciliation, audit, and rollback domain logic.

## CSS and interaction

Use the existing dark theme but move closer to the SentinelX reference:

- wider calm canvas
- fewer bordered boxes
- one clear hierarchy per page
- compact host cards
- minimal button count
- no nested tab bars
- no gradients/glass/neon
- semantic status colors only
- mono IDs, digests, commands, paths, and YAML
- large practical textarea/editor

No new frontend framework or editor dependency is required for the first implementation. A well-sized `<textarea>` with good monospace styling and server validation is sufficient.

## Mobile

The same information architecture applies on mobile:

- global nav remains accessible
- host cards stack cleanly
- primary host actions remain reachable
- overflow exposes specialist tools
- YAML uses horizontal scroll rather than changing indentation
- Review/Apply remain reachable
- trusted Policy version and risk state remain visible

## Error handling

- Invalid YAML: stay on Edit config, preserve submitted draft, show concise parse/validation error.
- Semantic validation failure: preserve draft and identify the relevant config path where possible.
- Fresh Policy version differs from base: preserve draft, disable Apply, enter existing conflict workflow.
- Apply result uncertain: use existing reconciliation; never blindly retry.
- Host offline/stale: authoritative config may remain readable; mutation controls follow existing safety rules.
- Specialist capability unavailable: omit it from overflow or show a clear disabled reason; never leave a dead primary tab.

## Security invariants

This redesign must not weaken existing security invariants:

- UI visibility is not authorization.
- Backend authorization remains authoritative.
- Trusted Policy version remains root-attested `config_digest`, not runtime config revision.
- Review is mandatory before Apply.
- High-risk expansion remains explicitly confirmed.
- Apply is tied to expected trusted version.
- No auto-save.
- No force overwrite.
- No hidden raw command execution from host cards.
- No secret material in activity, HTML attributes, or copied success messages.

## Testing strategy

### Rendering/navigation

Prove:

- global nav is only Hosts / Activity / Settings
- host cards expose Activity / View config / Edit config / overflow
- permanent host-local tab strip is absent from normal flow
- Policy domain tab strip is absent
- specialist routes remain reachable through overflow when capability allows
- all legacy Policy-domain GET routes redirect to canonical Edit config

### YAML editor

Prove:

- authoritative config renders as valid YAML
- deterministic commented examples appear in correct sections
- examples remain comments until explicitly uncommented
- uncommented valid examples enter parsed semantic config
- comment-only edits create no semantic Policy change
- malformed YAML is rejected with draft preserved
- strict AgentConfig validation remains authoritative

### Security regression

Keep existing Policy Manager coverage mandatory for:

- root-attested Policy version
- semantic review diff
- risk classification
- high-risk confirmation
- CSRF / owner authorization
- conflict handling
- uncertain-outcome reconciliation
- rollback
- audit evidence

### Full regression

Run the complete Python suite in both supported runtimes currently used by the project and retain `pip check`, compile, template/route, and deterministic release verification gates used by the current branch.

## Migration sequence

1. Lock tests for simplified navigation and config UX.
2. Add canonical View/Edit config routes and annotated YAML generation.
3. Reuse current review/apply backend for full-document YAML.
4. Remove visible Policy domain tabs.
5. Replace permanent host-local navigation with card direct actions + overflow.
6. Simplify host detail and specialist headers.
7. Simplify Activity without changing evidence provenance.
8. Update `DESIGN.md` and `UX-CONTRACT.md` to remove superseded multi-tab requirements.
9. Run focused and full regression gates.
10. Build deterministic release artifact and deploy Hub canary only.
11. Owner visual acceptance against the SentinelX reference.
12. Only after visual acceptance, align Agents one at a time through the existing controlled release procedure.

## Superseded UI requirements

After approval, this spec supersedes these UI-only requirements from earlier Sentinel_BS design documents:

- permanent selected-host navigation containing Overview / Operations / Files / Services / Git / Policy / Activity
- Policy domain navigation containing Commands / Paths / Services / Capabilities / Limits / Playbooks / Security / Advanced
- the statement that raw/full YAML must not be the default configuration editor
- structured per-domain forms as the primary Policy editing experience

It does not supersede backend/security requirements for validation, authorization, attestation, review, risk classification, apply, reconciliation, audit, rollback, or deterministic release handling.

## Acceptance criteria

1. Hosts visually and behaviorally reflects the simplicity of the supplied SentinelX reference rather than the previous tab-heavy Sentinel_BS UI.
2. A host has only a few primary actions; specialist tools are in overflow.
3. No permanent host-local seven-tab navigation appears in normal flow.
4. Config editing is one large YAML document with clear sections and commented examples enabled by uncommenting.
5. No visible eight-tab Policy-domain navigation remains.
6. Review/Apply preserves semantic validation, diff, risk gates, trusted Policy version, conflict handling, audit, reconciliation, and rollback.
7. Activity is one understandable history surface.
8. No backend capability is silently removed just to simplify navigation.
9. No fake telemetry or decorative dashboard data is introduced.
10. Focused and full regression suites pass before release.
11. Hub canary passes technical health checks.
12. Owner gives explicit visual acceptance before fleet-wide Agent alignment.

## Non-goals

- No new frontend framework.
- No CodeMirror/Monaco dependency in the first pass unless implementation proves plain textarea inadequate.
- No new backend command/service/file/git capability.
- No change to Sentinel_BS trust model.
- No auto-save.
- No hyperscale fleet UX.
- No visual clone of SentinelX branding; copy the simplicity/interaction model, not its identity.
