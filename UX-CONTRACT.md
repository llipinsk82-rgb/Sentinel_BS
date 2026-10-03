# Sentinel_BS UX Contract

## Product context

- **Audience:** owner/operator and trusted technical administrators.
- **Primary jobs:** inspect fleet state, diagnose jobs/audit, and intentionally change host policy without silently broadening access or overwriting a newer config.
- **Target market:** internal BlackServ infrastructure.
- **Active locales:** current operator UI may mix concise Polish decision copy with English technical nouns/identifiers. Literal system values are never translated.
- **Timezone/calendar policy:** operational timestamps remain UTC and use the existing M5A `YYYY-MM-DD HH:MM:SSZ` convention.
- **Accessibility target:** WCAG 2.2 AA baseline for keyboard, focus, semantics, contrast, touch target sizing, zoom/reflow, and screen-reader naming.

## Business-context sources

This contract records UI consequences only. Security and policy behavior remains owned by code/spec sources.

| Domain / scope | Authoritative source | Source type | Reviewed date |
|---|---|---|---|
| Agent policy model | `agent/sentinel_bs_agent/policy.py` | Domain/security policy implementation | 2026-09-15 |
| Config schema and validation | `agent/sentinel_bs_agent/config.py` | Config contract | 2026-09-15 |
| Production policy examples | `config/production/*.yaml` | Maintained deployment config | 2026-09-15 |
| Service/action examples | `config/examples/vps.yaml` | Maintained example config | 2026-09-15 |
| Existing panel behavior | `docs/superpowers/specs/2026-09-14-m5a-web-panel-design.md` | Approved UX/architecture spec | 2026-09-15 |
| Existing panel implementation | `hub/sentinel_bs_hub/panel/*` | Runtime implementation evidence | 2026-09-15 |
| M5B Policy Manager UX | `docs/superpowers/specs/2026-09-15-m5b-policy-manager-ux-design.md` | Approved UX specification | 2026-09-15 |

## Visual contract

- **Project `DESIGN.md`:** `DESIGN.md`.
- **Token ownership model:** existing runtime CSS remains canonical; `DESIGN.md` mirrors accepted values and rationale.
- **Runtime source:** `hub/sentinel_bs_hub/panel/static/panel.css`.
- **Mapping rule:** any durable token change updates runtime CSS and `DESIGN.md` in the same implementation changeset.
- **Supported theme:** dark-first current Sentinel_BS panel. No theme switch is introduced by M5B.
- **Design review policy:** new policy UI must look native to the M5A shell; no local rebrand or standalone component language.

## Canonical UI Map

| Capability | Canonical owner | Source of truth | Allowed variants | Verification |
|---|---|---|---|---|
| Global navigation | route-backed top navigation | this contract + host-centric panel spec | Hosts / Activity / Settings | route + keyboard + mobile |
| Host navigation | route-backed selected-host navigation | this contract + host-centric panel spec | Overview / Operations / Files / Services / Git / Policy / Activity | capability + route + keyboard |
| Policy domain navigation | route-backed policy navigation | this contract + M5B spec | Commands / Paths / Services / Capabilities / Limits / Playbooks / Security / Advanced | route + keyboard + mobile |
| Host card | truthful small-fleet status surface | this contract + host-centric panel spec | online / stale / attention / offline | view-model + rendering |
| Activity row | unified job/audit operator evidence | this contract + host-centric panel spec | paired / job-only / audit-only | provenance + escaping |
| Select/Listbox | native select where platform popup is acceptable; otherwise future shared authored primitive | this contract | native / authored | keyboard + popup when authored |
| Form | shared Policy Editor behavior defined here | this contract + M5B spec | domain editor / review | validation + failure recovery |
| Scrollbar | global panel stylesheet | `DESIGN.md` | geometry exceptions only | computed style/browser QA |
| Toast/status | one panel-level live status behavior; durable mutation state remains inline | this contract | success / warning / error / info | live-region test |
| CRUD-like policy mutation | Policy Manager review/apply flow | this contract + M5B spec | add / edit / remove / toggle / numeric change | full-flow + conflict E2E |
| Confirmation | app-owned Policy Change dialog | this contract + M5B spec | expansion / high-risk expansion | focus + keyboard + failure E2E |
| Diff | shared semantic Policy Diff presentation | this contract + M5B spec | added / removed / changed | deterministic view-model tests |

No table multi-selection, date input, bulk mutation, drag/reorder, or auto-save is part of M5B Policy Manager unless a later spec explicitly adds it.

## Component behavior

| Component | Default | Hover | Focus | Active | Disabled | Busy | Error |
|---|---|---|---|---|---|---|---|
| Primary button | high-contrast safe action | stronger contrast | visible 2px focus ring | pressed without geometry shift | real disabled + visible reason | stable label width + indicator | action remains retryable in context |
| Secondary button | outline/ghost | surface highlight | visible focus ring | pressed | real disabled | stable | n/a |
| Danger/warning confirm | only inside risk context | semantic emphasis | initial focus stays on Cancel for serious expansion | pressed | disabled while applying | inline busy | dialog remains open with error |
| Text input | compact dark field | border emphasis | focus ring | n/a | read-only/disabled semantics | n/a | inline message + `aria-invalid` |
| Numeric limit input | value + unit | border emphasis | focus ring | n/a | disabled during apply/conflict | n/a | inline positive-integer/range error |
| Policy row | readable current rule | action highlight only | child controls focus normally | n/a | row actions disabled during apply/conflict | row preserved | row-level validation where applicable |
| Diff row | semantic Added/Removed/Changed label + exact old/new | n/a | disclosure controls focusable | n/a | n/a | n/a | validation errors shown before review can continue |
| Revision badge | current server/agent revision | n/a | copy/details control if added | n/a | n/a | “checking” state may appear separately | stale/conflict banner, never red badge alone |

## Policy Manager dataset behavior

- Policy rule lists are expected to be bounded configuration sets; render all current entries in the active domain.
- No pagination or infinite scroll in M5B.
- Commands and Services preserve row comparison on desktop with semantic tables/list rows; narrow screens may stack each rule with repeated labels.
- Paths are shown as compact records with full path access and explicit `Read only` / `Read & write` text.
- Capabilities are a compact toggle/list of known feature keys; enabled/disabled state is not communicated by color alone.
- Limits are a short form, not a table.
- Empty state differentiates “no rules configured” from loading/error. Example: `No service rules configured for this host.`
- Filter/search is intentionally omitted in M5B unless real fleet policies prove lists are large enough to justify it.

## Host-centric operator contract

- The normal flow is `Hosts -> choose host -> inspect / operate / configure / review activity`. Host selection is not repeated inside host-scoped Operations/Files/Services/Git surfaces.
- `Activity` is the primary operator history and composes Jobs + Audit without changing their backend stores. Evidence may be associated only by real job/correlation IDs; unpaired evidence remains independent.
- Host-card primary actions are safe navigation actions: Open host, Activity, View config. Direct `Edit config` is intentionally omitted from the card because host editability requires a fresh root-attested Policy snapshot; editing begins inside Policy after that check. Raw exec/script/delete/revoke/update are not peer-level card actions.
- Existing Policy Manager review, semantic diff, risk classification, explicit confirmation, root attestation, conflict handling, and rollback remain authoritative after the shell redesign.
- Settings/System contains only real non-secret Hub/panel state; no fake accounts, billing, themes, or integrations.

## Flow ledger

| Operation | Trigger | Pending | Success destination | Success feedback | Failure recovery | Focus outcome | Source ref |
|---|---|---|---|---|---|---|---|
| Open Policy Manager | `Policy` nav / host context link | stable page loader | selected host + default/last policy domain | current revision visible | retry banner, existing shell remains | page heading | M5B UX spec |
| Add rule locally | `Add command/path/service` | none; local draft only | same active domain | dirty state + change count | inline validation | new editor field | M5B UX spec |
| Edit/toggle locally | field/action control | none; local draft only | same active domain | dirty state + change count | inline validation | edited control | M5B UX spec |
| Remove rule locally | `Remove` | none; local draft only | same active domain | rule appears as pending removal/diff | Undo before apply | next logical row/action | M5B UX spec |
| Review | `Review changes` | local diff computation | review surface | exact diff + risk summary + base revision | validation blocks review and focuses first error | review heading / first issue | M5B UX spec |
| Apply restrictive/equivalent change | `Apply policy` from review | pessimistic applying state | same host/domain | `Applied` + new revision | persistent inline/dialog error + retry | revision/status region | M5B UX spec |
| Apply permission expansion | `Apply policy` -> confirmation | confirmation + pessimistic applying | same host/domain | `Applied` + new revision | dialog remains open on failure | Cancel initially; status after success | M5B UX spec |
| Apply high-risk expansion | explicit confirm in danger-framed dialog | confirmation + pessimistic applying | same host/domain | `Applied` + new revision | dialog remains open; no auto retry | Cancel initially | M5B UX spec |
| Conflict | server reports stale expected revision / refresh discovers newer revision | applying stops | same page, editing preserved | conflict banner, no success claim | compare/reload flow | conflict heading | M5B UX spec |
| Discard local edits | `Discard changes` | none | same canonical revision | quiet acknowledgement; no toast required | n/a | active domain heading | M5B UX spec |
| Cancel confirmation | `Cancel` / Escape | none | review surface with draft intact | none | n/a | originating Apply control | M5B UX spec |

## Navigation and responsive behavior

- **Route title:** `Policy — Sentinel_BS`; when a host is selected, `Policy: {host label} — Sentinel_BS`. Never include secrets or raw credentials.
- **Route errors:** 404 means host/resource missing; 403 means operator is not allowed; 5xx shows generic retryable panel error. Existing shell navigation remains available.
- **Host selection:** host identity is part of Policy Manager context and must remain visible while editing. Deep-link strategy is implementation-owned but must preserve selected host and active policy domain across refresh/back when architecture permits.
- **Local policy domains:** route-backed links/tabs, not ephemeral JS-only tabs. Back/forward must be understandable.
- **Desktop:** compact top navigation with `Hosts`, `Activity`, `Settings`; selected-host pages add route-backed local navigation while keeping the current host visible.
- **Small-fleet target:** 4 active hosts with practical headroom for a fifth; cards use real registry/telemetry data only and avoid hyperscale pagination/dashboard patterns.
- **Truthful telemetry:** CPU is count-only with current data; RAM/disk percentages may be derived from current totals; missing/stale values stay unknown/stale instead of being synthesized.
- **Mobile:** global and local route navigation remains accessible and compact; all host, policy, revision, risk, and mutation actions remain reachable.
- **Responsive rule lists:** stack independent records on narrow screens; keep horizontal table scrolling when column comparison is materially useful. Never silently hide privileged/access/subcommand/action information.
- **Truncation:** primary paths/commands/units must remain obtainable without hover. Prefer wrap or explicit full-value disclosure/copy.
- **Sticky action bar:** allowed for dirty desktop editors; must not obscure focus and must become non-obstructive on mobile keyboard/short viewport.

## Overlays and feedback

- **Dialog owner:** one app-owned Policy Change confirmation dialog. No browser `alert()`, `confirm()`, or `prompt()`.
- **Confirmation strength:** only permission expansion requires mandatory confirmation. High-risk expansion uses stronger danger framing. Restrictive/equivalent changes are still reviewed in the diff but do not require a second modal confirmation unless implementation discovers an operationally irreversible consequence.
- **Risk levels:** `no expansion`, `expands access`, `high-risk expansion`.
- **High-risk examples:** enabling `privileged`, adding a privileged command/service, changing path `r -> rw`, adding a broad write path such as `/`, `/etc`, `/home`, `/var`, or another policy-defined sensitive root, or enabling a capability that activates a previously unavailable mutation surface.
- **Toast policy:** success toast/announcement may be brief, but the new revision and applied state remain inline. Critical error/conflict is never toast-only.
- **Banner policy:** stale/conflict/degraded data uses persistent page banner until resolved. Validation stays near fields and in review summary.
- **Unsaved changes:** dirty policy edits require a guard before route/host change or full-page navigation. `Keep editing` is default focus; `Discard changes` is explicit.
- **Layer order:** confirmation dialog > navigation drawer/local overlay > popover/select > toast/live acknowledgement.

## Async and resilience

- **Mutation strategy:** always pessimistic. Policy/security mutations are never optimistic.
- **Duplicate submit:** Apply controls disable while one apply is in flight. Late/duplicate responses cannot create a second mutation.
- **Auto-save:** forbidden for M5B policy changes.
- **Offline/degraded:** preserve readable current policy and local unsaved edits when safe; disable Apply when authoritative revision cannot be confirmed. Do not queue policy writes offline.
- **Retry:** read refresh may use bounded retry; apply retry is explicit after the system establishes whether the prior attempt committed. Never blindly repeat an uncertain permission mutation.
- **Conflict:** every apply is tied to the revision shown when editing began. If current revision changed, the UI must not overwrite it silently. Preserve the operator’s draft and offer `Compare with revision {new}` / `Reload current policy`; force overwrite is not part of M5B.
- **Background refresh:** while editor is clean, refresh may update current policy/revision. While dirty, refresh may detect a newer revision but must not replace the local draft.
- **Session/auth expiry:** preserve non-sensitive draft through the approved re-auth path when feasible; never weaken server authorization because the UI has a draft.
- **Applying state:** indeterminate unless the backend exposes truthful stages. Do not fake progress percentages.

## Validation

- Config validation rules derive from `agent/sentinel_bs_agent/config.py`; UX must not invent incompatible values.
- **Commands:** non-empty command; stored/displayed command basename; no duplicate command rule; structured rule requires at least one non-empty allowed subcommand; privileged is boolean.
- **Paths:** absolute path; access is exactly read-only (`r`) or read-write (`rw`).
- **Services:** non-empty name and unit; at least one supported action; actions constrained to current config contract; privileged is boolean.
- **Capabilities:** known capability keys only as supplied by implementation/domain context; booleans; disabling a capability may leave related rules configured but inactive — the review diff must explain the effective consequence instead of silently deleting rules.
- **Limits:** positive integers for all existing fields. UI displays semantic units and implementation-defined sensible input bounds without changing domain contract.
- Forms use `novalidate` and app-owned messages.
- Validate on Review/Apply and then on change for fields already in error; avoid error spam during first keystrokes.
- Review is blocked until all local validation errors are resolved.
- First invalid field receives focus after failed review/apply validation.
- Raw backend/parser errors are not shown verbatim to the operator; map them to concise policy language.

## Permission and safety UX

- UI visibility is not security. Backend authorization remains authoritative.
- If the current operator is allowed to view policy but not edit, show policy read-only and visible disabled mutation controls with a concise reason; direct mutation routes return 403.
- Policy expansion is never hidden inside generic styling. Diff and confirmation explicitly label it.
- `Privileged` always includes supporting text explaining that the rule may execute through the controlled privileged helper/root context.
- Broad path warnings explain scope: a parent path permits its descendants according to agent canonical path checks.
- Copy controls may be provided for paths/IDs/revisions; never include copied value in toast history.

## Trusted Policy version contract

Security architecture overrides the earlier UX shorthand “revision”. Throughout this document, any `Current revision`, `Base revision`, or stale-revision wording means the **root-attested Policy version derived from `config_digest`**, not the Agent runtime `config_revision` integer.

1. Page context shows `Policy version: <short digest>` beside host status; runtime `Config rev N` may remain separately as diagnostic telemetry.
2. Starting an edit captures `Base policy version: <short digest>` for the local draft.
3. Review repeats the base policy version and the freshly attested current policy version.
4. Apply may proceed only when the fresh root-attested full `config_digest` exactly equals the stored base digest.
5. Success replaces the trusted policy version with the newly attested desired digest and clears dirty state.
6. If a different digest appears, the UI enters **conflict**, keeps local edits, disables Apply, and does not call them saved.
7. Digest/version values are technical metadata in mono and remain visible on mobile; the full digest is available in details/copy affordance.
8. Agent runtime `config_revision` is telemetry only and is never presented as the security/CAS authority for Policy Manager.

## State contract

### Loading

- Initial load reserves the host context and editor geometry.
- Show a compact app-owned loading indicator and `Loading policy…`.
- Do not show empty-state copy until loading completes successfully.

### Empty

Each domain owns a concrete empty state with the applicable add action:

- Commands: `No commands are allowed for this host.`
- Paths: `No file paths are exposed to Sentinel_BS on this host.`
- Services: `No services are manageable on this host.`
- Capabilities: show known capabilities all disabled rather than an ambiguous blank panel.
- Limits: limits always resolve to explicit effective values; no empty state.

### Error

- Preserve shell/context.
- Explain `Policy could not be loaded` without raw exception data.
- Provide `Retry`.
- If previously loaded policy exists, keep it visible as stale/read-only and label its revision/freshness.

### Dirty/editing

- Visible `Unsaved changes` marker + count.
- `Review changes` becomes the primary action.
- `Discard changes` is available but visually secondary.
- Current/base revision stays visible.

### Applying

- Freeze mutation controls, preserve diff/confirmation content, show `Applying policy…` and base revision.
- Do not navigate away or blank the editor.
- Do not claim a new revision until confirmed.

### Applied

- Display `Applied` with confirmed new revision.
- Clear dirty state and diff draft.
- Refetch/reconcile effective policy before returning all controls to idle if the backend may normalize input.

### Conflict

- Persistent warning/error banner: `Policy changed from revision N to M while you were editing.`
- Preserve local edits.
- Disable Apply.
- Offer `Compare with revision M`, `Reload current policy`, and a way to copy/export local diff if implementation supports it. Force overwrite is excluded from M5B.

## Verification

Implementation is not complete until evidence covers:

- static project audit against `DESIGN.md` + `UX-CONTRACT.md`;
- `git diff --check` and project test/lint gates;
- keyboard-only review/apply/cancel/conflict flow;
- screen-reader names for policy domains, add/remove actions, diff classification, revision and confirmation;
- narrow mobile viewport and short viewport with sticky actions;
- 200% zoom for representative Commands and Paths editors;
- loading, empty, error, dirty, applying, applied, stale/conflict states;
- permission-expansion and high-risk-expansion confirmation;
- failed apply keeps dialog/review context and supports safe retry;
- stale revision cannot be overwritten silently;
- no native browser dialog and no false affordance;
- no production mutation during UX/spec verification.
