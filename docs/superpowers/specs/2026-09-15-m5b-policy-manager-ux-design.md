# Sentinel_BS M5B Policy Manager — UX Design

## Status

Approved direction in chat on 2026-09-15. This document is a UX implementation source of truth for the future M5B Policy Manager. It defines behavior, states, risk communication, responsive treatment, and verification expectations only.

No backend, protocol, deployment, production mutation, or live policy change is part of this document task.

## Goal

Add a production-ready Policy Manager UX to the existing Sentinel_BS web panel so an authorized operator can inspect and intentionally prepare changes to a host’s Commands, Paths, Services, Capabilities, and Limits without editing raw YAML, losing config revision context, or silently broadening access.

The experience must remain compact, technical, and calm: **BMW, not Boeing**.

## Non-goals

This UX spec does not:

- implement any backend mutation endpoint,
- change the Agent WebSocket protocol,
- change MCP schema or tool count,
- change Agent config parsing semantics,
- invent new capabilities or service actions,
- deploy or modify production,
- edit production YAML directly,
- add bulk fleet policy rollout,
- add policy templates/profiles,
- add raw YAML as the primary editor,
- add auto-save or offline queued writes,
- add force-overwrite conflict resolution,
- add RBAC roles beyond representing existing authorization outcomes,
- add a new SPA, frontend framework, Node build system, or separate frontend service.

## Grounded policy model

The UX maps directly to the current Sentinel_BS policy model.

### Commands

Source model: `CommandRule` and `ConfigManager._parse_command_rules`.

Each command rule contains:

- command basename,
- optional allowed subcommands,
- privileged boolean.

Current config forbids duplicate command basenames. A structured command rule requires at least one allowed subcommand.

### Paths

Source model: `FileRule` and `file_ops.paths`.

Each path rule contains:

- absolute canonical path,
- access `r` or `rw`.

UX labels these primarily as `Read only` and `Read & write`, while retaining technical `r` / `rw` detail.

### Services

Source model: `ServiceRule`.

Each service rule contains:

- policy name/key,
- systemd unit,
- one or more allowed actions,
- privileged boolean.

Current allowed service actions are `status`, `start`, `stop`, `restart`, `reload`, `is-active`.

### Capabilities

Source model: enabled boolean entries under `features`, exposed as LocalPolicy capabilities.

Capabilities gate operations such as `exec`, `files`, `services`, `git`, `script_run`, and other feature keys defined by current config/runtime. The UX must consume the authoritative known capability set from implementation context rather than hardcoding an invented universe.

### Limits

Source model: `PolicyLimits`.

Current fields are:

- `max_timeout_seconds`,
- `max_output_bytes`,
- `max_read_bytes`,
- `max_write_bytes`,
- `max_parallel_jobs`,
- `job_cache_size`.

All are positive integers.

## Information architecture

### Global route

Add `Policy` as one top-level panel destination when M5B is implemented.

Primary page title:

`Policy Manager`

Secondary context:

`{host label}` / `{hostname}` and exact `host_id` when useful.

### Host context

The operator edits one host at a time. Host context is persistent at the top of the page and contains:

- display name/label,
- hostname,
- online/reconnecting/offline/disabled/revoked state,
- current config revision,
- base revision when a local draft exists,
- last refresh timestamp,
- read-only/edit capability state.

Changing host while edits are dirty triggers the unsaved-changes guard.

### Policy domains

The five peer domains are:

1. Commands
2. Paths
3. Services
4. Capabilities
5. Limits

Only one editor is expanded as the primary working surface at a time. This avoids a single enormous configuration form.

Domain navigation must be deep-linkable and compatible with browser Back/Forward. The selected host and domain should survive refresh when the final routing architecture permits.

## Page anatomy

Desktop order:

1. page header,
2. host/revision context bar,
3. conflict/degraded/read-only banner when applicable,
4. policy domain navigation,
5. active domain editor,
6. dirty/review action bar when there are local edits.

The page uses natural document scrolling. It does not establish a second global scroll shell.

### Context bar

Compact, one-row on wide desktop and wrapping on smaller widths.

Required content:

- host identity,
- host status,
- `Current revision: N`,
- `Base revision: N` when dirty,
- last refreshed time,
- `Refresh` action when safe,
- read-only/edit state.

Revision is never tucked into a tooltip or secondary detail view.

## Commands UX

### Default view

Use a compact list/table with columns/fields:

- Command
- Allowed subcommands
- Privileged
- Pending change state
- Actions

Command is mono and visually primary.

Allowed subcommands display as concise chips/tokens when present. An unrestricted rule displays `All arguments` only if that wording accurately reflects current domain semantics; otherwise use `No subcommand restriction`.

Privileged is explicit text with a semantic badge; do not rely on a shield icon alone.

### Add command

`Add command` opens an inline editor or compact page-local editor, not a separate wizard.

Fields:

- Command — required text input.
- Restriction mode — unrestricted vs allowed subcommands when supported by implementation.
- Allowed subcommands — repeatable compact values when restriction mode is selected.
- Privileged — explicit checkbox/toggle with helper text.

Validation:

- non-empty command,
- normalize/display basename behavior consistent with backend,
- duplicate command rejected,
- structured rule requires at least one non-empty allowed subcommand.

### Edit command

Inline editing is appropriate because the rule is small and context matters. Enter through an explicit `Edit` button.

- Save updates only the local draft.
- Escape/Cancel restores pre-edit local value.
- Changing `privileged false -> true` is classified as permission expansion/high risk.
- Widening allowed subcommands is permission expansion.
- Narrowing/removing subcommands is permission reduction.

### Remove command

Removal is local until Apply. Row should visibly enter `Pending removal` rather than vanish immediately; provide `Undo` before apply.

Removing a command is not a security expansion, so no second confirmation dialog is needed after Review unless another change in the same batch expands access.

## Paths UX

### Default view

Each row/record shows:

- absolute path,
- access level,
- pending change state,
- actions.

Path uses mono and allows wrapping on narrow screens.

### Add path

Fields:

- Path — required absolute path text input.
- Access — `Read only (r)` or `Read & write (rw)`.

Validation:

- path must be absolute,
- access must be `r` or `rw`,
- UI may flag exact duplicates and obvious overlapping scope for operator awareness but must not claim semantic denial unless backend/domain contract rejects it.

### Risk communication

The UI must explain scope expansion, especially for parent paths.

Examples:

- adding `/opt/app` read-only: expansion,
- changing `/opt/app` `r -> rw`: high-risk expansion,
- adding `/` `rw`: high-risk expansion,
- removing `/var/log` read-only: reduction.

Sensitive/broad path detection is a UX risk classifier, not a replacement for backend authorization.

Suggested broad/sensitive warning candidates for implementation review include `/`, `/etc`, `/home`, `/root`, `/var`, `/usr`, `/opt`, `/srv`, and other organization-specific roots. The final list must be owned by maintained backend/security policy or a shared risk classifier, not duplicated per template.

### Remove path

Mark pending removal and offer Undo before Apply.

## Services UX

### Default view

Compact row/table fields:

- Service key/name,
- Unit,
- Allowed actions,
- Privileged,
- pending change,
- actions.

Actions appear as compact chips in stable order based on the authoritative action list.

### Add/edit service

Fields:

- Name — required.
- Unit — required systemd unit string.
- Actions — multi-select checklist of authoritative supported actions.
- Privileged — boolean with helper text.

Validation:

- non-empty name,
- non-empty unit,
- at least one supported action,
- no unsupported action,
- privileged is boolean.

Risk classification:

- adding a service rule expands access,
- adding an action expands access,
- removing an action reduces access,
- setting privileged `false -> true` is high-risk expansion,
- adding `start`, `stop`, `restart`, or `reload` should be visually differentiated from read-only status actions because they can change service state; exact severity remains domain/security-owned.

No drag/drop action ordering is needed.

## Capabilities UX

### Default view

Use a compact settings list, not cards.

Each row:

- capability key/name,
- concise technical description when maintained documentation exists,
- Enabled/Disabled control,
- effective consequence note when material,
- pending state.

Capabilities remain literal technical names in mono; human explanation is supplementary.

### Safety behavior

Enabling a previously disabled capability is permission expansion.

If enabling a capability activates existing configured rules, Review must call that out explicitly, for example:

`Enabling files will make 4 configured path rules effective.`

Disabling a capability does not silently delete dependent rules. Review states that rules remain configured but inactive if that matches actual domain behavior.

Unknown capability keys returned by authoritative config should remain visible and preserved; the UI must not silently drop them because the frontend does not recognize their friendly description.

## Limits UX

### Default view

Use one compact form grouped by operational meaning, not six cards.

Fields:

- Max timeout — seconds,
- Max output — bytes,
- Max read — bytes,
- Max write — bytes,
- Parallel jobs — jobs,
- Job cache — entries.

Display the raw configured integer plus a human-readable secondary hint for byte fields where useful, for example `262144 bytes · 256 KiB`. The integer remains the source value.

### Validation and risk

All values must be positive integers.

Changing limits can widen resource exposure without adding a formal capability. The diff classifier should therefore distinguish:

- increase in timeout/output/read/write/parallel capacity: `expands operational limits`,
- decrease: `reduces operational limits`.

Not every increase needs danger styling. The review surface must still identify direction. Backend/security policy may classify specific thresholds as high risk later without changing the interaction model.

## Draft model

Edits are local until explicit Apply.

### Dirty state

As soon as any effective local change differs from Base revision:

- show `Unsaved changes`,
- show exact count of changed rules/fields,
- expose `Review changes` as primary,
- expose `Discard changes` as secondary,
- retain `Base revision: N`.

If all edits are reversed back to canonical values, dirty state clears automatically.

No policy auto-save.

## Review changes

`Review changes` is mandatory before Apply.

Review may be an in-page review surface or accessible dialog/drawer, but it must be reusable and cannot be a browser-native confirm.

Required header:

- Host,
- Base revision,
- Current revision if freshly known,
- change count,
- risk summary.

### Diff presentation

Primary diff is semantic, not raw YAML.

Group by domain, then classify each item:

- `Added`
- `Removed`
- `Changed`

Each changed item shows old and new values side by side or stacked with explicit labels.

Each diff item also gets one effect classification where applicable:

- `Reduces access`
- `No access expansion`
- `Expands access`
- `High-risk expansion`
- `Expands operational limits`
- `Reduces operational limits`

Examples:

`Paths · /opt/app · Changed · Read only -> Read & write · High-risk expansion`

`Commands · journalctl · Removed · Reduces access`

`Services · nginx · Actions +restart · Expands access`

`Capabilities · files · Disabled -> Enabled · Expands access`

`Limits · max_parallel_jobs · 1 -> 3 · Expands operational limits`

Raw YAML or canonical JSON diff may be available under an expert disclosure only if implementation can produce it safely. It is not required for M5B UX acceptance.

### Review validation

Review cannot proceed to Apply while local validation errors exist.

If current revision cannot be confirmed because the authoritative source is unavailable, Apply is disabled with an explicit reason.

## Confirmation flow

### No access expansion

Restrictive or neutral changes:

1. operator reviews semantic diff,
2. `Apply policy` is available directly from Review,
3. mutation runs pessimistically.

No second confirmation modal solely for ceremony.

### Permission expansion

Any change classified `Expands access` requires a confirmation dialog.

Dialog content:

- title: `Apply permission expansion?`
- host scope,
- base/current revision,
- compact list/count of expanding changes,
- exact consequence language,
- Cancel,
- `Apply policy` warning-intent action.

Initial focus is Cancel.

### High-risk expansion

Any `High-risk expansion` uses stronger danger framing.

Title:

`Apply high-risk policy change?`

Body explicitly names root/privileged/write scope and states that the change increases what Sentinel_BS can do on that host.

Typed confirmation is not required by default for M5B; it adds friction without evidence that these routine administrative policy edits are catastrophic/irreversible. A later backend/security ADR may raise specific operations to typed confirmation.

### Mixed batch

If a batch contains both restrictive and expanding changes, the strongest expansion level governs confirmation. Review still shows every item separately.

## Apply behavior

Policy mutation is pessimistic.

### Applying

After final confirmation:

- disable duplicate Apply,
- retain review/diff on screen,
- show `Applying policy…`,
- show host and Base revision,
- do not navigate away,
- do not blank data,
- do not fake percentage progress.

The browser must not automatically retry an uncertain mutation.

### Applied

Only after authoritative success:

- show `Applied`,
- show confirmed new revision,
- clear dirty state,
- clear pending-removal markers,
- reconcile/refetch effective policy before returning to idle if backend may normalize values,
- announce success through a polite live region,
- return focus to the revision/applied status region or other logical stable target.

Success copy example:

`Policy applied. Current revision: 12.`

### Failed apply

If the server definitely rejects/fails the mutation:

- keep Review/confirmation context open,
- preserve draft,
- show concise persistent error,
- provide Retry only when safe,
- provide Cancel/return to editor,
- never claim revision changed.

Do not expose raw stack traces, parser internals, credentials, or policy file system paths that are not already intentional operator data.

### Uncertain completion

If a request times out after it may have reached the server, display an uncertain state:

`Apply status is unknown. Checking current policy revision…`

The UI must re-read authoritative state before enabling another Apply. If it cannot establish outcome, keep duplicate mutation blocked and tell the operator to refresh/check state.

## Config revision and conflict model

Revision is the UX concurrency token.

### Normal editing

- Current revision is shown before editing.
- Dirty draft records Base revision.
- Review repeats Base revision.

### Conflict detection

Conflict occurs when authoritative current revision differs from Base revision before Apply or the mutation contract rejects the expected revision.

Conflict banner:

`Policy changed from revision {base} to {current} while you were editing.`

Actions:

- `Compare with revision {current}`
- `Reload current policy`
- `Keep my draft` where this simply preserves local edits without allowing apply.

Apply is disabled.

### Compare behavior

The compare surface shows:

- base policy -> current policy external changes,
- base policy -> local draft changes.

It does not automatically merge security rules.

For M5B, safest resolution is operator-led:

1. inspect what changed externally,
2. reload current canonical policy,
3. reapply desired local edits manually or through a future explicit rebase helper.

Force overwrite is excluded.

## State matrix

### Initial loading

Visual:

- shell + page header available,
- stable host context placeholder,
- compact spinner/status `Loading policy…`,
- editor geometry reserved.

Behavior:

- no mutation controls active,
- no empty state shown prematurely.

### Loaded/idle

Visual:

- current policy,
- host state,
- current revision.

Behavior:

- edit actions available only when authorized and host/policy state allows them.

### Empty

Commands:

`No commands are allowed for this host.`

Paths:

`No file paths are exposed to Sentinel_BS on this host.`

Services:

`No services are manageable on this host.`

Each empty state includes the relevant Add action when editable.

Capabilities show known capabilities disabled instead of blankness.

Limits always have effective values because domain defaults exist.

### Read-only

Visual:

- complete policy remains inspectable,
- a compact `Read only` context note explains why editing is unavailable.

Behavior:

- mutation controls disabled/absent according to authorization policy,
- direct forbidden action returns/represents 403; UI hiding is never the security boundary.

### Dirty

Visual:

- `Unsaved changes · N`,
- pending change markers,
- Base revision,
- Review primary action.

### Refreshing

Background refresh keeps content visible.

If clean, canonical data may update after successful refresh.

If dirty, refresh must not replace local draft. A newer revision switches to Conflict.

### Error

Visual:

- persistent scoped banner,
- `Retry`,
- stale prior content retained read-only when available.

Copy:

`Policy could not be loaded.`

### Applying

Visual/behavior as defined above; all competing mutation controls disabled.

### Applied

Success state includes new revision and remains long enough to understand; do not depend only on a disappearing toast.

### Conflict

Persistent banner + preserved local draft + disabled Apply + compare/reload actions.

## Host state behavior

Online host:

- normal read/edit subject to authorization.

Reconnecting/offline host:

- current stored/effective policy may remain viewable if authoritative data is available,
- editing may remain locally possible only if implementation can safely apply later; M5B default is safer: **do not queue writes**, so Apply is disabled until authoritative connectivity/revision can be checked.

Disabled/revoked host:

- policy remains inspectable when permitted,
- mutation controls default disabled unless domain/backend explicitly supports editing disabled hosts.

The UI must explain the actual block reason instead of a generic disabled button.

## Desktop specification

At widths compatible with existing M5A desktop:

- existing 180px sidebar remains,
- content keeps existing density,
- host/revision context is a compact bordered strip rather than multiple summary cards,
- local domain nav is compact and close to the editor,
- command/path/service list headers may stay sticky only inside a deliberate scroll region; natural document scroll remains default,
- dirty action bar may stick to viewport bottom within content column,
- confirmation dialog width stays compact enough to scan but expands vertically with internal scroll for long diffs.

## Mobile specification

At narrow widths:

- existing M5A global nav behavior remains,
- host context stacks into two/three short lines, with revision always visible,
- policy domain navigation remains horizontally reachable and marks current domain,
- tables either horizontally scroll with obvious overflow or transform into stacked rule records; implementation chooses per domain according to comparison need,
- labels repeat in stacked records,
- Add/Edit/Remove remain text-labeled and touch-friendly,
- sticky action bar must not cover focused inputs or the virtual keyboard,
- confirmation becomes near-full-width with bounded internal content scroll and persistent actions,
- exact diff/risk/revision information is not collapsed away.

Minimum practical target size is 24x24 CSS px, with approximately 44px preferred for important mobile actions.

## Accessibility contract

- Semantic buttons/links/inputs only; no clickable div/span primary interactions.
- Visible focus ring on every interactive target.
- Domain navigation exposes current state and keyboard operation consistent with route links/tabs chosen by implementation.
- Every field has a real label.
- Invalid fields use `aria-invalid` and associated error/help text.
- Dialog has accessible title/description, traps focus when modal, Escape closes when safe, and restores focus.
- Serious expansion confirmation initially focuses Cancel.
- Status/risk is never color-only.
- Revision/status changes announce politely without stealing focus.
- Applied/failed/conflict states have persistent textual equivalents.
- 200% zoom must preserve access to every field and action; two-dimensional scroll is allowed only for genuine dense tables.

## Copy vocabulary

Canonical English technical/product action labels for implementation unless surrounding panel language is intentionally localized consistently:

- Policy
- Policy Manager
- Commands
- Paths
- Services
- Capabilities
- Limits
- Add command
- Add path
- Add service
- Edit
- Remove
- Undo
- Review changes
- Discard changes
- Apply policy
- Cancel
- Refresh
- Reload current policy
- Compare with revision N
- Unsaved changes
- Applying policy…
- Applied
- Read only
- Current revision
- Base revision
- Expands access
- High-risk expansion
- Reduces access
- Expands operational limits
- Reduces operational limits

Do not mix Save/Submit/Update/Apply for the same final policy commit. `Apply policy` is canonical.

## False-affordance rules

- No visible Apply until there are valid reviewed changes.
- No action button without a real backend behavior in the eventual implementation.
- If M5B backend lands in phases, unavailable controls must be absent or clearly disabled with explanation; never fake success client-side.
- No editable-looking fields in read-only mode.
- No “Connected”/“Synced” copy unless authoritative state supports it.

## Security UX invariants

1. UI never grants authority; backend remains source of authorization truth.
2. UI never silently broadens policy through defaults.
3. Newly added rules default to the least powerful valid option that preserves user intent; for example, path access should default to read-only when adding a path unless authoritative product requirements say otherwise.
4. Privileged defaults off.
5. Review exposes every effective expansion.
6. Apply requires exact host and revision context.
7. Dirty state is never auto-saved.
8. Conflict never silently overwrites newer policy.
9. No force overwrite in M5B.
10. Permission expansion uses pessimistic mutation and explicit confirmation.

## Implementation boundaries for CTO chat

The future implementation should preferably extend the existing M5A server-rendered FastAPI/Jinja2/HTMX architecture rather than introduce a new frontend stack.

Likely UX-facing implementation units, subject to CTO/backend design:

- panel route(s) for Policy Manager,
- pure policy view models and semantic diff/risk classification,
- templates/partials for host context, domain editors, diff/review, conflict and confirmation states,
- minimal JS only for dirty-state/unsaved guard/dialog behavior where HTMX alone is insufficient,
- shared CSS extensions mapped to `DESIGN.md`,
- tests for view models, rendering, forms, conflict, keyboard/focus semantics, and responsive contracts.

This document intentionally does not define server mutation endpoint URLs, request payload schemas, storage strategy, file-writing mechanism, agent reload mechanism, or transport changes. Those remain CTO/backend architecture decisions constrained by current Sentinel_BS security model.

## Verification matrix for implementation

### Unit/view-model

- policy domain normalization,
- semantic diff Added/Removed/Changed,
- access expansion/reduction classification,
- privileged/high-risk classification,
- limits direction classification,
- revision/base/current display,
- unknown capability preservation.

### Route/template

- all five domains render,
- empty states,
- read-only state,
- validation errors safely escaped,
- dirty/review state,
- confirmation copy,
- conflict state,
- no raw secrets/errors,
- unique route title.

### Interaction

- add/edit/remove/undo local draft,
- Review blocks invalid input,
- restrictive apply requires no redundant second modal,
- expansion requires confirmation,
- high-risk expansion gets strongest treatment,
- serious confirmation starts on Cancel,
- applying blocks duplicate submit,
- failed apply preserves diff/draft,
- success displays new revision,
- stale revision enters conflict without overwrite,
- unsaved-change guard on host/domain/route navigation as applicable.

### Browser/accessibility

- keyboard-only full flow,
- visible focus,
- modal trap/Escape/focus restore,
- 360–390px mobile width,
- small desktop/laptop,
- short viewport,
- 200% zoom representative flow,
- reduced motion,
- touch/no-hover important controls.

### Static/engineering

- project premium UI audit strict,
- `DESIGN.md` lint,
- `git diff --check`,
- existing Python 3.12/3.13 project suite,
- project-specific panel tests,
- grep changed code for browser dialogs, false affordances, clickable non-semantic elements, missing `novalidate`, and duplicated screen-local contract behavior.

## Acceptance criteria

M5B Policy Manager UX is implementation-ready when:

- `DESIGN.md`, `UX-CONTRACT.md`, and this spec agree,
- Commands, Paths, Services, Capabilities, Limits each have explicit editing/empty/validation/risk behavior,
- desktop and mobile transformations are defined,
- loading/error/read-only/dirty/applying/applied/conflict states are defined,
- config revision is visible and participates in conflict prevention,
- semantic diff is mandatory before Apply,
- permission expansion has explicit confirmation,
- high-risk expansion has stronger confirmation,
- no auto-save/offline queue/force overwrite exists,
- backend/protocol/deploy details remain intentionally outside this UX-only task.
