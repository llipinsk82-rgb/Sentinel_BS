# Sentinel_BS Host-Centric Panel — Design

## Status

Approved direction in chat on 2026-10-03: rebuild the operator panel around the host, taking the proven ergonomic ideas from SentinelX while preserving Sentinel_BS security, review, attestation and rollback semantics. The visual target is the realistic compact dark mockup discussed in chat, but every field and action must map to real Sentinel_BS data or a real existing workflow. No decorative or invented metrics are allowed.

## Goal

Make Sentinel_BS feel like one coherent host-management product instead of a collection of technical modules. The operator should choose a host once and then inspect, operate, edit policy, review activity and recover from changes without repeatedly changing context.

The redesign must remain implementable with the existing stack: FastAPI + Jinja2 + HTMX + local CSS/vanilla JS. No SPA rewrite and no new frontend framework are required.

## Primary operator model

The normal mental model is:

```text
Hosts -> choose host -> inspect / operate / configure / review activity
```

Global navigation becomes:

```text
Sentinel_BS | Hosts | Activity | Settings
```

The current global `Dashboard / Hosts / Jobs / Audit / Operations` split is retired as the primary information architecture. Existing backend concepts may remain, but they are composed into the new operator views.

## Fleet scale and desktop target

The production fleet is small. The primary design target is 4 active hosts with practical headroom for a fifth host. The desktop Hosts screen should display 4-5 host cards comfortably in one page at a normal 1920x1080 desktop viewport without requiring card pagination. At smaller desktop/laptop widths natural document scrolling is acceptable.

The UI must not pretend to be a hyperscale fleet console. No giant KPI dashboard, host search infrastructure or pagination is required for five hosts. A compact filter/search may be added only if it remains useful and unobtrusive.

Current production host names should be used in fixtures and screenshot verification where safe: `blackserv`, `os1`, `os2`, `franek`. Tests may use synthetic IDs but should preserve the same scale.

## Visual direction

Keep the accepted Sentinel_BS dark technical identity, but move from sidebar-heavy admin console to a compact horizontal product shell.

- near-black/navy canvas;
- thin low-contrast borders;
- quiet dark cards;
- off-white primary text;
- muted blue-gray metadata;
- restrained teal accent for selected navigation and safe primary actions;
- green/yellow/red only for semantic status;
- mono for host IDs, digests, versions and technical literals;
- small radii, no glass, gradients, glow, oversized hero cards or decorative charts;
- dense but breathable spacing;
- visible focus and WCAG 2.2 AA contrast.

The target should be reproducible with ordinary CSS. Pixel polish is achieved by spacing, typography, border hierarchy and consistent component geometry, not by generated imagery.

## Global shell

### Header

Persistent top bar:

- Sentinel_BS product name/mark at left;
- `Hosts`, `Activity`, `Settings` as route-backed navigation;
- compact Hub health/release indicator at right when trustworthy data is available;
- authenticated operator identity only if already provided safely by the panel auth boundary; never invent a user profile system.

No persistent left sidebar on desktop after migration.

### Route titles

- `Hosts — Sentinel_BS`
- `{host label} — Sentinel_BS`
- `Activity — Sentinel_BS`
- `Settings — Sentinel_BS`
- `Edit config: {host label} — Sentinel_BS`

## Hosts screen

Route: `/panel/` remains the default landing page and becomes the canonical Hosts view.

Header region shows:

- `Hosts`;
- concise copy explaining this is the enrolled Sentinel_BS fleet;
- online/offline/attention counts derived from real registry state;
- `Enroll a new host` only if an actual supported browser enrollment flow exists at implementation time. Otherwise the control is omitted, not disabled as a fake affordance.

### Host card

Each host is one compact horizontal card with three information bands.

#### Identity/state

Always show:

- status dot + explicit text status;
- display label/hostname;
- host ID in mono secondary text;
- OS/version/architecture when telemetry exists;
- agent version and exact release short SHA when available;
- last seen / telemetry freshness;
- release mismatch/update warning when real comparison data proves it.

#### Resources/control posture

Only truthful current telemetry is shown.

Existing source already provides:

- CPU count, not CPU usage percentage;
- total + available memory;
- total + free storage;
- uptime;
- service health;
- policy config digest;
- command/path/service counts;
- warning count.

Therefore V1 host cards MUST NOT show CPU percentage or CPU sparklines. RAM and disk progress bars are allowed because usage can be derived from total/available values. Operation sparklines are excluded unless the implementation adds a real bounded history source and tests it.

Missing/stale telemetry displays `—` and a stale/unavailable label. Never synthesize numbers.

#### Host actions

Visible safe actions:

- `Open host`
- `Activity`
- `View config`
- overflow `…` for low-frequency lifecycle actions

A host card does **not** expose a direct `Edit config` shortcut. Editability depends on a fresh root-attested Policy snapshot and unresolved-apply state, so editing begins inside the selected host Policy surface after those facts are confirmed.

Do not expose raw `exec`, arbitrary script, delete, revoke or update as primary host-card actions.

Disabled/unavailable actions must have a truthful reason. Prefer omission where authorization forbids knowing the capability; prefer visible disabled state where the host is known but temporarily unable to perform it.

## Host detail

Canonical route remains host-scoped and preserves host context across all peer views.

Local route-backed navigation:

```text
Overview | Operations | Files | Services | Git | Policy | Activity
```

Only tabs/surfaces supported by the host capability set are shown. Capability-derived availability is required; controls must not be universal placeholders that fail later.

### Overview

Shows:

- identity/status/release/policy version header;
- telemetry summary;
- warnings and drift/release mismatch;
- capabilities summary;
- service-health summary;
- policy command/path/service counts;
- recent activity preview.

This is an operator posture page, not a second dashboard.

### Operations

Reuses the existing typed Operations backend and validation. Host selection is removed from the local operator flow because the route already defines the host.

Operations remain grouped by real capability. Mutation confirmation and idempotency semantics remain unchanged. Advanced JSON remains expert-only progressive disclosure.

### Files

Dedicated host-scoped surface over existing `host_read` and `host_edit` capabilities:

- read/stat/list/search;
- write/append/replace/copy/move/delete/chmod/chown/upload only when policy allows them;
- technical path access state is explicit (`Read only`, `Read & write`);
- destructive/mutating actions keep existing confirmations and recovery-backup semantics.

Do not build a fake desktop file manager. This is a bounded operational file surface.

### Services

Dedicated host-scoped view over `host_service`:

- configured service name/unit;
- current known health/state;
- allowed actions;
- status/is-active/is-enabled as safe read actions;
- start/stop/restart/reload only where allowed, with existing mutation confirmation semantics.

### Git

Dedicated host-scoped surface over existing `host_git` typed operations. Keep the current restricted operation set. Do not add checkout/reset/rebase/push merely for UI parity.

### Policy / Config

This is the existing Policy Manager under a clearer host-centric shell.

Primary config view shows the trusted root-attested Policy version and concise human-readable summary.

Edit flow preserves the current domains:

```text
Commands | Paths | Services | Capabilities | Limits | Playbooks | Security | Advanced
```

`Advanced` remains the full authoritative YAML editor and is the closest equivalent to SentinelX `Edit config`, but raw YAML is NOT the default editor.

The mutation contract remains:

```text
Edit draft
-> Review changes
-> semantic diff
-> risk classification
-> explicit confirmation when required
-> Apply
-> root attestation / reconcile
-> durable applied state
-> rollback review when available
```

No auto-save. No blind overwrite. No bypass of Cloudflare owner auth, CSRF, origin checks, expected digest, attestation or risk gates.

### Activity

Host Activity combines the operator-facing parts of Jobs and Audit into one chronological view while keeping the existing backend stores intact.

Each event row should communicate:

- time;
- operation;
- result/status;
- duration when meaningful;
- actor/source;
- job/correlation ID when available;
- expandable safe detail/output.

A job and its audit evidence should be visually associated when IDs permit it, but the implementation must not fabricate joins.

## Global Activity

Route: `/panel/activity`.

This replaces Jobs and Audit as separate primary navigation destinations.

Top summary may show factual counts such as operations, failures and currently running jobs for the bounded queried window. No decorative analytics without a real query source.

Controls:

- All / failures-only filter;
- host filter;
- operation filter;
- bounded result limit or server pagination when required by the existing store;
- text search only if implemented against a real supported field set.

Rows use the same shared Activity presentation as host Activity. Host Activity is simply scoped by host, not a separately designed component.

The old `/panel/jobs` and `/panel/audit` routes may remain temporarily as compatibility/deep-link routes during migration, but they are not primary navigation after cutover.

## Settings

Settings must contain only real system-level concerns. Initial acceptable content:

- Hub version and exact running release;
- Policy Manager mode/status;
- panel/auth mode displayed without secrets;
- lifecycle/release status that already exists safely;
- enrollment controls only if a supported browser workflow exists;
- product/about/build metadata.

No placeholder preference toggles, fake accounts, billing, theme switch or imaginary integrations.

If implementation discovery shows Settings has too little useful content, the route may ship as a compact `System` page but the top-level label remains a deliberate product decision documented in `UX-CONTRACT.md`.

## Information hierarchy and card density

A five-host desktop view is the main geometry target. Host cards should be approximately 130-170 px tall depending on warnings and actions; avoid giant empty regions. Use a shared grid so identity, resources and control posture align vertically across cards.

The host name/status must dominate. Technical IDs and version details are secondary. Warnings should be visible without making every healthy host look alarming.

Long IDs and hostnames wrap or expose copy/detail affordances; do not truncate critical identifiers into ambiguity.

## Responsive behavior

### Desktop

- top navigation stays visible;
- host cards use horizontal multi-column layout;
- 4-5 cards should fit naturally at 1920x1080 under normal browser chrome where practical;
- detail tabs are route-backed links.

### Tablet/narrow desktop

- host cards collapse secondary columns before they become unreadable;
- metadata wraps;
- no hidden actions;
- natural document scroll.

### Mobile

- top navigation becomes an accessible compact drawer or horizontally manageable route strip using the existing app shell capability;
- host cards stack fields vertically;
- actions remain explicit and touch-sized;
- Activity uses stacked records or horizontal table only where comparison requires it;
- Policy domain navigation remains fully reachable;
- no security/revision/risk information disappears.

## Data truth contract

The redesign must be driven by current authoritative data and existing capabilities.

- Registry owns host state.
- Agent telemetry owns OS, architecture, CPU count, memory, storage, uptime, release and config summary.
- Jobs store owns operation execution state/output.
- Audit store owns redacted operator evidence.
- Policy Manager owns authoritative config, trusted policy digest, semantic diff, risk, apply and rollback state.

The frontend may derive safe display values such as RAM/disk used percentage from current totals, but it may not invent unavailable history, percentages, identity, geolocation or workload metrics.

## Security and high-risk behavior

This redesign changes navigation and presentation, not authorization semantics.

- UI visibility is never an authorization boundary.
- Existing Cloudflare Access panel verification remains authoritative.
- Existing Policy Manager owner/CSRF/origin/signature/digest gates remain intact.
- Mutations remain pessimistic.
- No duplicate submit.
- Unknown apply outcomes stay unknown until reconciled.
- Serious actions keep app-owned confirmation; no browser `confirm()`.
- Secrets and raw sensitive payloads are never introduced into activity/history views.
- Revoke/decommission/update remain separated from routine quick actions.

## Implementation strategy

This is a controlled frontend information-architecture migration, not a backend rewrite.

1. Update durable `DESIGN.md` and `UX-CONTRACT.md` to make host-centric navigation canonical.
2. Add/adjust pure panel view models for host cards, host-scoped navigation and unified Activity.
3. Build the new global shell and Hosts screen using current data.
4. Reframe Host Detail around route-backed host subviews while reusing existing operation/policy logic.
5. Build unified Activity presentation and compatibility redirects/links.
6. Add Settings/System from real existing Hub state only.
7. Remove obsolete primary navigation only after replacement routes pass tests.
8. Keep backend operation, policy, security and lifecycle contracts unchanged unless a verified frontend requirement exposes a real missing read model.

## Files expected to change

Primary likely files:

- `DESIGN.md`
- `UX-CONTRACT.md`
- `hub/sentinel_bs_hub/panel/routes.py`
- `hub/sentinel_bs_hub/panel/views.py`
- `hub/sentinel_bs_hub/panel/templates/base.html`
- `hub/sentinel_bs_hub/panel/templates/dashboard.html`
- `hub/sentinel_bs_hub/panel/templates/host_detail.html`
- new/renamed host/activity/settings templates and partials as needed
- `hub/sentinel_bs_hub/panel/static/panel.css`
- `hub/sentinel_bs_hub/panel/static/panel.js`
- panel/view/policy integration tests

Backend Agent/MCP protocol files should not change for this redesign unless implementation proves a truthful display requirement cannot be satisfied otherwise.

## Verification

Implementation is not complete until all of the following are proven:

1. Existing full project tests remain green on supported Python versions.
2. New route/view/template tests cover Hosts, selected host, Activity and Settings/System.
3. Existing Policy Manager review/apply/rollback tests remain green.
4. Existing operations/lifecycle/auth tests remain green.
5. `git diff --check` passes.
6. Premium UI strict audit passes after `DESIGN.md` and `UX-CONTRACT.md` are reconciled.
7. Keyboard navigation and focus-visible behavior are checked.
8. 1920x1080 desktop screenshot shows the real 4-host fleet compactly and matches the approved target geometry/style.
9. One narrow desktop/mobile viewport is checked.
10. Loading, stale telemetry, offline host, warning host, unavailable capability, mutation failure and conflict states are exercised.
11. No fake telemetry, fake actions or placeholder Settings controls are present.
12. Production deployment occurs only after exact-source tests/build pass and a rollback SHA/archive is recorded.

## Acceptance criteria

The redesign is accepted when:

- the operator lands directly on Hosts;
- the real 4-host fleet is readable at a glance and the layout has headroom for a fifth host;
- choosing a host once preserves host context across Overview/Operations/Files/Services/Git/Policy/Activity;
- global Activity replaces the need to mentally combine Jobs + Audit;
- Policy Manager keeps the existing semantic diff, risk, apply, attestation and rollback guarantees;
- the finished production screenshot is visually consistent with the approved realistic mockup rather than merely “functionally similar”;
- every displayed metric/action is traceable to real Sentinel_BS data/capability;
- Sentinel_BS security boundaries are not weakened for UX convenience.

## Explicit non-goals

- React/Vue/Svelte migration;
- fake real-time charts;
- hyperscale fleet features for hundreds of hosts;
- raw terminal emulator;
- broadening Agent command/file/service policy for UI convenience;
- copying SentinelX branding or proprietary visual assets;
- redesigning MCP schemas;
- retiring SentinelX before the separate M7.9 SentinelX-off acceptance gate.
