---
version: alpha
name: "Sentinel_BS"
description: "Compact technical operations console for controlling and observing Sentinel_BS hosts without obscuring risk, state, or provenance."
colors:
  background: "#0D1117"
  surface: "#11161D"
  surfaceRaised: "#141A22"
  surfaceMuted: "#151C25"
  border: "#252E39"
  borderStrong: "#303B48"
  text: "#E8EDF3"
  textMuted: "#8F9BAA"
  textSubtle: "#7D8CA0"
  focus: "#DFE8F3"
  successBg: "#153526"
  successBorder: "#285F47"
  warningBg: "#3C321B"
  warningBorder: "#7B6530"
  dangerBg: "#3B2025"
  dangerBorder: "#743B42"
  neutralBg: "#292E36"
  neutralBorder: "#545B66"
typography:
  sans:
    fontFamily: "Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
  mono:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
rounded:
  sm: "0.4375rem"
  DEFAULT: "0.5rem"
  md: "0.625rem"
spacing:
  page: "1.75rem"
  section: "1.25rem"
  controlGap: "0.625rem"
  compactCellY: "0.625rem"
components:
  topNav: {}
  hostCard: {}
  activityRow: {}
  statusPill: {}
  dataTable: {}
  field: {}
  button: {}
  dialog: {}
  banner: {}
  diffPanel: {}
---

# Sentinel_BS Design System

## Overview

### Creative North Star

Sentinel_BS should feel like a well-engineered cockpit from a premium technical product: dense enough for an operator, quiet enough to scan under pressure, and explicit whenever an action changes capability or privilege. The visual shorthand is **“BMW, not Boeing”**: precise instrumentation and strong hierarchy without walls of gauges, ornamental dashboards, or controls that compete for attention.

### Product context and register

- **Audience and primary job:** owner/operator and trusted technical administrators managing Sentinel_BS hosts, jobs, audit history, and policy configuration.
- **Target market(s):** internal BlackServ infrastructure; this is not a public consumer surface.
- **Locale and language policy:** current shell may contain Polish operator copy and English technical nouns. Technical identifiers, command names, systemd unit names, paths, capability keys, status values, and config keys remain verbatim. Product copy should be concise Polish where the operator is making a decision.
- **Usage scene:** frequent desktop administration with occasional mobile inspection and bounded corrections. Operators may be under incident pressure; visual ambiguity is a safety defect.
- **Register:** product/admin. Brand expression is subordinate to task clarity.
- **Memorable signature:** compact dark technical surfaces with mono identifiers and highly legible risk-state framing.
- **Restraint:** no decorative gradients, oversized cards, chart-first dashboards, glass effects, ornamental shadows, or animated chrome.
- **Anti-references:** aircraft-style control walls, generic SaaS “card soup”, wizard-heavy cloud consoles, and security products that hide important consequences behind icon-only controls.
- **Token ownership/runtime mapping:** the existing runtime CSS in `hub/sentinel_bs_hub/panel/static/panel.css` remains canonical for M5B implementation. This file mirrors the accepted M5A visual system and defines the intended Policy Manager extension. If a system token changes during implementation, CSS and this file must change in the same commit.

## Colors

Sentinel_BS is dark-first. Hierarchy comes from small tonal steps and borders, not heavy elevation.

- `background` is the page canvas.
- `surface` and `surfaceRaised` separate navigation, tables, forms, and dialogs.
- `surfaceMuted` supports table headers and read-only metadata.
- `border` is the default structural separator; `borderStrong` is reserved for active controls and important boundaries.
- `text`, `textMuted`, and `textSubtle` define three text levels. Important risk copy must never use the subtle level.
- Success, warning, and danger colors are semantic only. They always appear with text/icon/shape, never as color-only communication.
- Permission expansion uses **warning** as its base state; clearly privileged or broadly scoped expansion may escalate to **danger** inside the confirmation surface.
- Permission reduction is neutral or informational unless it is expected to interrupt critical operation.
- Keyboard focus uses `focus` and must remain visible against every interactive surface.

## Typography

Body and control text use the existing sans stack. Technical values use the mono stack.

- Page title: compact, approximately the current M5A `1.65rem` scale.
- Section headings: around `1rem`, semibold/bold, no oversized marketing hierarchy.
- Tables and policy lists: dense `0.80–0.86rem` text.
- Labels and metadata: `0.70–0.76rem`, with uppercase only for short structural labels such as `CURRENT REVISION`.
- Commands, paths, units, capability keys, revision IDs, job IDs, and literal config values use mono.
- Long paths and identifiers wrap or expose a full-value detail affordance. Do not rely on hover-only tooltips.

## Layout

Desktop uses a compact persistent top navigation with `Hosts`, `Activity`, and `Settings`. The landing surface is the small-fleet Hosts view; choosing a host establishes context for `Overview`, `Operations`, `Files`, `Services`, `Git`, `Policy`, and `Activity`. The shell must remain practical for 4-5 hosts at 1920x1080 without pretending to be a hyperscale console.

Host cards expose only truthful current/last-known registry and telemetry facts. CPU is a count unless a real utilization source is added; RAM/disk usage bars may be derived from current total/free values. Missing or stale telemetry is explicit and never synthesized.

The Policy Manager page uses three vertical bands inside the selected-host shell:

1. **Context bar** — host identity, connectivity/state, current config revision, last refresh, and page-level actions.
2. **Policy navigation** — Commands, Paths, Services, Capabilities, Limits. On desktop this is a compact horizontal segmented/tab-like route navigation or narrow local rail; implementation should choose the smallest option that preserves deep links and route state.
3. **Single active editor** — one policy domain at a time, with current rows and local pending edits. The user should never face five full forms at once.

Desktop content width should stay compatible with existing M5A tables. Use natural document scrolling; do not introduce page-level `100vh`/`overflow:hidden` just to contain a table.

Mobile transforms the global top navigation into an accessible compact navigation pattern and local host/policy navigation into a horizontally scrollable route row or compact select only if authored consistently. Host cards and policy rows stack when comparison is not essential; command/service/action matrices may keep horizontal scroll where relationships matter. No field, action, revision, scope, or risk signal may disappear on mobile.

The apply/review action area may be sticky on desktop while the active editor is dirty, but it must not obscure focused content and must become flow-based/static when the mobile virtual keyboard is open.

## Elevation & Depth

Flat by default. Use border and tonal contrast before shadow.

- Sidebar, tables, editor panels, banners, and diff regions use border-separated surfaces.
- Dialogs may use a modest overlay plus one raised surface.
- Sticky review/apply bars require an opaque background and top border; they must not look like floating marketing cards.
- No glass blur, glow, neon outlines, or decorative shadow stacks.

## Shapes

- Standard controls: `DEFAULT` radius.
- Larger panels/dialogs: `md` radius.
- Status pills are fully rounded only because they encode state; normal buttons are not pills.
- Table cells and list rows remain rectangular inside a rounded outer frame.
- Risk banners use the same radius family as existing cards; risk is communicated by semantic border/background and wording, not exaggerated shape.

## Components

### Foundational visual states

All interactive components support default, hover, focus-visible, active, disabled, busy, error, and read-only where relevant.

- Busy state reserves dimensions and does not shift the label.
- Disabled controls use real disabled semantics and include a visible reason when the action is unavailable due to host state, stale revision, validation, or applying/conflict state.
- Background refresh never blanks working content. Existing content remains visible with a compact degraded/stale indicator.
- Loading regions reserve stable geometry. Skeletons are not required.

### Buttons and actions

- One primary decision per region.
- Primary safe action: high-contrast light button matching M5A.
- Secondary actions: outline/ghost.
- Permission expansion confirmation: warning emphasis; privileged/broad expansion uses danger emphasis inside confirmation only.
- Removal/restriction actions remain neutral/outline unless they are operationally disruptive.
- Use explicit verbs: `Review changes`, `Apply policy`, `Discard changes`, `Reload revision`, `Add command`, `Add path`, `Add service`.
- Never use generic `OK`, `Submit`, or icon-only destructive actions.

### Navigation and data display

- Global navigation is `Hosts`, `Activity`, `Settings`; legacy Jobs/Audit/Operations routes may remain only as compatibility/deep-link surfaces.
- Host-local navigation is capability-derived: `Overview`, `Operations`, `Files`, `Services`, `Git`, `Policy`, `Activity`.
- Current global and local routes are visibly marked.
- Policy domain navigation is deep-linkable and preserves the selected host.
- Tables use semantic HTML and visible horizontal overflow where needed.
- `config revision` is first-class metadata: always visible near host identity and again in the review/apply surface.
- Diff uses a dedicated compact panel with Added / Removed / Changed grouping. Raw YAML is optional diagnostic detail, never the primary diff.

### Forms and overlays

- Product forms use `novalidate`; validation is app-owned.
- Native text inputs and numeric inputs are preferred for simple fields. Native select is acceptable only where platform-owned popup behavior is acceptable; otherwise use an established accessible authored select in a future shared primitive.
- Permission-changing confirmation uses an app-owned dialog, never browser `confirm()`.
- Serious permission expansion opens with focus on `Cancel`, not `Apply`.
- Mutation failure stays in the review/dialog context; do not close and then show a transient toast.
- Success may use a compact inline status and/or toast, but the new revision displayed on the page is the durable proof.

### Iconography

No new icon library is required for M5B. Text labels are mandatory for core policy actions. If icons are introduced later, use a single simple outline family and keep icons supplementary.

### Motion

Motion is functional only: short state transitions and dialog appearance. No continuously animated status. Respect reduced motion. Applying state may use a small indeterminate indicator, not fake percentage progress.

### Content and data visualization

Policy UX uses direct technical language:

- `Privileged` means root/helper execution context; do not euphemize it.
- `Read only` / `Read & write` instead of abstract permission codes in primary copy; retain `r` / `rw` as technical secondary text.
- `Expands access` and `Reduces access` are explicit diff classifications.
- Limits always show units (`seconds`, `bytes`, `jobs`).
- Risk explanations name the exact rule and host scope.

## Do's and Don'ts

- **Do:** keep one policy domain active at a time and make the current host + revision impossible to miss.
- **Do:** show the exact diff and risk classification before any apply.
- **Do:** preserve readable current policy while refresh/apply work is pending.
- **Do:** keep technical literals copyable/selectable and visually distinct in mono.
- **Don't:** expose raw YAML as the default editor.
- **Don't:** auto-save policy changes.
- **Don't:** hide permission expansion inside a generic Save button.
- **Don't:** use five dashboard columns of cards when a compact list/table communicates the same information better.
- **Don't:** let mobile hide actions, revision, scope, or risk information.
