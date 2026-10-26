---
version: alpha
name: "Sentinel_BS"
description: "Small-fleet operations console inspired by SentinelX simplicity: truthful host cards, one YAML config editor, and explicit safety gates."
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
components:
  topNav: {}
  hostCard: {}
  overflowMenu: {}
  configEditor: {}
  activityRow: {}
  statusPill: {}
  button: {}
  dialog: {}
  banner: {}
  diffPanel: {}
---

# Sentinel_BS Design System

## North star

Sentinel_BS is a private console for a fleet of roughly four to five hosts. Its UI follows the useful part of SentinelX: **few surfaces, obvious actions, one clear working area, no dashboard theatre**. The panel should look like an operator tool, not an enterprise suite assembled from every backend capability.

The product remains technically powerful because the backend retains Operations, Files, Services, Git, Policy review/apply, audit, lifecycle and recovery. The frontend deliberately exposes those capabilities only when they help the current task.

## Global information architecture

Persistent navigation is exactly:

`Hosts | Activity`

There is no persistent host-local tab strip. In particular, the normal UI does **not** show a permanent `Overview / Operations / Files / Services / Git / Policy / Activity` row.

The normal path is:

`Hosts -> select a host in the fleet -> inspect its details in the same right-hand pane -> View/Edit config or Activity when needed`

### Hosts

Hosts is the landing page and primary fleet view. Each host is one compact truthful card/row containing only real registry or fresh telemetry facts. Primary actions are:

- `Activity`
- `View config`
- `Edit config` when the Policy backend makes editing available
- `…` for low-frequency lifecycle actions

Host details are embedded below the resource summary in the selected host's right-hand pane; the primary actions beside the host identity are `Host details`, `View config` and (for the authorized owner) `Edit config`. A separate legacy host-detail URL may remain for compatibility and admin confirmations, but the normal read-only overview does not require leaving the fleet.

The native overflow menu exposes only real low-frequency lifecycle actions: `Restart agent`, `Update agent` when available, and `Revoke host`. Operations, Files, Services and Git remain backend/MCP capabilities for ChatGPT and are not normal product navigation.

### Config

Config is the main host-configuration experience.

Canonical routes are:

- `/hosts/{host_id}/config` — read-only View config
- `/hosts/{host_id}/config/edit` — Edit config when allowed

The editor is intentionally **one large annotated YAML document** representing the complete `AgentConfigV1`. This replaces the former Commands/Paths/Services/Capabilities/Limits/Playbooks/Security/Advanced tab set.

The document uses deterministic section headings such as:

- `# COMMANDS`
- `# FILE ACCESS`
- `# SERVICES`
- `# FEATURES`
- `# LIMITS`
- `# PLAYBOOKS`
- `# SECURITY`

Useful optional examples are commented with `#`. Removing the comments makes a valid example part of the submitted semantic config; leaving comments intact changes nothing.

The config page has one decision path: edit YAML -> `Review changes` -> semantic diff/risk review -> explicit Apply when permitted. `Cancel` is visually secondary. There is no auto-save.

### Activity

Activity is one chronological operator list, not a second dashboard. The primary row emphasizes time, operation, host, result, duration and actor. Job/correlation IDs, args, stdout/stderr and other evidence live inside an expandable `Technical details` disclosure.

Jobs and Audit storage/provenance are unchanged. Rows may be associated only by real job/correlation evidence.

### Internal operator capabilities

Operations, Files, Services and Git remain backend/MCP primitives for ChatGPT but are not linked from the normal product UI. Existing compatibility routes may remain temporarily while they retire.

Low-frequency restart/update/revoke controls remain focused host actions reached from overflow. They are never direct host-card destructive mutations.

## Visual language

Dark navy/charcoal surfaces, thin neutral borders and compact spacing are canonical. Green/amber/red are status and risk accents only.

Do not use:

- oversized gradients or glass effects; subtle navy/teal surface gradients are allowed when they strengthen depth without reducing density;
- large hero KPI cards;
- decorative charts or fake history;
- colored whole-card backgrounds for ordinary online state;
- icon-only destructive actions;
- multiple nested navigation bars;
- fake CPU utilization, fake 24h statistics or synthesized telemetry.

CPU is a count unless a real utilization source exists; never show invented CPU utilization. RAM/disk percentages may be derived only from current total/free telemetry. Display RAM and disk with matching compact radial indicators, threshold colors green below 75%, amber 75–89%, coral from 90%, and readable numeric values. Missing or stale values remain explicitly unknown/stale.

## Typography and technical data

Body/control copy uses the sans stack. IDs, digests, release IDs, commands, paths and YAML use the mono stack. Technical values must remain selectable and must wrap or expose their full value without hover-only discovery.

Titles stay compact. The hierarchy comes from spacing, weight and borders rather than oversized typography.

## Interaction rules

One primary decision per region. Safe navigation uses standard high-contrast/secondary buttons. Mutations are never hidden behind a generic `Save`.

Config editing uses:

- `Review changes`
- `Cancel`
- semantic review/diff
- `Apply policy` only from the review surface
- app-owned high-risk confirmation with initial focus on `Cancel`
- app-owned dirty-navigation guard

Native browser `alert()`, `confirm()` and `prompt()` are forbidden.

Review/apply security is not simplified with the UI. The following remain mandatory:

- Cloudflare Access owner authorization where required;
- CSRF validation;
- exact Origin validation;
- strict `AgentConfigV1` parsing/validation;
- root-attested full `config_digest` as the trusted Policy version;
- compare-and-swap conflict handling;
- semantic risk classification;
- explicit high-risk confirmation;
- uncertain-outcome reconciliation;
- audit evidence and rollback.

A runtime `config_revision` is telemetry, not the trusted Policy/CAS authority.

## Config validation and failure states

The textarea is the operator's draft. Invalid YAML, duplicate keys, oversized input or schema-invalid values fail closed.

For HTMX review failures, inline validation updates without replacing the textarea, so the exact draft remains available for correction. Raw parser exceptions and unsafe input are never reflected as HTML.

For non-HTMX callers, the existing HTTP error contract remains intact.

A successful review does not mean applied. An applied state is shown only after the existing backend flow confirms the expected root-attested digest.

## Responsive behavior

The same three global destinations and every required action remain reachable on mobile. Host cards stack rather than hiding data. Overflow remains keyboard/touch reachable. The YAML editor uses natural document scrolling and a practical minimum height; it must not be trapped inside a viewport-height shell.

Risk, trusted Policy version, runtime revision and validation state must remain visible at narrow widths. No safety information disappears to achieve a compact layout.

## Accessibility

Keyboard focus must remain visible. Native disclosure controls are preferred for simple overflow/evidence interactions. Dialog focus is managed by the app; serious confirmation starts on `Cancel`. Status must never be communicated by color alone. All controls have text or accessible names.

## Do / Don't

**Do** keep Hosts simple, use one YAML config surface, keep specialist capabilities behind ChatGPT/MCP rather than normal navigation, preserve exact semantic review evidence, and distinguish fresh telemetry from stale/unknown data.

**Don't** reintroduce Policy-domain tabs, permanent host tabs, card-level raw mutations, auto-save, force overwrite, fake telemetry, or a separate frontend schema that diverges from `AgentConfigV1`.
