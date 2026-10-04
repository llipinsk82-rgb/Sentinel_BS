# Sentinel_BS UX Contract

## Product contract

Sentinel_BS is a small-fleet operations console for the BlackServ environment. The operator should be able to understand the fleet, inspect activity, edit a host configuration and reach specialist tools without navigating a large admin suite.

The UI is intentionally simple; security is not. Backend authorization, Policy enforcement, root attestation, audit and rollback remain authoritative.

Operational timestamps remain UTC. Technical names, IDs, paths, config keys, commands and status values remain literal. Accessibility target is WCAG 2.2 AA baseline for keyboard/focus, semantics, contrast, zoom/reflow and screen-reader naming.

## Canonical navigation

Persistent global navigation is exactly:

`Hosts | Activity | Settings`

There is no persistent host-local navigation row and no Policy-domain tab row.

Canonical user-facing routes:

| Surface | Route | Contract |
|---|---|---|
| Hosts | `/` | compact small-fleet cards using truthful registry/telemetry state |
| Activity | `/activity` | one chronological operator list |
| Settings | `/settings` | real, non-secret Hub/panel facts only |
| Host Activity | `/hosts/{host_id}/activity` | same Activity list filtered to one host |
| View config | `/hosts/{host_id}/config` | read-only annotated full config |
| Edit config | `/hosts/{host_id}/config/edit` | one annotated YAML editor when mutation is allowed |
| Host details | `/hosts/{host_id}` | compatibility/low-frequency host and lifecycle surface |
| Operations | `/hosts/{host_id}/operations` | specialist tool reached from overflow |
| Files | `/hosts/{host_id}/files` | specialist tool reached from overflow |
| Services | `/hosts/{host_id}/services` | specialist tool reached from overflow |
| Git | `/hosts/{host_id}/git` | specialist tool reached from overflow |

Legacy GET `/policy/{host_id}/{domain}` routes redirect to canonical Edit config. `/policy` redirects to the first host's canonical Edit config. Legacy mutation endpoints remain the backend review/apply mechanism and are not promoted as navigation.

## Hosts contract

Each host card presents real host identity/status plus truthful release, last-seen, telemetry freshness, resource and reported-config facts where available.

Primary card actions are:

- `Activity`
- `View config`
- `Edit config` only when the Policy backend allows the edit flow
- native `…` overflow

`Open host` is not a primary peer action. Raw exec/script/service mutation, update, revoke or delete are never direct fleet-card actions.

Overflow may expose:

- `Operations` when the host advertises `exec` or `script_run` and the Operations backend exists;
- `Files` for `files`;
- `Services` for `services`;
- `Git` for `git`;
- `Host details` always as a compatibility surface;
- low-frequency `Manage host` when lifecycle support exists.

Overflow capability checks prevent dead links; they do **not** grant permission. Specialist routes still enforce trusted Policy/owner/CSRF/Origin rules.

## Config contract

### One semantic document

View/Edit config represents the complete authoritative `AgentConfigV1`, not a parallel frontend model. The editor contains exactly one `textarea[name="desired_config_yaml"]`.

The rendered YAML is deterministic and organized by commented section markers. Comment-only examples are inert. Removing `#` from a valid example makes it part of the submitted YAML and therefore subject to the same strict `AgentConfigV1` validation and review process as every other field.

There are no primary Commands/Paths/Services/Capabilities/Limits/Playbooks/Security/Advanced editor tabs and no structured rule add/remove frontend.

### Editing states

- **View:** annotated YAML is read-only.
- **Editable:** owner sees the textarea, `Review changes` and `Cancel`.
- **Non-owner / Policy disabled / incompatible host / reconciliation hold:** page remains readable but exposes no working YAML mutation form; the reason is visible.
- **Dirty:** input/change marks local config dirty, clears stale review/validation fragments and activates an app-owned leave guard.
- **Validation error:** draft remains in the textarea; concise safe error is shown inline.
- **Review:** semantic diff, trusted base/desired digest and risk classification are shown before apply.
- **Applying:** pessimistic; duplicate mutation is not treated as success.
- **Applied:** only after backend confirmation/root attestation; trusted Policy version updates.
- **Conflict/unknown:** no success claim; local evidence remains available and apply is blocked/reconciled using the existing backend workflow.

No auto-save and no force overwrite exist.

### Validation behavior

`parse_config_yaml()` / `AgentConfigV1.model_validate()` remain the semantic authority. Duplicate YAML keys and input greater than the configured 1 MiB limit fail closed.

HTMX invalid-config review returns an inline 422 validation fragment and retargets only the validation region; the textarea is not replaced, preserving the operator draft. Unsafe submitted text is not echoed as HTML.

Non-HTMX callers retain the established `422 invalid config` contract.

## Review/apply safety contract

UI simplification must not weaken any of these controls:

1. authenticated/authorized owner check for mutation;
2. exact Origin verification;
3. CSRF verification;
4. full validated `AgentConfigV1` review;
5. root-attested full `config_digest` as trusted Policy version/CAS base;
6. semantic diff and risk classification;
7. explicit app-owned confirmation for expansion/high-risk expansion;
8. initial confirmation focus on `Cancel` for serious risk;
9. no blind retry when outcome is unknown;
10. durable audit/reconciliation/rollback behavior.

`config_revision` may be shown separately as runtime telemetry but never as the Policy security authority.

Native browser `confirm()`, `prompt()` and `alert()` are forbidden.

## Activity contract

Global and host-scoped Activity use the same chronological list. Primary row fields are time, operation, host, status/result, duration and actor/source context. Technical evidence is deferred to an expandable disclosure and may contain the real source, job ID, correlation ID, argument summary and escaped stdout/stderr.

Jobs/Audit backend stores and provenance logic do not change. Job/audit evidence may be paired only using real job/correlation evidence; ambiguity stays unpaired. Failed rows and truncated output remain explicit.

Activity does not invent KPIs, histories or charts.

## Specialist tool contract

Operations/Files/Services/Git remain focused compatibility surfaces. Host selection is fixed by the scoped route. They keep existing typed controls, trusted-Policy scope, confirmation requirements and audit path.

A specialist page shows the host identity/current tool and a clear `Back to Hosts` link. It does not render a seven-item local host tab bar.

Host lifecycle update/revoke stays on host details with stable `#lifecycle` and `#decommission` anchors when the corresponding forms exist. Existing owner/CSRF/Origin/exact-confirmation gates remain unchanged.

## Truthful-data contract

The UI does not invent telemetry.

- CPU is a count unless a real utilization metric is present.
- RAM/disk percentages may be derived only from current total/free telemetry.
- stale online telemetry is explicitly labeled stale and telemetry-derived card values are withheld where the existing freshness contract requires it;
- offline retained telemetry is labeled last-known;
- missing data remains unknown.

Reported config digest on a host card is labeled as reported telemetry and is not presented as a fresh root-attested Policy version.

## Responsive and keyboard contract

Hosts, Activity and Settings remain reachable at narrow widths. Host cards may stack; actions and overflow may not disappear. Config metadata, risk, trusted digest and review/apply actions remain reachable on mobile.

The YAML editor uses natural page scrolling. Technical IDs/paths wrap or expose full values without hover-only interaction.

Every interactive control is keyboard reachable with visible focus. Native `<details>/<summary>` is preferred for overflow/evidence. App-owned dialogs preserve focus semantics and serious confirmation starts on `Cancel`.

## Feedback and resilience

Background refresh failure uses a non-modal warning and does not blank working content. Dirty config navigation is guarded in-app and by `beforeunload` as a final browser leave safeguard.

Mutation strategy is pessimistic. Never display `Applied` merely because a request was submitted or because the client believes the document is valid. Conflict and uncertain outcomes remain durable until the trusted backend state is known.

No production mutation is permitted as part of visual/spec verification alone.

## Verification contract

A release candidate is not accepted until automated evidence covers:

- canonical Hosts/Activity/Settings shell;
- canonical View/Edit config routes and legacy Policy redirects;
- one YAML editor only, deterministic annotated config and strict parser behavior;
- non-owner/disabled/legacy/reconciliation read-only states;
- exact Origin/CSRF/owner mutation rejection;
- semantic review/diff/high-risk confirmation/apply/rollback contracts;
- app-owned dirty guard and no native browser confirmation primitive;
- capability-derived overflow without direct card mutations;
- no permanent host-local or Policy-domain tab navigation;
- Activity provenance, escaping and truncation;
- lifecycle compatibility/safety gates;
- stale/missing telemetry truthfulness;
- package/local-asset/CSP contracts;
- full supported Python test suites, dependency check, deterministic release and strict manifest verification.

Owner-browser visual acceptance of the live Hub canary is a separate release gate. Plain `/go` is not visual acceptance for fleet rollout.
