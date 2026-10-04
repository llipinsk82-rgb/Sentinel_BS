# Sentinel_BS HANDOFF — 2026-10-04 SentinelX-style simplification

## Current decision

Owner rejected the current tab-heavy Sentinel_BS UI as too complex and selected the supplied SentinelX screenshots as the interaction reference. The redesign target is simplicity, not a branding clone.

Canonical user-facing target:

- global navigation: `Hosts | Activity | Settings`
- small-fleet Hosts landing page for ~4–5 hosts
- host primary actions: `Activity | View config | Edit config | …`
- no permanent `Overview / Operations / Files / Services / Git / Policy / Activity` host tab bar
- specialist Operations/Files/Services/Git remain available under overflow/deep links
- no visible Policy-domain tab bar (`Commands / Paths / Services / Capabilities / Limits / Playbooks / Security / Advanced`)
- canonical config editing is one large annotated YAML document
- each config domain has deterministic commented `# Example` blocks that become active only when uncommented and valid
- review/apply still uses the existing strict `AgentConfigV1`, semantic diff/risk, root-attested `config_digest`, owner/Origin/CSRF, high-risk confirmation, conflict handling, reconciliation, audit, and rollback
- no direct production edit bypass, no auto-save, no force overwrite, no fake telemetry/history/KPI

## Approved design

Spec:

`docs/superpowers/specs/2026-10-04-sentinelx-simple-panel-redesign.md`

The written design was approved by the owner in chat on 2026-10-04.

Design/spec commit lineage before planning included `1a7351ccdf1c35f405f58128ed95ff0ab9fd7bfc`.

## Implementation plan

Plan:

`docs/superpowers/plans/2026-10-04-sentinelx-simple-panel-redesign.md`

Plan commit:

`c71d2aa8b62e0ee08cacc4a326bb39204b77ead0`

The plan is TDD-first and split into eight tasks:

1. isolated annotated YAML codec (`config_editor.py` + focused tests)
2. canonical `/hosts/{id}/config` and `/config/edit` routes + one YAML editor
3. SentinelX-style host cards + native overflow
4. remove permanent host tabs while preserving specialist/lifecycle safety
5. simplify Activity without changing Jobs/Audit provenance
6. retire dead structured-Policy frontend and update `DESIGN.md` / `UX-CONTRACT.md`
7. full Python 3.12/3.13 regression + deterministic A/B release + release HANDOFF
8. Hub-only canary -> explicit owner visual acceptance -> Agents one-by-one -> separate os1 Policy migration

## Production state — unchanged by redesign planning

No production mutation was performed while writing the new design/plan.

- CT103 Hub remains live on exact release/source `824422f136c7aa5d9a599b86cb54824af0d87609`.
- All four Agents remain exact `31c4b1a36ea38cce2b20f452efa432b52083d41f`.
- Do **not** align Agents to `824422f`; that earlier visual/rollout path is superseded by the newly approved simplicity redesign.
- Do not perform the os1 Policy migration yet.

The earlier verified 824 release/rollback/backups remain valid historical recovery evidence in `docs/HANDOFF.md`.

## Separate os1 Policy migration — still deferred

After the new simple-panel release is implemented, fully verified, Hub-canaried, visually accepted, and all five components are release-aligned, resume the existing genuine owner-browser os1 Policy change:

- current trusted digest: `387b1eb88e48b2e45a2a53f4035f86d41631c78dda076ed92c67fefb1eec036d`
- desired trusted digest: `61a875c20358219eae81479126d283f1e20fb69d61513e28448ce03f23ded8da`
- flow remains Review -> high-risk confirm -> Apply; never bypass owner/Origin/CSRF/attestation gates

## Current gate

Implementation has **not** started. Superpowers architectural workflow is stopped at implementation-plan review.

Next step after owner approval of the plan: execute the plan natively in this session (no subagent execution tool is available here), beginning with Task 1 RED tests for the isolated annotated YAML codec. Do not touch production until Tasks 1–7 are fully green and an exact deterministic release candidate exists.

## Exact next message

Owner approval can be expressed as:

`go`

Then begin Task 1 using TDD; do not re-brainstorm or repeat the already approved design.
