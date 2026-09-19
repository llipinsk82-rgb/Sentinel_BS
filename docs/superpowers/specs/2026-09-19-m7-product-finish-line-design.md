# M7 Sentinel_BS Product Finish Line — Design

## Status and owner decision

Owner decision 2026-09-19: Sentinel_BS is NOT complete merely because Hub/Agent/MCP/Operations smoke are green. SentinelX remains the active fallback/reference until M7 is fully accepted. FRANEK remains blocked from Sentinel_BS migration until final SentinelX-off acceptance.

## Product goal

Deliver Sentinel_BS as a complete daily infrastructure-operations product for BlackServ: one authoritative host configuration, safe structured administration, product-grade web control, model-facing playbooks/help, lifecycle management, recovery, auditability and a verified SentinelX-off operating window.

Project DONE means the owner can administer BlackServ hosts and resume FRANEK work without depending on SentinelX for ordinary or recovery workflows.

## Non-goals

- Do not clone SentinelX branding or every incidental feature.
- Do not add unrestricted root shell or `sudo` escape hatches to achieve parity.
- Do not expose raw YAML/JSON as the primary daily UI.
- Do not weaken Cloudflare Access, CSRF, actor attribution, policy attestation, idempotency, audit or break-glass controls.
- Do not retire SentinelX before M7.9.

## Architecture decisions

### 1. Canonical one-file host config

`/etc/sentinel-bs/config.yaml` is the only authoritative per-host operational policy/config source. The strict model expands from the current commands/paths/services/features/limits model to include:

- `agent`: label and operator metadata.
- `allowed_commands`: command + optional subcommand restrictions + privileged/helper execution flag.
- `file_ops.paths`: canonical r/rw roots.
- `services`: key -> unit + allowed actions + privilege + optional description.
- `features`: operation switches.
- `limits`: time/output/read/write/job limits.
- `playbooks`: named model/operator procedures (`description`, `when`, ordered `steps`, `requires`, `notes`).
- `help`: bounded topic/index metadata where useful; generated from config/playbooks rather than duplicated runtime prose.
- `security`: fetch-host allowlist and tightly-scoped future host-side security knobs that belong to policy.
- `log`: level/path only if agent runtime consumes them from the same config; otherwise omit instead of creating dead config.

No hidden second policy source. Production profile files under `config/production/` are deployment sources/examples, not runtime authority after installation.

### 2. Complete maintained example profile

Ship `config/examples/full.yaml` as a commented, production-quality reference. It groups practical BlackServ commands by function, demonstrates safe service tiers, file paths, playbooks, limits and security settings. Defaults remain deny-by-default; examples that grant broad privilege are commented and explicitly labelled high risk.

### 3. Policy Manager v2 edits the authoritative config

Managed hosts must never end at `Policy version unavailable / no authoritative policy` while a valid canonical config is loaded.

Policy Manager v2 provides structured domains: Commands, Paths, Services, Features, Limits, Playbooks, Security, and Advanced YAML. Structured editing is primary. Advanced YAML is full-document expert mode with strict schema/runtime validation.

Review/apply remains server-authoritative: config revision/digest, semantic diff, risk classification, explicit owner confirmation for expansion/high risk, signed helper CAS, root attestation, audit, incident/unknown recovery, backup and rollback. Config changes hot-reload whenever the existing runtime safely supports it; otherwise the UI states the exact bounded restart requirement.

### 4. Structured daily admin primitives

Sentinel_BS must cover ordinary administration without pushing users back to arbitrary shell commands. Required product primitives:

- Fleet: list hosts, host detail, labels/default target where useful.
- Discovery: capabilities/help/state/project snapshot.
- Files: read, list, search, structured edit, copy, move/rename, delete with recovery backup, chmod, chown, upload/download and host-to-host transfer where justified; native media/binary read where useful.
- Process/admin: policy-bound exec and script-run.
- Services: status/is-active/is-enabled/start/stop/restart/reload according to per-service policy.
- Git/project: status/diff/apply-patch and bounded project orientation.
- Jobs/audit: durable job/result lookup, recent/filterable audit, correlation/actor/idempotency.

Each primitive is authorized agent-side from the canonical config. Root-required file/service operations use the existing privileged-helper pattern with explicit structured requests; no arbitrary root shell.

### 5. Operations Console v2

`/panel/operations` becomes an operator product surface, not a JSON console. Operation-aware forms are generated from explicit operation contracts and current host capabilities/policy. Examples:

- Read -> path/range/max bytes.
- List/Search -> path/depth/glob/pattern.
- Exec -> argv/timeout/background where supported.
- Script -> interpreter/content/timeout.
- Edit -> path/mode/content/diff/validator.
- Service -> policy-listed service + allowed action.
- Git -> repo + operation.
- File mutations -> typed source/destination/options.

Advanced JSON remains available but secondary. Mutations require the existing CSRF + explicit confirmation policy. Results show validation, job id/state, stdout/stderr/structured data, audit correlation and retry-safe operation key where relevant.

### 6. Dashboard and host detail

Host/operator pages show compact operational telemetry: connection/reconnect, hostname/label, OS/kernel/arch, CPU/RAM/storage, uptime, agent/release version, policy/config revision/digest, capability/policy counts, service-health summary, recent jobs/audit/activity, heartbeat, update state and actionable warnings. No decorative card soup.

### 7. Playbooks/help

Playbooks are data, not executable bypasses. They teach ChatGPT/operator when/how to use existing tools, prerequisites and caveats. Help is selectively queryable so ordinary capability discovery stays bounded. Initial maintained playbooks cover:

- add allowed command/path/service safely;
- systemd/nginx/docker/network/ports diagnostics;
- code/project update workflow;
- config synchronization/review;
- Sentinel_BS update/rollback/recovery;
- file transfer/share workflow.

Playbooks must reference actual supported tools/commands and tests fail if they reference missing capabilities.

### 8. Lifecycle completeness

Product lifecycle includes install/enroll, identity/trust preservation, host labels/default selection where useful, version/update visibility, safe config-preserving upgrade, deterministic release, verified rollback, decommission/remove-host flow, credential/trust rotation/recovery, and clear offline/degraded states. Existing break-glass remains independent and root-only.

### 9. Codex parallel review

Codex reviews PR #1 continuously throughout M7. Reviews are not a serial end gate. After each substantial slice, request a fresh review while CTO continues the next independent safe slice. Any BLOCKER/IMPORTANT becomes an immediate TDD task and is recorded in Asana/HANDOFF.

### 10. Final acceptance

M7.9 is the only project-complete gate. With SentinelX unavailable from the request/control path, run the daily matrix across BlackServ hosts:

1. fleet/telemetry/capabilities/help;
2. read/list/search and structured file mutations;
3. exec/script/service;
4. git/project workflow;
5. jobs/audit/idempotent retry;
6. canonical config edit -> review -> apply -> live publication -> rollback;
7. Hub/Agent update and verified rollback;
8. ChatGPT Work browser operation flows;
9. independent break-glass recovery.

Observe a stable production window. Only then retire/archive SentinelX, mark Sentinel_BS system-of-record, close M7 and explicitly unblock FRANEK.

## Security invariants

- Deny by default.
- Canonical path normalization and symlink-escape rejection.
- No unrestricted root shell in normal control plane.
- Policy expansion stays explicit and owner-reviewed.
- Public auth stays fail-closed.
- Raw tokens/credentials/full claims never enter audit/job payloads.
- File delete has a recovery path; destructive actions are explicit.
- Config/policy mutation is durable, auditable, CAS-protected and root-attested.
- Release immutability/manifest verification remains enforced.

## Success criteria

Sentinel_BS is complete when every Asana M7.1–M7.9 task is evidence-backed GREEN, no unresolved Codex BLOCKER/IMPORTANT remains, deterministic release/live acceptance passes, SentinelX-off operating window passes, SentinelX is retired, and FRANEK is formally unblocked.
