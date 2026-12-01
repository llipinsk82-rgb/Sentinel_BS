# M7 SentinelX → Sentinel_BS parity matrix

Snapshot basis: 2026-09-22. The live reference host runs `sentinelx-cloud-core.service` with `/etc/sentinelx/config.yaml`. The observed reference config has **149** allowed command patterns, file access rooted at **`/` with `rw`**, services **nginx, docker, sentinelx-cloud-core**, and the 13 playbooks listed below. Sentinel_BS evidence is the current `feature/m5b-policy-manager` source plus the four source production profiles under `config/production/`.

Status meanings are strict: `PASS` means the operator capability exists in Sentinel_BS with an equivalent or safer bounded workflow. `INTENTIONAL-NONPARITY` means SentinelX behavior is deliberately not copied because the Sentinel_BS product boundary chooses narrower policy, deterministic release behavior, or avoids an unnecessary external/destructive path.

| ID | SentinelX reference | Sentinel_BS mapping | Status | Rationale / evidence |
| --- | --- | --- | --- | --- |
| SX-CFG-01 | Live config exposes 149 allowed command patterns including shell, package, network and admin binaries | `allowed_commands` is strict per-host policy; production currently allows only required Proxmox commands and no general command set on the other hosts | INTENTIONAL-NONPARITY | Broad defaults are not copied. Commands can be added explicitly through Policy Manager after review; least privilege is the product default. |
| SX-CFG-02 | Live `file_ops.paths` grants `/` with `rw` | Production profiles use explicit read/write roots such as `/etc` read-only and selected `/opt`, `/srv`, `/var/www`, home paths read-write; Proxmox is narrower | INTENTIONAL-NONPARITY | Root-wide write access would defeat the canonical path policy and root-helper authorization boundary. |
| SX-CFG-03 | Reference services are nginx, docker, sentinelx-cloud-core with management actions | `host_service` supports status, is-active, is-enabled, start, stop, restart and reload; production registers only `sentinel-agent` read checks by default | INTENTIONAL-NONPARITY | Service primitive exists, but production service registration remains host-specific instead of copying reference services globally. |
| SX-CFG-04 | Reference security includes trusted fetch hosts and file URL timeout for host-side remote fetch workflows | Strict security fields exist in `AgentConfigV1`, but ordinary lifecycle update consumes a pre-staged exact archive and public file-drop/fetch is not an operational dependency | INTENTIONAL-NONPARITY | Avoids hidden network artifact acquisition in the privileged lifecycle path; deterministic pre-staging and exact SHA verification are required. |
| SX-TOOL-01 | Host identity/capability discovery | `hosts_list` plus `host_capabilities` | PASS | Public runtime metadata and advertised capabilities are first-class MCP tools. |
| SX-TOOL-02 | Allowlisted command execution | `host_exec` with argv policy, timeout, bounded output and optional operation key | PASS | Same operator primitive with stricter structured dispatch and Agent/root policy revalidation. |
| SX-TOOL-03 | Script execution using allowed interpreters | `host_script_run` exists and is independently policy-gated | PASS | Product capability exists; all current production profiles deliberately keep `features.script_run=false`. |
| SX-TOOL-04 | File read, stat, list and search | `host_read` operations read, stat, list and search | PASS | Policy-scoped and bounded by canonical file limits. |
| SX-TOOL-05 | Project/repository orientation | `host_read(operation=project_snapshot)` | PASS | Bounded filesystem plus hardened Git metadata snapshot without repository-configured execution. |
| SX-TOOL-06 | Binary-safe file transfer | `host_read(download)` plus `host_edit(upload)` with base64, SHA-256 and bounded size | PASS | Supports complete bounded transfer without exposing file bytes in audit. |
| SX-TOOL-07 | File mutation and metadata administration | `host_edit`: write, append, replace, copy, move, delete-with-backup, chmod, chown, upload | PASS | Root-required mutations traverse the privileged helper and canonical policy is re-read before mutation. |
| SX-TOOL-08 | systemd service inspection/control | `host_service`: status, is-active, is-enabled, start, stop, restart, reload | PASS | Read/write authorization is action-aware and service-policy scoped. |
| SX-TOOL-09 | Git repository inspection and controlled mutation | `host_git`: status, diff, log, rev-parse, add, commit, apply-patch | PASS | Diff/apply paths disable hooks, filters, external diff/textconv and unsafe repository execution paths. |
| SX-TOOL-10 | Long-running operation result retrieval | `job_get` | PASS | Durable job state with bounded stdout/stderr/error and correlation metadata. |
| SX-TOOL-11 | Operational audit/history | `audit_recent` plus Audit UI | PASS | Audit summaries are redacted and filterable; sensitive payloads are not persisted. |
| SX-TOOL-12 | Direct ssh/scp/sftp/rsync host-to-host administration available through the broad reference command set | No dedicated cross-host shell/file-transfer coordinator | INTENTIONAL-NONPARITY | Bounded download → upload composes justified small transfers without adding SSH credentials, cross-host retry state or a new trust path. |
| SX-TOOL-13 | `drop_share` can publish files through drop.pensa.ar | No public temporary-file-drop integration | INTENTIONAL-NONPARITY | Public third-party/self-hosted blob publication is not required for ordinary control; bounded direct transfer avoids an extra external dependency. |
| SX-TOOL-14 | Broad Git CLI can perform checkout/reset/rebase/push when allowed | Typed `host_git` intentionally excludes checkout/reset/rebase/push | INTENTIONAL-NONPARITY | Destructive history/worktree rewrites and remote publication are not needed for normal host administration and stay outside the public typed surface. |
| SX-PB-01 | `add_allowed_command` | Policy Manager Commands domain with review/risk/apply/rollback | PASS | Replaces direct self-edit/restart with authoritative structured policy mutation. |
| SX-PB-02 | `add_allowed_read_path` | Policy Manager Paths domain | PASS | Read/write path changes use the same reviewed full-config workflow. |
| SX-PB-03 | `add_service` | Policy Manager Services domain | PASS | Service registration/actions are strict config, reviewed and root-attested after apply. |
| SX-PB-04 | `create_binary_playbook` | Policy Manager Playbooks domain | PASS | Playbooks are strict config objects with validation and publication. |
| SX-PB-05 | `docker_debug` assumes Docker service + broad Docker command access | Docker is not registered in current production profiles | INTENTIONAL-NONPARITY | Docker remains opt-in per host; the generic service/exec primitives already exist if a host policy later requires it. |
| SX-PB-06 | `drop_share` documents drop.pensa.ar transfer workflow | No public drop service dependency | INTENTIONAL-NONPARITY | Same disposition as SX-TOOL-13; direct bounded transfer is the accepted product path. |
| SX-PB-07 | `network_debug` assumes ip, ss, ping and dig in the default command allowlist | Production does not broadly pre-authorize network diagnostic binaries | INTENTIONAL-NONPARITY | Diagnostics can be added per host through reviewed policy; they are not granted globally simply for parity. |
| SX-PB-08 | `nginx_debug` assumes nginx service and nginx log access | Production source does not register nginx service control by default | INTENTIONAL-NONPARITY | Nginx is infrastructure-specific; service/file primitives support it once a target host explicitly requires and authorizes it. |
| SX-PB-09 | `ports_debug` assumes privileged ss/lsof visibility | Broad privileged port/process inspection is not pre-authorized in production profiles | INTENTIONAL-NONPARITY | Can be explicitly policy-enabled where operationally justified; not a default cross-fleet grant. |
| SX-PB-10 | `sentinelx_meta` reports agent source/version/update state | Exact Agent release SHA telemetry, Hub-vs-Agent alignment and update availability in Dashboard/Host Detail | PASS | Sentinel_BS reports the actually running canonical release rather than only package/repository state. |
| SX-PB-11 | `sync_sentinelx_config` self-edits YAML and restarts the agent | Policy Manager structured editor + Advanced YAML share strict `AgentConfigV1`, canonical digest, review/apply and rollback | PASS | Authoritative config workflow replaces manual self-sync. |
| SX-PB-12 | `systemd_debug` checks registered services | `host_service` read checks plus bounded service-health telemetry | PASS | Supports interactive checks and continuous dashboard visibility. |
| SX-PB-13 | `update_sentinelx_code` updates source from Git main and reinstalls/restarts | Exact release visibility plus deterministic pre-staged archive lifecycle update and verified rollback | PASS | Sentinel_BS deliberately upgrades exact manifest-verified releases rather than mutable branch tips. |
| SX-LIFE-01 | SentinelX can update/restart its agent from its source installation | Config-preserving deterministic release install/upgrade, A/B rollback/reactivation and exact release SHA visibility | PASS | Offline Agent and Hub A→B→A→B acceptance preserves persistent state and exact releases. |
| SX-LIFE-02 | Recovery normally depends on the SentinelX management path remaining available | Standalone root-only `sentinel-bs-breakglass` verifies installed manifests and reactivates an exact previous release without SentinelX/MCP/network | PASS | Independent break-glass is explicitly proven for Hub and bad-but-intact Agent releases. |
| SX-LIFE-03 | Host management can be disabled operationally | Fail-closed soft revoke/decommission tombstones credential, fences live sessions and retains audit/history | PASS | Accepted lifecycle favors reversible evidence-preserving decommission; destructive purge is not a normal operation. |
| SX-LIFE-04 | Reference agent config/identity can be administratively replaced through broad root command/file access | Dedicated credential recovery, attestation-key rotation and Hub policy-authority rotation with root cryptographic proofs and monotonic generations | PASS | Trust changes use dedicated state machines instead of generic root file edits. |
| SX-OBS-01 | Reference diagnostics are primarily command/playbook driven | Bounded host telemetry, config summary, service health, release alignment and actionable dashboard warnings | PASS | Continuous observability reduces the need for broad diagnostic command grants while retaining explicit operations when policy allows them. |

## Reference playbook inventory

The live reference playbooks observed in `/etc/sentinelx/config.yaml` were: `add_allowed_command`, `add_allowed_read_path`, `add_service`, `create_binary_playbook`, `docker_debug`, `drop_share`, `network_debug`, `nginx_debug`, `ports_debug`, `sentinelx_meta`, `sync_sentinelx_config`, `systemd_debug`, `update_sentinelx_code`.

## Public Sentinel_BS MCP surface

The current public MCP surface remains exactly 10 tools: `hosts_list`, `host_capabilities`, `host_exec`, `host_script_run`, `host_read`, `host_edit`, `host_service`, `host_git`, `job_get`, `audit_recent`. Trust rotation, lifecycle campaign control and Policy Manager mutation are deliberately not added as public MCP tools.

## Release interpretation

This matrix closes source-level capability disposition only. It does not prove the real four-host daily matrix, production rollout, independent exact-head review, or SentinelX-OFF cutover. Those remain later Task 8/9 gates; current `RELEASE_READY` remains `NOT_VERIFIED`.


## Production profile review after the M7 snapshot (2026-12-01)

The original matrix was a four-host snapshot. The repository now contains seven
host-specific profiles, with explicitly selected additional services and script
execution. Some profiles allow wget/rsync. This does not establish a new typed
cross-host coordinator or authorize unrestricted sudo.

Franek is a historical trusted-operator exception introduced in 35a0f37.
It deliberately permits root-path RW and shell execution; the configuration
is **not a least-privilege sandbox**. The exact checked-in source is pinned
by a dedicated regression test, and ordinary restricted profiles must still
deny broad root access. No permission or runtime change was made on Franek.
The test records the existing contract and flags drift; it does not certify
that the trusted-operator mode is safe. Any change to that authority requires
separate operator review. Production access and deployment gates remain open
until individually verified.
