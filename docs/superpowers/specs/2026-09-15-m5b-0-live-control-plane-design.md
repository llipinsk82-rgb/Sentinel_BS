# M5B-0 Live Control Plane / Lifeboat — design

Status: APPROVED DIRECTION / INDEPENDENT REVIEW INCORPORATED — implementation gate opens after written plan

## Goal
Preserve the Sentinel_BS control surface across routine agent config/policy changes, agent reconnects, and controlled Hub restarts without requiring a new chat, tool reinstallation, host re-enrollment, or a changing MCP tool list.

M5B-0 is intentionally smaller than the browser Policy Manager. It proves the continuity contract first. M5B-1 then adds controlled remote policy mutations and the Policy Manager UX on top of this stable base.

## Owner-facing contract
1. The public MCP surface remains the same host-agnostic 10 tools; host capabilities and policy are data, not dynamically generated tool names.
2. `host_id` is durable. Hostname, label, capabilities and config revision may change without creating a new host identity.
3. A valid local agent config change is hot-reloaded and advertised over the existing WebSocket; no agent restart or new chat is required.
4. An invalid config change keeps the last-known-good executor policy and revision.
5. During a brief agent reconnect, the host is temporarily unavailable but the chat/tool integration remains intact. A tool call during that interval fails fast with a stable retryable reason; it is not silently queued or replayed.
6. After the same `host_id` reconnects, new calls use the new live session and current local policy.
7. A controlled Hub restart may interrupt an in-flight invocation, but after transport reconnect the same configured MCP client sees the same tool names and host IDs and can continue without re-enrollment or a new chat.

## Deliberate simplification after independent review
M5B-0 does **not** add a durable reconnect queue. The earlier draft attempted to queue new jobs while an agent was reconnecting. Independent review correctly identified crash/delivery ambiguity, stale-generation execution risk, audit atomicity and DoS/compatibility complexity.

The safer contract is fail-fast temporary unavailability:
- `online` + connected session: create and dispatch normally;
- `reconnecting`: reject before job creation with stable retryable code `host_reconnecting`;
- `offline`: reject before job creation with stable code `host_offline`;
- send failure after durable job creation: terminal `dispatch_failed`; never replay automatically;
- Hub restart with pre-existing non-final jobs: resolve them to terminal `hub_restart_outcome_unknown` before accepting new work; this records uncertainty and explicitly does **not** claim the remote side effect did or did not occur.

A caller that receives an ambiguous outcome must issue an explicit new invocation if it wants to retry. Sentinel_BS never blindly replays mutation-capable work.

## Session model
`AgentSessionRegistry` owns one active session per `host_id`.

- `connect(host_id, websocket)` returns an opaque in-memory `SessionHandle`/generation token.
- If a live session already exists for the same `host_id`, a second connection is rejected rather than silently replacing it.
- `disconnect(host_id, handle)` removes the session only if the handle still matches the registered session. A stale cleanup callback cannot evict a later session.
- WebSocket liveness is bounded by explicitly configured Uvicorn transport keepalive: `ws_ping_interval=20.0` and `ws_ping_timeout=20.0`. A zombie/partitioned socket therefore cannot block a legitimate reconnect indefinitely. These values are configuration contract, not dependency defaults.
- The existing WebSocket authentication remains `host_id` + per-host credential; hostname is metadata only.
- Duplicate active-session attempts are bounded diagnostics and must not expose credentials.

No new wire-level generation field is introduced in M5B-0. The compatibility floor is the already deployed M5A Agent `0.1.0` / protocol version 1, whose HELLO and capability update already include `config_revision`. Agents older than that supported floor are not silently upgraded by M5B-0 and continue to be rejected by existing protocol validation. Agent-side fencing is reserved for a future design only if Sentinel_BS ever permits true concurrent/replacement sessions; M5B-0 explicitly does not.

## Agent config/policy reload
`ConfigManager` remains the local source of truth.

- canonical valid config change => increment runtime `config_revision`;
- unchanged canonical config => keep revision;
- `AgentRuntime` installs the new policy into `AgentJobRunner` before sending `CAPABILITIES_UPDATE`;
- malformed/unreadable config => keep the previous snapshot/policy/revision and keep the current WebSocket session alive;
- privileged helper continues to reload the root-owned config for each privileged request, preserving defense in depth.

Capability advertisement is never authorization. The agent's current local policy remains authoritative at execution time. `AgentJobRunner` acquires one immutable executor/policy snapshot immediately before an operation starts; a concurrent reload swaps the executor atomically for subsequent starts, does not mutate the snapshot of an already-running operation, and `CAPABILITIES_UPDATE` is sent only after the new executor is installed.

## Host reconnect state
Retain the existing durable/public host states:

`online -> reconnecting -> offline`

- WebSocket loss marks the host `reconnecting` and starts the existing reconnect grace.
- A successful authenticated HELLO for the same `host_id` within or after the grace marks it `online` again and refreshes hostname/version/capabilities/config revision.
- Grace expiry marks it `offline`.
- No pending user job is created while the host is reconnecting/offline.

This means restart/reconnect continuity is about preserving identity, tool availability and the conversation integration — not pretending an unavailable host executed work it never received.

## Hub restart recovery
On Hub startup, before accepting normal job traffic:

- `HostRegistry` demotes any persisted `online`/`reconnecting` host to `offline`; only a fresh authenticated HELLO plus a currently registered live session may restore `online`;
- broker admission always requires both durable host status `online` and a current authenticated session, so restart cannot create a job against an empty session registry;
- inspect durable jobs in non-final states (`queued`, `dispatched`, `running`);
- transition each to terminal `failed` with `error_code=hub_restart_outcome_unknown`;
- preserve job ID, host ID, actor, correlation ID and redacted args summary;
- append the recovery audit event in the same SQLite transaction as the terminal state transition;
- do not resend any of those jobs.

The recovery event means only that the Hub cannot prove the final remote outcome after its restart. Existing `job_get` exposes it without a schema change as `status=failed` plus `error_code=hub_restart_outcome_unknown`; `audit_recent` records result `failed`. It is never auto-retried. A retry is a new explicit tool invocation with a new job ID.

## Audit/security invariants
- no credentials, raw authorization headers, raw script bodies or raw policy material in audit;
- session duplicate/reconnect diagnostics are bounded and redacted;
- job recovery state + audit record are crash-atomic in one SQLite transaction;
- no automatic replay of dispatched/running/ambiguous mutation-capable work;
- direct policy mutation remains out of M5B-0;
- public MCP remains exactly the reviewed 10-tool surface.

## Stable error contract
`JobDispatchError` exposes a machine-stable internal code while keeping public text concise:

- `unknown_host`
- `host_reconnecting` (safe to retry only after a short delay / observed online state; never automatically replayed by Hub)
- `host_offline` (not auto-retried; issue a new invocation only after the host is observed online)
- `dispatch_failed`

No failed reconnect/offline submission creates a durable job row.

## Verification gate
TDD must prove at minimum:

1. valid live config reload updates executor policy + advertises revision without reconnect;
2. invalid config preserves last-known-good policy/revision/session;
3. hostname/label/capability changes preserve `host_id` and 10-tool MCP surface;
4. duplicate active session cannot replace the registered session;
5. stale `disconnect(host_id, old_handle)` cannot remove a current session;
6. reconnecting submission returns `host_reconnecting` and creates no job;
7. offline submission returns `host_offline` and creates no job;
8. same `host_id` reconnect restores normal dispatch without enrollment;
9. send failure becomes terminal `dispatch_failed` and is never replayed;
10. Hub startup terminalizes pre-existing queued/dispatched/running rows once as `hub_restart_outcome_unknown` with transactionally paired audit;
11. no non-final job is replayed after Hub restart;
12. full MCP tool list remains exactly 10 before/after capability reload and agent reconnect;
13. boot-time persisted `online`/`reconnecting` hosts are demoted to `offline` until a fresh authenticated HELLO/session exists;
14. explicit Uvicorn `ws_ping_interval=20.0` and `ws_ping_timeout=20.0` are covered by CLI wiring tests;
15. controlled private Hub restart acceptance proves the same configured MCP client can reconnect, list the same tools/host IDs and issue a fresh successful call without re-enrollment.

Then run full Python 3.12 + 3.13 regression, static/security review, deterministic release, private-first rollout and live acceptance. `main` remains M5A until all gates pass.

## M5B-1 boundary
Only after M5B-0 is GREEN do we add the owner-facing Policy Manager and remote policy write protocol. M5B-1 will consume the separate UX contract from Frontend Design Premium and implement Commands, Paths, Services, Capabilities and Limits with diff/review/apply/audit semantics. It must not reintroduce blind replay or dynamic MCP tool churn.

## CTO ruling
Choose the minimal fail-fast continuity model above. It satisfies the owner's actual requirement — routine config/reconnect/restart does not force a new chat — without inventing a distributed exactly-once job queue that Sentinel_BS does not need.
