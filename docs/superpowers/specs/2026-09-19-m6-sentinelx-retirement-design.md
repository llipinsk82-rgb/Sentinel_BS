# M6 SentinelX Retirement / Direct ChatGPT Control Plane Design

## Goal

Make Sentinel_BS the sole normal ChatGPT server-control plane so SentinelX can be removed from daily use without losing required administration capability.

## Non-goals

- Do not reopen Policy Manager browser mutation work unless M6 needs it.
- Do not expand the public MCP tool count casually; current public surface remains exactly 10 tools unless a proven daily-use gap requires a reviewed change.
- Do not make SentinelX part of the permanent break-glass path.
- Do not weaken authentication just to make ChatGPT connectivity easy.

## Current state

- Production Hub: CT103, `hub.blackserv.eu`; public MCP edge: `mcp.blackserv.eu`.
- Public MCP transport is already remote Streamable HTTP and exposes exactly 10 tools: `hosts_list`, `host_capabilities`, `host_exec`, `host_script_run`, `host_read`, `host_edit`, `host_service`, `host_git`, `job_get`, `audit_recent`.
- Current public MCP authorization is Cloudflare Access assertion based. Trusted internal callers bypass the public edge only from explicitly trusted CIDRs.
- Four Sentinel_BS hosts are enrolled and the production fleet was last verified 4/4 ONLINE.
- Policy Manager remains OFF and is not required for ordinary host administration.
- SentinelX currently remains the tool available to this ChatGPT session and is therefore still the practical bridge for development/recovery.

## Product/platform constraint discovered 2026-09-19

OpenAI's current ChatGPT documentation states that full custom MCP support with write/modify actions is available to Business and Enterprise/Edu workspaces; Pro can connect custom MCP only for read/fetch. The owner's current ChatGPT subscription is Plus, so a private full-write custom MCP cannot be declared production-ready in native ChatGPT on this account today. This is an external entitlement gate, not a reason to weaken Sentinel_BS.

M6 therefore has two separate gates:

1. **SERVER_READY** — Sentinel_BS implements standards-compliant remote MCP authentication/metadata and passes direct OpenAI-compatible MCP tests without SentinelX.
2. **CHATGPT_NATIVE_READY** — an eligible ChatGPT workspace/account connects to `mcp.blackserv.eu`, sees the expected tool set, and completes representative write workflows. SentinelX retirement requires both.

No documentation may claim the project fully replaced SentinelX while `CHATGPT_NATIVE_READY` is blocked by plan entitlement.

## Architecture

### 1. Keep Cloudflare for the human panel, add MCP-native OAuth for ChatGPT

The panel remains behind Cloudflare Access. The MCP edge gains an OAuth 2.x / MCP authorization path compatible with ChatGPT instead of depending on `Cf-Access-Jwt-Assertion`.

The MCP server must publish protected-resource metadata under the standard well-known path and advertise per-tool security schemes. ChatGPT uses authorization-code + PKCE and sends `Authorization: Bearer ...` on MCP calls. Sentinel_BS validates issuer, audience, expiry and scopes server-side on every external request.

Do not put bearer tokens, refresh tokens, client secrets or Cloudflare JWTs in Git, tool definitions, HANDOFF, logs or chat.

### 2. Scope model

Use a deliberately small scope set:

- `sentinel.read` — `hosts_list`, `host_capabilities`, `host_read`, `job_get`, `audit_recent`.
- `sentinel.write` — `host_exec`, `host_script_run`, `host_edit`, `host_service`, `host_git`.

Write scope implies no policy bypass; host-side allowlists and path/service policy remain authoritative.

### 3. Actor attribution

Replace the static public actor `mcp:internal` for externally authenticated calls with a stable bounded actor derived only from verified authorization claims. Never persist raw access tokens or full claims. Internal trusted calls retain an explicit internal actor.

Required audit properties:

- every submitted job records actor and correlation id;
- actor value is bounded and non-secret;
- two ChatGPT sessions using the same account remain distinguishable where the transport provides a request/session correlation value;
- reconnect never duplicates a completed mutation.

### 4. Chat-safe action semantics

Keep mutation tools idempotence-aware at the orchestration level:

- job submission returns stable `job_id`;
- long operations are polled via `job_get`;
- client retries must not silently create duplicate mutations when the same idempotency/correlation key is supplied;
- reconnect can resume job observation without resubmitting the operation.

If the current MCP SDK cannot expose a reliable request correlation/idempotency key, use a Sentinel_BS-generated operation key in the tool schema rather than inferring one from chat text.

### 5. Break-glass without SentinelX

The independent recovery path must not use the public ChatGPT MCP route and must not depend on SentinelX. Preferred design: a root-owned local maintenance CLI/socket on Proxmox/Hub with a narrow audited command set sufficient to inspect Hub/Agent state, restart Sentinel_BS services, and verify/reinstall a known release. No general-purpose unauthenticated shell endpoint.

### 6. Cutover

SentinelX remains installed only until M6.1-M6.5 are GREEN. The decisive drill makes SentinelX unavailable for the test window and runs representative Sentinel_BS-only workflows. Only after that drill may SentinelX be removed from the daily stack.

## Required daily workflows

A fresh ChatGPT chat must be able to:

1. list hosts and inspect capabilities;
2. read a policy-allowed file;
3. execute an allowlisted command;
4. edit a policy-allowed test file atomically;
5. start/status/restart an allowlisted non-critical test service;
6. inspect Git status/diff/log and perform the reviewed safe Git write subset where policy allows;
7. run an allowlisted script;
8. poll a longer job by `job_id` after reconnect;
9. read recent redacted audit records and attribute the action;
10. recover Sentinel_BS through the independent break-glass path with SentinelX unavailable.

## Security invariants

- Public MCP stays fail-closed.
- No auth-off public mode in production.
- No static bearer secret embedded in plugin/app metadata or repository.
- OAuth access tokens are validated for issuer, audience, expiry and scopes.
- Refresh-token handling, when used, belongs to the authorization provider/ChatGPT connection and is never logged by Sentinel_BS.
- Public tool descriptions contain no secrets or internal-only topology details.
- Existing host policy is still the final authority for exec/edit/service/git/script operations.
- Policy Manager stays OFF unless separately authorized.

## DONE

M6 is DONE only when all are true:

- SERVER_READY GREEN.
- CHATGPT_NATIVE_READY GREEN on an eligible ChatGPT surface.
- All required daily workflows pass without SentinelX.
- Multi-chat/reconnect/idempotency/audit acceptance is GREEN.
- Break-glass path is proven with SentinelX unavailable.
- SentinelX-off cutover drill is GREEN.
- HANDOFF/runbook/Asana identify Sentinel_BS as the sole normal control plane and SentinelX as retired, not fallback.
