# Sentinel_BS Direct ChatGPT Control Plane / SentinelX Retirement Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make Sentinel_BS a production-ready direct ChatGPT control plane and retire SentinelX from daily and break-glass operation.

**Architecture:** Preserve the existing remote Streamable HTTP MCP and 10-tool boundary. Add MCP-native OAuth/PKCE-compatible authorization for external ChatGPT calls, request-scoped audit attribution and retry-safe job semantics, then prove daily workflow parity and an independent local break-glass path before a SentinelX-off cutover.

**Tech Stack:** Python 3.12/3.13, FastMCP/MCP Streamable HTTP, Starlette/ASGI, OAuth 2.x MCP authorization metadata, Nginx, SQLite, systemd, pytest.

**Spec:** `docs/superpowers/specs/2026-09-19-m6-sentinelx-retirement-design.md`

## Global Constraints

- Public MCP remains exactly 10 tools unless a reviewed real workflow gap proves otherwise.
- Panel Cloudflare Access remains independent from MCP-native OAuth.
- Policy Manager remains OFF unless explicitly required by M6.
- Never store/log/chat bearer tokens, refresh tokens, client secrets, Cloudflare JWTs or private keys.
- External MCP auth must fail closed and validate issuer, audience, expiry and scopes.
- Host-side policy remains authoritative for all mutations.
- SentinelX cannot be removed until both SERVER_READY and CHATGPT_NATIVE_READY are GREEN.
- Current owner account is ChatGPT Plus; current OpenAI product documentation does not allow declaring private full-write custom MCP native ChatGPT acceptance on Plus. Treat this as a product entitlement gate, not a server security exception.

## Review Focus

- OAuth metadata is reachable without accidentally exposing MCP tools anonymously.
- A valid read token cannot invoke any mutation tool.
- Retried/reconnected write calls do not create duplicate mutations.
- Actor/correlation data is useful but never contains raw token/claims secrets.
- Break-glass remains usable when Hub public MCP and SentinelX are both unavailable.

---

### Task 1: MCP OAuth security boundary and metadata

**Files:**
- Create: `hub/sentinel_bs_hub/mcp_oauth.py`
- Modify: `hub/sentinel_bs_hub/public_auth.py`
- Modify: `hub/sentinel_bs_hub/app.py` or the existing Hub composition file that installs MCP middleware/routes
- Modify: `deploy/nginx/mcp.blackserv.eu.conf`
- Test: `tests/test_mcp_oauth.py`
- Test: `tests/test_mcp_public_auth_middleware.py`
- Test: `tests/test_nginx_mcp_vhost.py`

**Interfaces:**
- Consumes: existing Streamable HTTP `/mcp` transport and current trusted-internal/proxy classification.
- Produces: validated request auth context containing bounded actor + granted scopes, standard protected-resource metadata endpoint, bearer challenge behavior.

- [ ] **Step 1: Write RED tests for standard protected-resource metadata and fail-closed bearer auth**

Add tests proving metadata advertises the MCP resource/authorization server without secrets, missing/invalid bearer credentials fail closed, and trusted internal calls retain their existing path.

- [ ] **Step 2: Run focused RED**

Run: `pytest -q tests/test_mcp_oauth.py tests/test_mcp_public_auth_middleware.py tests/test_nginx_mcp_vhost.py`

Expected: FAIL only for the missing OAuth metadata/bearer behavior.

- [ ] **Step 3: Implement minimal OAuth resource validation boundary**

Add a request-scoped verified auth context. Keep Cloudflare Access support only where explicitly configured for legacy/panel paths; external ChatGPT MCP mode uses bearer validation and standard MCP OAuth metadata. Nginx exposes only `/mcp`, `/mcp/` and required `.well-known` metadata paths.

- [ ] **Step 4: Run GREEN + auth regression**

Run: `pytest -q tests/test_mcp_oauth.py tests/test_mcp_public_auth_middleware.py tests/test_nginx_mcp_vhost.py tests/test_public_auth.py tests/test_m4b_auth_integration.py`

Expected: PASS.

- [ ] **Step 5: Commit**

`git commit -m "feat(mcp): add oauth authorization boundary"`

### Task 2: Per-tool scopes and request-scoped actor attribution

**Files:**
- Modify: `hub/sentinel_bs_hub/mcp_server.py`
- Modify: `hub/sentinel_bs_hub/mcp_tools.py`
- Modify: request/auth context plumbing from Task 1
- Test: `tests/test_mcp_server.py`
- Test: `tests/test_mcp_tools.py`
- Test: `tests/test_mcp_oauth.py`

**Interfaces:**
- Consumes: verified auth context from Task 1.
- Produces: per-tool `sentinel.read` / `sentinel.write` enforcement and bounded actor propagation into jobs/audit.

- [ ] **Step 1: Write RED scope/actor tests**

Prove read-only scope can list/read/audit but cannot exec/script/edit/service/git; write scope permits existing mutation tools subject to host policy. Prove audit actor is derived from verified identity and contains no token material.

- [ ] **Step 2: Run RED**

Run: `pytest -q tests/test_mcp_server.py tests/test_mcp_tools.py tests/test_mcp_oauth.py`

Expected: FAIL on missing per-tool scope enforcement/request actor.

- [ ] **Step 3: Implement minimal scope + actor plumbing**

Use request context rather than one process-wide static actor for external calls. Preserve an explicit internal actor for trusted internal MCP use.

- [ ] **Step 4: Run GREEN + exact-tool-count regression**

Run: `pytest -q tests/test_mcp_server.py tests/test_mcp_tools.py tests/test_mcp_oauth.py tests/test_m3a_mcp_integration.py`

Expected: PASS and exactly 10 public tools.

- [ ] **Step 5: Commit**

`git commit -m "feat(mcp): enforce scopes and actor attribution"`

### Task 3: Retry-safe mutation jobs and reconnect resume

**Files:**
- Modify: `hub/sentinel_bs_hub/mcp_server.py`
- Modify: `hub/sentinel_bs_hub/mcp_tools.py`
- Modify: `hub/sentinel_bs_hub/jobs.py` and/or storage schema implementation used by jobs
- Test: `tests/test_mcp_tools.py`
- Test: `tests/test_mcp_transport.py`
- Add focused persistence test beside the existing job/storage tests

**Interfaces:**
- Consumes: actor/auth context from Task 2.
- Produces: optional bounded operation/idempotency key on mutation submissions; same key + same actor/host/operation returns the existing job rather than dispatching a duplicate.

- [ ] **Step 1: Write RED duplicate/reconnect tests**

Prove repeating the same mutation with the same operation key returns the original `job_id`; mismatched payload under the same key fails closed; after reconnect `job_get(job_id)` observes the original job without resubmission.

- [ ] **Step 2: Run RED**

Run the focused MCP/job persistence tests.

Expected: FAIL because current submissions always create a new job.

- [ ] **Step 3: Implement minimal durable idempotency ledger**

Bind key to verified actor, host, operation and canonicalized argument digest. Do not deduplicate read-only calls unless required.

- [ ] **Step 4: Run GREEN + job/audit regressions**

Expected: PASS; duplicate mutation dispatch count remains one.

- [ ] **Step 5: Commit**

`git commit -m "feat(mcp): make mutation retries idempotent"`

### Task 4: Independent Sentinel_BS break-glass path

**Files:**
- Create: `tools/sentinel_bs_breakglass.py` or an equivalent narrow existing-tools location
- Modify: installer packaging/systemd layout only as needed
- Create/Modify: break-glass tests under `tests/`
- Create: `docs/runbooks/sentinel-bs-breakglass.md`

**Interfaces:**
- Consumes: local filesystem/systemd/release verification primitives already shipped by Sentinel_BS.
- Produces: local root-only audited maintenance commands sufficient to status/check/restart Sentinel_BS services and verify/reinstall a known release without SentinelX.

- [ ] **Step 1: Write RED permission/allowlist tests**

Prove non-root invocation fails, unknown commands fail, arbitrary shell is impossible, and only the documented bounded actions are accepted.

- [ ] **Step 2: Run RED**

Expected: FAIL because the break-glass entry point does not exist.

- [ ] **Step 3: Implement the narrow CLI**

No network listener. No arbitrary command string. Emit bounded redacted audit records locally.

- [ ] **Step 4: Run GREEN + installer/package tests**

Expected: PASS on Python 3.12 and 3.13 focused suites.

- [ ] **Step 5: Commit**

`git commit -m "feat(ops): add sentinel bs break glass"`

### Task 5: Direct OpenAI-compatible acceptance and daily parity

**Files:**
- Create: `tests/test_m6_chatgpt_acceptance.py`
- Create: `docs/runbooks/sentinel-bs-chatgpt.md`
- Modify only code gaps proven by RED acceptance tests.

**Interfaces:**
- Consumes: Tasks 1-4.
- Produces: SERVER_READY evidence and an exact native ChatGPT connection/runbook.

- [ ] **Step 1: Write acceptance harness**

Exercise the 10 daily workflows against a disposable/local integration instance using the same Streamable HTTP/OAuth contract and exact production tool definitions.

- [ ] **Step 2: Run RED, close only proven gaps TDD-first**

Expected: each missing behavior gets its own RED→GREEN cycle; do not broaden MCP surface speculatively.

- [ ] **Step 3: Run full source gates**

Run full tests on Python 3.12 and Python 3.13, `pip check`, compileall and `git diff --check`.

Expected: all PASS; exact public MCP tool count 10.

- [ ] **Step 4: Live SERVER_READY smoke without SentinelX in the request path**

From an independent MCP client/OpenAI-compatible connection path, authenticate, list tools, perform a bounded read workflow and one harmless policy-allowed write workflow, then verify audit attribution. SentinelX may observe infrastructure only if needed during this pre-cutover task; it must not carry the MCP operation.

- [ ] **Step 5: Native ChatGPT acceptance**

On an eligible ChatGPT surface, connect the custom app/server, scan exact tools and run representative read/write workflows from a fresh chat. On the owner's current Plus plan, record `PRODUCT_GATE` rather than weakening auth or claiming PASS if full custom write MCP remains unavailable.

- [ ] **Step 6: Commit**

`git commit -m "test(m6): prove direct chatgpt control plane"`

### Task 6: SentinelX-off cutover and retirement

**Files:**
- Modify: `docs/HANDOFF.md`
- Modify/Create: final runbook/retirement notes
- Update Asana M6 status/tasks

**Interfaces:**
- Consumes: SERVER_READY + CHATGPT_NATIVE_READY + proven break-glass.
- Produces: Sentinel_BS as sole normal ChatGPT control plane and SentinelX removed from the daily stack.

- [ ] **Step 1: Fresh pre-cutover backup and health gate**

Verify fleet health, release hashes, exact 10 tools, audit path and break-glass before disabling SentinelX for the drill.

- [ ] **Step 2: Make SentinelX unavailable for the acceptance window**

Do not uninstall yet. Ensure no requested workflow can silently fall back to it.

- [ ] **Step 3: Run the full daily workflow matrix through Sentinel_BS only**

Expected: all PASS with audit evidence and no SentinelX dependency.

- [ ] **Step 4: Exercise break-glass once while SentinelX remains unavailable**

Expected: local recovery/status path PASS without exposing a general shell endpoint.

- [ ] **Step 5: Retire SentinelX from normal operation**

Only after all gates GREEN. Preserve only documented recovery/reinstall information outside the live dependency chain.

- [ ] **Step 6: Final full verification + commit**

Run source/live gates and update HANDOFF/Asana with exact evidence.

`git commit -m "docs(m6): retire sentinelx control plane"`
