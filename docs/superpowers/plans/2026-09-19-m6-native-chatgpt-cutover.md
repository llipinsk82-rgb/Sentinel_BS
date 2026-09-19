# M6 Native ChatGPT Cutover Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Complete the final Sentinel_BS cutover from SentinelX by connecting an eligible native ChatGPT custom MCP app to the already production-ready Sentinel_BS Hub, proving write-capable daily administration with SentinelX unavailable, and then retiring SentinelX.

**Architecture:** Sentinel_BS remains the sole server-control plane: ChatGPT connects directly to the remote MCP endpoint at `https://hub.blackserv.eu/mcp`; Cloudflare/Hub authentication remains fail-closed; the Hub exposes exactly 10 public MCP tools; the four Sentinel_BS Agents remain the only execution path to managed hosts. SentinelX is kept untouched until the native ChatGPT acceptance matrix is GREEN, then disabled for a controlled acceptance window and removed only after the Sentinel_BS break-glass path is revalidated.

**Tech Stack:** ChatGPT custom MCP app / Developer Mode, MCP Streamable HTTP, Sentinel_BS Hub + Agents, Cloudflare Access/OAuth, systemd, Git.

**Spec:** `docs/superpowers/plans/2026-09-19-m6-sentinelx-retirement.md`

## Global Constraints

- Native full MCP write/modify acceptance requires a ChatGPT plan/surface that officially supports custom MCP write actions; as of 2026-09-19 the minimum eligible tier is Business (Business, Enterprise or Edu on web).
- Official OpenAI product check on 2026-09-19: full MCP write/modify is not available on Plus; Pro developer mode is limited to read/fetch MCP. Business admins/owners can enable Developer Mode and create/publish a custom MCP app.
- Do not weaken or bypass Sentinel_BS authentication to satisfy ChatGPT product limitations.
- Public MCP surface must remain exactly 10 tools: `audit_recent`, `host_capabilities`, `host_edit`, `host_exec`, `host_git`, `host_read`, `host_script_run`, `host_service`, `hosts_list`, `job_get`.
- Exact deployed Sentinel_BS source release at this checkpoint: `54f6ae02860a1bc6170fb9b37da2ca5f6de4105c`.
- Hub + Proxmox + os1 + os2 + Franek must be 4/4 ONLINE before and after every cutover phase.
- SentinelX remains fallback until the SentinelX-off native ChatGPT matrix is GREEN.
- Local root-only `sentinel-bs-breakglass` is the emergency recovery path; it must work before SentinelX is disabled.
- Never use a secondary `HostRegistry/create_app` against live `/var/lib/sentinel-bs/hub.db`.
- Run diagnostic Python against immutable releases with `-B` or `PYTHONDONTWRITEBYTECODE=1`.

## Review Focus

- ChatGPT scans a different tool set than the exact 10 expected tools -> fail cutover before SentinelX-off phase.
- OAuth/Cloudflare session expires or fails refresh -> reconnect must fail closed and must not trigger duplicate mutations.
- User retries a write after a ChatGPT reconnect -> durable `operation_key` idempotency must return the original job or fail conflict, never redispatch silently.
- SentinelX is unavailable during the final matrix -> every read/write/service/git/script/job/audit operation must still complete through Sentinel_BS.
- Native ChatGPT path fails after SentinelX is disabled -> use local `sentinel-bs-breakglass` and re-enable SentinelX only as rollback, without changing Sentinel_BS auth/policy.

---

### Task 1: Enable native custom MCP surface

**Files:**
- No repository changes expected.
- Verify: `docs/HANDOFF.md`

**Interfaces:**
- Consumes: deployed MCP endpoint `https://hub.blackserv.eu/mcp`.
- Produces: a private/draft ChatGPT custom app bound directly to Sentinel_BS.

- [ ] **Step 1: Confirm eligible ChatGPT surface**

Use ChatGPT web on Business, Enterprise or Edu. Confirm Developer Mode / custom MCP app creation is available in Settings/Workspace Apps. Do not continue on a surface limited to read/fetch MCP.

- [ ] **Step 2: Create the custom app**

Create a private/draft custom MCP app using exactly:

```text
MCP endpoint: https://hub.blackserv.eu/mcp
Authentication: OAuth / the currently configured supported Cloudflare Access flow
```

Do not add a second proxy, token bridge or auth-off endpoint.

- [ ] **Step 3: Scan tools**

Expected exact set:

```text
audit_recent
host_capabilities
host_edit
host_exec
host_git
host_read
host_script_run
host_service
hosts_list
job_get
```

Expected count: `10`.

If any tool is missing or any extra tool is present, stop before enabling write actions.

- [ ] **Step 4: Confirm write permissions**

Verify ChatGPT recognizes `host_exec`, `host_edit`, `host_service`, `host_git` and `host_script_run` as callable actions and presents confirmation when its action policy requires it.

### Task 2: Native ChatGPT daily matrix with SentinelX still available

**Files:**
- No code changes expected.
- Update after PASS: `docs/HANDOFF.md`

**Interfaces:**
- Consumes: Task 1 custom app.
- Produces: CHATGPT_NATIVE_PATH_GREEN evidence while rollback remains available.

- [ ] **Step 1: Inventory**

Prompt ChatGPT through the Sentinel_BS app to list hosts. Acceptance: exactly four managed Sentinel_BS hosts are ONLINE.

- [ ] **Step 2: Read matrix**

Through the app execute:

```text
hosts_list
host_capabilities(os1)
host_read(os1, harmless readable file)
audit_recent(limit=20)
```

All must return through Sentinel_BS with no SentinelX request path.

- [ ] **Step 3: Harmless write matrix**

Use an already allowlisted temporary test path under the os1 writable subtree and execute through ChatGPT:

```text
host_exec(os1, ["hostname"])
host_script_run(os1, interpreter="python3", content="print('M6_NATIVE_SCRIPT_OK')")
host_edit(os1, write harmless marker text)
host_read(os1, read back exact marker)
host_service(os1, service="sentinel-agent", action="is-active")
host_git(franek, operation="status", path="/opt/actions-runner/_work/blackserv-ai/blackserv-ai")
job_get(<returned job_id>)
audit_recent(limit=50)
```

Expected evidence:

```text
exec success
script stdout contains M6_NATIVE_SCRIPT_OK
edit readback exact
service active
git status succeeds despite repository owner mismatch
job_get success
audit includes the native OAuth actor/session attribution
```

- [ ] **Step 4: Retry/idempotency**

Repeat one harmless mutating request with the same `operation_key`. Acceptance: the original durable job is returned or the request is deterministically rejected as a mismatch; the Agent must not receive a duplicate mutation.

### Task 3: SentinelX-off acceptance window

**Files:**
- No code changes expected.
- Update after PASS: `docs/HANDOFF.md`

**Interfaces:**
- Consumes: GREEN Task 2.
- Produces: decisive proof that daily ChatGPT control no longer depends on SentinelX.

- [ ] **Step 1: Revalidate break-glass before disabling fallback**

On Hub and each Sentinel_BS Agent host run as root:

```bash
/usr/local/sbin/sentinel-bs-breakglass check --role hub
/usr/local/sbin/sentinel-bs-breakglass verify-release --release-id 54f6ae02860a1bc6170fb9b37da2ca5f6de4105c
```

For Agents use `--role agent` for `check`. Acceptance: all checks PASS.

- [ ] **Step 2: Identify SentinelX unit without guessing**

On the Proxmox host inspect:

```bash
systemctl list-unit-files --type=service | grep -i sentinelx
systemctl list-units --type=service --all | grep -i sentinelx
```

Record the exact active SentinelX service unit name. Do not stop any unit that is not clearly the SentinelX agent/service.

- [ ] **Step 3: Stop SentinelX for the acceptance window**

Stop only the exact SentinelX unit identified in Step 2:

```bash
systemctl stop <exact-sentinelx-unit>
```

Immediately confirm Sentinel_BS remains healthy independently:

```text
Hub active
4/4 Sentinel_BS hosts ONLINE
```

- [ ] **Step 4: Repeat the full native ChatGPT matrix**

Repeat Task 2 Steps 1-4 from a fresh ChatGPT message using only the Sentinel_BS app. Acceptance: all operations PASS while SentinelX is unavailable.

- [ ] **Step 5: Break-glass under SentinelX-off conditions**

Run a read-only local break-glass check while SentinelX remains stopped. Acceptance: PASS without network dependency.

### Task 4: Retire SentinelX or rollback

**Files:**
- Modify after final PASS: `docs/HANDOFF.md`
- Update Asana project `Sentinel_BS — CTO Control Loop`.

**Interfaces:**
- Consumes: GREEN SentinelX-off acceptance.
- Produces: Sentinel_BS as sole normal ChatGPT control plane.

- [ ] **Step 1: Decision gate**

If every Task 3 acceptance is GREEN, keep SentinelX disabled and proceed. If any acceptance fails, restart the exact SentinelX service unit immediately and leave Sentinel_BS unchanged:

```bash
systemctl start <exact-sentinelx-unit>
```

Then record the failing native ChatGPT action as the next blocker.

- [ ] **Step 2: Remove SentinelX only after the disabled window is stable**

After GREEN native operation with SentinelX disabled, remove/disable SentinelX using its documented uninstall path. Do not delete Sentinel_BS releases, configs, backups or break-glass assets.

- [ ] **Step 3: Final verification**

Acceptance:

```text
SentinelX service absent/disabled
Sentinel_BS Hub active
Sentinel_BS fleet 4/4 ONLINE
exact 10 MCP tools
native ChatGPT read/write daily matrix PASS
break-glass PASS
Git worktree clean
```

- [ ] **Step 4: Close M6**

Update `docs/HANDOFF.md` and Asana with exact evidence and mark M6 complete only after Step 3 is fully GREEN.
