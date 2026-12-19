# Handoff — Sentinel BS MCP credit efficiency (2026-12-18)

Respond to the user in Polish. Write handoffs, start messages, technical documentation and execution instructions in English. Accept Polish, English and mixed-language input.

This document remains the canonical E0–E4 plan. The current evidence and rollback procedure are in [the checkpoint](MCP_TOKEN_DIET_CHECKPOINT.md).

## 2026-12-19 owner acceptance and closure

**`PROJECT_DONE` for the owner-accepted `SENTINEL_BS/MCP_TOKEN_DIET` scope.** The owner accepted the working compact implementation with the documented E2/E3 measurement limits and known baseline test failures. PR #12 is integrated at `de755ae4b84fe458ce085db58adc015c442b917e`. The accepted compact production release is `79664e36fa01cd40ee22204bf6b08792b92f6386`.

Existing fixture and CI results verify compact responses under the two profiles. The paired local long-job workflow reached the same terminal result and audit event with median MCP calls reduced from 7 to 3. Retained edit `lines_changed` and `diff` remain UNKNOWN (JSON `null`), as does exact-revision native Windows parity. Model round trips, the ≥25% model-round-trip target, the paired end-user workflow matrix, actual provider token usage and billed credit savings remain UNKNOWN.

The archived full suites retain seven clean-base failures. The [checkpoint](MCP_TOKEN_DIET_CHECKPOINT.md#separate-maintenance-items) records two separate maintenance items covering six pre-existing panel assertions and the packaging test's interpreter selection. The packaging test passed with the supported Python 3.12 environment. The original E0–E4 plan below preserves the historical criteria.

## Historical 2026-12-19 acceptance continuation handoff

The review started at `db277c4646a809c0af14609f9e2c5b02f4af823a` on `main`. PR #12 remains integrated at `de755ae4b84fe458ce085db58adc015c442b917e`. The accepted compact production release is `79664e36fa01cd40ee22204bf6b08792b92f6386`. The latest [checkpoint](MCP_TOKEN_DIET_CHECKPOINT.md) records the current acceptance ledger, paired measurements and test classification.

E0 fixture acceptance and E1 compact responses passed. E2 remains partial. The existing Agent results have no authorized, operation-linked before/after pair. Keep `lines_changed` and `diff` UNKNOWN (JSON `null`). The native Windows parity check has no exact-revision result. E3 bounded wait passed functional checks. Three paired local long-job workflows per profile each completed with the same verified result and audit. Median total MCP calls fell from 7 to 3 per workflow. Paired SDK inventory, versioned read, scoped search and fixture edit also verified matching outcomes under both profiles. Model rounds, the ≥25% model-round-trip target, actual provider tokens and credits remain UNKNOWN. E4 production rollout and source integration are accepted. Full E4 remains open for the paired end-user workflow matrix and literal all-tests-pass gate. Of the seven baseline failures, six are pre-existing panel assertions outside scope and one packaging test passed with the supported Python 3.12 environment. No in-scope regression was found among the seven.

## Historical 2026-12-19 verified integration handoff

PR #12 is integrated in [`de755ae4b84fe458ce085db58adc015c442b917e`](https://github.com/llipinsk82-rgb/Sentinel_BS/commit/de755ae4b84fe458ce085db58adc015c442b917e) on `main`. The two-parent merge preserves `8d4d78b3d12c1a0794b3c93d06da011850cb852e` for PR #13. Retain `mcp-token-diet` until the dependency is resolved.

The [PR merge-candidate CI](https://github.com/llipinsk82-rgb/Sentinel_BS/actions/runs/50525475402) and [PR-head push CI](https://github.com/llipinsk82-rgb/Sentinel_BS/actions/runs/50525470774) passed. The PR candidate and the final merge have identical trees. GitHub Actions did not schedule a run for the final SHA because the workflows do not trigger on pushes to `main`. The exact merge SHA passed the same fixture report and test selections locally with Python 3.12 (57 legacy, 57 compact and 3 targeted Agent and Broker tests).

Production remains healthy on `79664e36fa01cd40ee22204bf6b08792b92f6386` with effective `compact`. Readback before and after the merge showed the same running Hub process and HTTP 200 on `/healthz`. The merge was source-only. The accepted production rollout and source integration are complete within verified scope. Full E0–E4 acceptance remains open. E2 lacks retained edit diff and line counts. E3 bounded wait works and reduced fixture tool calls from two to one, with no measured 25% model-round-trip result. Paired end-user workflow telemetry, actual provider credits, native Windows rerun and resolution of the seven baseline failures are still outstanding. See the [checkpoint](MCP_TOKEN_DIET_CHECKPOINT.md) for the evidence and exact revision boundaries.

## Historical 2026-12-19 PR #12 source handoff

PR #12 targets `main` at `7846c76babc477e882595436429933787a7cf9bf`. The tested source is `0199280a5944e8718379d3d8add473fa6a64c35e`. Compact now distinguishes registered search requests from regular JSON reads and pages the original stored service status. New search audit summaries add `mode: search`. The running production compact SHA remains `79664e36fa01cd40ee22204bf6b08792b92f6386`, with prior ChatGPT and Claude acceptance recorded below.

Local tests passed 61 focused cases per profile. Full suites each recorded 1,737 passed, 7 known clean-base failures and 64 skipped. The [source CI](https://github.com/llipinsk82-rgb/Sentinel_BS/actions/runs/50525282969) passed. The [PR checks](https://github.com/llipinsk82-rgb/Sentinel_BS/pull/12/checks) show the status of the current head. The source is eligible for a merge decision with the documented exceptions. Unconditional E0–E4 acceptance remains open.

Paired fixture text bytes dropped 79.0% for inventory, 81.9% for service status and 67.1% for audit with the same ten events. Polling used two tool calls and bounded wait used one on the long-job fixture. Actual model round trips and provider credit savings are UNKNOWN. E2 retained edit results still lack a diff and line count. See [the checkpoint](MCP_TOKEN_DIET_CHECKPOINT.md) and [fixture measurements](MCP_TOKEN_COMPARISON.md).

> Respond to the user in Polish. Write handoffs, start messages, technical documentation and execution instructions in English. Accept Polish, English and mixed-language input. Read the current CTO.md and the PR #12 checkpoint. Reconcile the current PR head and checks against this handoff. Keep the documented E2 and E3 acceptance gaps open until there is attributable evidence. Treat any merge, production rollout or change in authorization as a separate task.

## Historical 2026-12-19 production handoff

Production compact rollout is closed on running source `79664e36fa01cd40ee22204bf6b08792b92f6386`. ChatGPT acceptance and the owner's production Claude report are recorded. Independent production evidence matched the Claude `hostname` result and audit for `0e04a35b-c3bc-4725-b1a3-20c4ce2789bc`, recovered verbose history, and confirmed that resubmitting the same key returned the same job with one audit row. The Hub is healthy and seven Agents are online including the Hub Agent. Systemd confirms the original Hub restart completed. The stopped Franek VM leaves its registration offline, with obsolescence unconfirmed and no revocation authorized.

PR #12 remains open. E2 edit diff and line count remain unavailable. Paired staging response-size reductions were 78.8% for inventory, 61.0% for audit and 92.1% for job retrieval. Actual credit savings and model round-trip gains remain unverified. The checkpoint records the scope of the completed rollout and the open benchmark criteria. No further rollout action is required.

## Historical 2026-12-19 execution handoff

Code head `79664e36fa01cd40ee22204bf6b08792b92f6386` passed CI under both profiles and is running on the production Hub with default `legacy` responses. An exact release passed installed staging, manifest and rollback checks; real ChatGPT legacy calls passed after the code upgrade. A separate, protected staging MCP endpoint is available at `https://mcp.blackserv.eu/staging/mcp` for actual Claude.ai acceptance. Successful compact edits explicitly report unavailable diff/line count with a reason; this remains an E2 acceptance limitation without expanded read privileges. Measurements, artifact hash, production backup, rollback and the sole external acceptance gate are in the checkpoint. Do not enable the shared production compact profile before Claude staging acceptance. Continue without a new GO after that result and verify real connector responses after activation.

For Claude.ai acceptance, create a **separate** custom Web connector named `Sentinel BS Token Diet Stage` with exact URL `https://mcp.blackserv.eu/staging/mcp`. In Claude's Connectors UI use OAuth sign-in and automatic client registration (DCR), then authenticate as the Cloudflare Access owner and enable only this staging connector for the test conversation. Do not replace the existing production connector or add static request headers. Run `hosts_list`, a `hostname` job on the `token-diet-claude-stage` host with a unique `operation_key`, `job_get(wait_seconds=10)`, `job_get(verbose=true)` for the same job, and `audit_recent(limit=5)`. Return the connection/auth result, the raw tool payloads or screenshots, job ID, whether compact omitted telemetry/progress history while verbose recovered the full record, and any provider token/credit usage actually shown. Never return credentials or Access tokens. The current Claude connector setup path is documented by [Claude's custom connector guide](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp).

Conditional operator instructions for compact retrieval: `docs/MCP_TOKEN_DIET_OPERATOR_GUIDE.md`. Apply them only after a real connector response confirms compact activation.

For: Codex or Claude Code, working in this repo.
Merges two plans: the ChatGPT "Credit Efficiency Plan" (structure, measurement,
safety, rollout) and the Claude token-diet work on branch `mcp-token-diet`
(PR #12, already built).

## Objective

Cut the provider credits used per successfully completed, verified task,
without losing correctness, safety, observability or operator control.

## What we know, and what we don't

- Recent audit sample (200 events): 114 exec, 48 read, 20 edit, 3 service,
  3 fleet_config_assign, 3 policy_apply, 8 health_alert, 1
  project_request_rejected. That's an event mix, not a token or billing
  measurement.
- Measured on PR #12 (model-visible text per result, compact profile):

  | Case | Legacy | Compact | Saved |
  |---|---|---|---|
  | systemctl status, 15 lines | 10,670 chars | 753 | 93% |
  | log tail, 300 lines | 34,115 | 6,318 | 81% |
  | 3,000-line output | 256,815 | 6,319 | 98% |
  | running-job poll | 9,935 | 89 | 99% |

- These values are **characters, not bytes or credits**. UTF-8 bytes must be
  measured separately. Never claim a credit reduction without
  provider billing data. Record missing metrics as unknown.
- Hidden cost found: FastMCP sends results as `indent=2` JSON text, with one
  text block per list item, and the same data again as structuredContent.

## Ground rules (every stage)

- Change the MCP boundary only (`mcp_server.py`, `mcp_compact.py`, MCP-only
  helpers) unless a stage says otherwise. Don't change service return data,
  the panel or the agents without a reason recorded in the commit.
- **No loss of** authorization scopes, policy checks, audit, idempotency
  (`operation_key`), execution limits, error visibility or recoverable
  evidence. Never omit failure indicators (status, exit_code, error_code,
  truncation).
- **Legacy stays the default.** Everything new sits behind the response
  profile (below) or an explicit argument. Existing clients (ChatGPT,
  `test_m6`, `test_m7`) must see no change under `legacy`.
- Every reduction has a way back to the full data (`verbose=true`, paging).
- File read/download content is never silently cut; it has `max_bytes`.
- Don't change agent heartbeats or execution timeouts to save tokens.
- Run the tests after each stage: `.venv/bin/python -m pytest -q -p no:cacheprovider`.
  Known failures on `main` (don't fix here): `test_editor_review::test_windows_editor_round_trip_and_drift`,
  `test_fleet_panel::test_assignment_context_and_safe_audit_without_policy_engine`,
  `test_m5b_policy_manager_integration::test_full_policy_manager_apply_keeps_same_agent_and_mcp_session`,
  and 3 tests in `test_policy_panel_routes.py`.
- One commit per stage, with measured before/after numbers in the message.

## The response profile switch (already built)

`SENTINEL_BS_MCP_RESPONSE_PROFILE=legacy|compact` (default `legacy`), or
`build_mcp_server(..., response_profile=...)`.

- `legacy`: exactly the old FastMCP behaviour. The one exception: a caller who
  explicitly passes `job_get output_offset` / `max_output_chars` gets a window
  of the output.
- `compact`: minified single-block JSON, compact job records, windowed output,
  ANSI stripped. `verbose=true` returns the full record.

Rollout means flipping this per deployment, not changing code.

---

## E0 — Baseline  *(do first)*

1. Add `scripts/mcp_token_report.py`. It builds the server with a fake service
   (pattern: `tests/test_mcp_compact.py::_Svc`) under both profiles and prints,
   per tool and fixture: text-content chars, structuredContent chars, estimated
   tokens (chars/4, labelled as an estimate), and the size of `tools/list`.
2. Define 10 representative workflows: inventory, service status, targeted
   file read, search, git status/diff, test failure, long job, reconnect,
   policy rejection, authorized staging edit.
3. For each, record elapsed time, number of tool calls, bytes returned,
   estimated tokens, success and retries. Where provider usage is available,
   record input, output, cache read/write and credits separately.
4. Paired runs only: same prompts, model, effort, client and fixture revision.

**Done when:** the baseline table exists in `docs/` and the script runs in CI.

## E1 — Compact responses  *(mostly built, PR #12)*

Built:
- `hub/sentinel_bs_hub/mcp_compact.py`: `lean_tool` wrapper, `compact_job`,
  head+tail output window (6000 chars default) with paging, ANSI stripping;
  only exec/script_run/service/git/lifecycle_update output is windowed.
- `job_get` takes `output_offset`, `max_output_chars`, `verbose`.
- Tests: `tests/test_mcp_compact.py` (both profiles, env switch, paging).

To do:
- `hosts_list` compact rows (id, label, status, agent version, last seen,
  relevant capabilities). Full telemetry with `verbose=true`. Compact profile only.
- `audit_recent` compact rows (job_id, operation, status, exit_code,
  created_at); default limit stays 50 under legacy, 10 under compact.
- Check that every terminal state (success, failed, timeout, cancelled,
  denied, rejected) keeps its failure indicators in compact output.
- Measure `tools/list` and decide whether descriptions need shortening
  (keep `Requires sentinel:read/write` and safety wording, keep `Literal` types).

## E2 — Evidence retrieval and small results

1. **Output cursors.** Make `output_offset` safe: never split a UTF-8
   character, use stable ordering, and always return `total_chars` and
   `next_offset`. Paging reads stored output; it never re-runs the job.
2. **File ranges.** `host_read operation=read` gets `start_line`/`end_line`
   (or byte ranges) and `tail_lines`, with a continuation token and a file
   version check (mtime+size or a hash). On a version mismatch, return an
   error that says the file changed, not mixed content.
3. **Search.** Return `path:line: excerpt` rows with short excerpts, capped by
   `max_entries`.
4. **Edit results.** On success return status, path, bytes, lines changed and
   a short diff (~60 lines max); never echo the whole file. Full with `verbose`.
5. **Service status.** Return unit, active/sub state, since, main PID and the
   last 10 log lines. Full text with `verbose`.
6. Check path and symlink protection, redaction and retention rules for all of
   the above, and Windows/Linux parity (`tests/windows/`).

Items 4–5 apply only under the compact profile.

## E3 — Bounded wait instead of polling

- Add `wait_seconds` to `job_get` (server cap ~25 s, configurable). If the job
  finishes inside the window, return the terminal result; otherwise return
  the current state, and the client may call again.
- Wait on the existing job events or store, not a busy loop, and never hold a
  database transaction while waiting.
- Test: completion during the wait, timeout at the cap, cancel during the
  wait, client disconnect, hub restart, and the race with completion.
- Never auto-resubmit a mutation whose outcome is uncertain; reconcile through
  `job_get` / `operation_key`.
- Benchmark waiting vs polling. Target: ≥25% fewer model round trips on long
  jobs.

## E4 — Verification and rollout

1. All tests pass under both profiles (add a CI job that runs the MCP tests
   with `SENTINEL_BS_MCP_RESPONSE_PROFILE=compact`; tests that audit full
   records pass `verbose=true` there).
2. Run the E0 workflows again, paired, under `compact`. Investigate every
   regression in task success before going on.
3. Roll out: staging hub with `compact` → the claude.ai connector →
   ChatGPT only after its acceptance tests pass under `compact`.
4. Check hub health, agent connectivity and audit completeness at each step.
   Rollback = set the profile back to `legacy` and restart.
5. Update the CTO/agent instructions: read only relevant files, use scoped
   read/search and line ranges, run targeted tests before full gates, fetch
   full logs only on failure, use `operation_key` for mutations, use
   `wait_seconds` instead of tight polling.

## Optional later

- Merging tools to shrink `tools/list` breaks existing clients. Only consider
  it if E0/E1 show tool definitions are a large share, and decide with the owner.
- Prompt caching depends on the client and provider; Sentinel BS can't
  control it.

## Acceptance

- All existing tests pass; legacy responses are unchanged.
- No loss of authorization, audit, idempotency, execution limits, error
  visibility or recoverable evidence.
- Benchmark tasks reach the same verified outcomes.
- Targets: ≥40% less model-visible tool-result content on inventory and status
  workloads; ≥25% fewer round trips on long jobs with wait. (PR #12 already
  shows 81–99% per result on job output.)
- Report credits only with billing data; otherwise report bytes, calls and
  estimated tokens with assumptions stated.

## Metrics and privacy

New metrics store only operation type, response profile, byte counts,
duration, status, correlation ID and optional provider usage totals. No
command text, credentials or file contents. Keep transport bytes,
model-visible tokens and billed credits separate. Use existing audit/storage,
with bounded retention.

## Prompt to start a session

> Respond to the user in Polish. Write handoffs, start messages, technical documentation and execution instructions in English. Accept Polish, English and mixed-language input. Read the current CTO.md, this handoff and `docs/MCP_TOKEN_DIET_CHECKPOINT.md` on `main`. The owner-accepted Sentinel BS token-efficiency scope is PROJECT_DONE. Keep the documented E2 and E3 metrics UNKNOWN until attributable evidence is available. Treat baseline maintenance or further measurement as separate work if the owner opens it. Preserve production, Agent permissions, BMS, PR #13 and its base branch.
