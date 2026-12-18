# Sentinel BS MCP token diet checkpoint

## Continuation 2026-12-19

- Resumed from branch head `28dde4499928f9d20e180943222772602d011302`; worktree was clean, PR #12 open/unmerged on that exact head, `main` still `7846c76babc477e882595436429933787a7cf9bf`. No repository `AGENTS.md` is present. The connected ChatGPT `hosts_list` still returned full telemetry in 10 text blocks, and the Hub host was online with reported release `4367107f2aadfae742d803e396ca9c1db81907a7`; compact remained inactive.
- After the owner reported Actions availability, reran the failed PR workflow for the same head. GitHub Actions run `50404989877`, attempt 2, completed successfully: package install, fixture report, legacy MCP integration tests, compact MCP integration tests and targeted Agent/Broker tests all passed. This resolves the prior CI budget gate for this revision.
- Built the exact `28dde4499928f9d20e180943222772602d011302` release from a clean detached worktree. Artifact: `/root/sentinel-stage-artifacts/sentinel-bs-28dde4499928-linux-x86_64.tar.gz`, SHA-256 `ea60f2c7159f1dcfbf547c4dd07738ebd91e7220cabb654c298aafcb5f8250ab`. The official installer installed it in isolated `/root/sentinel-stage-root`; its 4,775 manifest entries verified. The installed Hub reported healthy at `127.0.0.1:18890` with `compact`, and a local MCP SDK wire client listed 13 tools.
- The installed Agent and Hub passed an isolated end-to-end MCP acceptance run: policy denial and cancellation remained visible, `operation_key` returned the same job, `job_get(wait_seconds)` completed, a versioned Unicode file range was fully retrieved, and `verbose=true` recovered full job and audit records. This is staging protocol evidence, not actual Claude or ChatGPT connector acceptance.
- Paired MCP SDK wire measurements used the same saved staging database, same job ID and audit records, and installed `legacy` and `compact` Hubs. Text results: `hosts_list` 1,189 → 252 characters and UTF-8 bytes (78.8% less); `audit_recent(limit=10)` 1,292 → 504 (61.0% less); `job_get` 2,526 → 200 (92.1% less). Estimated tokens at characters/4: 297.25 → 63, 323 → 126, and 631.5 → 50 respectively. Structured-content characters were 992 → 263, 1,145 → 515, and 1,968 → 200; those counts are separate and must not automatically be added to text as provider usage. These fixtures were ASCII, so character and UTF-8 byte values happened to match. Actual provider tokens and credits were unavailable.
- Rollback drill used the official installer in a second isolated root: prior `4367107f2aadfae742d803e396ca9c1db81907a7` → new `28dde4499928f9d20e180943222772602d011302` → prior release, with installed release manifest verification and identical `hub.env` SHA-256 (`80812e1d248a7a4de01c9eeed8c6342dd111ac58f9434ce25bd34a5555d9ae92`) before upgrade, after upgrade, and after rollback. This did not mutate the production Hub.
- E2 edit `lines_changed` and diff remain unavailable in the existing Agent result. A Hub-only summary cannot truthfully reconstruct them, and write authorization does not imply read authorization. No production mutation has occurred in this continuation. Actual Claude connector access and E2 evidence contract remain deployment gates.

Respond to the user in Polish. Write handoffs, start messages, technical documentation and execution instructions in English. Accept Polish, English and mixed-language input.

Project ID: `SENTINEL_BS`. Work ID: `MCP_TOKEN_DIET`. This file is the task-specific durable checkpoint on branch `mcp-token-diet`. The canonical plan is `docs/HANDOFF_2026-12-18_MCP_TOKEN_DIET.md` (introduced by `47813fd`). The general Sentinel Project Memory checkpoint covers the wider project and does not establish E0–E4 acceptance.

Current source commit with E1–E3 implementation and E0 comparison: `186b2f87c4a362a5202c1948f5831432de7f8de6`. It has not been deployed to the Hub. This checkpoint records no deployed compact SHA.
PR #12 remains open and unmerged. Branch head `9097297ee081f576bc5ebcd0971041aa48547651` was pushed and its checkpoint blob was read back from GitHub (`a3e87f3ade5ebf57ab7d4f263f6c8eaaab009061`, prior checkpoint revision). A post-push real ChatGPT `hosts_list` still returned 10 text blocks with full telemetry, confirming compact is not active on that connection.

## Pre-change reconciliation, 2026-12-18

- GitHub `main` was `7846c76babc477e882595436429933787a7cf9bf`. PR #12 was open, unmerged, and its remote head was `540ec22d53bd93e4401a49e9a1c5ca47eb8766f0`. The local branch already contained unpushed E0 commit `42b2bd3ed42b4fe6309a307127b656ef9118b88f` and had no uncommitted changes before this continuation.
- The connected ChatGPT Sentinel BS `hosts_list` returned full telemetry and duplicated text/structured content. Its `job_get` returned full `progress_history`, bookkeeping and null fields. This is live evidence that compact shaping is inactive on this connection.
- The Hub host `hub.blackserv.eu` was online. A policy-scoped `readlink -f /opt/sentinel-bs/current` job returned symlink target `4367107f2aadfae742d803e396ca9c1db81907a7`. A subsequent real `host_service(action="status", service="sentinel-hub")` job showed `active (running)`, PID 37607 and its executable under that exact release directory, establishing the process revision. A `systemctl show` attempt was denied by host policy; it changed nothing. Active Hub environment was not read. The live connector output, rather than a config file, establishes the current legacy behavior.
- The local review checkout runs on `os2.blackserv.eu`; it is not the Hub. Its `sentinel-hub` service is inactive. Direct SSH to the Hub failed with `Cannot assign requested address`. No production change was attempted.

## Current acceptance ledger

| Stage | Status | Evidence and gap |
|---|---|---|
| E0 | PARTIAL | Deterministic paired fixture report at `docs/MCP_TOKEN_COMPARISON.md`; text characters, UTF-8 bytes, structured content and estimated tokens are separate. No real task success, provider token usage or credits available. |
| E1 | SOURCE_TESTED | Compact host/audit rows, `verbose=true`, failure indicators, Unicode-safe output cursors and MCP SDK tests. Real connectors have not accepted this revision. |
| E2 | PARTIAL | Versioned byte-offset file reads on Linux and Windows; compact search rows, service status and edit metadata. End-to-end MCP SDK range retrieval passed locally. Edit `lines_changed` and a diff are not provided because the existing Agent result contains no safe before/after diff. Real Agent rollout is pending. |
| E3 | SOURCE_TESTED | Event-driven `job_get wait_seconds` with a 25-second hard cap and configurable lower cap; tests cover completion, timeout, cancellation, disconnect, restart and completion race. Fixture call count is 2 polling calls versus 1 wait call, not a measured model round-trip result. |
| E4 | PARTIAL | Installed-release staging MCP SDK acceptance and isolated installer rollback drill passed. Actual Claude and ChatGPT connector acceptance, production rollout and post-rollout response verification are pending. |

`SOURCE_TESTED` is a code/test observation, not production acceptance. No E0–E4 stage has yet been certified as fully accepted. Preserve `legacy` as the default. Do not deploy until the open E2/E4 gates are resolved.

## Measurements and limitations

The paired fixture revision and command are in `docs/MCP_TOKEN_COMPARISON.md` and `scripts/mcp_token_report.py`. This exercises identical deterministic tool calls under `legacy` and `compact`. Examples from the current fixture: inventory text content 770 to 162 characters (79% less), search 3813 to 1239 (68% less), recent audit 14790 to 971 (93% less). UTF-8 byte values are separately reported; non-ASCII output produces different byte counts. These are local response sizes, not actual provider tokens or credit savings. `tools/list` is unchanged except for new arguments; required scope and safety descriptions remain.

Full suite in this review environment (Python 3.12.0, MCP SDK 1.30.0): clean `main` at `7846c76` had 1715 passed, 7 failed, 64 skipped; this branch had 1737 passed, 7 failed, 64 skipped under `legacy` and exactly the same counts under `compact`. The seven failing test names are identical on all three runs: `test_windows_editor_round_trip_and_drift`, `test_assignment_context_and_safe_audit_without_policy_engine`, `test_full_policy_manager_apply_keeps_same_agent_and_mcp_session`, `test_built_wheel_contains_panel_templates_and_static_assets`, and three config-view tests in `test_policy_panel_routes.py`. These are existing failures in this environment, not proven product regressions. After the final file-range and fixture adjustments, 60 focused MCP/Agent/Broker/integration tests passed under each profile, including real local MCP SDK transport. This does not substitute for the actual Claude or ChatGPT connected acceptance tests.

GitHub Actions run `50404701587` for older head `9097297` failed before a runner or any step started because an Actions budget prevented use. After access returned, run `50404989877` was rerun on head `28dde44`; attempt 2 completed successfully, including both MCP response profiles and targeted Agent/Broker tests. The earlier budget result was not a test failure.

## Rollback and rollout gate

Rollback procedure after a verified deployment: restore `SENTINEL_BS_MCP_RESPONSE_PROFILE=legacy` in the actual Hub service environment, restart the Hub through the documented release mechanism, then verify its running SHA, health, Agent connectivity, audit continuity and real MCP `hosts_list`/`job_get` legacy behavior. Preserve a verified prior release and its manifest before any upgrade. The profile is Hub-wide; both Claude and ChatGPT integrations will observe the same setting if they share this Hub.

Before production: finish E2 evidence contract, run full tests under both profiles and classify every delta against `main`; stage the exact release and verify rollback; run the same successful workflows through actual Claude and ChatGPT connectors with identical prompt/model/effort/client settings per pair where possible; confirm authorization, failures, cancellation, idempotency, audit and full retrieval; capture provider usage if exposed. Only then enable compact, inspect live MCP responses and record the deployed SHA. A local benchmark or merged commit does not prove activation.

## Next action

Finish E2 edit-diff contract without expanding read privileges or exposing full files. Obtain actual Claude connector access and run connector-specific E4 acceptance, then ChatGPT acceptance on the intended integration. Reconcile any shared-Hub effect, deploy only after gates pass, and read back the running revision, active response behavior, health, Agent connection and audit. After each risky operation, update this checkpoint with the exact revision and readback.
