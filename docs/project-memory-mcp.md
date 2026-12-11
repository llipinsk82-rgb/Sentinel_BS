# Project Memory — Sentinel BS × BlackServ CTO 4.0

Status: development, not a production acceptance statement. Part of issue #6, stacked on #5 via draft PR #7.

## Calls

The original ten tools retain their names and existing inputs. Host operation calls accept an optional `project_context` object with `project_id`, `stage_id` and `task_id` (short identifiers, never credentials). Example:

```json
{"host_id":"<enrolled-host-id>","argv":["git","status"],"project_context":{"project_id":"FRANEK","stage_id":"FR-120","task_id":"check-1"}}
```

No context is UNKNOWN, not inferred from hostname. The existing job UUID is the operation ID. Idempotency binds explicit context to the request. Agent wire protocol is unchanged.

New read tool (sentinel:read):

- `project_memory(action="checkpoint", project_id="FRANEK")`: latest operation, most recent verified stage, stage status, recent failures/rejections and evidence references.
- `project_memory(action="history", project_id="FRANEK", stage_id="FR-120", limit=20)`: job history, optional task_id, host_id, since/until ISO UTC, execution_status, outcome PASS/FAIL/UNKNOWN, failures_only. Continue with next_cursor.
- `project_memory(action="rejections", project_id="FRANEK")`: pre-dispatch rejections (not fake executed jobs).
- `project_memory(action="verifications", project_id="FRANEK")`: stage verification history, optional stage_id and cursor.
- `project_memory(action="operation", operation_id="<UUID>")`: one operation/rejection/verification. For accepted job detail, existing job_get is explicitly requested only when authorized and necessary.

New write tool (sentinel:write):

```json
{
  "project_id":"FRANEK",
  "stage_id":"FR-120",
  "plan_revision":"<40 lowercase hex Git revision>",
  "expected_criteria":["TEST-1","TEST-2"],
  "results":[
    {"criterion_id":"TEST-1","outcome":"PASS","operation_ids":["<actual job UUID>"]},
    {"criterion_id":"TEST-2","outcome":"PASS","operation_ids":["<actual job UUID>"]}
  ]
}
```

Tool name: `project_verify_stage`. CTO must check the criterion set against the canonical plan at the specified Git revision and review actual results. Sentinel checks evidence existence, attribution, completion and truncation; it cannot independently infer semantic test coverage or authenticate the canonical plan from a supplied hash alone. Never claim a stage PASS merely because a command exit code is 0. Unreviewed/missing evidence remains UNKNOWN. Historical verified stages and later attempts are retained.

## Security and retention

No second database, VM or service. Project metadata is attached to existing jobs and audit events. Default responses omit raw script/command operands and stdout/stderr. Project argument previews retain only a fixed safe vocabulary; arbitrary script bodies are withheld, with hash/size/line count. The original job-result path uses improved known-pattern redaction; this is not a guarantee against unmarked arbitrary secrets. Do not put credentials in identifiers, commands or scripts. Full script capture is intentionally not enabled until a satisfactory secret-handling contract exists. Existing output data and backups cannot be assumed retrospectively sanitized.

`SENTINEL_BS_PROJECT_MEMORY_RETENTION_DAYS` defaults to 90 for Hub CLI, 0 disables detail retirement. The existing health loop retires old tagged terminal job details (not old legacy jobs), preserves event/job identifiers and verification-linked evidence, processes bounded batches. It does not promise physical erasure from old backups/WAL files.

## Acceptance

Full cross-platform release regression, output/secret handling and deployment verification remain mandatory. A fresh ordinary ChatGPT session must recover the plan from GitHub and current facts from Sentinel, with no manual handoff, no Work/Codex and no paid model API. A connector schema refresh may be needed after release. Do not report the feature live until the production MCP tools are observed and exercised.
