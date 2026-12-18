# Handoff — Blackserv MCP token diet (2026-12-18)

For: Codex or Claude Code, working in this repo (`sentinel_bs`).
Goal: cut the tokens Blackserv MCP costs per session as far as possible
**without removing any capability**. Every saving needs an opt-in way back to
the full data (`verbose`, paging, filters).

Branch: `mcp-token-diet` (PR #12, open, not merged).

## Why it costs tokens

Every MCP result goes into the model's context and is re-sent on every later
turn. So the cost of a result is its size × the turns left in the session.
The main costs, biggest first:

1. Large tool results (full stdout, full job records, progress history).
2. Polling: each `job_get` call is a round trip that re-sends the whole context.
3. Tool definitions (names, descriptions, schemas), sent with every message.
4. Fixed client overhead (claude.ai system prompt, other connectors) — out of scope.

## Ground rules (all stages)

- Change only the MCP boundary: `hub/sentinel_bs_hub/mcp_server.py`,
  `hub/sentinel_bs_hub/mcp_compact.py`, and MCP-only helpers. Don't change the
  service layer's return data (`mcp_tools.py`), the panel, the agents or the
  OAuth scopes, unless a stage says so.
- Keep every tool's scope requirement (`sentinel:read` / `sentinel:write`) and
  its policy checks exactly as they are.
- Each new size-reducing default needs an escape hatch, and a test proving the
  escape hatch returns the full data.
- File read/download content must never be silently cut. It already has
  `max_bytes`.
- Run the tests after each stage:
  `.venv/bin/python -m pytest -q -p no:cacheprovider`
  Known pre-existing failures (also on `main`, don't fix here):
  `test_editor_review::test_windows_editor_round_trip_and_drift`,
  `test_fleet_panel::test_assignment_context_and_safe_audit_without_policy_engine`,
  `test_m5b_policy_manager_integration::test_full_policy_manager_apply_keeps_same_agent_and_mcp_session`,
  and 3 tests in `test_policy_panel_routes.py`.
- One commit per stage, with the measured before/after numbers in the message.

---

## Stage 0 — Measurement harness  *(do first)*

Make the savings measurable, so every later stage reports real numbers.

- Add `scripts/mcp_token_report.py`. It builds the server with a fake service
  (pattern: `tests/test_mcp_compact.py::_Svc`), calls each tool with realistic
  fixtures, and prints per tool: `len(content[0].text)` and an estimated token
  count (chars / 4).
- Also print the size of `tools/list` (all tool definitions as the client sees
  them) — get it from `await server.list_tools()` and dump it as JSON.
- Fixtures: a small command (15 lines), a log tail (300 lines), a 3,000-line
  output, a running job with 32 progress samples, `hosts_list` with 5 hosts,
  `audit_recent` with 50 entries, `project_memory` checkpoint.

**Done when:** the script runs and prints a table; the numbers go into this
doc under "Results".

## Stage 1 — Finish and merge PR #12  *(already built)*

Already on the branch:
- Minified JSON text content in one block (FastMCP default is `indent=2`, one
  block per list item).
- Job results drop bookkeeping, duplicate alias fields, nulls and the
  32-sample `progress_history`; `job_get verbose=true` returns the full record.
- exec/script/service/git output is shown head+tail (6000 chars by default),
  pageable with `job_get output_offset` + `max_output_chars`. ANSI codes stripped.

Measured: systemctl status 10,670 → 753 chars (-93%); 300-line log
34,115 → 6,318 (-81%); 3,000 lines 256,815 → 6,319 (-98%); running-job poll
9,935 → 89 (-99%).

To do:
- Review the PR. Check that `lean_tool` keeps the declared output schema valid
  for every tool (structuredContent must still match).
- Merge, deploy the hub, restart it, and reconnect the connector in claude.ai.
- Live check on a real host: `host_exec` `["journalctl","-n","500"]`, then
  `job_get` — expect a windowed result with `stdout_window`; then
  `job_get verbose=true` — expect the full record.

## Stage 2 — Wait for the result instead of polling  *(biggest remaining win)*

Today: `host_exec` returns a queued job, then the model polls `job_get`
2–5 times. Each poll re-sends the whole conversation.

- Add `wait_seconds: float = 0` to `host_exec`, `host_script_run`, `host_read`,
  `host_edit`, `host_service`, `host_git` (and `host_update` if safe).
- With `wait_seconds > 0`, the MCP layer submits the job, then waits for it to
  finish (cap at e.g. 25 s, below client timeouts) and returns the finished,
  compacted result. If it's still running, it returns the compact running
  state, and the model falls back to `job_get`.
- Waiting must use the existing job store/events, not a busy loop. Look at how
  `job_get` reads live state in `mcp_tools.py`.
- Consider defaulting `wait_seconds` to ~15 for exec and read. Measure first.

**Tests:** fast job → one call returns the final result; slow job → returns the
running state at the cap; a cancel still works.

## Stage 3 — Shorter tool definitions

Sent with every message, so a fixed saving on every turn.

- Shorten docstrings to one line each, keeping the scope requirement words
  (`Requires sentinel:read/write`) — some clients rely on them.
- Remove defaults and descriptions the model doesn't need; keep `Literal` enums
  (they prevent bad calls).
- Don't merge tools in this stage. That changes the API for ChatGPT and
  other clients (see Stage 7).

**Done when:** the `tools/list` size from Stage 0 drops, and
`tests/test_mcp_server.py` (tool list and annotations) still passes.

## Stage 4 — Read less: search and line ranges

- `host_read operation=read`: add `start_line` / `end_line` (or `line_range`)
  and `tail_lines`, so the model can read part of a file.
- `operation=search`: return `path:line:text` lines, capped by `max_entries`,
  not full JSON objects for every match.
- `operation=list`: return compact rows (`name`, `type`, `size`), with full
  stat only when `verbose=true`.
- These may need small agent-side support. If the agent can't do line ranges
  yet, slice in the MCP layer after the read, and mark it as a follow-up.

## Stage 5 — Small edit and service results

- `host_edit`: on success return `{status, path, bytes, lines_changed}` plus a
  short unified diff (cap ~60 lines). Never echo the whole file back. Keep the
  full result under `verbose=true`.
- `host_service status`: return `{unit, active, sub, since, main_pid}` plus the
  last 10 log lines, not the full `systemctl status` text. Full text with
  `verbose=true`.
- `host_git`: `status` → porcelain short form; `diff` → windowed like exec output
  (already covered by Stage 1).

## Stage 6 — Compact list tools

- `hosts_list`: return one compact row per host
  (`host_id, name, online, agent_version, last_seen`). Add `fields` or
  `verbose` for the full metadata.
- `host_capabilities`: drop rarely used keys by default and keep them under
  `verbose`.
- `audit_recent`: default `limit` 50 → 10. Return compact rows
  (`job_id, operation, status, exit_code, created_at`), full rows with `verbose`.
  Update `test_m3a` (it reads `args_summary` from audit rows) to pass `verbose`.
- `project_memory`: check its largest actions (`history`, `runner_history`) and
  page them.

## Stage 7 — Optional: fewer tools

Only if Stages 0–6 leave tool definitions as a noticeable share of the cost.
Merging tools (for example `host_service` + `host_git` + `host_script_run` into
one `host_action`) saves definition tokens but breaks existing clients and
tests (`test_m6_chatgpt_acceptance`, `test_m7_product_acceptance`). Decide
with the owner before starting.

## Stage 8 — Verify end to end

- Run the Stage 0 report and fill in the table below.
- Real session on a live host, same task done before and after (for example:
  check nginx status, tail its error log, fix one config line, reload). Compare
  the total tokens the session used.
- Update `AGENTS.md` / `CLAUDE.md` tool notes: mention `wait_seconds`,
  `verbose`, `output_offset`, and the line ranges.

## Results

| Tool / case | Before (chars) | After (chars) | Saved |
|---|---|---|---|
| systemctl status, 15 lines | 10,670 | 753 | 93% |
| log tail, 300 lines | 34,115 | 6,318 | 81% |
| 3,000-line output | 256,815 | 6,319 | 98% |
| job_get poll while running | 9,935 | 89 | 99% |
| tools/list | — | — | Stage 3 |
| polls per command | ~2–5 | — | Stage 2 |

## Prompt to start a session

> Read `docs/HANDOFF_2026-12-18_MCP_TOKEN_DIET.md`. Work on branch
> `mcp-token-diet`. Do Stage 0, then the next unfinished stage. Follow the
> ground rules. Run the tests, record before/after numbers in the Results
> table, commit, and stop at the end of the stage with a short summary.
