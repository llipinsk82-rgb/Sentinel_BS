# MCP response and retrieval guide

Respond to the user in Polish. Write handoffs, start messages, technical documentation and execution instructions in English. Accept Polish, English and mixed-language input.

Use this guide only after checking the active Hub response profile through a real MCP response. `legacy` remains the default. The profile is selected by the Hub process at startup and affects every integration sharing that Hub.

- Start with `hosts_list` and scoped `host_read`/search. Read only paths relevant to the task. Use `max_entries`, `max_bytes` and `byte_offset` instead of requesting whole directories or large files.
- For a versioned file range, call `host_read(operation="read", byte_offset=0, max_bytes=...)`, then `job_get` for the submitted job. Parse the returned JSON `stdout`; use its `next_offset` and `file_version` on the next `host_read`. Stop when `next_offset` is null. A `file_changed` result means restart the read from offset 0, and a range that exceeds the Agent's output limit can be retried with a smaller `max_bytes`. Use the same `file_version` throughout a traversal.
- For long job output, call `job_get(job_id, output_offset=0, max_output_chars=...)` and follow each stream's `next_offset` until null. Offsets count Unicode characters after ANSI removal. These pages read the stored job and do not resubmit it. `verbose=true` retrieves the full original record while it remains under normal retention.
- For long running jobs, use `job_get(job_id, wait_seconds=...)` with a value up to 25 seconds. If it returns a nonterminal status, call again as needed. On an uncertain mutation outcome, reconcile through the original `job_id` or `operation_key`; never auto-submit it again.
- Use `verbose=true` on `hosts_list`, `audit_recent` or `job_get` when full telemetry, audit attribution, failure details or original output is needed. Compact status never replaces the complete stored record. Request full logs after a failure or when the short status is insufficient.
- Use `operation_key` for mutations, preserve authorization scopes and policy checks, and run targeted tests before full regression gates. Record actual provider input/output/cache usage and credits only when the provider supplies them; text size and estimated tokens are separate measurements.

The compact search view shortens excerpts; `job_get(verbose=true)` returns the original search result. File reads and downloads have explicit byte limits and are not silently windowed by the MCP formatter. `job_get` output and audit details remain subject to the existing retention policy.
