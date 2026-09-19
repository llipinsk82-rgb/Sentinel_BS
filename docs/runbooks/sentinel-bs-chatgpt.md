# Sentinel_BS — ChatGPT direct-control runbook

## Goal

Sentinel_BS is the normal server-control plane for ChatGPT. SentinelX is temporary development/recovery scaffolding until final cutover. The public MCP surface remains exactly 10 tools: `hosts_list`, `host_capabilities`, `host_exec`, `host_script_run`, `host_read`, `host_edit`, `host_service`, `host_git`, `job_get`, `audit_recent`.

## Server contract

- Remote Streamable HTTP endpoint: `https://mcp.blackserv.eu/mcp`.
- M6 OAuth resource-server mode is fail-closed and uses bearer tokens validated for exact issuer, resource/audience, expiry and signature.
- Protected-resource metadata: `/.well-known/oauth-protected-resource/mcp`.
- Scopes: `sentinel:read` for host list/capabilities/read/job/audit; `sentinel:write` for exec/script/edit/service/git.
- OAuth actor identity is bounded and propagated to jobs/audit; bearer tokens and raw claims are not persisted.
- Mutation tools accept optional `operation_key` for durable retry/idempotency. The same actor/host/operation/key/request returns the original job; changed payload under the same key fails closed.

## Daily ChatGPT workflows

Typical requests should map to the smallest tool needed: list hosts, inspect capabilities, read a file, execute an allowlisted command, run an allowlisted script, perform a policy-scoped edit, manage an allowlisted service, perform a policy-scoped Git action, poll a job, and inspect audit. Mutating calls should use a stable per-action `operation_key` so UI/client retries cannot duplicate work.

## Native ChatGPT connection acceptance

A fresh ChatGPT conversation must be able to connect to the remote MCP server, authenticate, discover exactly the 10 tools, complete a read workflow, complete a harmless policy-allowed write workflow, poll the resulting job, and observe the authenticated actor in audit. No SentinelX call may carry any MCP request during this acceptance.

As of 2026-09-19, OpenAI's current Help Center says full custom MCP including write/modify actions is available to ChatGPT Business and Enterprise/Edu. Pro supports read/fetch custom MCP in developer mode; full write MCP is not available there. The owner account is currently Plus, so final native write acceptance is a `PRODUCT_GATE`, not permission to weaken Sentinel_BS authentication or claim a false PASS.

Official reference: `https://help.openai.com/en/articles/12584461-developer-mode-and-mcp-apps-in-chatgpt`.

## Independent break-glass

If the normal MCP path is unavailable, use the root-only local `sentinel-bs-breakglass` CLI documented in `docs/runbooks/sentinel-bs-breakglass.md`. It has no network listener and no arbitrary shell interface. Do not re-enable SentinelX merely for routine administration once M6 cutover is complete.
