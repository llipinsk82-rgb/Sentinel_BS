"""Deterministic MCP boundary size report; no live hosts or provider calls."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from time import perf_counter

from sentinel_bs_hub.mcp_server import build_mcp_server


def job(operation="exec", status="success", stdout="ok\n", **extra):
    value = {
        "job_id": "fixture-job", "host_id": "fixture-host", "operation": operation,
        "status": status, "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:01Z", "timeout_seconds": 30,
        "actor": "fixture", "correlation_id": "fixture-correlation",
        "args_summary": {"argv0": "fixture"}, "exit_code": 0,
        "stdout": stdout, "stderr": "", "truncated": False,
        "duration_ms": 12, "error_code": None,
        "progress_history": [{"stage": "run"}] * 32,
        "progress": {"stage": "run"}, "live_state": "finished",
    }
    value.update(extra)
    return value


class FixtureService:
    def hosts_list(self):
        return [{"host_id": "fixture-host", "label": "Fixture", "status": "online",
                 "agent_version": "1.0", "capabilities": ["exec", "read", "edit"]}]

    async def host_service(self, host_id, service, action, **kwargs):
        return job("service", stdout="active (running)\n" + "log line\n" * 15)

    async def host_read(self, host_id, path, **kwargs):
        operation = kwargs.get("operation", "read")
        output = "sample configuration\n" * 20 if operation == "read" else "src/app.py:42: match\n" * 8
        return job(operation, stdout=output)

    async def host_git(self, host_id, operation, path, **kwargs):
        return job("git", stdout=(" M src/app.py\n" if operation == "status" else "+change\n" * 60))

    async def host_exec(self, host_id, argv, **kwargs):
        if argv == ["denied"]:
            return job(status="denied", stdout="", exit_code=None, error_code="policy_denied")
        return job(stdout="failure detail\n" * 300, status="failed", exit_code=1)

    async def host_edit(self, host_id, path, operation, content=None, **kwargs):
        return job("edit", stdout="updated\n", path=path, bytes_changed=7)

    def job_get(self, job_id):
        if job_id == "running":
            return job(status="running", stdout="", exit_code=None, live_state="running")
        return job(stdout="line\n" * 3000)


# Each workflow is a fixed tool-call sequence. Results are fixture responses,
# not proof that a real host task succeeded.
WORKFLOWS = {
    "inventory": [("hosts_list", {})],
    "service status": [("host_service", {"host_id": "fixture-host", "service": "sshd", "action": "status"})],
    "targeted file read": [("host_read", {"host_id": "fixture-host", "path": "/tmp/config", "max_bytes": 4096})],
    "search": [("host_read", {"host_id": "fixture-host", "path": "/tmp/src", "operation": "search", "pattern": "match"})],
    "git status/diff": [("host_git", {"host_id": "fixture-host", "operation": op, "path": "/tmp/repo"}) for op in ("status", "diff")],
    "test failure": [("host_exec", {"host_id": "fixture-host", "argv": ["pytest"]})],
    "long job": [("job_get", {"job_id": "running"}), ("job_get", {"job_id": "finished"})],
    "reconnect": [("job_get", {"job_id": "finished"})],
    "policy rejection": [("host_exec", {"host_id": "fixture-host", "argv": ["denied"]})],
    "authorized staging edit": [("host_edit", {"host_id": "fixture-host", "path": "/tmp/config", "operation": "write", "content": "updated"})],
}


def sizes(result):
    content, structured = result if isinstance(result, tuple) else (result.content, result.structuredContent)
    texts = [block.text for block in content if block.type == "text"]
    text_chars = sum(map(len, texts))
    text_bytes = sum(len(value.encode("utf-8")) for value in texts)
    structured_chars = len(json.dumps(structured, ensure_ascii=False, default=str)) if structured is not None else 0
    return text_chars, text_bytes, structured_chars


async def collect():
    rows = []
    for profile in ("legacy", "compact"):
        server = build_mcp_server(FixtureService(), response_profile=profile)
        tools = await server.list_tools()
        list_chars = len(json.dumps([tool.model_dump(mode="json") for tool in tools], ensure_ascii=False))
        for workflow, calls in WORKFLOWS.items():
            start = perf_counter()
            text_chars = text_bytes = structured_chars = 0
            for name, args in calls:
                result = await server.call_tool(name, args)
                if not isinstance(result, tuple) and result.isError:
                    raise RuntimeError(f"fixture call failed: {workflow}: {name}")
                a, b, c = sizes(result)
                text_chars += a
                text_bytes += b
                structured_chars += c
            rows.append((profile, workflow, len(calls), text_chars, text_bytes, structured_chars,
                         round((perf_counter() - start) * 1000, 2), list_chars))
    return rows


def render(rows):
    lines = ["# MCP E0 fixture baseline", "", "Deterministic fake-service calls on the same server revision under both response profiles. No live host, model, or provider call is made. Success and retries for real tasks, provider input/output/cache usage, and billed credits are unknown. Elapsed time is local tool-call time and varies by machine.", "", "Estimated tokens = model-visible text characters / 4; this is only an approximation. Structured content is reported separately because clients may expose it as well. Bytes below are UTF-8 bytes of the text content.", "", "| Profile | Workflow | Calls | Text chars | Text bytes | Structured chars | Est. text tokens | Elapsed ms | Retries | Task success | Credits |", "|---|---|---:|---:|---:|---:|---:|---:|---|---|---|",]
    for profile, workflow, calls, text_chars, text_bytes, structured_chars, elapsed, _ in rows:
        lines.append(f"| {profile} | {workflow} | {calls} | {text_chars} | {text_bytes} | {structured_chars} | {text_chars / 4:.1f} | {elapsed:.2f} | unknown | unknown | unknown |")
    lines += ["", "| Profile | tools/list JSON chars |", "|---|---:|",]
    for profile in ("legacy", "compact"):
        lines.append(f"| {profile} | {next(row[7] for row in rows if row[0] == profile)} |")
    lines += ["", "Fixtures cover inventory, service status, file read, search, git, failure output, long-job polling, reconnect, a denied response, and edit. These fake responses do not exercise real authorization or task verification. For paired provider runs, use identical prompts, model, effort, client, and fixture revision and record provider usage separately.", ""]
    return "\n".join(lines)


if __name__ == "__main__":
    print(render(asyncio.run(collect())))
