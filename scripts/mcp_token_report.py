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
                 "agent_version": "1.0", "capabilities": ["exec", "read", "edit"],
                 "last_seen_at": "2026-01-01T00:00:00Z", "capabilities_hash": "a" * 64,
                 "config_revision": 2, "telemetry": {"cpu_count": 4, "memory_total_bytes": 8_000_000_000,
                 "memory_available_bytes": 4_000_000_000, "storage_total_bytes": 100_000_000_000,
                 "storage_free_bytes": 50_000_000_000, "kernel_release": "6.1.0",
                 "os_name": "Debian GNU/Linux", "os_version": "12", "uptime_seconds": 3600,
                 "service_health": {"services": [{"name": "sshd", "state": "active"}]}}}]

    def audit_recent(self, host_id=None, operation=None, limit=50):
        return [{"job_id": f"fixture-{i}", "operation": "exec", "result": "success",
                 "timestamp": "2026-01-01T00:00:00Z", "actor": "mcp:fixture",
                 "host_id": "fixture-host", "args_summary": {"command": "pytest", "argc": 2},
                 "correlation_id": "fixture-correlation", "duration_ms": 12} for i in range(limit)]

    async def host_service(self, host_id, service, action, **kwargs):
        return job("service", stdout="active (running)\n" + "log line\n" * 15)

    async def host_read(self, host_id, path, **kwargs):
        operation = kwargs.get("operation", "read")
        if operation == "read":
            return job("read", stdout="sample configuration\n" * 20)
        matches = [{"path": f"src/app{i}.py", "line_number": i + 1,
                    "preview": "match " + "context " * 24} for i in range(8)]
        return job("read", stdout=json.dumps({"operation": "search", "matches": matches,
                                              "truncated": False}))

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

    async def job_wait(self, job_id, wait_seconds):
        return self.job_get("finished")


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
    "long job with wait": [("job_get", {"job_id": "running", "wait_seconds": 1})],
    "reconnect": [("job_get", {"job_id": "finished"})],
    "policy rejection": [("host_exec", {"host_id": "fixture-host", "argv": ["denied"]})],
    "authorized staging edit": [("host_edit", {"host_id": "fixture-host", "path": "/tmp/config", "operation": "write", "content": "updated"})],
    "recent audit": [("audit_recent", {})],
}


def sizes(result):
    content, structured = result if isinstance(result, tuple) else (result.content, result.structuredContent)
    texts = [block.text for block in content if block.type == "text"]
    text_chars = sum(map(len, texts))
    text_bytes = sum(len(value.encode("utf-8")) for value in texts)
    structured_json = json.dumps(structured, ensure_ascii=False, default=str) if structured is not None else ""
    return text_chars, text_bytes, len(structured_json), len(structured_json.encode("utf-8"))


async def collect():
    rows = []
    for profile in ("legacy", "compact"):
        server = build_mcp_server(FixtureService(), response_profile=profile)
        tools = await server.list_tools()
        list_json = json.dumps([tool.model_dump(mode="json") for tool in tools], ensure_ascii=False)
        list_chars, list_bytes = len(list_json), len(list_json.encode("utf-8"))
        for workflow, calls in WORKFLOWS.items():
            start = perf_counter()
            text_chars = text_bytes = structured_chars = structured_bytes = 0
            for name, args in calls:
                result = await server.call_tool(name, args)
                if not isinstance(result, tuple) and result.isError:
                    raise RuntimeError(f"fixture call failed: {workflow}: {name}")
                a, b, c, d = sizes(result)
                text_chars += a
                text_bytes += b
                structured_chars += c
                structured_bytes += d
            rows.append((profile, workflow, len(calls), text_chars, text_bytes, structured_chars,
                         structured_bytes, round((perf_counter() - start) * 1000, 2), list_chars, list_bytes))
    return rows


def render(rows):
    lines = ["# MCP fixture comparison", "", "Deterministic fake-service calls on the same server revision under both response profiles. No live host, model, or provider call is made. Success and retries for real tasks, provider input/output/cache usage, and billed credits are unknown. Elapsed time is local tool-call time and varies by machine.", "", "Estimated tokens = text-content characters / 4, only an approximation. Structured content is measured separately; clients may expose one or both representations, and counting both as provider input would be unjustified. Bytes are UTF-8 encoded JSON payload bytes, not credits.", "", "| Profile | Workflow | Calls | Text chars | Text UTF-8 bytes | Structured chars | Structured UTF-8 bytes | Est. text tokens | Elapsed ms | Retries | Task success | Credits |", "|---|---|---:|---:|---:|---:|---:|---:|---:|---|---|---|",]
    for profile, workflow, calls, text_chars, text_bytes, structured_chars, structured_bytes, elapsed, _, _ in rows:
        lines.append(f"| {profile} | {workflow} | {calls} | {text_chars} | {text_bytes} | {structured_chars} | {structured_bytes} | {text_chars / 4:.1f} | {elapsed:.2f} | unknown | unknown | unknown |")
    lines += ["", "| Profile | tools/list JSON chars | tools/list UTF-8 bytes |", "|---|---:|---:|",]
    for profile in ("legacy", "compact"):
        row = next(row for row in rows if row[0] == profile)
        lines.append(f"| {profile} | {row[8]} | {row[9]} |")
    lines += ["", "Fixtures cover inventory, service status, file read, search, git, failure output, long-job polling, reconnect, a denied response, and edit. These fake responses do not exercise real authorization or task verification. For paired provider runs, use identical prompts, model, effort, client, and fixture revision and record provider usage separately.", ""]
    return "\n".join(lines)


if __name__ == "__main__":
    print(render(asyncio.run(collect())))
