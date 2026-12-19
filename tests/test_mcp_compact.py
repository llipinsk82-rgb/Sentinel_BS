import json

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from sentinel_bs_hub.mcp_compact import compact_job, dumps
from sentinel_bs_hub.mcp_server import build_mcp_server


def _job(**overrides):
    job = {
        "job_id": "j1", "host_id": "h1", "operation": "exec", "args_summary": {"argv0": "ls"},
        "status": "success", "created_at": "t0", "updated_at": "t1", "timeout_seconds": 30,
        "actor": "mcp:oauth:x", "correlation_id": "c1", "exit_code": 0,
        "stdout": "ok\n", "stderr": "", "truncated": False, "duration_ms": 12,
        "error_code": None, "progress_history": [{"stage": "run"}] * 32, "progress": {"stage": "run"},
        "current": None, "total": None, "error": None, "live_state": "finished",
    }
    job.update(overrides)
    return job


def test_compact_drops_bookkeeping_but_keeps_result():
    out = compact_job(_job())
    assert out == {"job_id": "j1", "operation": "exec", "status": "success", "exit_code": 0,
                   "stdout": "ok\n", "duration_ms": 12, "live_state": "finished"}


def test_verbose_returns_full_record():
    job = _job()
    assert compact_job(job, verbose=True) is job


def test_non_job_dicts_untouched():
    data = {"job_id": "x", "pattern": None}
    assert compact_job(data) is data


def test_long_output_is_windowed_and_pageable():
    text = "".join(f"line {i}\n" for i in range(5000))
    out = compact_job(_job(stdout=text))
    assert len(out["stdout"]) < 6200
    assert out["stdout"].startswith("line 0\n") and out["stdout"].endswith("line 4999\n")
    info = out["stdout_window"]
    assert info["total_chars"] == len(text) and info["omitted_chars"] > 0
    page = compact_job(_job(stdout=text), output_offset=1500, max_output_chars=1000)
    assert page["stdout"] == text[1500:2500]
    assert page["stdout_window"]["next_offset"] == 2500


def test_unicode_pages_reconstruct_stored_output_without_rerun():
    text = "ż🙂漢" * 1000
    pages = []
    offset = 0
    while True:
        out = compact_job(_job(stdout=text), output_offset=offset, max_output_chars=200)
        pages.append(out["stdout"])
        window = out["stdout_window"]
        assert window["total_chars"] == len(text)
        offset = window["next_offset"]
        if offset is None:
            break
    assert "".join(pages) == text
    small = compact_job(_job(stdout=text), output_offset=0, max_output_chars=1)
    assert small["stdout"] == text[0]
    final = compact_job(_job(stdout="ż"), output_offset=0, max_output_chars=10)
    assert final["stdout_window"] == {"total_chars": 1, "offset": 0, "next_offset": None}


@pytest.mark.parametrize("status", ["failed", "timed_out", "cancelled", "denied", "rejected"])
def test_terminal_failures_keep_indicators(status):
    out = compact_job(_job(status=status, exit_code=None, error_code="policy_denied"))
    assert out["status"] == status
    assert out["exit_code"] is None
    assert out["error_code"] == "policy_denied"
    assert out["truncated"] is False


def test_ansi_stripped_and_reads_not_windowed():
    assert compact_job(_job(stdout="\x1b[31mred\x1b[0m"))["stdout"] == "red"
    big = "x" * 50_000
    assert compact_job(_job(operation="read", stdout=big))["stdout"] == big


def test_service_status_and_edit_summary_have_full_verbose_recovery():
    status_text = "● ssh.service\n Active: active (running) since Thu 2026-12-17 10:00:00 UTC; 1 day ago\n Main PID: 123\n" + "log\n" * 20
    service = _job(operation="service", stdout=status_text,
                   args_summary={"service": "ssh", "action": "status"})
    compact = compact_job(service)
    assert (compact["unit"], compact["active_state"], compact["sub_state"], compact["main_pid"]) == ("ssh", "active", "running", 123)
    assert compact["since"] == "Thu 2026-12-17 10:00:00 UTC"
    assert compact["stdout"].count("log") == 10
    assert compact_job(service, verbose=True)["stdout"] == status_text
    page = compact_job(service, output_offset=0, max_output_chars=50)
    assert page["stdout"] == status_text[:50]
    assert page["stdout_window"] == {
        "total_chars": len(status_text), "offset": 0, "next_offset": 50,
    }
    edit = compact_job(_job(operation="edit", stdout="", args_summary={"path": "/tmp/a", "mode": "write", "bytes": 8}))
    assert edit["path"] == "/tmp/a" and edit["bytes_submitted"] == 8
    assert edit["lines_changed"] is None and edit["diff"] is None
    assert edit["edit_evidence_unavailable_reason"] == "agent_result_has_no_before_after_content"
    assert "lines_changed" not in compact_job(_job(operation="edit"), verbose=True)
    assert "edit_evidence_unavailable_reason" not in compact_job(_job(operation="edit", status="failed"))


def test_search_rows_are_short_and_full_results_are_recoverable():
    raw = json.dumps({"operation": "search", "matches": [
        {"path": "src/app.py", "line_number": 12, "preview": "x" * 240},
        {"path": "README.md"}], "truncated": True})
    assert compact_job(_job(operation="read", stdout=raw, args_summary={"path": "/tmp/file.json"}))["stdout"] == raw
    source = _job(operation="read", stdout=raw, args_summary={"mode": "search"})
    compact = compact_job(source)
    assert compact["stdout"].startswith("src/app.py:12: " + "x" * 120)
    assert "README.md" in compact["stdout"] and compact["truncated"]
    assert compact_job(source, verbose=True)["stdout"] == raw


def test_minified_text_content():
    assert dumps({"a": [1, 2]}) == '{"a":[1,2]}'


class _Svc:
    def job_get(self, job_id):
        return _job(stdout="y" * 20_000)

    async def job_wait(self, job_id, wait_seconds):
        self.waited = wait_seconds
        return self.job_get(job_id)

    def hosts_list(self):
        return [{"host_id": "h1", "status": "online", "telemetry": {"cpu_count": 4}}, {"host_id": "h2"}]

    def audit_recent(self, host_id=None, operation=None, limit=50):
        self.audit_limit = limit
        return [{"job_id": "j1", "operation": "exec", "result": "failed",
                 "timestamp": "2026-01-01T00:00:00Z", "actor": "test", "args_summary": {}}]


@pytest.mark.asyncio
async def test_server_sends_one_minified_block():
    server = build_mcp_server(_Svc(), response_profile="compact")
    res = await server.call_tool("job_get", {"job_id": "j1"})
    assert len(res.content) == 1 and "\n  " not in res.content[0].text
    assert json.loads(res.content[0].text) == res.structuredContent
    assert len(res.content[0].text) < 7000
    full = await server.call_tool("job_get", {"job_id": "j1", "verbose": True})
    assert full.structuredContent["stdout"] == "y" * 20_000
    hosts = await server.call_tool("hosts_list", {})
    assert len(hosts.content) == 1 and hosts.structuredContent == {"result": [{"host_id": "h1", "status": "online"}, {"host_id": "h2"}]}
    full_hosts = await server.call_tool("hosts_list", {"verbose": True})
    assert full_hosts.structuredContent["result"][0]["telemetry"] == {"cpu_count": 4}


@pytest.mark.asyncio
async def test_audit_compact_default_limit_and_full_retrieval():
    svc = _Svc()
    server = build_mcp_server(svc, response_profile="compact")
    compact = await server.call_tool("audit_recent", {})
    assert svc.audit_limit == 10
    assert compact.structuredContent == {"result": [{"job_id": "j1", "operation": "exec",
                                                   "status": "failed", "created_at": "2026-01-01T00:00:00Z"}]}
    full = await server.call_tool("audit_recent", {"verbose": True, "limit": 50})
    assert svc.audit_limit == 50
    assert full.structuredContent["result"][0]["actor"] == "test"
    legacy_svc = _Svc()
    legacy = build_mcp_server(legacy_svc, response_profile="legacy")
    await legacy.call_tool("audit_recent", {})
    assert legacy_svc.audit_limit == 50


@pytest.mark.asyncio
async def test_job_get_wait_is_bounded_and_only_for_reads(monkeypatch):
    svc = _Svc()
    monkeypatch.setenv("SENTINEL_BS_MCP_MAX_WAIT_SECONDS", "3")
    server = build_mcp_server(svc, response_profile="compact")
    result = await server.call_tool("job_get", {"job_id": "j1", "wait_seconds": 100})
    assert svc.waited == 3
    assert result.structuredContent["status"] == "success"
    with pytest.raises(ToolError, match="wait_seconds is only valid"):
        await server.call_tool("job_get", {"job_id": "j1", "action": "cancel", "wait_seconds": 1})


@pytest.mark.asyncio
async def test_legacy_profile_is_default_and_unchanged(monkeypatch):
    monkeypatch.delenv("SENTINEL_BS_MCP_RESPONSE_PROFILE", raising=False)
    server = build_mcp_server(_Svc())
    content, structured = await server.call_tool("job_get", {"job_id": "j1"})
    assert structured["stdout"] == "y" * 20_000 and "progress_history" in structured
    paged = await server.call_tool("job_get", {"job_id": "j1", "output_offset": 0, "max_output_chars": 500})
    assert paged.structuredContent["stdout"] == "y" * 500


def test_env_selects_profile(monkeypatch):
    from sentinel_bs_hub.mcp_compact import resolve_profile
    monkeypatch.setenv("SENTINEL_BS_MCP_RESPONSE_PROFILE", "compact")
    assert resolve_profile(None) == "compact"
    with pytest.raises(ValueError):
        resolve_profile("tiny")
