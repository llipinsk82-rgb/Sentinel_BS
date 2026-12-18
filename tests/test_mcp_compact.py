import json

import pytest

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


def test_ansi_stripped_and_reads_not_windowed():
    assert compact_job(_job(stdout="\x1b[31mred\x1b[0m"))["stdout"] == "red"
    big = "x" * 50_000
    assert compact_job(_job(operation="read", stdout=big))["stdout"] == big


def test_minified_text_content():
    assert dumps({"a": [1, 2]}) == '{"a":[1,2]}'


class _Svc:
    def job_get(self, job_id):
        return _job(stdout="y" * 20_000)

    def hosts_list(self):
        return [{"host_id": "h1"}, {"host_id": "h2"}]


@pytest.mark.asyncio
async def test_server_sends_one_minified_block():
    server = build_mcp_server(_Svc())
    res = await server.call_tool("job_get", {"job_id": "j1"})
    assert len(res.content) == 1 and "\n  " not in res.content[0].text
    assert json.loads(res.content[0].text) == res.structuredContent
    assert len(res.content[0].text) < 7000
    full = await server.call_tool("job_get", {"job_id": "j1", "verbose": True})
    assert full.structuredContent["stdout"] == "y" * 20_000
    hosts = await server.call_tool("hosts_list", {})
    assert len(hosts.content) == 1 and hosts.structuredContent == {"result": [{"host_id": "h1"}, {"host_id": "h2"}]}
