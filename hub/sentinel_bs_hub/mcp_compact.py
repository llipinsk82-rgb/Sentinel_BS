"""Token-lean shaping of MCP tool results.

Applied only at the MCP boundary, so the panel, service layer and agents keep
the full job records. Nothing is lost: ``verbose=True`` on ``job_get`` returns
the complete record, and ``output_offset`` pages through long output.
"""
from __future__ import annotations

import functools
import inspect
import json
import os
import re
from typing import Any, Callable

from mcp.types import CallToolResult, TextContent

DEFAULT_MAX_OUTPUT_CHARS = 6000
MAX_OUTPUT_CHARS_LIMIT = 200_000
_HEAD_SHARE = 0.25

# Operations whose stdout/stderr is free-form text and safe to window.
# File reads/downloads keep their own byte limits and are never cut here.
_WINDOWED_OPERATIONS = frozenset({"exec", "script_run", "service", "git", "lifecycle_update"})

# Bookkeeping fields the model rarely needs; kept in verbose mode.
_VERBOSE_ONLY_KEYS = frozenset({
    "host_id", "actor", "correlation_id", "created_at", "updated_at",
    "timeout_seconds", "args_summary", "progress_history", "progress",
    "queue_wait_ms", "execution_ms", "last_activity_at", "started_at", "heartbeat",
    # Aliases that duplicate other fields:
    "current", "total", "error",
})

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\r(?!\n)")


def dumps(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str)


def _clean(text: str) -> str:
    return _ANSI_RE.sub("", text) if "\x1b" in text or "\r" in text else text


def _window(text: str, limit: int, offset: int | None) -> tuple[str, dict[str, int | None] | None]:
    """Return text that fits ``limit`` chars plus paging info when cut."""
    total = len(text)
    if offset is not None:
        start = max(0, min(offset, total))
        chunk = text[start:start + limit]
        end = start + len(chunk)
        info = {"total_chars": total, "offset": start, "next_offset": end if end < total else None}
        return chunk, info
    if total <= limit:
        return text, None
    head = int(limit * _HEAD_SHARE)
    tail = limit - head
    omitted = total - head - tail
    marker = f"\n…[{omitted} chars omitted; job_get output_offset={head} to page]…\n"
    return text[:head] + marker + text[-tail:], {"total_chars": total, "omitted_chars": omitted,
                                                  "next_offset": head}


def compact_job(
    data: dict[str, Any],
    *,
    verbose: bool = False,
    max_output_chars: int | None = None,
    output_offset: int | None = None,
) -> dict[str, Any]:
    # Only real job records (with a status) are reshaped.
    if not isinstance(data, dict) or verbose or "status" not in data:
        return data
    result: dict[str, Any] = {}
    for key, value in data.items():
        if key in _VERBOSE_ONLY_KEYS or (value is None and not (
            key in {"exit_code", "error_code"} and data.get("status") != "success"
        )):
            continue
        if key == "truncated" and value is False and data.get("status") == "success":
            continue
        result[key] = value
    progress = data.get("progress")
    if isinstance(progress, dict) and progress.get("stage") and data.get("live_state") != "finished":
        result["stage"] = progress["stage"]
    summary = data.get("args_summary")
    if data.get("operation") == "edit" and data.get("status") == "success":
        if isinstance(summary, dict):
            for key in ("path", "mode"):
                if isinstance(summary.get(key), str):
                    result[key] = summary[key]
            if isinstance(summary.get("bytes"), int):
                result["bytes_submitted"] = summary["bytes"]
        # The persisted Agent result has no before/after content. Write scope
        # does not grant read scope, so deriving a diff here would bypass policy.
        result["lines_changed"] = None
        result["diff"] = None
        result["edit_evidence_unavailable_reason"] = "agent_result_has_no_before_after_content"
    if (data.get("operation") == "service" and data.get("status") == "success"
            and isinstance(summary, dict) and summary.get("action") == "status"
            and output_offset is None and max_output_chars is None):
        result["unit"] = summary.get("service")
        raw = data.get("stdout")
        if isinstance(raw, str):
            active = re.search(r"^\s*Active:\s+(\S+)(?:\s+\(([^)]+)\))?(?:\s+since\s+([^;\n]+))?", raw, re.M)
            pid = re.search(r"^\s*Main PID:\s+(\d+)", raw, re.M)
            if active:
                result["active_state"] = active.group(1)
                if active.group(2):
                    result["sub_state"] = active.group(2)
                if active.group(3):
                    result["since"] = active.group(3)
            if pid:
                result["main_pid"] = int(pid.group(1))
            result["stdout"] = "\n".join(raw.splitlines()[-10:])
    # Only a persisted search request can authorize reshaping stdout. A file
    # read may contain identical JSON, and older jobs have no trustworthy mode.
    if (data.get("operation") == "read" and data.get("status") == "success"
            and isinstance(summary, dict) and summary.get("mode") == "search"):
        raw = data.get("stdout")
        if isinstance(raw, str) and raw.startswith("{"):
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError:
                payload = None
            if isinstance(payload, dict) and payload.get("operation") == "search":
                matches = payload.get("matches")
                if isinstance(matches, list):
                    lines = []
                    for match in matches:
                        if not isinstance(match, dict):
                            continue
                        path = match.get("path")
                        if not isinstance(path, str):
                            continue
                        line = match.get("line_number")
                        excerpt = match.get("preview")
                        lines.append(f"{path}:{line}: {str(excerpt)[:120]}" if isinstance(line, int)
                                     else path)
                    result["stdout"] = "\n".join(lines)
                    result["match_count"] = len(matches)
                    if payload.get("truncated"):
                        result["truncated"] = True
    if data.get("operation") in _WINDOWED_OPERATIONS or "operation" not in data:
        limit = DEFAULT_MAX_OUTPUT_CHARS if max_output_chars is None else max_output_chars
        limit = max(1, min(int(limit), MAX_OUTPUT_CHARS_LIMIT))
        for stream in ("stdout", "stderr"):
            text = result.get(stream)
            if not isinstance(text, str):
                continue
            if text == "" and output_offset is None:
                del result[stream]
                continue
            shown, info = _window(_clean(text), limit, output_offset)
            result[stream] = shown
            if info is not None:
                result[f"{stream}_window"] = info
    else:
        for stream in ("stdout", "stderr"):
            if result.get(stream) == "":
                del result[stream]
    return result


RESPONSE_PROFILES = ("legacy", "compact")
PROFILE_ENV = "SENTINEL_BS_MCP_RESPONSE_PROFILE"
_EXPLICIT_COMPACT_ARGS = ("output_offset", "max_output_chars")


def resolve_profile(value: str | None) -> str:
    profile = (value if value is not None else os.environ.get(PROFILE_ENV, "legacy")).strip().lower() or "legacy"
    if profile not in RESPONSE_PROFILES:
        raise ValueError(f"{PROFILE_ENV} must be one of {RESPONSE_PROFILES}, got {profile!r}")
    return profile


def lean_tool(shape: Callable[[Any, dict[str, Any]], Any] | None = None, *, profile: str = "compact"):
    """Wrap a FastMCP tool so its text content is minified JSON.

    FastMCP's default text form is indent=2 JSON (one block per list item),
    which repeats the structured content at roughly double the size. Text and
    structured content carry equivalent profile-shaped data.
    """
    def decorate(func):
        signature = inspect.signature(func)
        wraps_list = "list" in str(signature.return_annotation)

        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            value = func(*args, **kwargs)
            if inspect.isawaitable(value):
                value = await value
            if profile == "legacy":
                # Unchanged FastMCP behaviour, unless the caller explicitly
                # asks for a window of the output.
                if shape is None or not any(kwargs.get(k) is not None for k in _EXPLICIT_COMPACT_ARGS):
                    return value
            if shape is not None:
                value = shape(value, kwargs)
            structured = {"result": value} if wraps_list else value
            return CallToolResult(
                content=[TextContent(type="text", text=dumps(value))],
                structuredContent=structured,
            )

        return wrapper

    return decorate


def shape_job(value: Any, kwargs: dict[str, Any]) -> Any:
    return compact_job(
        value,
        verbose=bool(kwargs.get("verbose", False)),
        max_output_chars=kwargs.get("max_output_chars"),
        output_offset=kwargs.get("output_offset"),
    )


def shape_hosts(value: Any, kwargs: dict[str, Any]) -> Any:
    if kwargs.get("verbose"):
        return value
    keys = ("host_id", "label", "hostname", "status", "agent_version", "last_seen_at", "capabilities")
    return [{key: host[key] for key in keys if host.get(key) is not None} for host in value]


def shape_audit(value: Any, kwargs: dict[str, Any], job_lookup: Callable[[str], Any] | None = None) -> Any:
    if kwargs.get("verbose"):
        return value
    rows = []
    for event in value:
        row = {"job_id": event.get("job_id"), "operation": event.get("operation"),
               "status": event.get("result"), "created_at": event.get("timestamp")}
        if job_lookup is not None and event.get("job_id"):
            job = job_lookup(event["job_id"])
            if job is not None:
                row["exit_code"] = job.exit_code
                row["error_code"] = job.error_code
                row["truncated"] = job.truncated
        rows.append({key: item for key, item in row.items() if item is not None})
    return rows
