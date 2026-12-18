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


def _window(text: str, limit: int, offset: int | None) -> tuple[str, dict[str, int] | None]:
    """Return text that fits ``limit`` chars plus paging info when cut."""
    total = len(text)
    if offset is not None:
        start = max(0, min(offset, total))
        chunk = text[start:start + limit]
        end = start + len(chunk)
        if start == 0 and end == total:
            return chunk, None
        info = {"total_chars": total, "offset": start}
        if end < total:
            info["next_offset"] = end
        return chunk, info
    if total <= limit:
        return text, None
    head = int(limit * _HEAD_SHARE)
    tail = limit - head
    omitted = total - head - tail
    marker = f"\n…[{omitted} chars omitted; job_get output_offset={head} to page]…\n"
    return text[:head] + marker + text[-tail:], {"total_chars": total, "omitted_chars": omitted}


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
        if key in _VERBOSE_ONLY_KEYS or value is None:
            continue
        if key == "truncated" and value is False:
            continue
        result[key] = value
    progress = data.get("progress")
    if isinstance(progress, dict) and progress.get("stage") and data.get("live_state") != "finished":
        result["stage"] = progress["stage"]
    if data.get("operation") in _WINDOWED_OPERATIONS or "operation" not in data:
        limit = DEFAULT_MAX_OUTPUT_CHARS if max_output_chars is None else max_output_chars
        limit = max(200, min(int(limit), MAX_OUTPUT_CHARS_LIMIT))
        for stream in ("stdout", "stderr"):
            text = result.get(stream)
            if not isinstance(text, str):
                continue
            if text == "":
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
    which repeats the structured content at roughly double the size. The
    structured content stays identical for clients that read it.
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
