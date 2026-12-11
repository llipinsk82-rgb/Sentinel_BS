from __future__ import annotations

import asyncio
import inspect
import hashlib
import json
import logging
import os
import re
import stat
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from .audit import AuditEvent, AuditLog
from .project_memory import validate_id

_LOG = logging.getLogger(__name__)
STATES = {"idle", "running", "blocked", "completed", "failed", "paused"}
CHECKS = {"python.ruff", "python.compileall", "python.pytest.selfdev", "python.pytest.node", "test", "build", "lint", "integration", "regression"}
ERRORS = {"model_replacement_transport_error", "model_output_token_limit", "budget_exhausted", "diagnostics_unavailable", "test_failed", "build_failed", "timeout", "transport_error", "coding_failed", "unknown"}
MAX_ROWS = 256
MAX_EVENTS = 512
PAGE_SIZE = 48
CONFIG = Path("/etc/sentinel-bs/project-runners.json")



def _read_runner_file(path, limit):
    """Read a bounded regular file through a non-following native handle."""
    import os
    import stat

    def read_fd(fd):
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                raise ValueError("invalid runner file")
            data = f.read(limit + 1)
        if len(data) > limit:
            raise ValueError("runner file too large")
        return data

    if os.name != "nt":
        # Protect intermediate directories as well as the last component.
        from pathlib import PurePosixPath
        parts = PurePosixPath(path).parts
        if not parts or parts[0] != "/" or ".." in parts or len(parts) < 2:
            raise ValueError("invalid runner path")
        directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
        try:
            for part in parts[1:-1]:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                os.close(directory)
                directory = child
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        finally:
            os.close(directory)
        return read_fd(fd)

    # OPEN_REPARSE_POINT prevents following a leaf reparse point. Check the
    # actual opened handle, including the normalized final path, before reading.
    # Share delete permits the producer's atomic state-file replacement.
    import ctypes
    from ctypes import wintypes
    import msvcrt
    import ntpath
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                             ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k.CreateFileW.restype = wintypes.HANDLE
    k.GetFileType.argtypes = [wintypes.HANDLE]
    k.GetFileType.restype = wintypes.DWORD
    k.GetFileInformationByHandleEx.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k.GetFileInformationByHandleEx.restype = wintypes.BOOL
    k.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    k.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.CloseHandle.restype = wintypes.BOOL

    class AttributeTag(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("tag", wintypes.DWORD)]

    wanted = ntpath.normcase(ntpath.normpath(os.fspath(path)))
    handle = k.CreateFileW(os.fspath(path), 0x80000000, 7, None, 3, 0x00200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise OSError("runner file open failed")
    try:
        tag = AttributeTag()
        if k.GetFileType(handle) != 1 or not k.GetFileInformationByHandleEx(handle, 9, ctypes.byref(tag), ctypes.sizeof(tag)):
            raise OSError("runner file metadata unavailable")
        if tag.attributes & (0x400 | 0x10):
            raise OSError("runner file is reparse point or directory")
        buf = ctypes.create_unicode_buffer(32768)
        n = k.GetFinalPathNameByHandleW(handle, buf, len(buf), 0)
        if not 0 < n < len(buf):
            raise OSError("runner file path unavailable")
        final = buf.value
        if not final.startswith("\\\\?\\") or ntpath.normcase(ntpath.normpath(final[4:])) != wanted:
            raise OSError("runner file path changed")
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        handle = None
        return read_fd(fd)
    finally:
        if handle is not None:
            k.CloseHandle(handle)


def collect_snapshot(path, plan_digest, mapping, adapter):
    """This function executes on the registered host; output is structural only."""
    import json
    import os
    import re
    import stat

    checks_allowed = {"python.ruff", "python.compileall", "python.pytest.selfdev", "python.pytest.node", "test", "build", "lint", "integration", "regression"}
    errors_allowed = {"model_replacement_transport_error", "model_output_token_limit", "budget_exhausted", "diagnostics_unavailable", "test_failed", "build_failed", "timeout", "transport_error", "coding_failed", "unknown"}
    def fail():
        raise ValueError("invalid runner snapshot")
    raw = _read_runner_file(path, 1024 * 1024)
    state = json.loads(raw)
    if not isinstance(state, dict) or state.get("plan_sha256") != plan_digest:
        fail()
    def commit(value):
        if value is None:
            return None
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value):
            fail()
        return value
    def error(value):
        if not isinstance(value, str):
            return None
        v = value.removeprefix("coding_failed:").split(":", 1)[0]
        return v if v in errors_allowed else "unknown"
    def row(task, status, sha=None, checks=(), reason=None, retry=0):
        if task not in mapping or status not in {"idle", "running", "blocked", "completed", "failed", "paused"}:
            fail()
        if not isinstance(checks, (list, tuple)) or not all(isinstance(v, str) for v in checks):
            fail()
        if type(retry) is not int or not 0 <= retry <= 1000:
            fail()
        return {"task_id": task, "stage_id": mapping[task], "runner_status": status,
                "commit_sha": commit(sha), "checks": sorted(set(checks) & checks_allowed),
                "error_code": error(reason), "retry_count": retry}
    rows = []
    if adapter == "franek_state_v1":
        history = state.get("history")
        idx = state.get("next_index")
        status = state.get("status")
        if state.get("version") != 1 or not isinstance(history, list) or type(idx) is not int or idx != len(history) or not 0 <= idx <= len(mapping):
            fail()
        if status not in {"idle", "running", "blocked", "complete", "complete_with_failures"} or type(state.get("paused")) is not bool:
            fail()
        if status in {"complete", "complete_with_failures"} and idx != len(mapping):
            fail()
        tasks = list(mapping)
        for i, item in enumerate(history):
            if not isinstance(item, dict) or item.get("task_id") != tasks[i]:
                fail()
            result = item.get("result")
            if result == "committed_and_remembered":
                if not item.get("commit_sha"):
                    fail()
                rows.append(row(tasks[i], "completed", item["commit_sha"], item.get("checks", [])))
            elif result == "read_only_completed":
                rows.append(row(tasks[i], "completed"))
            elif result == "skipped_failed":
                rows.append(row(tasks[i], "failed", reason=item.get("reason")))
            else:
                fail()
        if idx < len(tasks):
            if state.get("active_task") not in (None, tasks[idx]):
                fail()
            rows.append(row(tasks[idx], "paused" if state["paused"] else status,
                            reason=state.get("reason") or state.get("retry_failure"),
                            retry=state.get("retry_count", 0)))
    elif adapter == "snapshot_v1":
        if state.get("version") != 1 or not isinstance(state.get("operations"), list):
            fail()
        for item in state["operations"]:
            if not isinstance(item, dict):
                fail()
            rows.append(row(item.get("task_id"), item.get("runner_status"), item.get("commit_sha"),
                            item.get("checks", []), item.get("error_code"), item.get("retry_count", 0)))
    else:
        fail()
    if len(rows) > 256 or len({r["task_id"] for r in rows}) != len(rows):
        fail()
    events = []
    if adapter == "franek_state_v1":
        import pathlib
        diag = pathlib.Path(path).parent / "diagnostics"
        if diag.is_dir() and not diag.is_symlink():
            traces = sorted(diag.glob("trace-*.jsonl"))
            if len(traces) > 64:
                fail()
            total_bytes = 0
            for trace in traces:
                if not re.fullmatch(r"trace-[a-f0-9]{32}\.jsonl", trace.name):
                    fail()
                # Only fully written lines in an append-only trace.
                data = _read_runner_file(trace, 2 * 1024 * 1024)
                total_bytes += len(data)
                if len(data) > 2 * 1024 * 1024 or total_bytes > 16 * 1024 * 1024:
                    fail()
                lines = data.split(b"\n")[:-1]
                if not lines:
                    continue
                def text_field(value):
                    if isinstance(value, dict):
                        if value.get("redacted") is not False or value.get("truncated") is not False:
                            return None
                        return value.get("text")
                    return value
                first = json.loads(lines[0])
                task = text_field(first.get("task_id"))
                if first.get("event") != "task" or task not in mapping:
                    fail()
                for i, line in enumerate(lines, 1):
                    item = json.loads(line)
                    kind = item.get("event")
                    if kind not in {"validation", "acceptance", "edit_rejected", "model_transport_error", "coding_result", "queue_decision", "session", "edit_written", "failed_candidate_archived", "failed_session_closed"}:
                        continue
                    profile = text_field(item.get("profile"))
                    profile = profile if isinstance(profile, str) and profile in checks_allowed else None
                    rc = item.get("returncode")
                    rc = rc if type(rc) is int and -255 <= rc <= 255 else None
                    err = "transport_error" if kind == "model_transport_error" else "test_failed" if rc is not None and rc != 0 else error(text_field(item.get("reason")))
                    events.append({"task_id": task, "stage_id": mapping[task],
                                   "trace_id": trace.stem, "line": i, "kind": kind,
                                   "profile": profile, "returncode": rc, "error_code": err})
    elif "events" in state:
        if not isinstance(state["events"], list):
            fail()
        for item in state["events"]:
            if not isinstance(item, dict) or item.get("task_id") not in mapping:
                fail()
            task = item["task_id"]
            kind = item.get("kind")
            profile = item.get("profile")
            rc = item.get("returncode")
            if kind not in {"validation", "acceptance", "edit_rejected", "model_transport_error", "coding_result", "queue_decision", "session", "edit_written", "failed_candidate_archived", "failed_session_closed"}:
                fail()
            if not isinstance(item.get("trace_id"), str) or not re.fullmatch(r"trace-[a-f0-9]{32}", item["trace_id"]) or type(item.get("line")) is not int or not 1 <= item["line"] <= 1000000:
                fail()
            events.append({"task_id": task, "stage_id": mapping[task], "trace_id": item["trace_id"], "line": item["line"],
                           "kind": kind, "profile": profile if isinstance(profile, str) and profile in checks_allowed else None,
                           "returncode": rc if type(rc) is int and -255 <= rc <= 255 else None,
                           "error_code": error(item.get("error_code"))})
    if len(events) > 512:
        fail()
    return {"rows": rows, "events": events}

def collect_page(path, plan_digest, mapping, adapter, known_digest, offset, expected_digest):
    """Stable bounded page: repeated snapshots do not resend the same history."""
    import hashlib
    import json
    snapshot = collect_snapshot(path, plan_digest, mapping, adapter)
    digest = hashlib.sha256(json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if offset == 0 and known_digest == digest:
        return {"digest": digest, "unchanged": True}
    if expected_digest is not None and expected_digest != digest:
        return {"digest": digest, "changed": True}
    items = [{"row": row} for row in snapshot["rows"]] + [{"event": event} for event in snapshot["events"]]
    if type(offset) is not int or not 0 <= offset <= len(items):
        raise ValueError("invalid page offset")
    end = min(offset + 48, len(items))
    return {"digest": digest, "items": items[offset:end], "next_offset": end if end < len(items) else None}


def _snapshot_digest(snapshot):
    return hashlib.sha256(json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def validate_source(source):
    required = {"project_id", "runner_id", "host_id", "path", "plan_sha256", "tasks", "adapter"}
    if not isinstance(source, dict) or not required <= set(source) or set(source) - required - {"collector_python"}:
        raise ValueError("invalid runner source")
    for key in ("project_id", "runner_id", "host_id"):
        if validate_id(source[key]) == "UNKNOWN":
            raise ValueError("known source required")
    from pathlib import PurePosixPath, PureWindowsPath
    path = source["path"]
    def windows_path(value):
        if not isinstance(value, str) or not 3 < len(value) <= 512:
            return False
        if not re.fullmatch(r"[A-Za-z]:\\[A-Za-z0-9_.$() \\\\-]+", value):
            return False
        parts = PureWindowsPath(value).parts
        return all(p not in {".", ".."} and not p.endswith((" ", ".")) and not re.fullmatch(r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])", p.split(".",1)[0].rstrip().upper())
                   for p in parts[1:])
    if "collector_python" in source:
        exe = source["collector_python"]
        if not windows_path(path) or not windows_path(exe) or PureWindowsPath(exe).name.lower() != "python.exe":
            raise ValueError("invalid Windows runner source or interpreter")
    elif not isinstance(path, str) or not path.startswith("/") or len(path) > 512 or ".." in PurePosixPath(path).parts or not re.fullmatch(r"/[A-Za-z0-9_./-]+", path):
        raise ValueError("invalid source path")
    if not isinstance(source["plan_sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", source["plan_sha256"]):
        raise ValueError("invalid pinned plan")
    if source["adapter"] not in {"franek_state_v1", "snapshot_v1"}:
        raise ValueError("invalid adapter")
    tasks = source["tasks"]
    if not isinstance(tasks, dict) or not 1 <= len(tasks) <= MAX_ROWS:
        raise ValueError("invalid task mapping")
    for task, stage in tasks.items():
        if "UNKNOWN" in (validate_id(task), validate_id(stage)):
            raise ValueError("known task/stage required")
    return source


def load_sources(path=CONFIG):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return []
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 65536:
            raise ValueError("untrusted runner configuration")
        raw = f.read(65537)
    if len(raw) > 65536:
        raise ValueError("runner configuration too large")
    data = json.loads(raw)
    if not isinstance(data, list) or len(data) > 16:
        raise ValueError("invalid runner configuration")
    sources = [validate_source(s) for s in data]
    if len({(s["project_id"], s["runner_id"]) for s in sources}) != len(sources):
        raise ValueError("duplicate runner source")
    return sources


def record_snapshot(storage, source, snapshot, *, poll_job_id=None):
    source = validate_source(source)
    if not isinstance(snapshot, dict) or set(snapshot) != {"rows", "events"}:
        raise ValueError("invalid runner snapshot envelope")
    rows, events = snapshot["rows"], snapshot["events"]
    if not isinstance(rows, list) or len(rows) > MAX_ROWS:
        raise ValueError("invalid runner rows")
    fields = {"task_id", "stage_id", "runner_status", "commit_sha", "checks", "error_code", "retry_count"}
    seen = set()
    records = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != fields:
            raise ValueError("invalid runner row")
        task = row["task_id"]
        if not isinstance(task, str) or task in seen or task not in source["tasks"] or source["tasks"][task] != row["stage_id"] or row["runner_status"] not in STATES:
            raise ValueError("invalid runner attribution")
        seen.add(task)
        sha = row["commit_sha"]
        if sha is not None and (not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha)):
            raise ValueError("invalid commit")
        checks = row["checks"]
        if not isinstance(checks, list) or not all(isinstance(v, str) and v in CHECKS for v in checks) or checks != sorted(set(checks)):
            raise ValueError("invalid checks")
        if row["error_code"] is not None and row["error_code"] not in ERRORS:
            raise ValueError("invalid error")
        if type(row["retry_count"]) is not int or not 0 <= row["retry_count"] <= 1000:
            raise ValueError("invalid retry count")
        records.append({"project_context": {"project_id": source["project_id"], "stage_id": row["stage_id"], "task_id": task},
                        "runner_id": source["runner_id"], "plan_sha256": source["plan_sha256"],
                        "runner_status": row["runner_status"], "commit_sha": sha,
                        "checks": checks, "error_code": row["error_code"], "retry_count": row["retry_count"],
                        "stage_status": "UNKNOWN", "evidence_kind": "runner_reported"})
    if not isinstance(events, list) or len(events) > MAX_EVENTS:
        raise ValueError("invalid runner events")
    event_records = []
    event_keys = set()
    for event in events:
        if not isinstance(event, dict) or set(event) != {"task_id", "stage_id", "trace_id", "line", "kind", "profile", "returncode", "error_code"}:
            raise ValueError("invalid trace event")
        task = event["task_id"]
        trace_id = event["trace_id"]
        line = event["line"]
        if not isinstance(task, str) or task not in source["tasks"] or source["tasks"][task] != event["stage_id"] or not isinstance(trace_id, str) or not re.fullmatch(r"trace-[a-f0-9]{32}", trace_id) or type(line) is not int or not 1 <= line <= 1000000:
            raise ValueError("invalid trace attribution")
        if (trace_id, line) in event_keys:
            raise ValueError("duplicate trace event")
        event_keys.add((trace_id, line))
        if event["kind"] not in {"validation", "acceptance", "edit_rejected", "model_transport_error", "coding_result", "queue_decision", "session", "edit_written", "failed_candidate_archived", "failed_session_closed"}:
            raise ValueError("invalid trace kind")
        if event["profile"] is not None and event["profile"] not in CHECKS or event["error_code"] is not None and event["error_code"] not in ERRORS:
            raise ValueError("invalid trace metadata")
        rc = event["returncode"]
        if rc is not None and (type(rc) is not int or not -255 <= rc <= 255):
            raise ValueError("invalid trace returncode")
        event_records.append({"project_context": {"project_id": source["project_id"], "stage_id": event["stage_id"], "task_id": task},
                              "runner_id": source["runner_id"], "plan_sha256": source["plan_sha256"],
                              **{k: event[k] for k in ("trace_id", "line", "kind", "profile", "returncode", "error_code")},
                              "stage_status": "UNKNOWN", "evidence_kind": "runner_reported"})
    inserted = 0
    with storage.connect() as c:
        c.execute("BEGIN IMMEDIATE")
        for summary in event_records:
            old = c.execute("""SELECT args_summary_json FROM audit_events WHERE operation='project_runner_event'
               AND json_extract(args_summary_json,'$.project_context.project_id')=?
               AND host_id=? AND json_extract(args_summary_json,'$.runner_id')=?
               AND json_extract(args_summary_json,'$.plan_sha256')=?
               AND json_extract(args_summary_json,'$.trace_id')=?
               AND json_extract(args_summary_json,'$.line')=? LIMIT 1""",
               (source["project_id"], source["host_id"], source["runner_id"], source["plan_sha256"], summary["trace_id"], summary["line"])).fetchone()
            if old:
                if json.loads(old[0]) != summary:
                    raise ValueError("trace event changed")
                continue
            oid = str(uuid4())
            AuditLog(storage).append_in_transaction(c, AuditEvent(
                timestamp=datetime.now(UTC).isoformat(), actor="hub:runner-sync", host_id=source["host_id"],
                operation="project_runner_event", args_summary=summary, job_id=oid,
                result="observed", duration_ms=0, correlation_id=oid))
            inserted += 1
        for summary in records:
            old = c.execute("""SELECT args_summary_json FROM audit_events WHERE operation='project_runner_observation'
               AND json_extract(args_summary_json,'$.project_context.project_id')=?
               AND json_extract(args_summary_json,'$.project_context.task_id')=?
               AND host_id=? AND json_extract(args_summary_json,'$.runner_id')=?
               AND json_extract(args_summary_json,'$.plan_sha256')=? ORDER BY id DESC LIMIT 1""",
               (source["project_id"], summary["project_context"]["task_id"], source["host_id"], source["runner_id"], source["plan_sha256"])).fetchone()
            if old and json.loads(old[0]) == summary:
                continue
            oid = str(uuid4())
            AuditLog(storage).append_in_transaction(c, AuditEvent(
                timestamp=datetime.now(UTC).isoformat(), actor="hub:runner-sync", host_id=source["host_id"],
                operation="project_runner_observation", args_summary=summary, job_id=oid,
                result="observed", duration_ms=0, correlation_id=oid))
            inserted += 1
        head = records[-1] if records else None
        summary = {"project_context": {"project_id": source["project_id"],
                    "stage_id": head["project_context"]["stage_id"] if head else "UNKNOWN",
                    "task_id": head["project_context"]["task_id"] if head else "UNKNOWN"},
                    "runner_id": source["runner_id"], "plan_sha256": source["plan_sha256"],
                    "runner_head": head, "snapshot_digest": _snapshot_digest(snapshot), "evidence_kind": "runner_reported",
                    "stage_status": "UNKNOWN"}
        old = c.execute("""SELECT args_summary_json FROM audit_events WHERE operation='project_runner_checkpoint'
            AND json_extract(args_summary_json,'$.project_context.project_id')=? AND host_id=?
            AND json_extract(args_summary_json,'$.runner_id')=? ORDER BY id DESC LIMIT 1""",
            (source["project_id"], source["host_id"], source["runner_id"])).fetchone()
        if inserted or not old or json.loads(old[0]) != summary:
            oid = str(uuid4())
            AuditLog(storage).append_in_transaction(c, AuditEvent(
                timestamp=datetime.now(UTC).isoformat(), actor="hub:runner-sync", host_id=source["host_id"],
                operation="project_runner_checkpoint", args_summary=summary, job_id=oid,
                result="observed", duration_ms=0, correlation_id=oid))
        if poll_job_id is not None:
            _append_poll(c, storage, source, "success", poll_job_id)
    return inserted


def _append_poll(c, storage, source, status, job_id=None):
    if status not in {"success", "unavailable"}:
        raise ValueError("invalid poll status")
    if job_id is not None:
        validate_id(job_id)
    oid = str(uuid4())
    AuditLog(storage).append_in_transaction(c, AuditEvent(
        timestamp=datetime.now(UTC).isoformat(), actor="hub:runner-sync", host_id=source["host_id"],
        operation="project_runner_poll",
        args_summary={"project_context": {"project_id": source["project_id"], "stage_id": "UNKNOWN", "task_id": "UNKNOWN"},
                      "runner_id": source["runner_id"], "plan_sha256": source["plan_sha256"],
                      "sync_status": status, "collector_job_id": job_id},
        job_id=oid, result=status, duration_ms=0, correlation_id=oid))


def runner_checkpoints(storage, project_id):
    # One current head per registered runner/host, not per historical change.
    # No new tables or mutable audit records.
    project_id = validate_id(project_id)
    with storage.connect() as c:
        heads = c.execute("""SELECT a.timestamp,a.host_id,a.job_id,a.args_summary_json FROM audit_events a
            WHERE a.operation='project_runner_checkpoint'
            AND json_extract(a.args_summary_json,'$.project_context.project_id')=?
            AND NOT EXISTS (SELECT 1 FROM audit_events b WHERE b.operation=a.operation AND b.id>a.id
            AND b.host_id=a.host_id
            AND json_extract(b.args_summary_json,'$.project_context.project_id')=?
            AND json_extract(b.args_summary_json,'$.runner_id')=json_extract(a.args_summary_json,'$.runner_id'))
            ORDER BY a.id DESC LIMIT 16""", (project_id, project_id)).fetchall()
        out = []
        for head in heads:
            summary = json.loads(head["args_summary_json"])
            poll = c.execute("""SELECT timestamp,args_summary_json FROM audit_events
                WHERE operation='project_runner_poll' AND host_id=?
                AND json_extract(args_summary_json,'$.project_context.project_id')=?
                AND json_extract(args_summary_json,'$.runner_id')=?
                AND json_extract(args_summary_json,'$.plan_sha256')=? ORDER BY id DESC LIMIT 1""",
                (head["host_id"], project_id, summary["runner_id"], summary["plan_sha256"])).fetchone()
            out.append({"checkpoint_id": head["job_id"], "observed_at": head["timestamp"], "host_id": head["host_id"], **summary,
                        "last_sync_at": poll["timestamp"] if poll else None,
                        "sync_status": json.loads(poll["args_summary_json"])["sync_status"] if poll else "unknown"})
        return out

def runner_source_status(storage, project_id):
    with storage.connect() as c:
        rows = c.execute("""SELECT a.timestamp,a.host_id,a.args_summary_json FROM audit_events a
             WHERE a.operation='project_runner_poll' AND json_extract(a.args_summary_json,'$.project_context.project_id')=?
             AND NOT EXISTS (SELECT 1 FROM audit_events b WHERE b.operation=a.operation AND b.id>a.id
             AND b.host_id=a.host_id AND json_extract(b.args_summary_json,'$.project_context.project_id')=?
             AND json_extract(b.args_summary_json,'$.runner_id')=json_extract(a.args_summary_json,'$.runner_id'))
             ORDER BY a.id DESC LIMIT 16""", (validate_id(project_id), project_id)).fetchall()
    return [{"host_id": r["host_id"], "last_attempt_at": r["timestamp"], **json.loads(r["args_summary_json"])} for r in rows]


def runner_history(storage, project_id, *, stage_id=None, task_id=None, host_id=None, cursor=None, limit=20, observations_only=False):
    if type(limit) is not int or not 1 <= limit <= 100 or cursor is not None and (type(cursor) is not int or cursor < 1):
        raise ValueError("invalid pagination")
    clauses = ["operation='project_runner_observation'" if observations_only else "operation IN ('project_runner_observation','project_runner_event')", "json_extract(args_summary_json,'$.project_context.project_id')=?"]
    params = [validate_id(project_id)]
    for name, value in (("stage_id", stage_id), ("task_id", task_id)):
        if value is not None:
            clauses.append("json_extract(args_summary_json,'$.project_context." + name + "')=?")
            params.append(validate_id(value))
    if host_id is not None:
        clauses.append("host_id=?")
        params.append(host_id)
    if cursor is not None:
        clauses.append("id<?")
        params.append(cursor)
    with storage.connect() as c:
        rows = c.execute("SELECT id,timestamp,host_id,job_id,args_summary_json FROM audit_events WHERE " + " AND ".join(clauses) + " ORDER BY id DESC LIMIT ?", (*params, limit+1)).fetchall()
    records = [{"operation_id": r["job_id"], "observed_at": r["timestamp"], "host_id": r["host_id"], **json.loads(r["args_summary_json"])} for r in rows[:limit]]
    return {"project_id": project_id, "runner_operations": records, "next_cursor": rows[limit-1]["id"] if len(rows)>limit else None}


class RunnerSync:
    def __init__(self, storage, tools, sources):
        self.storage = storage
        self.tools = tools
        self.sources = [validate_source(s) for s in sources]

    async def run(self):
        await asyncio.sleep(60)
        while True:
            try:
                self.sources = load_sources()
                await self.poll()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                _LOG.warning("Runner synchronization configuration unavailable: %s", type(exc).__name__)
            await asyncio.sleep(300)

    async def poll(self):
        for source in self.sources:
            try:
                await self.poll_source(source)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                _LOG.warning("Runner observation unavailable: %s", type(exc).__name__)
                try:
                    with self.storage.connect() as c:
                        _append_poll(c, self.storage, source, "unavailable")
                except Exception as store_error:
                    _LOG.warning("Runner poll status persistence unavailable: %s", type(store_error).__name__)

    async def poll_source(self, source):
        source = validate_source(source)
        with self.storage.connect() as c:
            old = c.execute("""SELECT args_summary_json FROM audit_events WHERE operation='project_runner_checkpoint'
                AND host_id=? AND json_extract(args_summary_json,'$.project_context.project_id')=?
                AND json_extract(args_summary_json,'$.runner_id')=?
                AND json_extract(args_summary_json,'$.plan_sha256')=? ORDER BY id DESC LIMIT 1""",
                (source["host_id"], source["project_id"], source["runner_id"], source["plan_sha256"])).fetchone()
        known = json.loads(old[0]).get("snapshot_digest") if old else None
        snapshot = {"rows": [], "events": []}
        digest = None
        offset = 0
        for _ in range((MAX_ROWS + MAX_EVENTS + PAGE_SIZE - 1) // PAGE_SIZE + 1):
            # Fixed collector code. Existing agent policy and broker govern dispatch.
            # No raw runner file or arbitrary source strings enter Hub job results.
            args = [source[k] for k in ("path", "plan_sha256", "tasks", "adapter")] + [known, offset, digest]
            script = inspect.getsource(_read_runner_file) + "\n" + inspect.getsource(collect_snapshot) + "\n" + inspect.getsource(collect_page) + "\nimport json\ntry:\n print(json.dumps(collect_page(" + ", ".join(repr(v) for v in args) + "), separators=(',', ':')))\nexcept Exception:\n raise SystemExit(2)\n"
            if "collector_python" in source:
                import subprocess
                argv = [source["collector_python"], "-I", "-B", "-c", script]
                if len(subprocess.list2cmdline(argv)) >= 32000:
                    raise ValueError("Windows collector command too long")
            else:
                argv = ["sudo", "-n", "python3", "-B", "-c", script]
            job = await self.tools.host_exec(source["host_id"], argv, timeout_seconds=20)
            for _ in range(40):
                result = self.tools.job_get(job["job_id"])
                if result["status"] not in {"queued", "dispatched", "running"}:
                    break
                await asyncio.sleep(.5)
            if result["status"] != "success" or result.get("exit_code") != 0 or result.get("truncated"):
                raise ValueError("runner collection failed")
            page = json.loads(result["stdout"])
            if not isinstance(page, dict) or not isinstance(page.get("digest"), str) or not re.fullmatch(r"[0-9a-f]{64}", page["digest"]):
                raise ValueError("invalid runner page")
            if set(page) == {"digest", "unchanged"} and page["unchanged"] is True and offset == 0 and known == page["digest"]:
                with self.storage.connect() as c:
                    _append_poll(c, self.storage, source, "success", job["job_id"])
                return 0
            if set(page) != {"digest", "items", "next_offset"} or (digest is not None and digest != page["digest"]):
                raise ValueError("runner snapshot changed during pagination")
            digest = page["digest"]
            items = page["items"]
            if not isinstance(items, list) or len(items) > PAGE_SIZE:
                raise ValueError("invalid runner page items")
            for item in items:
                if not isinstance(item, dict):
                    raise ValueError("invalid runner page item")
                if set(item) == {"row"}:
                    snapshot["rows"].append(item["row"])
                elif set(item) == {"event"}:
                    snapshot["events"].append(item["event"])
                else:
                    raise ValueError("invalid runner page item")
            if len(snapshot["rows"]) > MAX_ROWS or len(snapshot["events"]) > MAX_EVENTS:
                raise ValueError("runner snapshot exceeds bounds")
            next_offset = page["next_offset"]
            if next_offset is None:
                if _snapshot_digest(snapshot) != digest:
                    raise ValueError("runner snapshot digest mismatch")
                return await asyncio.to_thread(record_snapshot, self.storage, source, snapshot, poll_job_id=job["job_id"])
            if type(next_offset) is not int or next_offset != offset + len(items) or not items:
                raise ValueError("invalid runner page continuation")
            offset = next_offset
        raise ValueError("runner snapshot page limit")
