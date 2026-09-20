from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Any


OPERATIONS = (
    "hosts_list",
    "host_capabilities",
    "host_read",
    "host_exec",
    "host_script_run",
    "host_edit",
    "host_service",
    "host_git",
    "job_get",
    "audit_recent",
)
MUTATING_OPERATIONS = frozenset({"host_exec", "host_script_run", "host_edit", "host_service", "host_git"})
READ_ONLY_SERVICE_ACTIONS = frozenset({"status", "is-active", "is-enabled"})
READ_ONLY_GIT_ACTIONS = frozenset({"status", "diff", "log", "rev-parse"})


def is_mutating_operation(operation: str, payload: dict[str, Any]) -> bool:
    if operation == "host_service":
        return payload.get("action") not in READ_ONLY_SERVICE_ACTIONS
    if operation == "host_git":
        return payload.get("operation") not in READ_ONLY_GIT_ACTIONS
    return operation in MUTATING_OPERATIONS
OPERATION_EXAMPLES = {
    "hosts_list": {},
    "host_capabilities": {},
    "host_read": {"path": "/etc/os-release"},
    "host_exec": {"argv": ["hostname"]},
    "host_script_run": {"interpreter": "python3", "content": "print(\"ok\")"},
    "host_edit": {"path": "/opt/sentinel-bs-smoke.txt", "operation": "write", "content": "ok"},
    "host_service": {"service": "sentinel-agent", "action": "is-active"},
    "host_git": {"operation": "status", "path": "/opt/repo"},
    "job_get": {"job_id": "job-id"},
    "audit_recent": {"limit": 10},
}


class PanelOperationsError(ValueError):
    pass


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64u(value: str) -> bytes:
    if not value or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in value):
        raise PanelOperationsError("forbidden")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except Exception as exc:
        raise PanelOperationsError("forbidden") from exc


def issue_operations_csrf(secret: bytes, subject: str, *, now: int | None = None) -> str:
    if len(secret) != 32 or not subject or len(subject) > 256:
        raise PanelOperationsError("forbidden")
    issued = int(time.time()) if now is None else int(now)
    payload = {
        "expires_at": issued + 900,
        "issued_at": issued,
        "nonce_b64u": _b64u(os.urandom(16)),
        "sub": subject,
        "version": "operations-csrf-v1",
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    sig = hmac.new(secret, raw, hashlib.sha256).digest()
    return f"{_b64u(raw)}.{_b64u(sig)}"


def verify_operations_csrf(secret: bytes, subject: str, token: str, *, now: int | None = None) -> None:
    if len(secret) != 32 or not subject:
        raise PanelOperationsError("forbidden")
    parts = token.split(".")
    if len(parts) != 2:
        raise PanelOperationsError("forbidden")
    raw = _unb64u(parts[0])
    sig = _unb64u(parts[1])
    expected = hmac.new(secret, raw, hashlib.sha256).digest()
    if len(sig) != 32 or not hmac.compare_digest(sig, expected):
        raise PanelOperationsError("forbidden")
    try:
        payload = json.loads(raw)
    except Exception as exc:
        raise PanelOperationsError("forbidden") from exc
    if set(payload) != {"expires_at", "issued_at", "nonce_b64u", "sub", "version"}:
        raise PanelOperationsError("forbidden")
    if payload.get("version") != "operations-csrf-v1" or payload.get("sub") != subject:
        raise PanelOperationsError("forbidden")
    issued = payload.get("issued_at")
    expires = payload.get("expires_at")
    current = int(time.time()) if now is None else int(now)
    if type(issued) is not int or type(expires) is not int or expires - issued > 900 or expires <= issued:
        raise PanelOperationsError("forbidden")
    if current < issued or current > expires or len(_unb64u(payload.get("nonce_b64u", ""))) != 16:
        raise PanelOperationsError("forbidden")


def parse_payload(raw: str) -> dict[str, Any]:
    if len(raw.encode("utf-8")) > 65536:
        raise PanelOperationsError("payload_too_large")
    try:
        value = json.loads(raw or "{}")
    except (ValueError, TypeError) as exc:
        raise PanelOperationsError("invalid_payload") from exc
    if not isinstance(value, dict):
        raise PanelOperationsError("invalid_payload")
    return value


def _only(payload: dict[str, Any], allowed: set[str]) -> None:
    if set(payload) - allowed:
        raise PanelOperationsError("invalid_payload")


def _host(host_id: str) -> str:
    if not isinstance(host_id, str) or not host_id:
        raise PanelOperationsError("host_required")
    return host_id


def _require_str(payload: dict[str, Any], name: str) -> None:
    if not isinstance(payload.get(name), str) or not payload[name]:
        raise PanelOperationsError("invalid_payload")


def _optional_str(payload: dict[str, Any], name: str) -> None:
    if name in payload and (not isinstance(payload[name], str) or not payload[name]):
        raise PanelOperationsError("invalid_payload")


def _optional_timeout(payload: dict[str, Any]) -> None:
    if "timeout_seconds" in payload:
        value = payload["timeout_seconds"]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
            raise PanelOperationsError("invalid_payload")


def _optional_operation_key(payload: dict[str, Any]) -> None:
    _optional_str(payload, "operation_key")


def _require_str_list(payload: dict[str, Any], name: str) -> None:
    value = payload.get(name)
    if not isinstance(value, list) or not value or not all(isinstance(item, str) and item for item in value):
        raise PanelOperationsError("invalid_payload")


def _optional_int(payload: dict[str, Any], name: str, *, minimum: int = 1) -> None:
    if name in payload:
        value = payload[name]
        if type(value) is not int or value < minimum:
            raise PanelOperationsError("invalid_payload")


def _optional_bool(payload: dict[str, Any], name: str) -> None:
    if name in payload and type(payload[name]) is not bool:
        raise PanelOperationsError("invalid_payload")


async def dispatch_operation(service, *, actor: str, operation: str, host_id: str, payload: dict[str, Any]):
    if operation not in OPERATIONS:
        raise PanelOperationsError("unsupported_operation")
    scoped = service.with_actor(actor)

    if operation == "hosts_list":
        _only(payload, set())
        return scoped.hosts_list()
    if operation == "host_capabilities":
        _only(payload, set())
        return scoped.host_capabilities(_host(host_id))
    if operation == "host_read":
        _only(
            payload,
            {
                "path",
                "operation",
                "pattern",
                "max_depth",
                "max_entries",
                "max_bytes",
                "timeout_seconds",
            },
        )
        _require_str(payload, "path")
        _optional_str(payload, "operation")
        _optional_str(payload, "pattern")
        _optional_int(payload, "max_depth")
        _optional_int(payload, "max_entries")
        _optional_int(payload, "max_bytes")
        _optional_timeout(payload)
        return await scoped.host_read(_host(host_id), **payload)
    if operation == "host_exec":
        _only(payload, {"argv", "timeout_seconds", "operation_key"})
        _require_str_list(payload, "argv")
        _optional_timeout(payload)
        _optional_operation_key(payload)
        return await scoped.host_exec(_host(host_id), **payload)
    if operation == "host_script_run":
        _only(payload, {"interpreter", "content", "timeout_seconds", "operation_key"})
        _require_str(payload, "interpreter")
        if not isinstance(payload.get("content"), str):
            raise PanelOperationsError("invalid_payload")
        _optional_timeout(payload)
        _optional_operation_key(payload)
        return await scoped.host_script_run(_host(host_id), **payload)
    if operation == "host_edit":
        _only(
            payload,
            {
                "path",
                "operation",
                "content",
                "old",
                "destination",
                "overwrite",
                "backup_path",
                "file_mode",
                "uid",
                "gid",
                "content_base64",
                "sha256",
                "timeout_seconds",
                "operation_key",
            },
        )
        _require_str(payload, "path")
        _require_str(payload, "operation")
        edit_mode = payload["operation"]
        if edit_mode == "upload":
            if "content_base64" not in payload or not isinstance(payload["content_base64"], str):
                raise PanelOperationsError("invalid_payload")
            _optional_str(payload, "sha256")
            _optional_bool(payload, "overwrite")
            if any(
                key in payload
                for key in ("content", "old", "destination", "backup_path", "file_mode", "uid", "gid")
            ):
                raise PanelOperationsError("invalid_payload")
        elif edit_mode == "chmod":
            _require_str(payload, "file_mode")
            file_mode = payload["file_mode"]
            digits = file_mode[1:] if len(file_mode) == 4 and file_mode.startswith("0") else file_mode
            if len(digits) != 3 or any(char not in "01234567" for char in digits):
                raise PanelOperationsError("invalid_payload")
            if any(
                key in payload
                for key in ("content", "old", "destination", "overwrite", "backup_path", "uid", "gid")
            ):
                raise PanelOperationsError("invalid_payload")
        elif edit_mode == "chown":
            _optional_int(payload, "uid", minimum=0)
            _optional_int(payload, "gid", minimum=0)
            if "uid" not in payload and "gid" not in payload:
                raise PanelOperationsError("invalid_payload")
            if any(payload.get(name, 0) > 2**31 - 1 for name in ("uid", "gid")):
                raise PanelOperationsError("invalid_payload")
            if any(
                key in payload
                for key in ("content", "old", "destination", "overwrite", "backup_path", "file_mode")
            ):
                raise PanelOperationsError("invalid_payload")
        elif edit_mode == "delete":
            _require_str(payload, "backup_path")
            if any(
                key in payload
                for key in ("content", "old", "destination", "overwrite", "file_mode", "uid", "gid")
            ):
                raise PanelOperationsError("invalid_payload")
        elif edit_mode in {"copy", "move"}:
            _require_str(payload, "destination")
            _optional_bool(payload, "overwrite")
            if edit_mode == "move" and payload.get("overwrite") is True:
                raise PanelOperationsError("invalid_payload")
            if any(
                key in payload
                for key in ("content", "old", "backup_path", "file_mode", "uid", "gid")
            ):
                raise PanelOperationsError("invalid_payload")
        else:
            if edit_mode not in {"write", "append", "replace"}:
                raise PanelOperationsError("invalid_payload")
            if not isinstance(payload.get("content"), str):
                raise PanelOperationsError("invalid_payload")
            _optional_str(payload, "old")
            if any(
                key in payload
                for key in ("destination", "overwrite", "backup_path", "file_mode", "uid", "gid")
            ):
                raise PanelOperationsError("invalid_payload")
        _optional_timeout(payload)
        _optional_operation_key(payload)
        return await scoped.host_edit(_host(host_id), **payload)
    if operation == "host_service":
        _only(payload, {"service", "action", "timeout_seconds", "operation_key"})
        _require_str(payload, "service")
        _require_str(payload, "action")
        _optional_timeout(payload)
        _optional_operation_key(payload)
        return await scoped.host_service(_host(host_id), **payload)
    if operation == "host_git":
        _only(payload, {"operation", "path", "paths", "message", "staged", "limit", "ref", "patch", "timeout_seconds", "operation_key"})
        _require_str(payload, "operation")
        _require_str(payload, "path")
        if "paths" in payload:
            _require_str_list(payload, "paths")
        _optional_str(payload, "message")
        if "staged" in payload and type(payload["staged"]) is not bool:
            raise PanelOperationsError("invalid_payload")
        _optional_int(payload, "limit")
        _optional_str(payload, "ref")
        _optional_str(payload, "patch")
        _optional_timeout(payload)
        _optional_operation_key(payload)
        return await scoped.host_git(_host(host_id), **payload)
    if operation == "job_get":
        _only(payload, {"job_id"})
        _require_str(payload, "job_id")
        return scoped.job_get(**payload)
    if operation == "audit_recent":
        _only(payload, {"operation", "limit"})
        _optional_str(payload, "operation")
        _optional_int(payload, "limit")
        kwargs = dict(payload)
        if host_id:
            kwargs["host_id"] = _host(host_id)
        return scoped.audit_recent(**kwargs)
    raise PanelOperationsError("unsupported_operation")
