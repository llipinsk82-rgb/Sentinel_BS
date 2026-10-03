#!/usr/bin/env -S python3 -B
from __future__ import annotations

import sys

# Break-glass may verify the same immutable release tree it is running from.
# Disable bytecode writes before importing file-backed modules so verification
# cannot create unlisted __pycache__ entries and invalidate its own manifest.
sys.dont_write_bytecode = True

import argparse
import json
import os
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable, Sequence

# Installed break-glass copies live beside install.py + sentinel_bs_release.py.
_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

try:
    from .install import InstallError, rollback_release
    from .sentinel_bs_release import ReleaseVerificationError, validate_release_id, verify_manifest
except ImportError:
    from install import InstallError, rollback_release
    from sentinel_bs_release import ReleaseVerificationError, validate_release_id, verify_manifest


class BreakGlassError(RuntimeError):
    pass


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


Runner = Callable[[Sequence[str]], CommandResult]

_ROLE_UNITS = {
    "hub": ("sentinel-bs-hub.service",),
    "agent": ("sentinel-bs-agent.service", "sentinel-bs-privileged.socket"),
}


def _runner(argv: Sequence[str]) -> CommandResult:
    result = subprocess.run(list(argv), text=True, capture_output=True, check=False)
    return CommandResult(result.returncode, result.stdout, result.stderr)


def _release_dir(root: Path, release_id: str) -> Path:
    try:
        validated = validate_release_id(release_id)
    except ValueError as exc:
        raise BreakGlassError("invalid release id") from exc
    release = root / "opt/sentinel-bs/releases" / validated
    if not release.is_dir() or release.is_symlink():
        raise BreakGlassError("release does not exist")
    return release


def _verify_release(root: Path, release_id: str) -> Path:
    release = _release_dir(root, release_id)
    try:
        verify_manifest(release, allowed_extra_prefixes=("venv",))
    except ReleaseVerificationError as exc:
        raise BreakGlassError("release verification failed") from exc
    return release


def _audit(path: Path, *, action: str, result: str, role: str | None = None, release_id: str | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    row = {
        "timestamp": datetime.now(UTC).isoformat(),
        "action": action,
        "result": result,
    }
    if role is not None:
        row["role"] = role
    if release_id is not None:
        row["release_id"] = release_id
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8", closefd=False) as handle:
            handle.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        os.close(fd)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel-bs-breakglass")
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("status", "check", "restart"):
        command = sub.add_parser(name)
        command.add_argument("--role", choices=sorted(_ROLE_UNITS), required=True)
    verify = sub.add_parser("verify-release")
    verify.add_argument("--release-id", required=True)
    reinstall = sub.add_parser("reinstall-release")
    reinstall.add_argument("--role", choices=sorted(_ROLE_UNITS), required=True)
    reinstall.add_argument("--release-id", required=True)
    return parser


def execute(
    argv: Sequence[str],
    *,
    root: str | Path = "/",
    euid: int | None = None,
    runner: Runner = _runner,
    audit_path: str | Path | None = None,
) -> dict[str, object]:
    args = build_parser().parse_args(list(argv))
    if (os.geteuid() if euid is None else euid) != 0:
        raise BreakGlassError("break-glass requires root")
    target_root = Path(root).resolve()
    audit = Path(audit_path) if audit_path is not None else target_root / "var/log/sentinel-bs/breakglass.jsonl"
    action = args.action
    role = getattr(args, "role", None)
    release_id = getattr(args, "release_id", None)
    try:
        if action == "status":
            services: dict[str, str] = {}
            for unit in _ROLE_UNITS[role]:
                result = runner(["systemctl", "is-active", unit])
                services[unit] = result.stdout.strip() or ("inactive" if result.returncode else "active")
            response: dict[str, object] = {"ok": all(value == "active" for value in services.values()), "action": action, "role": role, "services": services}
        elif action == "check":
            current = target_root / "opt/sentinel-bs/current"
            if not current.exists():
                raise BreakGlassError("current release unavailable")
            resolved = current.resolve()
            releases = (target_root / "opt/sentinel-bs/releases").resolve()
            try:
                resolved.relative_to(releases)
            except ValueError as exc:
                raise BreakGlassError("current release escapes releases directory") from exc
            try:
                manifest = verify_manifest(resolved, allowed_extra_prefixes=("venv",))
            except ReleaseVerificationError as exc:
                raise BreakGlassError("current release verification failed") from exc
            response = {"ok": True, "action": action, "role": role, "release_id": manifest["release_id"]}
        elif action == "restart":
            for unit in _ROLE_UNITS[role]:
                result = runner(["systemctl", "restart", unit])
                if result.returncode != 0:
                    raise BreakGlassError("service restart failed")
            response = {"ok": True, "action": action, "role": role}
        elif action == "verify-release":
            _verify_release(target_root, release_id)
            response = {"ok": True, "action": action, "release_id": release_id}
        elif action == "reinstall-release":
            _verify_release(target_root, release_id)
            try:
                rollback_release(target_root, release_id, role=role, no_systemctl=target_root != Path("/"))
            except InstallError as exc:
                raise BreakGlassError("release reactivation failed") from exc
            response = {"ok": True, "action": action, "role": role, "release_id": release_id}
        else:  # argparse makes this unreachable
            raise BreakGlassError("unsupported action")
    except Exception:
        _audit(audit, action=action, result="failed", role=role, release_id=release_id)
        raise
    _audit(audit, action=action, result="success", role=role, release_id=release_id)
    return response


def main(argv: Sequence[str] | None = None) -> None:
    try:
        result = execute(sys.argv[1:] if argv is None else argv)
    except BreakGlassError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
