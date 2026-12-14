#!/usr/bin/env -S python3 -B
from __future__ import annotations

import sys

# Break-glass may verify the same immutable release tree it is running from.
# Disable bytecode writes before importing file-backed modules so verification
# cannot create unlisted __pycache__ entries and invalidate its own manifest.
sys.dont_write_bytecode = True

import argparse
from contextlib import contextmanager
import fcntl
import json
import os
import stat
import subprocess
import time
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

_OTA_TRIAL_RELATIVE = Path("etc/sentinel-bs/.ota-trial.json")


@contextmanager
def _ota_trial_lock(root: Path):
    path = root / _OTA_TRIAL_RELATIVE
    lock = path.with_name(".ota-trial.lock")
    lock.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock, flags, 0o600)
    except OSError as exc:
        raise BreakGlassError("OTA trial lock failed") from exc
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or (root == Path("/") and info.st_uid != 0)
        ):
            raise BreakGlassError("OTA trial lock failed")
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    except OSError as exc:
        raise BreakGlassError("OTA trial lock failed") from exc
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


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


def _read_ota_trial(root: Path) -> tuple[Path, dict[str, object]] | None:
    path = root / _OTA_TRIAL_RELATIVE
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise BreakGlassError("OTA trial unavailable") from exc
    if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1 or path.is_symlink()):
        raise BreakGlassError("OTA trial permissions invalid")
    if root == Path("/") and info.st_uid != 0:
        raise BreakGlassError("OTA trial owner invalid")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise BreakGlassError("OTA trial invalid") from exc
    if not isinstance(document, dict) or set(document) != {
        "trial_id", "previous", "target", "started", "deadline"
    }:
        raise BreakGlassError("OTA trial invalid")
    trial_id = document.get("trial_id")
    if (not isinstance(trial_id, str) or len(trial_id) != 32
            or any(char not in "0123456789abcdef" for char in trial_id)):
        raise BreakGlassError("OTA trial invalid")
    try:
        previous = validate_release_id(document.get("previous"))
        target = validate_release_id(document.get("target"))
    except (TypeError, ValueError) as exc:
        raise BreakGlassError("OTA trial invalid") from exc
    started = document.get("started")
    deadline = document.get("deadline")
    if (isinstance(started, bool) or isinstance(deadline, bool)
            or not isinstance(started, (int, float)) or not isinstance(deadline, (int, float))
            or started < 0 or deadline <= started):
        raise BreakGlassError("OTA trial invalid")
    document["previous"] = previous
    document["target"] = target
    return path, document


def _remove_ota_trial(path: Path) -> None:
    try:
        path.unlink()
        fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise BreakGlassError("OTA trial cleanup failed") from exc


def _current_release_name(root: Path) -> str:
    current = root / "opt/sentinel-bs/current"
    releases = (root / "opt/sentinel-bs/releases").resolve()
    try:
        selected = current.resolve(strict=True)
        selected.relative_to(releases)
        return validate_release_id(selected.name)
    except (OSError, ValueError) as exc:
        raise BreakGlassError("current release unavailable") from exc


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
    sub.add_parser("_ota-auto-rollback", help=argparse.SUPPRESS)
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
        elif action == "_ota-auto-rollback":
            loaded = _read_ota_trial(target_root)
            if loaded is None:
                response = {"ok": True, "action": action, "pending": False}
            else:
                trial_path, trial = loaded
                trial_id = str(trial["trial_id"])
                deadline = float(trial["deadline"])
                while time.time() < deadline:
                    time.sleep(min(1.0, max(0.0, deadline - time.time())))
                    refreshed = _read_ota_trial(target_root)
                    if refreshed is None:
                        return {"ok": True, "action": action, "pending": False, "confirmed": True}
                    if str(refreshed[1]["trial_id"]) != trial_id:
                        return {"ok": True, "action": action, "pending": False, "superseded": True}
                # The final read/decision/rollback is serialized with the
                # privileged helper's authenticated confirmation path.
                with _ota_trial_lock(target_root):
                    refreshed = _read_ota_trial(target_root)
                    if refreshed is None:
                        response = {"ok": True, "action": action, "pending": False, "confirmed": True}
                    elif str(refreshed[1]["trial_id"]) != trial_id:
                        response = {"ok": True, "action": action, "pending": False, "superseded": True}
                    else:
                        trial_path, trial = refreshed
                        previous = str(trial["previous"])
                        target = str(trial["target"])
                        selected = _current_release_name(target_root)
                        release_id = previous
                        if selected not in {previous, target}:
                            raise BreakGlassError("OTA trial conflicts with selected release")
                        else:
                            # Re-run shared cleanup even if a prior attempt
                            # stopped after cutover but before marker removal.
                            _verify_release(target_root, previous)
                            try:
                                rollback_release(
                                    target_root, previous, role="agent",
                                    no_systemctl=target_root != Path("/"),
                                )
                            except InstallError as exc:
                                raise BreakGlassError("automatic OTA rollback failed") from exc
                            # try-restart leaves an inactive or failed agent down.
                            # Explicit start is idempotent for an already running unit.
                            if target_root == Path("/"):
                                started = runner(["systemctl", "start", "sentinel-bs-agent.service"])
                                if started.returncode != 0:
                                    raise BreakGlassError("automatic OTA agent start failed")
                            _remove_ota_trial(trial_path)
                            response = {"ok": True, "action": action, "rolled_back": selected != previous, "release_id": previous}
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
