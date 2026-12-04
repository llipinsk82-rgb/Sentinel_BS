"""Independent, one-shot rollback guard for authorized Linux updates.

The guard cannot select arbitrary releases: only the previous running release
and the exact verified target recorded before installation are accepted.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from uuid import uuid4

from sentinel_bs_shared.release_runtime import current_release_id, running_release_id
from .lifecycle_update import LifecycleUpdateError

STATE = Path("/etc/sentinel-bs/.ota-rollback.json")
HANDOFF = Path("/etc/sentinel-bs/.lifecycle-handoff.pending")
RELEASES = Path("/opt/sentinel-bs/releases")
_ROOT_UID = 0
GUARD_SECONDS = 540  # 420s update budget plus 120s reconnect grace


def _hex(value, count):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{%d}" % count, value) is not None


def _command(*argv):
    subprocess.run(argv, check=True, timeout=60, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)


@contextmanager
def _lock(state):
    parent = state.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != _ROOT_UID or parent.st_mode & 0o022:
        raise LifecycleUpdateError("rollback_guard_unavailable")
    path = state.with_name(state.name + ".lock")
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != _ROOT_UID
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise LifecycleUpdateError("rollback_guard_unavailable")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _sync_parent(path):
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _read(state):
    try:
        fd = os.open(state, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    try:
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != _ROOT_UID
                    or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
                raise LifecycleUpdateError("rollback_guard_invalid")
            raw = stream.read(4097)
        if len(raw) > 4096:
            raise LifecycleUpdateError("rollback_guard_invalid")
        data = json.loads(raw)
        if (not isinstance(data, dict) or set(data) != {"previous","target","nonce"}
                or not _hex(data["previous"],40) or not _hex(data["target"],40)
                or data["previous"] == data["target"] or not _hex(data["nonce"],32)):
            raise LifecycleUpdateError("rollback_guard_invalid")
        return data
    except (OSError, ValueError, TypeError) as exc:
        raise LifecycleUpdateError("rollback_guard_invalid") from exc


def _remove(state):
    state.unlink()
    _sync_parent(state)


def _verify_previous(previous):
    root = RELEASES / previous
    _command(str(root / "venv/bin/python"), "-I", "-B", "-c",
        "import sys; sys.path.insert(0,sys.argv[1]); "
        "from sentinel_bs_release import verify_manifest; "
        "assert verify_manifest(sys.argv[1],allowed_extra_prefixes=('venv',))['release_id']==sys.argv[2]",
        str(root), previous)


def _schedule(data):
    python = RELEASES / data["previous"] / "venv/bin/python"
    _command("systemd-run", "--quiet", "--collect",
             "--unit=sentinel-bs-ota-rollback-" + data["nonce"],
             "--on-active=" + str(GUARD_SECONDS) + "s", "--timer-property=AccuracySec=1s",
             "--property=NoNewPrivileges=yes", "--property=PrivateTmp=yes",
             "--property=WorkingDirectory=/", "--property=Environment=PYTHONDONTWRITEBYTECODE=1",
             str(python), "-I", "-B", "-m", "sentinel_bs_agent.rollback_guard",
             "--expire", data["nonce"])


def arm(target, *, state=STATE):
    if not _hex(target,40):
        raise LifecycleUpdateError("invalid_update_request")
    previous = running_release_id()
    if not _hex(previous,40) or previous != current_release_id() or previous == target:
        raise LifecycleUpdateError("rollback_guard_unavailable")
    try:
        with _lock(state):
            if _read(state) is not None:
                raise LifecycleUpdateError("rollback_guard_pending")
            if current_release_id() != previous:
                raise LifecycleUpdateError("rollback_guard_unavailable")
            _verify_previous(previous)
            data = {"previous":previous,"target":target,"nonce":uuid4().hex}
            fd = os.open(state, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                with os.fdopen(fd,"wb") as stream:
                    os.fchmod(stream.fileno(),0o600)
                    stream.write(json.dumps(data).encode("ascii"))
                    stream.flush()
                    os.fsync(stream.fileno())
                _sync_parent(state)
                _schedule(data)
            except BaseException:
                _remove(state)
                raise
            return data["nonce"]
    except (OSError, subprocess.SubprocessError) as exc:
        raise LifecycleUpdateError("rollback_guard_unavailable") from exc


def abort_unselected(nonce, *, state=STATE):
    with _lock(state):
        data = _read(state)
        if data and data["nonce"] == nonce and current_release_id() == data["previous"]:
            _remove(state)


def confirm(release, *, state=STATE):
    # An authenticated runtime can only clear the guard for its selected target.
    if not _hex(release,40):
        raise LifecycleUpdateError("invalid_update_request")
    with _lock(state):
        data = _read(state)
        if data is None:
            return False
        if release != data["target"] or current_release_id() != release:
            return False
        _remove(state)
        return True


def _rollback(data):
    previous, target = data["previous"], data["target"]
    # The selected candidate's official installer verifies the previous release
    # and current policy before switching. Do not bypass its rollback checks.
    try:
        info = HANDOFF.lstat()
    except FileNotFoundError:
        content = None
    else:
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != _ROOT_UID
                or info.st_nlink != 1 or info.st_mode & 0o022 or info.st_size != 41):
            raise LifecycleUpdateError("rollback_handoff_mismatch")
        content = HANDOFF.read_text(encoding="ascii")
        if content != target + "\n":
            raise LifecycleUpdateError("rollback_handoff_mismatch")
    python = RELEASES / previous / "venv/bin/python"
    installer = RELEASES / target / "install.py"
    _command(str(python), "-I", "-B", str(installer), "rollback",
             "--role", "agent", "--release-id", previous, "--no-systemctl")
    if current_release_id() != previous:
        raise LifecycleUpdateError("rollback_result_unknown")
    if content is not None:
        HANDOFF.unlink()
        _sync_parent(HANDOFF)
    _command("systemctl", "daemon-reload")
    _command("systemctl", "restart", "sentinel-bs-agent.service")
    _command("systemctl", "stop", "--no-block", "sentinel-bs-privileged.service")


def expire(nonce, *, state=STATE):
    if not _hex(nonce,32):
        raise LifecycleUpdateError("rollback_guard_invalid")
    with _lock(state):
        data = _read(state)
        if data is None or data["nonce"] != nonce:
            return "no_pending_update"
        selected = current_release_id()
        if selected == data["previous"]:
            _remove(state)
            return "previous_selected"
        if selected != data["target"]:
            raise LifecycleUpdateError("rollback_selection_changed")
        _rollback(data)
        if current_release_id() != data["previous"]:
            raise LifecycleUpdateError("rollback_result_unknown")
        _remove(state)
        return "rolled_back"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--expire", required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("root required")
    try:
        print(expire(args.expire))
    except (OSError, subprocess.SubprocessError, LifecycleUpdateError) as exc:
        # Preserve guard on failure for operator diagnosis.
        raise SystemExit("OTA rollback failed: " + type(exc).__name__) from None


if __name__ == "__main__":
    main()
