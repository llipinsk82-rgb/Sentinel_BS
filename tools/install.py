from __future__ import annotations

import ipaddress
import argparse
from contextlib import ExitStack, contextmanager
import fcntl
import json
import os
import pwd
import secrets
import time
import grp
import shutil
import stat
import subprocess
import sys
import tempfile
import unicodedata
from pathlib import Path
from typing import Callable, Sequence
from urllib.parse import urlsplit

sys.dont_write_bytecode = True

try:
    from .sentinel_bs_release import (
        ReleaseVerificationError,
        verify_manifest,
        validate_release_id,
        _load_manifest,
        _safe_relative,
    )
except ImportError:  # bundled standalone installer
    from sentinel_bs_release import (
        ReleaseVerificationError,
        verify_manifest,
        validate_release_id,
        _load_manifest,
        _safe_relative,
    )


class InstallError(RuntimeError):
    pass


VenvBuilder = Callable[[Path], None]
EnrollmentRunner = Callable[[Path, Path, str, str], None]
TrustedEnrollmentRunner = Callable[[Path, Path, str, str, Path], None]

DEFAULT_MCP_ALLOWED_HOSTS = "127.0.0.1:*,localhost:*,[::1]:*"
DEFAULT_MCP_ALLOWED_ORIGINS = "http://127.0.0.1:*,http://localhost:*,http://[::1]:*"
DEFAULT_MCP_TRUSTED_INTERNAL_CIDRS = "127.0.0.0/8,::1/128"
MCP_RESPONSE_PROFILE_ENV = "SENTINEL_BS_MCP_RESPONSE_PROFILE"
LIFECYCLE_HANDOFF_MARKER = "/etc/sentinel-bs/.lifecycle-handoff.pending"
LIFECYCLE_TRIAL_STATE = "/etc/sentinel-bs/.ota-trial.json"
LIFECYCLE_TRIAL_GRACE_SECONDS = 150.0


def _canonical_owner_subjects(subjects: Sequence[str]) -> str:
    normalized: list[str] = []
    for value in subjects:
        if not isinstance(value, str):
            raise InstallError("invalid panel owner subject")
        if unicodedata.normalize("NFC", value) != value or not value or len(value) > 256:
            raise InstallError("invalid panel owner subject")
        normalized.append(value)
    if not 1 <= len(normalized) <= 32 or len(set(normalized)) != len(normalized):
        raise InstallError("invalid panel owner subjects")
    return json.dumps(
        {"subjects": sorted(normalized), "version": 1},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ) + "\n"


def _owner_subjects_from_source(path: Path) -> str:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        if set(doc) != {"version", "subjects"} or doc["version"] != 1 or not isinstance(doc["subjects"], list):
            raise ValueError
        return _canonical_owner_subjects(doc["subjects"])
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
        if isinstance(exc, InstallError):
            raise
        raise InstallError("invalid panel owner subjects source") from exc


def _validate_mcp_oauth_url(value: str, label: str) -> None:
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise InstallError(f"{label} must be a valid HTTPS URL")
    raw = value.strip()
    if "?" in raw or "#" in raw:
        raise InstallError(f"{label} must be a valid HTTPS URL")
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise InstallError(f"{label} must be a valid HTTPS URL") from exc
    if (
        parsed.scheme != "https"
        or not raw.startswith("https://")
        or not parsed.hostname
        or parsed.netloc != parsed.netloc.lower()
        or any(ord(char) > 127 for char in parsed.hostname)
        or (":" not in parsed.hostname and any(char in " #/:<>?@[\\]^|" for char in parsed.hostname))
        or "%" in parsed.netloc
        or "\\" in raw
        or parsed.hostname.startswith("0x")
        or _has_noncanonical_ipv4_candidate(parsed.hostname)
        or (":" in parsed.hostname and "." in parsed.hostname)
        or (
            ":" in parsed.hostname
            and parsed.netloc
            != f"[{ipaddress.IPv6Address(parsed.hostname).compressed}]"
            + (":443" if port == 443 else "")
        )
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or port not in {None, 443}
    ):
        raise InstallError(f"{label} must be a valid HTTPS URL")


def _has_noncanonical_ipv4_candidate(host: str) -> bool:
    if ":" in host:
        return False
    labels = host.split(".")
    if len(labels) > 1 and labels[-1] == "":
        labels = labels[:-1]
    final = labels[-1]
    final_is_number = final.isdigit() or (
        len(final) > 2
        and final.startswith("0x")
        and all(char in "0123456789abcdef" for char in final[2:])
    )
    if not final_is_number:
        return False
    return not (
        len(labels) == 4
        and all(
            label.isdigit()
            and (label == "0" or not label.startswith("0"))
            and int(label) <= 255
            for label in labels
        )
    )


def _validate_panel_public_origin(value: str) -> None:
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise InstallError("invalid panel public origin")
    raw = value.strip()
    if "?" in raw or "#" in raw:
        raise InstallError("invalid panel public origin")
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise InstallError("invalid panel public origin") from exc
    if (
        parsed.scheme != "https"
        or not raw.startswith("https://")
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or port is not None
        or parsed.netloc.endswith(":")
        or parsed.netloc != parsed.netloc.lower()
        or any(ord(char) > 127 for char in parsed.hostname)
        or (":" not in parsed.hostname and any(char in " #/:<>?@[\\]^|" for char in parsed.hostname))
        or "%" in parsed.netloc
        or "\\" in raw
        or parsed.hostname.startswith("0x")
        or _has_noncanonical_ipv4_candidate(parsed.hostname)
        or (":" in parsed.hostname and "." in parsed.hostname)
        or (":" in parsed.hostname and parsed.netloc != f"[{ipaddress.IPv6Address(parsed.hostname).compressed}]")
        or (parsed.hostname.replace(".", "").isdigit() and (len(parsed.hostname.split(".")) != 4 or any(len(part) > 1 and part.startswith("0") for part in parsed.hostname.split(".")) or any(not part or int(part) > 255 for part in parsed.hostname.split("."))))
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise InstallError("invalid panel public origin")


def _policy_security_path(root: Path, value: str) -> Path:
    raw = str(value)
    path = Path(raw)
    if (
        not raw
        or not path.is_absolute()
        or "\x00" in raw
        or ".." in path.parts
        or str(path) != raw
    ):
        raise InstallError("invalid policy security path")
    return _under(root, raw)


def _validate_existing_policy_security(
    root: Path,
    *,
    owner_subjects_file: str = "/etc/sentinel-bs/panel-owner-subjects.json",
    csrf_secret_file: str = "/etc/sentinel-bs/panel-csrf.secret",
    signing_key_file: str = "/etc/sentinel-bs/policy-signing.seed",
    allow_missing_parent: bool = False,
) -> None:
    paths = (
        (_policy_security_path(root, owner_subjects_file), None, True),
        (_policy_security_path(root, csrf_secret_file), 32, False),
        (_policy_security_path(root, signing_key_file), 32, False),
    )
    if len({path for path, _expected_size, _is_owner_file in paths}) != len(paths):
        raise InstallError("policy security paths must be distinct")
    enforce_live_ownership = _live_root(root)
    expected_uid: int | None = None
    expected_gid: int | None = None
    if enforce_live_ownership:
        try:
            expected_uid = pwd.getpwnam("root").pw_uid
            expected_gid = grp.getgrnam("sentinel-bs-hub").gr_gid
        except KeyError as exc:
            raise InstallError("policy security ownership unavailable") from exc

    checked_parents: set[Path] = set()

    def validate_parent(parent: Path) -> None:
        if parent in checked_parents:
            return
        try:
            parent_stat = parent.lstat()
        except OSError as exc:
            raise InstallError("invalid policy security parent") from exc
        parent_mode = stat.S_IMODE(parent_stat.st_mode)
        if (
            stat.S_ISLNK(parent_stat.st_mode)
            or not stat.S_ISDIR(parent_stat.st_mode)
            or parent_mode & (stat.S_IWGRP | stat.S_IWOTH)
        ):
            raise InstallError("invalid policy security parent")
        if enforce_live_ownership:
            if parent_stat.st_uid != expected_uid:
                raise InstallError("invalid policy security parent owner")
            hub_can_traverse = bool(
                (parent_stat.st_gid == expected_gid and parent_mode & stat.S_IXGRP)
                or parent_mode & stat.S_IXOTH
            )
            if not hub_can_traverse:
                raise InstallError("policy security parent not accessible to hub")
        checked_parents.add(parent)

    for path, expected_size, is_owner_file in paths:
        parent = path.parent
        if not parent.exists() and not parent.is_symlink():
            if allow_missing_parent and not path.exists() and not path.is_symlink():
                continue
            raise InstallError("invalid policy security parent")
        if enforce_live_ownership:
            current = parent
            while True:
                validate_parent(current)
                if current == root:
                    break
                if root not in current.parents:
                    raise InstallError("invalid policy security parent")
                current = current.parent
        else:
            validate_parent(parent)

        if not path.exists() and not path.is_symlink():
            continue
        try:
            file_stat = path.lstat()
        except OSError as exc:
            raise InstallError("invalid policy security file") from exc
        if (
            stat.S_ISLNK(file_stat.st_mode)
            or not stat.S_ISREG(file_stat.st_mode)
            or stat.S_IMODE(file_stat.st_mode) != 0o640
        ):
            raise InstallError("invalid policy security file")
        if enforce_live_ownership and (
            file_stat.st_uid != expected_uid or file_stat.st_gid != expected_gid
        ):
            raise InstallError("invalid policy security file ownership")
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise InstallError("invalid policy security file") from exc
        if expected_size is not None and len(data) != expected_size:
            raise InstallError("invalid policy security file size")
        if is_owner_file:
            try:
                _owner_subjects_from_source(path)
            except InstallError as exc:
                raise InstallError("invalid policy security owner subjects") from exc


def _under(root: Path, absolute: str) -> Path:
    path = Path(absolute)
    if not path.is_absolute():
        raise InstallError("target path must be absolute")
    if root == Path("/"):
        return path
    return root / path.relative_to("/")


def _live_root(root: Path) -> bool:
    return root.resolve() == Path("/")


@contextmanager
def _agent_policy_transaction_lock(root: Path):
    trust_dir = _under(root, "/etc/sentinel-bs")
    try:
        directory_info = trust_dir.lstat()
    except OSError as exc:
        raise InstallError("policy lock directory unavailable") from exc
    expected_uid = 0 if _live_root(root) else directory_info.st_uid
    if (
        stat.S_ISLNK(directory_info.st_mode)
        or not stat.S_ISDIR(directory_info.st_mode)
        or directory_info.st_uid != expected_uid
        or stat.S_IMODE(directory_info.st_mode) & 0o022
    ):
        raise InstallError("policy lock directory invalid")

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    dir_flags |= getattr(os, "O_NOFOLLOW", 0)
    dir_fd = -1
    lock_fd = -1
    try:
        dir_fd = os.open(trust_dir, dir_flags)
        lock_flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        lock_fd = os.open(".policy-control.lock", lock_flags, 0o600, dir_fd=dir_fd)
        lock_info = os.fstat(lock_fd)
        if not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid != expected_uid:
            raise InstallError("policy lock file invalid")
        if stat.S_IMODE(lock_info.st_mode) != 0o600:
            os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        yield
    except OSError as exc:
        raise InstallError("policy lock unavailable") from exc
    finally:
        if lock_fd >= 0:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)
        if dir_fd >= 0:
            os.close(dir_fd)


@contextmanager
def _release_store_transaction_lock(root: Path):
    try:
        if not root.exists() and not root.is_symlink():
            root.mkdir(parents=True, mode=0o755)
            root.chmod(0o755)
        root_info = root.lstat()
    except OSError as exc:
        raise InstallError("release lock root unavailable") from exc
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        raise InstallError("release lock root invalid")

    expected_uid = 0 if _live_root(root) else root_info.st_uid
    store = _under(root, "/opt/sentinel-bs")
    parent = store.parent
    try:
        if not parent.exists() and not parent.is_symlink():
            parent.mkdir(mode=0o755)
            parent.chmod(0o755)
        parent_info = parent.lstat()
    except OSError as exc:
        raise InstallError("release lock parent unavailable") from exc
    if (
        stat.S_ISLNK(parent_info.st_mode)
        or not stat.S_ISDIR(parent_info.st_mode)
        or parent_info.st_uid != expected_uid
        or stat.S_IMODE(parent_info.st_mode) & 0o022
    ):
        raise InstallError("release lock parent invalid")

    try:
        if not store.exists() and not store.is_symlink():
            store.mkdir(mode=0o755)
            store.chmod(0o755)
        directory_info = store.lstat()
    except OSError as exc:
        raise InstallError("release lock directory unavailable") from exc
    if (
        stat.S_ISLNK(directory_info.st_mode)
        or not stat.S_ISDIR(directory_info.st_mode)
        or directory_info.st_uid != expected_uid
        or stat.S_IMODE(directory_info.st_mode) & 0o022
    ):
        raise InstallError("release lock directory invalid")

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    dir_flags |= getattr(os, "O_NOFOLLOW", 0)
    dir_fd = -1
    lock_fd = -1
    try:
        dir_fd = os.open(store, dir_flags)
        lock_flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        lock_fd = os.open(".release-control.lock", lock_flags, 0o600, dir_fd=dir_fd)
        lock_info = os.fstat(lock_fd)
        if not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid != expected_uid:
            raise InstallError("release lock file invalid")
        if stat.S_IMODE(lock_info.st_mode) != 0o600:
            os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        yield
    except OSError as exc:
        raise InstallError("release lock unavailable") from exc
    finally:
        if lock_fd >= 0:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)
        if dir_fd >= 0:
            os.close(dir_fd)


def _run(command: Sequence[str], *, env: dict[str, str] | None = None, umask: int = -1) -> None:
    subprocess.run(list(command), check=True, env=env, umask=umask)


def _ensure_system_user(name: str) -> None:
    try:
        pwd.getpwnam(name)
        return
    except KeyError:
        pass
    _run(
        [
            "useradd",
            "--system",
            "--user-group",
            "--home-dir",
            "/nonexistent",
            "--shell",
            "/usr/sbin/nologin",
            name,
        ]
    )


def _chown(path: Path, user: str, group: str) -> None:
    uid = pwd.getpwnam(user).pw_uid
    gid = grp.getgrnam(group).gr_gid
    os.chown(path, uid, gid)


def _write_atomic(path: Path, content: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp, mode)
        os.replace(temp, path)
        os.chmod(path, mode)
    finally:
        if temp.exists():
            temp.unlink()


def _write_bytes_atomic(path: Path, content: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp, mode)
        os.replace(temp, path)
        os.chmod(path, mode)
    finally:
        if temp.exists():
            temp.unlink()


def _copy_atomic(source: Path, destination: Path, mode: int) -> None:
    _write_atomic(destination, source.read_text(encoding="utf-8"), mode)


def _fsync_directory(path: Path) -> None:
    try:
        directory_fd = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0),
        )
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except OSError as exc:
        raise InstallError("directory durability failed") from exc


def _write_lifecycle_handoff_marker(root: Path, release_id: str) -> Path:
    validate_release_id(release_id)
    marker = _under(root, LIFECYCLE_HANDOFF_MARKER)
    _write_bytes_atomic(marker, (release_id + "\n").encode("ascii"), 0o640)
    if _live_root(root):
        _chown(marker, "root", "sentinel-bs-agent")
    _fsync_directory(marker.parent)
    return marker


def _remove_lifecycle_handoff_marker(root: Path, release_id: str) -> None:
    marker = _under(root, LIFECYCLE_HANDOFF_MARKER)
    try:
        content = marker.read_text(encoding="ascii")
    except FileNotFoundError:
        return
    except (OSError, UnicodeError) as exc:
        raise InstallError("lifecycle handoff marker unreadable") from exc
    if content != release_id + "\n":
        raise InstallError("lifecycle handoff marker mismatch")
    try:
        marker.unlink()
    except OSError as exc:
        raise InstallError("lifecycle handoff marker cleanup failed") from exc
    _fsync_directory(marker.parent)


def _write_lifecycle_trial(
    root: Path,
    previous_release: str,
    target_release: str,
    *,
    grace_seconds: float = LIFECYCLE_TRIAL_GRACE_SECONDS,
) -> Path:
    try:
        previous = validate_release_id(previous_release)
        target = validate_release_id(target_release)
    except ValueError as exc:
        raise InstallError("invalid lifecycle trial release") from exc
    if previous == target or grace_seconds <= 0:
        raise InstallError("invalid lifecycle trial")
    path = _under(root, LIFECYCLE_TRIAL_STATE)
    if path.exists() or path.is_symlink():
        raise InstallError("lifecycle trial already pending")
    started = time.time()
    document = {
        "trial_id": secrets.token_hex(16),
        "previous": previous,
        "target": target,
        "started": started,
        "deadline": started + float(grace_seconds),
    }
    _write_atomic(
        path,
        json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n",
        0o600,
    )
    _fsync_directory(path.parent)
    return path


def _remove_lifecycle_trial(root: Path, target_release: str) -> None:
    path = _under(root, LIFECYCLE_TRIAL_STATE)
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise InstallError("lifecycle trial unreadable") from exc
    if not isinstance(document, dict) or document.get("target") != target_release:
        raise InstallError("lifecycle trial mismatch")
    try:
        path.unlink()
    except OSError as exc:
        raise InstallError("lifecycle trial cleanup failed") from exc
    _fsync_directory(path.parent)


def _validate_agent_config(release_dir: Path, config_path: Path, *, existing: bool) -> None:
    python = release_dir / "venv/bin/python"
    if not python.is_file():
        raise InstallError("installed release Python missing for agent config validation")
    if existing:
        validator = (
            "import sys; "
            "from sentinel_bs_agent.config import ConfigManager; "
            "ConfigManager(sys.argv[1]).load()"
        )
    else:
        validator = (
            "import sys,yaml; "
            "from sentinel_bs_shared.policy_control import AgentConfigV1; "
            "from sentinel_bs_agent.config import ConfigManager; "
            "data=yaml.safe_load(open(sys.argv[1], encoding='utf-8')); "
            "AgentConfigV1.model_validate({} if data is None else data); "
            "ConfigManager(sys.argv[1]).load()"
        )
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        subprocess.run(
            [str(python), "-c", validator, str(config_path)],
            check=True,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        message = "invalid existing agent config" if existing else "invalid agent config"
        raise InstallError(message) from exc


def _validate_agent_rollback_file_paths(current_release: Path, config_path: Path) -> None:
    python = current_release / "venv/bin/python"
    if not python.is_file():
        raise InstallError("current release Python missing for agent rollback validation")
    validator = """
import os
import stat
import sys
from pathlib import Path
from sentinel_bs_agent.config import ConfigManager

def stable_parent_chain(path: Path) -> bool:
    # The legacy parser resolves the configured root at load time.  The
    # current runtime must therefore refuse rollback when an unprivileged
    # Agent could replace any directory entry between this preflight and
    # legacy ConfigManager.load().  A root-owned sticky parent (for example
    # /tmp) protects only entries the Agent does not own, so validate the
    # child entry beneath every sticky parent as well as the parent itself.
    child = path
    parent = path.parent
    while True:
        try:
            info = os.stat(parent, follow_symlinks=False)
        except FileNotFoundError:
            child = parent
            parent = parent.parent
            continue
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0:
            return False
        writable = info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        root_sticky_dir = (
            stat.S_ISDIR(info.st_mode)
            and bool(info.st_mode & stat.S_ISVTX)
            and info.st_uid == 0
        )
        if writable and not root_sticky_dir:
            return False
        if root_sticky_dir:
            try:
                child_info = os.stat(child, follow_symlinks=False)
            except FileNotFoundError:
                return False
            if stat.S_ISLNK(child_info.st_mode) or child_info.st_uid != 0:
                return False
        if parent == parent.parent:
            return True
        child = parent
        parent = parent.parent

snapshot = ConfigManager(sys.argv[1]).load()
unsafe = False
for rule in snapshot.policy.file_rules:
    path = rule.path
    if path.resolve(strict=False) != path or not stable_parent_chain(path):
        unsafe = True
        break
raise SystemExit(42 if unsafe else 0)
"""
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        subprocess.run(
            [str(python), "-c", validator, str(config_path)],
            check=True,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise InstallError("rollback would widen file path authorization") from exc


def _default_venv_builder(release_dir: Path) -> None:
    runtime_python = release_dir / "runtime/bin/python3.12"
    if not runtime_python.is_file():
        raise InstallError("bundled Python 3.12 runtime missing")
    venv = release_dir / "venv"
    clean_env = os.environ.copy()
    clean_env["PYTHONDONTWRITEBYTECODE"] = "1"
    # systemd/breakglass callers may use umask 077 for private state.
    # The installed code must remain readable by the unprivileged service.
    # Limit this change to the two runtime-building subprocesses.
    _run([str(runtime_python), "-m", "venv", str(venv)], env=clean_env, umask=0o022)
    pip = venv / "bin/pip"
    _run(
        [
            str(pip),
            "install",
            "--no-index",
            "--find-links",
            str(release_dir / "wheelhouse"),
            "sentinel-bs",
        ],
        env=clean_env,
        umask=0o022,
    )



def _default_enrollment_runner(release_dir: Path, identity_path: Path, hub_http_url: str, value: str) -> None:
    agent = release_dir / "venv/bin/sentinel-bs-agent"
    if not agent.is_file():
        raise InstallError("agent CLI missing from installed release")
    subprocess.run(
        [str(agent), "enroll", "--identity-path", str(identity_path), "--hub-http-url", hub_http_url, "--token-stdin"],
        input=value + "\n", text=True, check=True,
    )


def _default_trusted_enrollment_runner(
    release_dir: Path,
    identity_path: Path,
    hub_http_url: str,
    value: str,
    trust_dir: Path,
) -> None:
    agent = release_dir / "venv/bin/sentinel-bs-agent"
    if not agent.is_file():
        raise InstallError("agent CLI missing from installed release")
    subprocess.run(
        [
            str(agent),
            "enroll",
            "--identity-path",
            str(identity_path),
            "--hub-http-url",
            hub_http_url,
            "--policy-trust-dir",
            str(trust_dir),
            "--token-stdin",
        ],
        input=value + "\n",
        text=True,
        check=True,
    )


def _atomic_current(link: Path, release_dir: Path) -> None:
    link.parent.mkdir(parents=True, exist_ok=True)
    temp = link.parent / f".{link.name}.new-{os.getpid()}"
    if temp.exists() or temp.is_symlink():
        temp.unlink()
    relative = os.path.relpath(release_dir, link.parent)
    temp.symlink_to(relative)
    os.replace(temp, link)


def _install_breakglass_tools(source_release: Path, root: Path) -> None:
    lib_dir = _under(root, "/usr/local/lib/sentinel-bs-breakglass")
    sbin_dir = _under(root, "/usr/local/sbin")
    lib_dir.mkdir(parents=True, exist_ok=True)
    sbin_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(lib_dir, 0o755)
    os.chmod(sbin_dir, 0o755)
    for name, mode in (
        ("install.py", 0o644),
        ("sentinel_bs_release.py", 0o644),
        ("sentinel_bs_breakglass.py", 0o750),
    ):
        source = source_release / name
        if not source.is_file():
            raise InstallError(f"missing break-glass asset: {name}")
        _copy_atomic(source, lib_dir / name, mode)
    command = sbin_dir / "sentinel-bs-breakglass"
    temp = sbin_dir / f".sentinel-bs-breakglass.new-{os.getpid()}"
    if temp.exists() or temp.is_symlink():
        temp.unlink()
    temp.symlink_to("../lib/sentinel-bs-breakglass/sentinel_bs_breakglass.py")
    os.replace(temp, command)


def _unit_names(role: str) -> tuple[str, ...]:
    if role == "hub":
        return ("sentinel-bs-hub.service",)
    return (
        "sentinel-bs-agent.service",
        "sentinel-bs-privileged.socket",
        "sentinel-bs-privileged.service",
    )


def _cohost_agent_state(root: Path) -> tuple[bool, bool]:
    config_path = _under(root, "/etc/sentinel-bs/config.yaml")
    env_path = _under(root, "/etc/sentinel-bs/agent.env")
    identity_path = _under(root, "/etc/sentinel-bs/identity.json")
    unit_dir = _under(root, "/etc/systemd/system")
    required_units = (
        unit_dir / "sentinel-bs-agent.service",
        unit_dir / "sentinel-bs-privileged.socket",
        unit_dir / "sentinel-bs-privileged.service",
    )
    evidence = (config_path, env_path, identity_path, *required_units)
    if not any(path.exists() or path.is_symlink() for path in evidence):
        return False, False
    if not config_path.is_file() or not all(path.is_file() for path in required_units):
        raise InstallError("incomplete cohost agent state")
    # Older co-host installations predate agent.env.  If it exists, validate
    # it strictly; if it does not, preserve the already-working legacy unit
    # semantics rather than making a Hub cutover impossible.
    if env_path.exists() or env_path.is_symlink():
        if not env_path.is_file():
            raise InstallError("incomplete cohost agent state")
        _read_generated_agent_env(env_path)
    return True, identity_path.is_file()


def _snapshot_units(
    root: Path, role: str
) -> dict[str, tuple[str, bytes | str | None, int | None]]:
    unit_dir = _under(root, "/etc/systemd/system")
    snapshot: dict[str, tuple[str, bytes | str | None, int | None]] = {}
    names = _unit_names(role)
    if role == "agent":
        names = (*names, "sentinel-bs-ota-guard.service")
    for name in names:
        path = unit_dir / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            snapshot[name] = ("missing", None, None)
            continue
        except OSError as exc:
            raise InstallError("systemd unit snapshot failed") from exc
        if stat.S_ISLNK(info.st_mode):
            try:
                target = os.readlink(path)
            except OSError as exc:
                raise InstallError("systemd unit snapshot failed") from exc
            snapshot[name] = ("symlink", target, None)
            continue
        if not stat.S_ISREG(info.st_mode):
            raise InstallError("invalid existing systemd unit")
        try:
            content = path.read_bytes()
        except OSError as exc:
            raise InstallError("systemd unit snapshot failed") from exc
        snapshot[name] = ("regular", content, stat.S_IMODE(info.st_mode))
    return snapshot


def _restore_units(
    root: Path, snapshot: dict[str, tuple[str, bytes | str | None, int | None]]
) -> None:
    unit_dir = _under(root, "/etc/systemd/system")
    unit_dir.mkdir(parents=True, exist_ok=True)
    for name, (kind, payload, mode) in snapshot.items():
        path = unit_dir / name
        if kind == "missing":
            if path.exists() or path.is_symlink():
                if path.is_dir() and not path.is_symlink():
                    raise InstallError("cannot restore systemd unit")
                path.unlink()
            continue
        if kind == "regular":
            if not isinstance(payload, bytes) or mode is None:
                raise InstallError("invalid systemd unit snapshot")
            _write_bytes_atomic(path, payload, mode)
            continue
        if kind == "symlink":
            if not isinstance(payload, str):
                raise InstallError("invalid systemd unit snapshot")
            temp = unit_dir / f".{name}.restore-{os.getpid()}"
            if temp.exists() or temp.is_symlink():
                temp.unlink()
            temp.symlink_to(payload)
            try:
                os.replace(temp, path)
            finally:
                if temp.exists() or temp.is_symlink():
                    temp.unlink()
            continue
        raise InstallError("invalid systemd unit snapshot")
    try:
        directory_fd = os.open(
            unit_dir,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0),
        )
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except OSError as exc:
        raise InstallError("systemd unit restore durability failed") from exc


def _install_units(source_release: Path, root: Path, role: str) -> None:
    unit_dir = _under(root, "/etc/systemd/system")
    unit_dir.mkdir(parents=True, exist_ok=True)
    for name in _unit_names(role):
        source = source_release / "systemd" / name
        if not source.is_file():
            raise InstallError(f"missing systemd unit: {name}")
        _copy_atomic(source, unit_dir / name, 0o644)
    if role == "agent":
        optional = source_release / "systemd" / "sentinel-bs-ota-guard.service"
        if optional.is_file():
            _copy_atomic(optional, unit_dir / optional.name, 0o644)


def _prepare_persistent_layout(
    root: Path,
    role: str,
    *,
    release_dir: Path,
    config_source: Path | None,
    hub_ws_url: str | None,
    hub_http_url: str | None,
    hub_bind_host: str,
    hub_bind_port: int,
    mcp_allowed_hosts: str,
    mcp_allowed_origins: str,
    mcp_public_auth: str,
    mcp_trusted_internal_cidrs: str,
    mcp_trusted_proxy_cidrs: str,
    cf_access_team_domain: str,
    cf_access_aud: str,
    oauth_issuer_url: str,
    oauth_resource_url: str,
    oauth_jwks_uri: str,
    oauth_scopes: str,
    panel_auth_mode: str,
    panel_trusted_proxy_cidrs: str,
    panel_cf_team_domain: str,
    panel_cf_access_aud: str,
    policy_manager_mode: str,
    panel_public_origin: str,
    panel_owner_subjects_file: str,
    panel_csrf_secret_file: str,
    policy_signing_key_file: str,
    panel_owner_subjects_source: Path | None,
    panel_owner_subjects: Sequence[str] | None,
    enrollment_value: str | None,
    defer_enrollment: bool,
    policy_trust_bootstrap: bool,
    enrollment_runner: EnrollmentRunner,
    trusted_enrollment_runner: TrustedEnrollmentRunner,
    preserve_hub_env: bool = False,
    mcp_response_profile: str | None = None,
) -> None:
    etc_dir = _under(root, "/etc/sentinel-bs")
    state_dir = _under(root, "/var/lib/sentinel-bs")
    etc_dir.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(etc_dir, 0o750)
    os.chmod(state_dir, 0o750)

    live = _live_root(root)
    if live:
        user = "sentinel-bs-hub" if role == "hub" else "sentinel-bs-agent"
        _ensure_system_user(user)
        _chown(state_dir, user, user)
        if role == "hub":
            uid_root = pwd.getpwnam("root").pw_uid
            gid_hub = grp.getgrnam("sentinel-bs-hub").gr_gid
            os.chown(etc_dir, uid_root, gid_hub)

    if role == "hub":
        if not hub_bind_host.strip():
            raise InstallError("hub bind host must not be blank")
        if not 1 <= hub_bind_port <= 65535:
            raise InstallError("hub bind port must be 1..65535")
        if not mcp_allowed_hosts.strip():
            raise InstallError("MCP allowed hosts must not be blank")
        if mcp_public_auth not in {"off", "cloudflare-access", "oauth"}:
            raise InstallError("MCP public auth must be off, cloudflare-access or oauth")
        if mcp_public_auth == "oauth":
            if not oauth_issuer_url.strip() or not oauth_resource_url.strip() or not oauth_jwks_uri.strip():
                raise InstallError("MCP OAuth configuration is incomplete")
            _validate_mcp_oauth_url(oauth_issuer_url, "MCP OAuth issuer")
            _validate_mcp_oauth_url(oauth_resource_url, "MCP OAuth resource URL")
            _validate_mcp_oauth_url(oauth_jwks_uri, "MCP OAuth JWKS URI")
            resource_parts = urlsplit(oauth_resource_url.strip())
            if resource_parts.path != "/mcp" or resource_parts.query:
                raise InstallError("MCP OAuth resource URL must use /mcp path")
            configured_scopes = {item.strip() for item in oauth_scopes.split(",") if item.strip()}
            if not {"sentinel:read", "sentinel:write"}.issubset(configured_scopes):
                raise InstallError("OAuth scopes must include sentinel:read and sentinel:write")
        if policy_manager_mode not in {"off", "enabled"}:
            raise InstallError("policy manager mode must be off or enabled")
        if panel_auth_mode not in {"off", "cloudflare-access"}:
            raise InstallError("panel auth mode must be off or cloudflare-access")
        if panel_auth_mode == "cloudflare-access":
            if not panel_trusted_proxy_cidrs.strip() or not panel_cf_team_domain.strip() or not panel_cf_access_aud.strip():
                raise InstallError("panel Cloudflare Access configuration is incomplete")
            if cf_access_aud.strip() and panel_cf_access_aud.strip() == cf_access_aud.strip():
                raise InstallError("panel Access AUD must differ from MCP Access AUD")
        if policy_manager_mode == "enabled":
            if panel_auth_mode != "cloudflare-access" or not panel_public_origin.strip():
                raise InstallError("enabled policy manager requires Cloudflare panel auth and public origin")
            _validate_panel_public_origin(panel_public_origin)
            _validate_existing_policy_security(
                root,
                owner_subjects_file=panel_owner_subjects_file,
                csrf_secret_file=panel_csrf_secret_file,
                signing_key_file=policy_signing_key_file,
            )
            owner_path = _policy_security_path(root, panel_owner_subjects_file)
            csrf_path = _policy_security_path(root, panel_csrf_secret_file)
            signing_path = _policy_security_path(root, policy_signing_key_file)
            if not owner_path.exists():
                if panel_owner_subjects and panel_owner_subjects_source is not None:
                    raise InstallError("choose panel owner subjects flags or source, not both")
                if panel_owner_subjects:
                    owner_config = _canonical_owner_subjects(panel_owner_subjects)
                elif panel_owner_subjects_source is not None and panel_owner_subjects_source.is_file():
                    owner_config = _owner_subjects_from_source(panel_owner_subjects_source)
                else:
                    raise InstallError("first policy manager enable requires panel owner subjects")
                _write_atomic(owner_path, owner_config, 0o640)
            if not csrf_path.exists():
                _write_bytes_atomic(csrf_path, os.urandom(32), 0o640)
            if not signing_path.exists():
                _write_bytes_atomic(signing_path, os.urandom(32), 0o640)
        # Binary upgrades reuse the validated EnvironmentFile verbatim.
        if preserve_hub_env:
            return

        profile_env = (
            f"{MCP_RESPONSE_PROFILE_ENV}={mcp_response_profile}\n"
            if mcp_response_profile is not None
            else ""
        )
        oauth_env = ""
        if mcp_public_auth == "oauth":
            oauth_env = (
                f"SENTINEL_BS_MCP_OAUTH_ISSUER={oauth_issuer_url}\n"
                f"SENTINEL_BS_MCP_OAUTH_RESOURCE_URL={oauth_resource_url}\n"
                f"SENTINEL_BS_MCP_OAUTH_JWKS_URI={oauth_jwks_uri}\n"
                f"SENTINEL_BS_MCP_OAUTH_SCOPES={oauth_scopes}\n"
            )
        _write_atomic(
            etc_dir / "hub.env",
            (
                f"SENTINEL_BS_HUB_HOST={hub_bind_host}\n"
                f"SENTINEL_BS_HUB_PORT={hub_bind_port}\n"
                f"SENTINEL_BS_MCP_ALLOWED_HOSTS={mcp_allowed_hosts}\n"
                f"SENTINEL_BS_MCP_ALLOWED_ORIGINS={mcp_allowed_origins}\n"
                f"SENTINEL_BS_MCP_PUBLIC_AUTH={mcp_public_auth}\n"
                f"SENTINEL_BS_MCP_TRUSTED_INTERNAL_CIDRS={mcp_trusted_internal_cidrs}\n"
                f"SENTINEL_BS_MCP_TRUSTED_PROXY_CIDRS={mcp_trusted_proxy_cidrs}\n"
                f"SENTINEL_BS_CF_ACCESS_TEAM_DOMAIN={cf_access_team_domain}\n"
                f"SENTINEL_BS_CF_ACCESS_AUD={cf_access_aud}\n"
                + oauth_env
                + profile_env
                + f"SENTINEL_BS_PANEL_AUTH_MODE={panel_auth_mode}\n"
                f"SENTINEL_BS_PANEL_TRUSTED_PROXY_CIDRS={panel_trusted_proxy_cidrs}\n"
                f"SENTINEL_BS_PANEL_CF_TEAM_DOMAIN={panel_cf_team_domain}\n"
                f"SENTINEL_BS_PANEL_CF_ACCESS_AUD={panel_cf_access_aud}\n"
                f"SENTINEL_BS_POLICY_MANAGER_MODE={policy_manager_mode}\n"
                f"SENTINEL_BS_PANEL_PUBLIC_ORIGIN={panel_public_origin}\n"
                f"SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE={panel_owner_subjects_file}\n"
                f"SENTINEL_BS_PANEL_CSRF_SECRET_FILE={panel_csrf_secret_file}\n"
                f"SENTINEL_BS_POLICY_SIGNING_KEY_FILE={policy_signing_key_file}\n"
            ),
            0o640,
        )
        if live:
            _chown(etc_dir / "hub.env", "root", "sentinel-bs-hub")
            if policy_manager_mode == "enabled":
                for security_path in (owner_path, csrf_path, signing_path):
                    _chown(security_path, "root", "sentinel-bs-hub")

    if role == "agent":
        config_path = etc_dir / "config.yaml"

        if not hub_ws_url or not hub_ws_url.startswith(("ws://", "wss://")):
            raise InstallError("agent install requires ws/wss hub_ws_url")

        identity = etc_dir / "identity.json"
        if policy_trust_bootstrap and (defer_enrollment or identity.exists()):
            raise InstallError("policy trust bootstrap requires new immediate enrollment")
        if policy_trust_bootstrap and (
            not hub_http_url or not hub_http_url.startswith("https://")
        ):
            raise InstallError("policy trust bootstrap requires verified HTTPS")
        if not identity.exists() and not defer_enrollment:
            if not hub_http_url or not hub_http_url.startswith(("http://", "https://")):
                raise InstallError("first agent install requires http/https hub_http_url")
            if not enrollment_value or not enrollment_value.strip():
                raise InstallError("first agent install requires enrollment input")
            if policy_trust_bootstrap:
                trusted_enrollment_runner(
                    release_dir,
                    identity,
                    hub_http_url,
                    enrollment_value,
                    etc_dir,
                )
            else:
                enrollment_runner(release_dir, identity, hub_http_url, enrollment_value)
        if identity.exists():
            if not identity.is_file():
                raise InstallError("agent identity path is not a file")
            os.chmod(identity, 0o600)

        if not config_path.exists():
            assert config_source is not None
            _copy_atomic(config_source, config_path, 0o640)
        _write_atomic(
            etc_dir / "agent.env",
            f"SENTINEL_BS_HUB_WS_URL={hub_ws_url}\n",
            0o640,
        )

        if live:
            uid_root = pwd.getpwnam("root").pw_uid
            gid_agent = grp.getgrnam("sentinel-bs-agent").gr_gid
            os.chown(etc_dir, uid_root, gid_agent)
            _chown(etc_dir / "config.yaml", "root", "sentinel-bs-agent")
            _chown(etc_dir / "agent.env", "root", "sentinel-bs-agent")
            if identity.exists():
                _chown(identity, "sentinel-bs-agent", "sentinel-bs-agent")

def _activate_services(
    role: str,
    *,
    identity_ready: bool,
    cohost_agent: bool = False,
    cohost_agent_identity_ready: bool = False,
) -> None:
    _run(["systemctl", "daemon-reload"])
    if role == "hub":
        if cohost_agent:
            _run(["systemctl", "enable", "--now", "sentinel-bs-privileged.socket"])
            # A Hub upgrade moves the shared /opt/sentinel-bs/current symlink.
            # Refresh a resident helper before the co-hosted Agent can restart
            # against the new release, otherwise lifecycle_confirm may be sent
            # to an old helper that does not understand the operation.
            _run(["systemctl", "stop", "sentinel-bs-privileged.service"])
            if cohost_agent_identity_ready:
                _run(["systemctl", "enable", "sentinel-bs-agent.service"])
                _run(["systemctl", "restart", "sentinel-bs-agent.service"])
        _run(["systemctl", "enable", "sentinel-bs-hub.service"])
        _run(["systemctl", "restart", "sentinel-bs-hub.service"])
        return

    _run(["systemctl", "enable", "--now", "sentinel-bs-privileged.socket"])
    # A socket may already have an old-release helper process resident. Stop it
    # before restarting the Agent so the next socket activation execs current.
    _run(["systemctl", "stop", "sentinel-bs-privileged.service"])
    if identity_ready:
        _run(["systemctl", "enable", "sentinel-bs-agent.service"])
        _run(["systemctl", "restart", "sentinel-bs-agent.service"])


def _repair_legacy_private_umask_source_modes(source: Path) -> None:
    """Repair only the directory-mode loss produced by the legacy extractor.

    Older privileged helpers extracted verified tar archives under umask 077.
    Python's tar data filter intentionally leaves directory modes unset, so
    canonical 0755/0750 directories became 0700 before the new installer ran.
    The outer archive digest is already authenticated by lifecycle_update, but
    the installer still performs strict manifest verification after this
    narrowly-scoped compatibility repair.

    Any mode mismatch that cannot be explained exactly by masking with 0077 is
    left untouched so verify_manifest() remains fail-closed.
    """
    try:
        root_info = source.lstat()
    except OSError as exc:
        raise ReleaseVerificationError("invalid release root") from exc
    if source.is_symlink() or not stat.S_ISDIR(root_info.st_mode):
        raise ReleaseVerificationError("invalid release root")

    root_mode = stat.S_IMODE(root_info.st_mode)

    manifest = _load_manifest(source)
    repairs: list[tuple[Path, int]] = []
    for relative, entry in manifest["files"].items():
        if not isinstance(relative, str) or not isinstance(entry, dict):
            raise ReleaseVerificationError("invalid manifest entry")
        if _safe_relative(Path(relative)) != relative:
            raise ReleaseVerificationError("non-canonical manifest path")
        if entry.get("type") != "directory":
            continue
        raw_mode = entry.get("mode")
        if (
            not isinstance(raw_mode, str)
            or len(raw_mode) != 4
            or any(char not in "01234567" for char in raw_mode)
        ):
            raise ReleaseVerificationError("invalid directory mode")
        desired = int(raw_mode, 8)
        path = source / relative
        try:
            info = path.lstat()
            resolved = path.resolve(strict=True)
        except OSError:
            continue
        # Do not chmod through any symlink component before strict manifest
        # verification has established the release tree.
        if resolved != path or path.is_symlink() or not stat.S_ISDIR(info.st_mode):
            continue
        current = stat.S_IMODE(info.st_mode)
        if current == desired:
            continue
        if current != (desired & ~0o077):
            continue
        if desired & 0o7000 or desired & 0o022:
            continue
        repairs.append((path, desired))

    if root_mode == 0o700:
        source.chmod(0o755)
    for path, desired in repairs:
        path.chmod(desired)


def _install_release_unlocked(
    source_release: str | Path,
    *,
    target_root: str | Path = "/",
    role: str,
    config_source: str | Path | None = None,
    hub_ws_url: str | None = None,
    hub_http_url: str | None = None,
    hub_bind_host: str = "127.0.0.1",
    hub_bind_port: int = 8780,
    mcp_allowed_hosts: str = DEFAULT_MCP_ALLOWED_HOSTS,
    mcp_allowed_origins: str = DEFAULT_MCP_ALLOWED_ORIGINS,
    mcp_public_auth: str = "off",
    mcp_trusted_internal_cidrs: str = DEFAULT_MCP_TRUSTED_INTERNAL_CIDRS,
    mcp_trusted_proxy_cidrs: str = "",
    cf_access_team_domain: str = "",
    cf_access_aud: str = "",
    oauth_issuer_url: str = "",
    oauth_resource_url: str = "",
    oauth_jwks_uri: str = "",
    oauth_scopes: str = "",
    panel_auth_mode: str = "off",
    panel_trusted_proxy_cidrs: str = "",
    panel_cf_team_domain: str = "",
    panel_cf_access_aud: str = "",
    policy_manager_mode: str = "off",
    panel_public_origin: str = "",
    panel_owner_subjects_file: str = "/etc/sentinel-bs/panel-owner-subjects.json",
    panel_csrf_secret_file: str = "/etc/sentinel-bs/panel-csrf.secret",
    policy_signing_key_file: str = "/etc/sentinel-bs/policy-signing.seed",
    panel_owner_subjects_source: str | Path | None = None,
    panel_owner_subjects: Sequence[str] | None = None,
    enrollment_value: str | None = None,
    defer_enrollment: bool = False,
    policy_trust_bootstrap: bool = False,
    no_systemctl: bool = False,
    lifecycle_handoff_required: bool = False,
    preserve_hub_env: bool = False,
    venv_builder: VenvBuilder = _default_venv_builder,
    enrollment_runner: EnrollmentRunner = _default_enrollment_runner,
    trusted_enrollment_runner: TrustedEnrollmentRunner = _default_trusted_enrollment_runner,
) -> Path:
    if role not in {"hub", "agent"}:
        raise InstallError("role must be hub or agent")
    source = Path(source_release).resolve()
    root = Path(target_root).resolve()
    cohost_agent = False
    cohost_agent_identity_ready = False
    if role == "hub":
        cohost_agent, cohost_agent_identity_ready = _cohost_agent_state(root)
    if role == "hub" and policy_manager_mode == "enabled":
        _validate_panel_public_origin(panel_public_origin)
        _validate_existing_policy_security(root, allow_missing_parent=True)
    releases = _under(root, "/opt/sentinel-bs/releases")
    if releases.is_symlink() or source.is_relative_to(releases) or releases.is_relative_to(source):
        raise InstallError("release source must be separate from the installed releases")
    try:
        _repair_legacy_private_umask_source_modes(source)
        manifest = verify_manifest(source)
    except ReleaseVerificationError as exc:
        raise InstallError("release verification failed") from exc
    release_id = validate_release_id(manifest["release_id"])

    # New release-store directories contain code, not private state. Preserve
    # existing directory modes, but do not inherit a private caller umask.
    for directory in (releases.parent.parent, releases.parent, releases):
        if not directory.exists():
            directory.mkdir(parents=True, mode=0o755)
            directory.chmod(0o755)
    lifecycle_previous_release: str | None = None
    if role == "agent" and lifecycle_handoff_required:
        current = _under(root, "/opt/sentinel-bs/current")
        try:
            previous_dir = current.resolve(strict=True)
            releases_root = releases.resolve(strict=True)
        except OSError as exc:
            raise InstallError("current release unavailable for lifecycle trial") from exc
        if previous_dir.parent != releases_root:
            raise InstallError("current release unavailable for lifecycle trial")
        try:
            lifecycle_previous_release = validate_release_id(previous_dir.name)
        except ValueError as exc:
            raise InstallError("current release unavailable for lifecycle trial") from exc

    release_dir = releases / release_id
    if release_dir.exists():
        raise InstallError("release already installed")

    staging = releases / f".{release_id}.staging-{os.getpid()}"
    promoted = False
    try:
        shutil.copytree(source, staging, symlinks=True)
        verify_manifest(staging)
        os.replace(staging, release_dir)
        promoted = True
        venv_builder(release_dir)
        verify_manifest(release_dir, allowed_extra_prefixes=("venv",))
    except Exception:
        if staging.exists():
            shutil.rmtree(staging)
        if promoted and release_dir.exists():
            shutil.rmtree(release_dir)
        raise

    cutover_locks = ExitStack()
    try:
        agent_config_path = _under(root, "/etc/sentinel-bs/config.yaml")
        if (role == "agent" or cohost_agent) and agent_config_path.is_file():
            cutover_locks.enter_context(_agent_policy_transaction_lock(root))
        if cohost_agent:
            _validate_agent_config(release_dir, agent_config_path, existing=True)
        if role == "agent":
            if agent_config_path.exists():
                if not agent_config_path.is_file():
                    raise InstallError("existing agent config path is not a file")
                _validate_agent_config(release_dir, agent_config_path, existing=True)
                if config_source is not None:
                    raise InstallError("agent upgrade rejects replacement config")
            else:
                if config_source is None or not Path(config_source).is_file():
                    raise InstallError("first agent install requires config_source")
                _validate_agent_config(release_dir, Path(config_source), existing=False)
        unit_snapshot = _snapshot_units(root, role)
        if cohost_agent:
            unit_snapshot.update(_snapshot_units(root, "agent"))
    except Exception:
        cutover_locks.close()
        if release_dir.exists():
            shutil.rmtree(release_dir)
        raise
    try:
        _install_breakglass_tools(release_dir, root)
        _install_units(release_dir, root, role)
        if cohost_agent:
            _install_units(release_dir, root, "agent")
        _prepare_persistent_layout(
            root,
            role,
            release_dir=release_dir,
            config_source=Path(config_source) if config_source is not None else None,
            hub_ws_url=hub_ws_url,
            hub_http_url=hub_http_url,
            hub_bind_host=hub_bind_host,
            hub_bind_port=hub_bind_port,
            mcp_allowed_hosts=mcp_allowed_hosts,
            mcp_allowed_origins=mcp_allowed_origins,
            mcp_public_auth=mcp_public_auth,
            mcp_trusted_internal_cidrs=mcp_trusted_internal_cidrs,
            mcp_trusted_proxy_cidrs=mcp_trusted_proxy_cidrs,
            cf_access_team_domain=cf_access_team_domain,
            cf_access_aud=cf_access_aud,
            oauth_issuer_url=oauth_issuer_url,
            oauth_resource_url=oauth_resource_url,
            oauth_jwks_uri=oauth_jwks_uri,
            oauth_scopes=oauth_scopes,
            panel_auth_mode=panel_auth_mode,
            panel_trusted_proxy_cidrs=panel_trusted_proxy_cidrs,
            panel_cf_team_domain=panel_cf_team_domain,
            panel_cf_access_aud=panel_cf_access_aud,
            policy_manager_mode=policy_manager_mode,
            panel_public_origin=panel_public_origin,
            panel_owner_subjects_file=panel_owner_subjects_file,
            panel_csrf_secret_file=panel_csrf_secret_file,
            policy_signing_key_file=policy_signing_key_file,
            panel_owner_subjects_source=Path(panel_owner_subjects_source) if panel_owner_subjects_source is not None else None,
            panel_owner_subjects=panel_owner_subjects,
            enrollment_value=enrollment_value,
            defer_enrollment=defer_enrollment,
            policy_trust_bootstrap=policy_trust_bootstrap,
            enrollment_runner=enrollment_runner,
            trusted_enrollment_runner=trusted_enrollment_runner,
            preserve_hub_env=preserve_hub_env,
        )
        if role == "agent" and lifecycle_handoff_required:
            _write_lifecycle_handoff_marker(root, release_id)
            if lifecycle_previous_release is None:
                raise InstallError("current release unavailable for lifecycle trial")
            _write_lifecycle_trial(root, lifecycle_previous_release, release_id)
        _atomic_current(_under(root, "/opt/sentinel-bs/current"), release_dir)
        if _live_root(root) and not no_systemctl:
            identity_ready = role == "hub" or _under(root, "/etc/sentinel-bs/identity.json").is_file()
            _activate_services(
                role,
                identity_ready=identity_ready,
                cohost_agent=cohost_agent,
                cohost_agent_identity_ready=cohost_agent_identity_ready,
            )
    except Exception:
        # If configuration failed before cutover, do not strand an unselected
        # promoted release that would make an exact retry fail as already installed.
        # Once current points at this release, keep it intact for recovery/rollback.
        current = _under(root, "/opt/sentinel-bs/current")
        selected: Path | None = None
        try:
            selected = current.resolve(strict=True)
        except OSError:
            selected = None
        if selected != release_dir:
            restore_error: Exception | None = None
            if role == "agent" and lifecycle_handoff_required:
                try:
                    _remove_lifecycle_handoff_marker(root, release_id)
                except Exception as exc:  # unit restoration must still run
                    restore_error = exc
                try:
                    _remove_lifecycle_trial(root, release_id)
                except Exception as exc:  # unit restoration must still run
                    restore_error = exc
            try:
                _restore_units(root, unit_snapshot)
            except Exception as exc:  # fail closed after best-effort release cleanup
                restore_error = exc
            if release_dir.exists():
                shutil.rmtree(release_dir)
            if restore_error is not None:
                raise InstallError("failed to restore systemd units after aborted install") from restore_error
        raise
    finally:
        cutover_locks.close()
    return release_dir


def install_release(
    source_release: str | Path,
    *,
    target_root: str | Path = "/",
    role: str,
    config_source: str | Path | None = None,
    hub_ws_url: str | None = None,
    hub_http_url: str | None = None,
    hub_bind_host: str = "127.0.0.1",
    hub_bind_port: int = 8780,
    mcp_allowed_hosts: str = DEFAULT_MCP_ALLOWED_HOSTS,
    mcp_allowed_origins: str = DEFAULT_MCP_ALLOWED_ORIGINS,
    mcp_public_auth: str = "off",
    mcp_trusted_internal_cidrs: str = DEFAULT_MCP_TRUSTED_INTERNAL_CIDRS,
    mcp_trusted_proxy_cidrs: str = "",
    cf_access_team_domain: str = "",
    cf_access_aud: str = "",
    oauth_issuer_url: str = "",
    oauth_resource_url: str = "",
    oauth_jwks_uri: str = "",
    oauth_scopes: str = "",
    panel_auth_mode: str = "off",
    panel_trusted_proxy_cidrs: str = "",
    panel_cf_team_domain: str = "",
    panel_cf_access_aud: str = "",
    policy_manager_mode: str = "off",
    panel_public_origin: str = "",
    panel_owner_subjects_file: str = "/etc/sentinel-bs/panel-owner-subjects.json",
    panel_csrf_secret_file: str = "/etc/sentinel-bs/panel-csrf.secret",
    policy_signing_key_file: str = "/etc/sentinel-bs/policy-signing.seed",
    panel_owner_subjects_source: str | Path | None = None,
    panel_owner_subjects: Sequence[str] | None = None,
    enrollment_value: str | None = None,
    defer_enrollment: bool = False,
    policy_trust_bootstrap: bool = False,
    no_systemctl: bool = False,
    lifecycle_handoff_required: bool = False,
    venv_builder: VenvBuilder = _default_venv_builder,
    enrollment_runner: EnrollmentRunner = _default_enrollment_runner,
    trusted_enrollment_runner: TrustedEnrollmentRunner = _default_trusted_enrollment_runner,
) -> Path:
    root = Path(target_root).resolve()
    with _release_store_transaction_lock(root):
        return _install_release_unlocked(
            source_release,
            target_root=root,
            role=role,
            config_source=config_source,
            hub_ws_url=hub_ws_url,
            hub_http_url=hub_http_url,
            hub_bind_host=hub_bind_host,
            hub_bind_port=hub_bind_port,
            mcp_allowed_hosts=mcp_allowed_hosts,
            mcp_allowed_origins=mcp_allowed_origins,
            mcp_public_auth=mcp_public_auth,
            mcp_trusted_internal_cidrs=mcp_trusted_internal_cidrs,
            mcp_trusted_proxy_cidrs=mcp_trusted_proxy_cidrs,
            cf_access_team_domain=cf_access_team_domain,
            cf_access_aud=cf_access_aud,
            oauth_issuer_url=oauth_issuer_url,
            oauth_resource_url=oauth_resource_url,
            oauth_jwks_uri=oauth_jwks_uri,
            oauth_scopes=oauth_scopes,
            panel_auth_mode=panel_auth_mode,
            panel_trusted_proxy_cidrs=panel_trusted_proxy_cidrs,
            panel_cf_team_domain=panel_cf_team_domain,
            panel_cf_access_aud=panel_cf_access_aud,
            policy_manager_mode=policy_manager_mode,
            panel_public_origin=panel_public_origin,
            panel_owner_subjects_file=panel_owner_subjects_file,
            panel_csrf_secret_file=panel_csrf_secret_file,
            policy_signing_key_file=policy_signing_key_file,
            panel_owner_subjects_source=panel_owner_subjects_source,
            panel_owner_subjects=panel_owner_subjects,
            enrollment_value=enrollment_value,
            defer_enrollment=defer_enrollment,
            policy_trust_bootstrap=policy_trust_bootstrap,
            no_systemctl=no_systemctl,
            lifecycle_handoff_required=lifecycle_handoff_required,
            venv_builder=venv_builder,
            enrollment_runner=enrollment_runner,
            trusted_enrollment_runner=trusted_enrollment_runner,
        )


def _read_generated_hub_env(path: Path) -> dict[str, str]:
    if path.is_symlink() or not path.is_file():
        raise InstallError("current hub environment unavailable")
    try:
        lines = path.read_text(encoding="utf-8").split("\n")
    except (OSError, UnicodeError) as exc:
        raise InstallError("current hub environment unavailable") from exc
    values: dict[str, str] = {}
    for line in lines:
        if not line.strip() or line.lstrip().startswith(("#", ";")):
            continue
        if "=" not in line:
            raise InstallError("invalid current hub environment")
        key, value = line.split("=", 1)
        if (
            not key
            or key in values
            or value.lstrip().startswith(("'", '"'))
            or "\\" in value
            or any(ord(char) < 0x20 and char != "\t" for char in value)
        ):
            raise InstallError("invalid current hub environment")
        values[key] = value
    profile = values.get(MCP_RESPONSE_PROFILE_ENV, "").strip().lower()
    if profile not in {"", "legacy", "compact"}:
        raise InstallError("invalid current hub environment")
    return values


def _installed_runtime_cache_paths(
    release_dir: Path,
    *,
    remove: frozenset[str] = frozenset(),
) -> frozenset[str]:
    """Identify untracked runtime cache, or remove only prevalidated entries.

    Directory descriptors and O_NOFOLLOW keep traversal inside the installed
    runtime. Untrusted writable directories and unusual artifacts fail closed.
    """
    tracked = _load_manifest(release_dir)["files"]
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    eligible: set[str] = set()

    def check_directory(fd: int) -> None:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ReleaseVerificationError("unsafe installed runtime directory")

    def scan(fd: int, relative: str) -> bool:
        check_directory(fd)
        is_cache = relative.endswith("/__pycache__")
        removable = True
        for name in os.listdir(fd):
            path = f"{relative}/{name}"
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                child = os.open(name, flags, dir_fd=fd)
                try:
                    empty_after_cleanup = scan(child, path)
                finally:
                    os.close(child)
                if name == "__pycache__" and path not in tracked and empty_after_cleanup:
                    eligible.add(path)
                    if path in remove:
                        os.rmdir(name, dir_fd=fd)
                else:
                    removable = False
            elif path not in tracked and is_cache and name.endswith(".pyc"):
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.geteuid()
                    or info.st_nlink != 1
                    or info.st_mode & 0o022
                ):
                    raise ReleaseVerificationError("unsafe installed runtime bytecode")
                eligible.add(path)
                if path in remove:
                    os.unlink(name, dir_fd=fd)
            else:
                removable = False
        return removable

    release_fd = os.open(release_dir, flags)
    try:
        check_directory(release_fd)
        try:
            runtime_fd = os.open("runtime", flags, dir_fd=release_fd)
        except FileNotFoundError:
            return frozenset()
        try:
            scan(runtime_fd, "runtime")
        finally:
            os.close(runtime_fd)
    finally:
        os.close(release_fd)
    return frozenset(eligible)


def _verified_current_release(root: Path) -> Path:
    current = _under(root, "/opt/sentinel-bs/current")
    releases = _under(root, "/opt/sentinel-bs/releases")
    try:
        release_dir = current.resolve(strict=True)
        releases_root = releases.resolve(strict=True)
    except OSError as exc:
        raise InstallError("current release unavailable") from exc
    if releases.is_symlink() or not release_dir.is_dir() or release_dir.parent != releases_root:
        raise InstallError("current release unavailable")
    try:
        cache_paths = _installed_runtime_cache_paths(release_dir)
        manifest = verify_manifest(
            release_dir, allowed_extra_prefixes=("venv",), allowed_extra_paths=cache_paths
        )
        if manifest["release_id"] != release_dir.name:
            raise ReleaseVerificationError("current release ID mismatch")
    except (ReleaseVerificationError, OSError) as exc:
        raise InstallError("current release verification failed") from exc
    return release_dir


def _read_generated_agent_env(path: Path) -> dict[str, str]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        raise InstallError("current agent environment unavailable") from exc
    values: dict[str, str] = {}
    for line in lines:
        if not line or "=" not in line:
            raise InstallError("invalid current agent environment")
        key, value = line.split("=", 1)
        if not key or key in values:
            raise InstallError("invalid current agent environment")
        values[key] = value
    if set(values) != {"SENTINEL_BS_HUB_WS_URL"}:
        raise InstallError("invalid current agent environment")
    hub_ws_url = values["SENTINEL_BS_HUB_WS_URL"]
    try:
        parsed = urlsplit(hub_ws_url)
        _port = parsed.port
    except ValueError as exc:
        raise InstallError("invalid current agent environment") from exc
    if (
        parsed.scheme not in {"ws", "wss"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or "\\" in hub_ws_url
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in hub_ws_url)
        or any(char.isspace() for char in parsed.netloc)
    ):
        raise InstallError("invalid current agent environment")
    return values


def _pending_lifecycle_trial_release_ids(root: Path) -> set[str]:
    path = _under(root, LIFECYCLE_TRIAL_STATE)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return set()
    except OSError as exc:
        raise InstallError("lifecycle trial unreadable during retention cleanup") from exc
    expected_uid = 0 if _live_root(root) else path.parent.lstat().st_uid
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != expected_uid
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise InstallError("lifecycle trial invalid during retention cleanup")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise InstallError("lifecycle trial unreadable during retention cleanup") from exc
    if not isinstance(document, dict):
        raise InstallError("lifecycle trial invalid during retention cleanup")
    try:
        previous = validate_release_id(document.get("previous"))
        target = validate_release_id(document.get("target"))
    except (TypeError, ValueError) as exc:
        raise InstallError("lifecycle trial invalid during retention cleanup") from exc
    return {previous, target}


def _prune_superseded_releases(root: Path, keep_release_ids: set[str]) -> None:
    releases = _under(root, "/opt/sentinel-bs/releases")
    releases_root = releases.resolve(strict=True)
    keep = {validate_release_id(release_id) for release_id in keep_release_ids}
    keep.update(_pending_lifecycle_trial_release_ids(root))

    current = _under(root, "/opt/sentinel-bs/current")
    try:
        selected = current.resolve(strict=True)
    except OSError as exc:
        raise InstallError("current release unavailable during retention cleanup") from exc
    if selected.parent != releases_root:
        raise InstallError("current release unavailable during retention cleanup")
    keep.add(validate_release_id(selected.name))

    for entry in releases.iterdir():
        if entry.name in keep:
            continue
        try:
            validate_release_id(entry.name)
        except ValueError:
            continue
        if entry.is_symlink() or not entry.is_dir():
            continue
        try:
            resolved = entry.resolve(strict=True)
        except OSError:
            continue
        if resolved.parent != releases_root or resolved != entry:
            continue
        try:
            verify_manifest(entry, allowed_extra_prefixes=("venv",))
        except (ReleaseVerificationError, OSError, UnicodeError, ValueError, TypeError):
            continue
        shutil.rmtree(entry)


def _best_effort_release_retention(
    root: Path, *, current_release: Path, previous_release: Path
) -> None:
    try:
        _prune_superseded_releases(
            root,
            {current_release.name, previous_release.name},
        )
    except Exception as exc:
        # Retention runs after the release switch commit point. Housekeeping
        # must never turn a successful upgrade into a false failure.
        print(
            f"WARNING: release retention cleanup failed: {type(exc).__name__}",
            file=sys.stderr,
        )


def _upgrade_release_unlocked(
    source_release: str | Path,
    *,
    target_root: str | Path = "/",
    role: str,
    no_systemctl: bool = False,
    venv_builder: VenvBuilder = _default_venv_builder,
) -> Path:
    if role not in {"hub", "agent"}:
        raise InstallError("role must be hub or agent")
    root = Path(target_root).resolve()
    previous_release = _verified_current_release(root)

    if role == "agent":
        env = _read_generated_agent_env(_under(root, "/etc/sentinel-bs/agent.env"))
        installed = _install_release_unlocked(
            source_release,
            target_root=root,
            role="agent",
            config_source=None,
            hub_ws_url=env["SENTINEL_BS_HUB_WS_URL"],
            defer_enrollment=True,
            policy_trust_bootstrap=False,
            no_systemctl=no_systemctl,
            lifecycle_handoff_required=no_systemctl,
            venv_builder=venv_builder,
        )
        _best_effort_release_retention(
            root, current_release=installed, previous_release=previous_release
        )
        return installed

    env = _read_generated_hub_env(_under(root, "/etc/sentinel-bs/hub.env"))
    required = {
        "SENTINEL_BS_HUB_HOST",
        "SENTINEL_BS_HUB_PORT",
        "SENTINEL_BS_MCP_ALLOWED_HOSTS",
        "SENTINEL_BS_MCP_ALLOWED_ORIGINS",
        "SENTINEL_BS_MCP_PUBLIC_AUTH",
        "SENTINEL_BS_MCP_TRUSTED_INTERNAL_CIDRS",
        "SENTINEL_BS_MCP_TRUSTED_PROXY_CIDRS",
        "SENTINEL_BS_CF_ACCESS_TEAM_DOMAIN",
        "SENTINEL_BS_CF_ACCESS_AUD",
        "SENTINEL_BS_PANEL_AUTH_MODE",
        "SENTINEL_BS_PANEL_TRUSTED_PROXY_CIDRS",
        "SENTINEL_BS_PANEL_CF_TEAM_DOMAIN",
        "SENTINEL_BS_PANEL_CF_ACCESS_AUD",
        "SENTINEL_BS_POLICY_MANAGER_MODE",
        "SENTINEL_BS_PANEL_PUBLIC_ORIGIN",
        "SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE",
        "SENTINEL_BS_PANEL_CSRF_SECRET_FILE",
        "SENTINEL_BS_POLICY_SIGNING_KEY_FILE",
    }
    if not required.issubset(env):
        raise InstallError("invalid current hub environment")
    auth_mode = env["SENTINEL_BS_MCP_PUBLIC_AUTH"]
    oauth_keys = {
        "SENTINEL_BS_MCP_OAUTH_ISSUER",
        "SENTINEL_BS_MCP_OAUTH_RESOURCE_URL",
        "SENTINEL_BS_MCP_OAUTH_JWKS_URI",
        "SENTINEL_BS_MCP_OAUTH_SCOPES",
    }
    if auth_mode == "oauth" and not oauth_keys.issubset(env):
        raise InstallError("invalid current hub environment")
    allowed = required | (oauth_keys if auth_mode == "oauth" else set())
    if env.keys() - (allowed | {MCP_RESPONSE_PROFILE_ENV}):
        raise InstallError("invalid current hub environment")
    try:
        hub_bind_port = int(env["SENTINEL_BS_HUB_PORT"])
    except ValueError as exc:
        raise InstallError("invalid current hub environment") from exc

    installed = _install_release_unlocked(
        source_release,
        target_root=root,
        role="hub",
        hub_bind_host=env["SENTINEL_BS_HUB_HOST"],
        hub_bind_port=hub_bind_port,
        mcp_allowed_hosts=env["SENTINEL_BS_MCP_ALLOWED_HOSTS"],
        mcp_allowed_origins=env["SENTINEL_BS_MCP_ALLOWED_ORIGINS"],
        mcp_public_auth=auth_mode,
        mcp_trusted_internal_cidrs=env["SENTINEL_BS_MCP_TRUSTED_INTERNAL_CIDRS"],
        mcp_trusted_proxy_cidrs=env["SENTINEL_BS_MCP_TRUSTED_PROXY_CIDRS"],
        cf_access_team_domain=env["SENTINEL_BS_CF_ACCESS_TEAM_DOMAIN"],
        cf_access_aud=env["SENTINEL_BS_CF_ACCESS_AUD"],
        oauth_issuer_url=env.get("SENTINEL_BS_MCP_OAUTH_ISSUER", ""),
        oauth_resource_url=env.get("SENTINEL_BS_MCP_OAUTH_RESOURCE_URL", ""),
        oauth_jwks_uri=env.get("SENTINEL_BS_MCP_OAUTH_JWKS_URI", ""),
        oauth_scopes=env.get("SENTINEL_BS_MCP_OAUTH_SCOPES", ""),
        panel_auth_mode=env["SENTINEL_BS_PANEL_AUTH_MODE"],
        panel_trusted_proxy_cidrs=env["SENTINEL_BS_PANEL_TRUSTED_PROXY_CIDRS"],
        panel_cf_team_domain=env["SENTINEL_BS_PANEL_CF_TEAM_DOMAIN"],
        panel_cf_access_aud=env["SENTINEL_BS_PANEL_CF_ACCESS_AUD"],
        policy_manager_mode=env["SENTINEL_BS_POLICY_MANAGER_MODE"],
        panel_public_origin=env["SENTINEL_BS_PANEL_PUBLIC_ORIGIN"],
        preserve_hub_env=True,
        panel_owner_subjects_file=env["SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE"],
        panel_csrf_secret_file=env["SENTINEL_BS_PANEL_CSRF_SECRET_FILE"],
        policy_signing_key_file=env["SENTINEL_BS_POLICY_SIGNING_KEY_FILE"],
        no_systemctl=no_systemctl,
        venv_builder=venv_builder,
    )
    _best_effort_release_retention(
        root, current_release=installed, previous_release=previous_release
    )
    return installed


def upgrade_release(
    source_release: str | Path,
    *,
    target_root: str | Path = "/",
    role: str,
    no_systemctl: bool = False,
    venv_builder: VenvBuilder = _default_venv_builder,
) -> Path:
    root = Path(target_root).resolve()
    with _release_store_transaction_lock(root):
        return _upgrade_release_unlocked(
            source_release,
            target_root=root,
            role=role,
            no_systemctl=no_systemctl,
            venv_builder=venv_builder,
        )


def configure_hub(
    *,
    target_root: str | Path = "/",
    policy_manager_mode: str,
    panel_public_origin: str | None = None,
    panel_owner_subjects_source: str | Path | None = None,
    panel_owner_subjects: Sequence[str] | None = None,
    no_systemctl: bool = False,
) -> Path:
    root = Path(target_root).resolve()
    current = _under(root, "/opt/sentinel-bs/current")
    releases = _under(root, "/opt/sentinel-bs/releases")
    try:
        release_dir = current.resolve(strict=True)
    except OSError as exc:
        raise InstallError("current hub release unavailable") from exc
    if not release_dir.is_dir() or release_dir.parent != releases.resolve():
        raise InstallError("current hub release unavailable")
    try:
        verify_manifest(release_dir, allowed_extra_prefixes=("venv",))
    except ReleaseVerificationError as exc:
        raise InstallError("current hub release verification failed") from exc

    env = _read_generated_hub_env(_under(root, "/etc/sentinel-bs/hub.env"))
    required = (
        "SENTINEL_BS_HUB_HOST",
        "SENTINEL_BS_HUB_PORT",
        "SENTINEL_BS_MCP_ALLOWED_HOSTS",
        "SENTINEL_BS_MCP_ALLOWED_ORIGINS",
        "SENTINEL_BS_MCP_PUBLIC_AUTH",
        "SENTINEL_BS_MCP_TRUSTED_INTERNAL_CIDRS",
        "SENTINEL_BS_MCP_TRUSTED_PROXY_CIDRS",
        "SENTINEL_BS_CF_ACCESS_TEAM_DOMAIN",
        "SENTINEL_BS_CF_ACCESS_AUD",
        "SENTINEL_BS_PANEL_AUTH_MODE",
        "SENTINEL_BS_PANEL_TRUSTED_PROXY_CIDRS",
        "SENTINEL_BS_PANEL_CF_TEAM_DOMAIN",
        "SENTINEL_BS_PANEL_CF_ACCESS_AUD",
        "SENTINEL_BS_POLICY_MANAGER_MODE",
        "SENTINEL_BS_PANEL_PUBLIC_ORIGIN",
        "SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE",
        "SENTINEL_BS_PANEL_CSRF_SECRET_FILE",
        "SENTINEL_BS_POLICY_SIGNING_KEY_FILE",
    )
    if any(key not in env for key in required):
        raise InstallError("invalid current hub environment")
    try:
        hub_bind_port = int(env["SENTINEL_BS_HUB_PORT"])
    except ValueError as exc:
        raise InstallError("invalid current hub environment") from exc

    public_origin = (
        env["SENTINEL_BS_PANEL_PUBLIC_ORIGIN"]
        if panel_public_origin is None
        else panel_public_origin
    )
    if policy_manager_mode == "enabled":
        _validate_panel_public_origin(public_origin)
        _validate_existing_policy_security(
            root,
            owner_subjects_file=env["SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE"],
            csrf_secret_file=env["SENTINEL_BS_PANEL_CSRF_SECRET_FILE"],
            signing_key_file=env["SENTINEL_BS_POLICY_SIGNING_KEY_FILE"],
        )

    _prepare_persistent_layout(
        root,
        "hub",
        release_dir=release_dir,
        config_source=None,
        hub_ws_url=None,
        hub_http_url=None,
        hub_bind_host=env["SENTINEL_BS_HUB_HOST"],
        hub_bind_port=hub_bind_port,
        mcp_allowed_hosts=env["SENTINEL_BS_MCP_ALLOWED_HOSTS"],
        mcp_allowed_origins=env["SENTINEL_BS_MCP_ALLOWED_ORIGINS"],
        mcp_public_auth=env["SENTINEL_BS_MCP_PUBLIC_AUTH"],
        mcp_trusted_internal_cidrs=env["SENTINEL_BS_MCP_TRUSTED_INTERNAL_CIDRS"],
        mcp_trusted_proxy_cidrs=env["SENTINEL_BS_MCP_TRUSTED_PROXY_CIDRS"],
        cf_access_team_domain=env["SENTINEL_BS_CF_ACCESS_TEAM_DOMAIN"],
        cf_access_aud=env["SENTINEL_BS_CF_ACCESS_AUD"],
        oauth_issuer_url=env.get("SENTINEL_BS_MCP_OAUTH_ISSUER", ""),
        oauth_resource_url=env.get("SENTINEL_BS_MCP_OAUTH_RESOURCE_URL", ""),
        oauth_jwks_uri=env.get("SENTINEL_BS_MCP_OAUTH_JWKS_URI", ""),
        oauth_scopes=env.get("SENTINEL_BS_MCP_OAUTH_SCOPES", ""),
        mcp_response_profile=env.get(MCP_RESPONSE_PROFILE_ENV),
        panel_auth_mode=env["SENTINEL_BS_PANEL_AUTH_MODE"],
        panel_trusted_proxy_cidrs=env["SENTINEL_BS_PANEL_TRUSTED_PROXY_CIDRS"],
        panel_cf_team_domain=env["SENTINEL_BS_PANEL_CF_TEAM_DOMAIN"],
        panel_cf_access_aud=env["SENTINEL_BS_PANEL_CF_ACCESS_AUD"],
        policy_manager_mode=policy_manager_mode,
        panel_public_origin=public_origin,
        panel_owner_subjects_file=env["SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE"],
        panel_csrf_secret_file=env["SENTINEL_BS_PANEL_CSRF_SECRET_FILE"],
        policy_signing_key_file=env["SENTINEL_BS_POLICY_SIGNING_KEY_FILE"],
        panel_owner_subjects_source=(
            Path(panel_owner_subjects_source)
            if panel_owner_subjects_source is not None
            else None
        ),
        panel_owner_subjects=panel_owner_subjects,
        enrollment_value=None,
        defer_enrollment=False,
        policy_trust_bootstrap=False,
        enrollment_runner=_default_enrollment_runner,
        trusted_enrollment_runner=_default_trusted_enrollment_runner,
    )
    if _live_root(root) and not no_systemctl:
        _run(["systemctl", "restart", "sentinel-bs-hub.service"])
    return release_dir


def _rollback_release_unlocked(
    target_root: str | Path,
    release_id: str,
    *,
    role: str,
    no_systemctl: bool = False,
) -> Path:
    if role not in {"hub", "agent"}:
        raise InstallError("role must be hub or agent")
    try:
        validate_release_id(release_id)
    except ValueError as exc:
        raise InstallError("invalid release id") from exc
    root = Path(target_root).resolve()
    cohost_agent = False
    cohost_agent_identity_ready = False
    if role == "hub":
        cohost_agent, cohost_agent_identity_ready = _cohost_agent_state(root)
    releases = _under(root, "/opt/sentinel-bs/releases")
    release_dir = releases / release_id
    if releases.is_symlink() or release_dir.is_symlink() or not release_dir.is_dir():
        raise InstallError("release does not exist")
    current = _under(root, "/opt/sentinel-bs/current")
    try:
        try:
            manifest = verify_manifest(release_dir, allowed_extra_prefixes=("venv",))
        except ReleaseVerificationError:
            # Only an inactive Hub target can be repaired here. All tracked
            # entries and remaining extras must pass the same strict verifier.
            if role != "hub":
                raise
            selected = current.resolve(strict=True)
            if selected.parent != releases or not selected.is_dir() or selected == release_dir:
                raise
            cache_paths = _installed_runtime_cache_paths(release_dir)
            if not cache_paths:
                raise
            manifest = verify_manifest(
                release_dir, allowed_extra_prefixes=("venv",), allowed_extra_paths=cache_paths
            )
            if manifest["release_id"] != release_id:
                raise ReleaseVerificationError("rollback target release ID mismatch")
            _installed_runtime_cache_paths(release_dir, remove=cache_paths)
            manifest = verify_manifest(release_dir, allowed_extra_prefixes=("venv",))
        if manifest["release_id"] != release_id:
            raise ReleaseVerificationError("rollback target release ID mismatch")
    except (ReleaseVerificationError, OSError, RuntimeError) as exc:
        raise InstallError("release verification failed") from exc
    unit_snapshot = _snapshot_units(root, role)
    if cohost_agent:
        unit_snapshot.update(_snapshot_units(root, "agent"))

    def activate_target_units_and_release() -> None:
        _install_units(release_dir, root, role)
        if cohost_agent:
            _install_units(release_dir, root, "agent")
        _atomic_current(current, release_dir)
        if role == "agent" or cohost_agent:
            # Cutover must succeed before discarding the old handoff. Clear it
            # durably under the release/policy locks, before starting the Agent.
            _fsync_directory(current.parent)
            marker = _under(root, LIFECYCLE_HANDOFF_MARKER)
            try:
                marker.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise InstallError("lifecycle handoff marker cleanup failed") from exc
            else:
                _fsync_directory(marker.parent)
        if _live_root(root) and not no_systemctl:
            if role == "agent":
                _run(["systemctl", "daemon-reload"])
                # A resident helper from the release being rolled back can be
                # incompatible with the target Agent. Stop it before the Agent
                # handoff so socket activation starts the helper from current.
                _run(["systemctl", "stop", "sentinel-bs-privileged.service"])
                _run(["systemctl", "try-restart", "sentinel-bs-agent.service"])
            elif cohost_agent:
                _activate_services(
                    "hub",
                    identity_ready=True,
                    cohost_agent=True,
                    cohost_agent_identity_ready=cohost_agent_identity_ready,
                )
            else:
                _run(["systemctl", "daemon-reload"])
                _run(["systemctl", "restart", "sentinel-bs-hub.service"])

    try:
        if role == "agent":
            config_path = _under(root, "/etc/sentinel-bs/config.yaml")
            if current.exists() and config_path.is_file():
                with _agent_policy_transaction_lock(root):
                    try:
                        _validate_agent_config(release_dir, config_path, existing=True)
                    except InstallError as exc:
                        raise InstallError("agent config incompatible with rollback target") from exc
                    _validate_agent_rollback_file_paths(current.resolve(), config_path)
                    activate_target_units_and_release()
            else:
                activate_target_units_and_release()
        elif cohost_agent:
            config_path = _under(root, "/etc/sentinel-bs/config.yaml")
            with _agent_policy_transaction_lock(root):
                try:
                    _validate_agent_config(release_dir, config_path, existing=True)
                except InstallError as exc:
                    raise InstallError("cohost agent config incompatible with rollback target") from exc
                _validate_agent_rollback_file_paths(current.resolve(), config_path)
                activate_target_units_and_release()
        else:
            activate_target_units_and_release()
    except Exception:
        selected: Path | None = None
        try:
            selected = current.resolve(strict=True)
        except OSError:
            selected = None
        if selected != release_dir:
            try:
                _restore_units(root, unit_snapshot)
            except Exception as restore_exc:
                raise InstallError("failed to restore systemd units after aborted rollback") from restore_exc
        raise
    return release_dir


def rollback_release(
    target_root: str | Path,
    release_id: str,
    *,
    role: str,
    no_systemctl: bool = False,
) -> Path:
    root = Path(target_root).resolve()
    with _release_store_transaction_lock(root):
        return _rollback_release_unlocked(
            root,
            release_id,
            role=role,
            no_systemctl=no_systemctl,
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="install.py")
    subparsers = parser.add_subparsers(dest="command", required=True)

    install = subparsers.add_parser("install")
    install.add_argument("--source", type=Path, default=Path(__file__).resolve().parent)
    install.add_argument("--role", choices=["hub", "agent"], required=True)
    install.add_argument("--root", type=Path, default=Path("/"))
    install.add_argument("--no-systemctl", action="store_true")
    install.add_argument("--config", type=Path, default=None)
    install.add_argument("--hub-ws-url", default=None)
    install.add_argument("--hub-http-url", default=None)
    install.add_argument("--hub-bind-host", default="127.0.0.1")
    install.add_argument("--hub-bind-port", type=int, default=8780)
    install.add_argument("--mcp-allowed-hosts", default=DEFAULT_MCP_ALLOWED_HOSTS)
    install.add_argument("--mcp-allowed-origins", default=DEFAULT_MCP_ALLOWED_ORIGINS)
    install.add_argument("--mcp-public-auth", choices=["off", "cloudflare-access", "oauth"], default="off")
    install.add_argument("--mcp-trusted-internal-cidrs", default=DEFAULT_MCP_TRUSTED_INTERNAL_CIDRS)
    install.add_argument("--mcp-trusted-proxy-cidrs", default="")
    install.add_argument("--cf-access-team-domain", default="")
    install.add_argument("--cf-access-aud", default="")
    install.add_argument("--mcp-oauth-issuer", default="")
    install.add_argument("--mcp-oauth-resource-url", default="")
    install.add_argument("--mcp-oauth-jwks-uri", default="")
    install.add_argument("--mcp-oauth-scopes", default="")
    install.add_argument("--panel-auth-mode", choices=["off", "cloudflare-access"], default="off")
    install.add_argument("--panel-trusted-proxy-cidrs", default="")
    install.add_argument("--panel-cf-team-domain", default="")
    install.add_argument("--panel-cf-access-aud", default="")
    install.add_argument("--policy-manager-mode", choices=["off", "enabled"], default="off")
    install.add_argument("--panel-public-origin", default="")
    install.add_argument("--panel-owner-subjects-source", type=Path, default=None)
    install.add_argument("--panel-owner-subject", action="append", default=[])
    install.add_argument("--enrollment-stdin", action="store_true")
    install.add_argument("--defer-enrollment", action="store_true")
    install.add_argument("--policy-trust-bootstrap", action="store_true")

    upgrade = subparsers.add_parser("upgrade")
    upgrade.add_argument("--source", type=Path, required=True)
    upgrade.add_argument("--role", choices=["hub", "agent"], required=True)
    upgrade.add_argument("--root", type=Path, default=Path("/"))
    upgrade.add_argument("--no-systemctl", action="store_true")

    configure = subparsers.add_parser("configure-hub")
    configure.add_argument("--root", type=Path, default=Path("/"))
    configure.add_argument("--no-systemctl", action="store_true")
    configure.add_argument("--policy-manager-mode", choices=["off", "enabled"], required=True)
    configure.add_argument("--panel-public-origin", default=None)
    configure.add_argument("--panel-owner-subjects-source", type=Path, default=None)
    configure.add_argument("--panel-owner-subject", action="append", default=[])

    rollback = subparsers.add_parser("rollback")
    rollback.add_argument("--role", choices=["hub", "agent"], required=True)
    rollback.add_argument("--release-id", required=True)
    rollback.add_argument("--root", type=Path, default=Path("/"))
    rollback.add_argument("--no-systemctl", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    if args.command == "install":
        enrollment_value = None
        if args.enrollment_stdin:
            enrollment_value = sys.stdin.readline().rstrip("\r\n")
        result = install_release(
            args.source,
            target_root=args.root,
            role=args.role,
            config_source=args.config,
            hub_ws_url=args.hub_ws_url,
            hub_http_url=args.hub_http_url,
            hub_bind_host=args.hub_bind_host,
            hub_bind_port=args.hub_bind_port,
            mcp_allowed_hosts=args.mcp_allowed_hosts,
            mcp_allowed_origins=args.mcp_allowed_origins,
            mcp_public_auth=args.mcp_public_auth,
            mcp_trusted_internal_cidrs=args.mcp_trusted_internal_cidrs,
            mcp_trusted_proxy_cidrs=args.mcp_trusted_proxy_cidrs,
            cf_access_team_domain=args.cf_access_team_domain,
            cf_access_aud=args.cf_access_aud,
            oauth_issuer_url=args.mcp_oauth_issuer,
            oauth_resource_url=args.mcp_oauth_resource_url,
            oauth_jwks_uri=args.mcp_oauth_jwks_uri,
            oauth_scopes=args.mcp_oauth_scopes,
            panel_auth_mode=args.panel_auth_mode,
            panel_trusted_proxy_cidrs=args.panel_trusted_proxy_cidrs,
            panel_cf_team_domain=args.panel_cf_team_domain,
            panel_cf_access_aud=args.panel_cf_access_aud,
            policy_manager_mode=args.policy_manager_mode,
            panel_public_origin=args.panel_public_origin,
            panel_owner_subjects_source=args.panel_owner_subjects_source,
            panel_owner_subjects=args.panel_owner_subject,
            enrollment_value=enrollment_value,
            defer_enrollment=args.defer_enrollment,
            policy_trust_bootstrap=args.policy_trust_bootstrap,
            no_systemctl=args.no_systemctl,
        )
    elif args.command == "upgrade":
        result = upgrade_release(
            args.source,
            target_root=args.root,
            role=args.role,
            no_systemctl=args.no_systemctl,
        )
    elif args.command == "configure-hub":
        result = configure_hub(
            target_root=args.root,
            policy_manager_mode=args.policy_manager_mode,
            panel_public_origin=args.panel_public_origin,
            panel_owner_subjects_source=args.panel_owner_subjects_source,
            panel_owner_subjects=args.panel_owner_subject,
            no_systemctl=args.no_systemctl,
        )
    else:
        result = rollback_release(
            args.root,
            args.release_id,
            role=args.role,
            no_systemctl=args.no_systemctl,
        )
    print(result)


if __name__ == "__main__":
    main()
