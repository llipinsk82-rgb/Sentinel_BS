from __future__ import annotations

import hashlib
import json
import os
import posixpath
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath
from typing import Callable

from sentinel_bs_shared.lifecycle import LIFECYCLE_INSTALL_TIMEOUT_SECONDS
from sentinel_bs_shared.release_runtime import current_release_id, running_release_id


_MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
_MAX_EXTRACTED_BYTES = 1024 * 1024 * 1024
_MAX_MEMBERS = 20_000
_INSTALL_TIMEOUT_SECONDS = LIFECYCLE_INSTALL_TIMEOUT_SECONDS
_RELEASES_DIR = Path("/opt/sentinel-bs/releases")
_SYSTEMD_UNIT_DIR = Path("/etc/systemd/system")
_AGENT_UNIT_NAMES = (
    "sentinel-bs-agent.service",
    "sentinel-bs-privileged.socket",
    "sentinel-bs-privileged.service",
    "sentinel-bs-ota-guard.service",
)


class LifecycleUpdateError(RuntimeError):
    pass


InstallerRunner = Callable[[Path], Path]


def _lower_hex(value: object, length: int) -> str:
    if (
        not isinstance(value, str)
        or len(value) != length
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise LifecycleUpdateError("invalid_update_request")
    return value


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_archive_file(
    archive: Path,
    *,
    expected_uid: int,
    expected_gid: int,
) -> None:
    try:
        info = archive.lstat()
    except OSError as exc:
        raise LifecycleUpdateError("archive_unavailable") from exc
    if (
        not stat.S_ISREG(info.st_mode)
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_uid != expected_uid
        or info.st_gid != expected_gid
        or info.st_nlink != 1
    ):
        raise LifecycleUpdateError("archive_permissions")
    if info.st_size <= 0 or info.st_size > _MAX_ARCHIVE_BYTES:
        raise LifecycleUpdateError("archive_size_invalid")


def _safe_member_name(name: str, expected_root: str) -> None:
    path = PurePosixPath(name)
    if (
        not name
        or path.is_absolute()
        or ".." in path.parts
        or "." in path.parts
        or not path.parts
        or path.parts[0] != expected_root
    ):
        raise LifecycleUpdateError("archive_layout_invalid")


def _safe_symlink_target(member: tarfile.TarInfo, expected_root: str) -> None:
    target = PurePosixPath(member.linkname)
    if not member.linkname or target.is_absolute():
        raise LifecycleUpdateError("archive_layout_invalid")
    normalized = PurePosixPath(
        posixpath.normpath(str(PurePosixPath(member.name).parent / target))
    )
    if not normalized.parts or normalized.parts[0] != expected_root:
        raise LifecycleUpdateError("archive_layout_invalid")


def _extract_verified_layout(
    archive: Path,
    destination: Path,
    *,
    release_id: str,
) -> Path:
    expected_root = f"sentinel-bs-{release_id[:12]}-linux-x86_64"
    try:
        with tarfile.open(archive, "r:gz") as tar:
            members = tar.getmembers()
            if not members or len(members) > _MAX_MEMBERS:
                raise LifecycleUpdateError("archive_layout_invalid")
            seen: set[str] = set()
            total_size = 0
            for member in members:
                _safe_member_name(member.name, expected_root)
                if member.name in seen:
                    raise LifecycleUpdateError("archive_layout_invalid")
                seen.add(member.name)
                if member.islnk() or member.ischr() or member.isblk() or member.isfifo():
                    raise LifecycleUpdateError("archive_layout_invalid")
                if member.issym():
                    _safe_symlink_target(member, expected_root)
                elif not (member.isfile() or member.isdir()):
                    raise LifecycleUpdateError("archive_layout_invalid")
                if member.isfile():
                    total_size += member.size
                    if member.size < 0 or total_size > _MAX_EXTRACTED_BYTES:
                        raise LifecycleUpdateError("archive_size_invalid")
            tar.extractall(destination, members=members, filter="data")
            # tarfile.data_filter intentionally leaves directory modes unset.
            # Under the privileged helper's UMask=0077 that turns release
            # directories such as runtime/ from 0755 into 0700, so the
            # release manifest rejects the extracted source before install.
            # Restore only safe directory permission bits from the verified
            # archive; special bits and group/other write remain stripped.
            for member in members:
                if not member.isdir():
                    continue
                target = destination / member.name
                try:
                    info = target.lstat()
                    if not stat.S_ISDIR(info.st_mode):
                        raise LifecycleUpdateError("archive_layout_invalid")
                    os.chmod(target, stat.S_IMODE(member.mode) & 0o755)
                except LifecycleUpdateError:
                    raise
                except OSError as exc:
                    raise LifecycleUpdateError("archive_extract_failed") from exc
    except LifecycleUpdateError:
        raise
    except (OSError, tarfile.TarError, tarfile.FilterError) as exc:
        raise LifecycleUpdateError("archive_extract_failed") from exc

    source = destination / expected_root
    manifest = source / "manifest.json"
    try:
        if manifest.is_symlink() or not manifest.is_file():
            raise LifecycleUpdateError("release_manifest_invalid")
        document = json.loads(manifest.read_text(encoding="utf-8"))
    except LifecycleUpdateError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise LifecycleUpdateError("release_manifest_invalid") from exc
    if not isinstance(document, dict) or document.get("release_id") != release_id:
        raise LifecycleUpdateError("release_id_mismatch")
    return source


def _source_release_id(source: Path) -> str:
    try:
        document = json.loads((source / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise LifecycleUpdateError("release_manifest_invalid") from exc
    if not isinstance(document, dict):
        raise LifecycleUpdateError("release_manifest_invalid")
    return _lower_hex(document.get("release_id"), 40)


def _cleanup_unselected_failed_release(release_id: str) -> bool:
    if current_release_id() == release_id:
        return False
    candidate = _RELEASES_DIR / release_id
    try:
        info = candidate.lstat()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    if not stat.S_ISDIR(info.st_mode) or candidate.is_symlink():
        return False
    try:
        manifest_release = _source_release_id(candidate)
    except LifecycleUpdateError:
        return False
    if manifest_release != release_id:
        return False
    try:
        shutil.rmtree(candidate)
    except OSError:
        return False
    return True


def _snapshot_agent_units() -> dict[str, tuple[str, bytes | str | None, int | None]]:
    snapshot: dict[str, tuple[str, bytes | str | None, int | None]] = {}
    for name in _AGENT_UNIT_NAMES:
        path = _SYSTEMD_UNIT_DIR / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            snapshot[name] = ("missing", None, None)
            continue
        except OSError as exc:
            raise LifecycleUpdateError("installer_unavailable") from exc
        if stat.S_ISLNK(info.st_mode):
            try:
                snapshot[name] = ("symlink", os.readlink(path), None)
            except OSError as exc:
                raise LifecycleUpdateError("installer_unavailable") from exc
            continue
        if not stat.S_ISREG(info.st_mode):
            raise LifecycleUpdateError("installer_unavailable")
        try:
            snapshot[name] = ("regular", path.read_bytes(), stat.S_IMODE(info.st_mode))
        except OSError as exc:
            raise LifecycleUpdateError("installer_unavailable") from exc
    return snapshot


def _write_unit_atomic(path: Path, content: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_temp = tempfile.mkstemp(prefix=f".{path.name}.restore-", dir=path.parent)
    temp = Path(raw_temp)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), mode)
        os.replace(temp, path)
    finally:
        if temp.exists() or temp.is_symlink():
            temp.unlink()


def _restore_agent_units(snapshot: dict[str, tuple[str, bytes | str | None, int | None]]) -> None:
    _SYSTEMD_UNIT_DIR.mkdir(parents=True, exist_ok=True)
    for name, (kind, payload, mode) in snapshot.items():
        path = _SYSTEMD_UNIT_DIR / name
        if kind == "missing":
            if path.exists() or path.is_symlink():
                if path.is_dir() and not path.is_symlink():
                    raise LifecycleUpdateError("installer_result_unknown")
                path.unlink()
            continue
        if kind == "regular":
            if not isinstance(payload, bytes) or mode is None:
                raise LifecycleUpdateError("installer_result_unknown")
            _write_unit_atomic(path, payload, mode)
            continue
        if kind == "symlink":
            if not isinstance(payload, str):
                raise LifecycleUpdateError("installer_result_unknown")
            temp = _SYSTEMD_UNIT_DIR / f".{name}.restore-{os.getpid()}"
            if temp.exists() or temp.is_symlink():
                temp.unlink()
            temp.symlink_to(payload)
            try:
                os.replace(temp, path)
            finally:
                if temp.exists() or temp.is_symlink():
                    temp.unlink()
            continue
        raise LifecycleUpdateError("installer_result_unknown")
    try:
        directory_fd = os.open(
            _SYSTEMD_UNIT_DIR,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0),
        )
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except OSError as exc:
        raise LifecycleUpdateError("installer_result_unknown") from exc


def _restore_agent_units_if_unselected(
    requested_release: str,
    snapshot: dict[str, tuple[str, bytes | str | None, int | None]],
) -> bool:
    if current_release_id() == requested_release:
        return False
    _restore_agent_units(snapshot)
    subprocess.run(
        ["systemctl", "daemon-reload"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=30,
    )
    return True


def _run_installer(command: list[str], *, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        start_new_session=True,
    )
    try:
        stdout, stderr = process.communicate(timeout=_INSTALL_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.communicate()
        raise
    return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)


def _default_installer_runner(source: Path) -> Path:
    requested_release = _source_release_id(source)
    running = running_release_id()
    if running is None:
        raise LifecycleUpdateError("running_release_unknown")
    installer = source / "install.py"
    try:
        info = installer.lstat()
    except OSError as exc:
        raise LifecycleUpdateError("installer_unavailable") from exc
    if not stat.S_ISREG(info.st_mode) or installer.is_symlink():
        raise LifecycleUpdateError("installer_unavailable")
    unit_snapshot = _snapshot_agent_units()
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        completed = _run_installer(
            [
                sys.executable,
                "-B",
                str(installer),
                "upgrade",
                "--source",
                str(source),
                "--role",
                "agent",
                "--no-systemctl",
            ],
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        try:
            _restore_agent_units_if_unselected(requested_release, unit_snapshot)
        except (LifecycleUpdateError, OSError, subprocess.SubprocessError) as restore_exc:
            raise LifecycleUpdateError("installer_result_unknown") from restore_exc
        _cleanup_unselected_failed_release(requested_release)
        raise LifecycleUpdateError("installer_failed") from exc
    except OSError as exc:
        try:
            _restore_agent_units_if_unselected(requested_release, unit_snapshot)
        except (LifecycleUpdateError, OSError, subprocess.SubprocessError) as restore_exc:
            raise LifecycleUpdateError("installer_result_unknown") from restore_exc
        raise LifecycleUpdateError("installer_failed") from exc
    if completed.returncode != 0:
        try:
            restored = _restore_agent_units_if_unselected(requested_release, unit_snapshot)
        except (LifecycleUpdateError, OSError, subprocess.SubprocessError) as restore_exc:
            raise LifecycleUpdateError("installer_result_unknown") from restore_exc
        cleaned = _cleanup_unselected_failed_release(requested_release)
        if not restored or not cleaned or requested_release == running or current_release_id() != running:
            raise LifecycleUpdateError("installer_result_unknown")
        raise LifecycleUpdateError("installer_failed_restored")
    selected = current_release_id()
    if selected is None:
        raise LifecycleUpdateError("installer_result_unknown")
    return Path("/opt/sentinel-bs/releases") / selected


def apply_staged_agent_update(
    release_id: str,
    archive_sha256: str,
    *,
    staging_dir: str | Path = "/var/tmp",
    expected_uid: int = 0,
    expected_gid: int = 0,
    installer_runner: InstallerRunner | None = None,
) -> str:
    release = _lower_hex(release_id, 40)
    expected_hash = _lower_hex(archive_sha256, 64)
    staging = Path(staging_dir)
    archive = staging / f"sentinel-bs-{release[:12]}-linux-x86_64.tar.gz"
    _validate_archive_file(
        archive,
        expected_uid=expected_uid,
        expected_gid=expected_gid,
    )
    try:
        actual_hash = _sha256(archive)
    except OSError as exc:
        raise LifecycleUpdateError("archive_unavailable") from exc
    if actual_hash != expected_hash:
        raise LifecycleUpdateError("archive_hash_mismatch")

    runner = installer_runner or _default_installer_runner
    try:
        with tempfile.TemporaryDirectory(
            prefix=".sentinel-bs-update-", dir=staging
        ) as temp_dir:
            source = _extract_verified_layout(
                archive,
                Path(temp_dir),
                release_id=release,
            )
            if installer_runner is None and current_release_id() == release:
                return release
            installed = Path(runner(source))
    except LifecycleUpdateError:
        raise
    except Exception as exc:
        raise LifecycleUpdateError("installer_failed") from exc
    if installed.name != release:
        raise LifecycleUpdateError("installer_result_mismatch")
    return release
