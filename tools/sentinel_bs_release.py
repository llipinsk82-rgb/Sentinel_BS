from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import shutil
import stat
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Iterable

MANIFEST_NAME = "manifest.json"
SCHEMA_VERSION = 1
PLATFORM = "linux-x86_64"
_RELEASE_RE = re.compile(r"^[0-9a-f]{40}$")


class ReleaseVerificationError(ValueError):
    pass


def validate_release_id(value: str) -> str:
    if not isinstance(value, str) or not _RELEASE_RE.fullmatch(value):
        raise ValueError("release_id must be a full lowercase 40-character git SHA")
    return value


def _safe_relative(path: Path) -> str:
    value = path.as_posix()
    parts = Path(value).parts
    if not value or value.startswith("/") or ".." in parts:
        raise ReleaseVerificationError("unsafe release path")
    return value


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _mode(path: Path) -> str:
    return f"{path.lstat().st_mode & 0o7777:04o}"


def _validate_symlink(root: Path, path: Path) -> str:
    target = os.readlink(path)
    target_path = Path(target)
    if target_path.is_absolute():
        raise ReleaseVerificationError("unsafe absolute symlink")
    try:
        resolved = path.resolve(strict=False)
        resolved.relative_to(root.resolve())
    except (OSError, RuntimeError, ValueError) as exc:
        raise ReleaseVerificationError("symlink escapes release root") from exc
    return target


def _entry_type(path: Path) -> str:
    mode = path.lstat().st_mode
    if stat.S_ISLNK(mode):
        return "symlink"
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "directory"
    raise ReleaseVerificationError(f"unsupported release entry: {path}")


def _iter_entries(root: Path) -> Iterable[Path]:
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        if path.name == MANIFEST_NAME and path.parent == root:
            continue
        _entry_type(path)
        yield path


def build_manifest(root: str | Path, *, release_id: str) -> dict[str, Any]:
    release_root = Path(root)
    if not release_root.is_dir():
        raise ReleaseVerificationError("release root does not exist")
    validate_release_id(release_id)
    files: dict[str, dict[str, Any]] = {}
    for path in _iter_entries(release_root):
        relative = _safe_relative(path.relative_to(release_root))
        entry_type = _entry_type(path)
        if entry_type == "symlink":
            files[relative] = {
                "type": "symlink",
                "target": _validate_symlink(release_root, path),
                "mode": _mode(path),
            }
        elif entry_type == "file":
            files[relative] = {
                "type": "file",
                "sha256": _sha256_file(path),
                "mode": _mode(path),
                "size": path.stat().st_size,
            }
        elif entry_type == "directory":
            files[relative] = {
                "type": "directory",
                "mode": _mode(path),
            }
    return {
        "schema_version": SCHEMA_VERSION,
        "release_id": release_id,
        "platform": PLATFORM,
        "files": files,
    }


def write_manifest(root: str | Path, *, release_id: str) -> Path:
    release_root = Path(root)
    manifest = build_manifest(release_root, release_id=release_id)
    manifest_path = release_root / MANIFEST_NAME
    manifest_path.write_text(
        json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    manifest_path.chmod(0o644)
    return manifest_path


def _load_manifest(root: Path) -> dict[str, Any]:
    manifest_path = root / MANIFEST_NAME
    try:
        manifest_mode = manifest_path.lstat().st_mode
    except OSError as exc:
        raise ReleaseVerificationError("invalid or missing manifest") from exc
    if not stat.S_ISREG(manifest_mode) or _mode(manifest_path) != "0644":
        raise ReleaseVerificationError("manifest must be a regular file with mode 0644")
    try:
        manifest_text = manifest_path.read_text(encoding="utf-8")
        raw = json.loads(manifest_text)
    except (OSError, json.JSONDecodeError) as exc:
        raise ReleaseVerificationError("invalid or missing manifest") from exc
    if not isinstance(raw, dict):
        raise ReleaseVerificationError("invalid manifest root")
    if raw.get("schema_version") != SCHEMA_VERSION:
        raise ReleaseVerificationError("unsupported manifest schema")
    try:
        validate_release_id(raw.get("release_id"))
    except (TypeError, ValueError) as exc:
        raise ReleaseVerificationError("invalid release_id") from exc
    if raw.get("platform") != PLATFORM:
        raise ReleaseVerificationError("unexpected release platform")
    if not isinstance(raw.get("files"), dict):
        raise ReleaseVerificationError("invalid manifest files")
    canonical = json.dumps(raw, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    if manifest_text != canonical:
        raise ReleaseVerificationError("manifest must use canonical JSON encoding")
    return raw


def _allowed_extra(relative: str, allowed_extra_prefixes: Iterable[str]) -> bool:
    for prefix in allowed_extra_prefixes:
        clean = prefix.strip("/")
        if relative == clean or relative.startswith(clean + "/"):
            return True
    return False


def verify_manifest(
    root: str | Path,
    *,
    allowed_extra_prefixes: Iterable[str] = (),
    allowed_extra_paths: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    release_root = Path(root)
    manifest = _load_manifest(release_root)
    expected: dict[str, Any] = manifest["files"]

    for relative, entry in expected.items():
        if not isinstance(relative, str) or not isinstance(entry, dict):
            raise ReleaseVerificationError("invalid manifest entry")
        safe = _safe_relative(Path(relative))
        if safe != relative:
            raise ReleaseVerificationError("non-canonical manifest path")
        path = release_root / relative
        entry_type = entry.get("type")
        if entry_type == "file":
            if path.is_symlink() or not path.is_file():
                raise ReleaseVerificationError(f"missing file: {relative}")
            actual_hash = _sha256_file(path)
            if actual_hash != entry.get("sha256"):
                raise ReleaseVerificationError(f"hash mismatch: {relative}")
            if path.stat().st_size != entry.get("size"):
                raise ReleaseVerificationError(f"size mismatch: {relative}")
            if _mode(path) != entry.get("mode"):
                raise ReleaseVerificationError(f"mode mismatch: {relative}")
        elif entry_type == "symlink":
            if not path.is_symlink():
                raise ReleaseVerificationError(f"missing symlink: {relative}")
            target = _validate_symlink(release_root, path)
            if target != entry.get("target"):
                raise ReleaseVerificationError(f"symlink target mismatch: {relative}")
            if _mode(path) != entry.get("mode"):
                raise ReleaseVerificationError(f"mode mismatch: {relative}")
        elif entry_type == "directory":
            if path.is_symlink() or not path.is_dir():
                raise ReleaseVerificationError(f"missing directory: {relative}")
            if _mode(path) != entry.get("mode"):
                raise ReleaseVerificationError(f"mode mismatch: {relative}")
        else:
            raise ReleaseVerificationError(f"unknown entry type: {relative}")

    tracks_directories = any(
        isinstance(entry, dict) and entry.get("type") == "directory"
        for entry in expected.values()
    )
    prefixes = tuple(allowed_extra_prefixes)
    actual = set()
    for path in _iter_entries(release_root):
        relative = _safe_relative(path.relative_to(release_root))
        kind = _entry_type(path)
        if tracks_directories or kind != "directory":
            actual.add(relative)
        if relative in expected:
            continue
        if _allowed_extra(relative, prefixes):
            if relative in prefixes and kind != "directory":
                raise ReleaseVerificationError(f"generated release directory invalid: {relative}")
            if kind == "symlink":
                # CPython venv can link to its bundled interpreter by absolute path.
                try:
                    path.resolve(strict=True).relative_to(release_root.resolve())
                except (OSError, RuntimeError, ValueError) as exc:
                    raise ReleaseVerificationError(f"invalid generated release symlink: {relative}") from exc
        elif (tracks_directories or kind != "directory") and relative not in allowed_extra_paths:
            raise ReleaseVerificationError(f"unlisted release file: {relative}")
    missing = sorted(expected.keys() - actual)
    if missing:
        raise ReleaseVerificationError(f"missing release file: {missing[0]}")
    return manifest


def _tarinfo(name: str, *, mode: int, entry_type: bytes, size: int = 0, linkname: str = "") -> tarfile.TarInfo:
    info = tarfile.TarInfo(name=name)
    info.type = entry_type
    info.mode = mode
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    info.mtime = 0
    info.size = size
    info.linkname = linkname
    return info


def _read_verified_regular_file(path: Path, entry: dict[str, Any]) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ReleaseVerificationError(f"missing file: {path}") from exc
    try:
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode):
            raise ReleaseVerificationError(f"missing file: {path}")
        actual_mode = f"{file_stat.st_mode & 0o7777:04o}"
        if actual_mode != entry.get("mode"):
            raise ReleaseVerificationError(f"mode mismatch: {path}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        data = b"".join(chunks)
    finally:
        os.close(fd)
    if len(data) != entry.get("size"):
        raise ReleaseVerificationError(f"size mismatch: {path}")
    if hashlib.sha256(data).hexdigest() != entry.get("sha256"):
        raise ReleaseVerificationError(f"hash mismatch: {path}")
    return data


def _write_verified_archive(
    tar: tarfile.TarFile,
    snapshot: Path,
    release_name: str,
    manifest: dict[str, Any],
) -> None:
    tar.addfile(_tarinfo(release_name, mode=0o755, entry_type=tarfile.DIRTYPE))

    canonical_manifest = (
        json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    manifest_entry = {
        "type": "file",
        "mode": "0644",
        "size": len(canonical_manifest),
        "sha256": hashlib.sha256(canonical_manifest).hexdigest(),
    }
    manifest_bytes = _read_verified_regular_file(snapshot / MANIFEST_NAME, manifest_entry)
    tar.addfile(
        _tarinfo(
            f"{release_name}/{MANIFEST_NAME}",
            mode=0o644,
            entry_type=tarfile.REGTYPE,
            size=len(manifest_bytes),
        ),
        io.BytesIO(manifest_bytes),
    )

    expected: dict[str, Any] = manifest["files"]
    for relative in sorted(expected):
        entry = expected[relative]
        path = snapshot / relative
        archive_name = f"{release_name}/{relative}"
        entry_type = entry.get("type")
        if entry_type == "file":
            data = _read_verified_regular_file(path, entry)
            tar.addfile(
                _tarinfo(
                    archive_name,
                    mode=int(entry["mode"], 8),
                    entry_type=tarfile.REGTYPE,
                    size=len(data),
                ),
                io.BytesIO(data),
            )
        elif entry_type == "directory":
            try:
                current = path.lstat()
            except OSError as exc:
                raise ReleaseVerificationError(f"missing directory: {relative}") from exc
            if not stat.S_ISDIR(current.st_mode):
                raise ReleaseVerificationError(f"missing directory: {relative}")
            actual_mode = f"{current.st_mode & 0o7777:04o}"
            if actual_mode != entry.get("mode"):
                raise ReleaseVerificationError(f"mode mismatch: {relative}")
            tar.addfile(
                _tarinfo(
                    archive_name,
                    mode=int(entry["mode"], 8),
                    entry_type=tarfile.DIRTYPE,
                )
            )
        elif entry_type == "symlink":
            try:
                current = path.lstat()
                target = os.readlink(path)
            except OSError as exc:
                raise ReleaseVerificationError(f"missing symlink: {relative}") from exc
            if not stat.S_ISLNK(current.st_mode):
                raise ReleaseVerificationError(f"missing symlink: {relative}")
            actual_mode = f"{current.st_mode & 0o7777:04o}"
            if actual_mode != entry.get("mode"):
                raise ReleaseVerificationError(f"mode mismatch: {relative}")
            if target != entry.get("target"):
                raise ReleaseVerificationError(f"symlink target mismatch: {relative}")
            _validate_symlink(snapshot, path)
            tar.addfile(
                _tarinfo(
                    archive_name,
                    mode=int(entry["mode"], 8),
                    entry_type=tarfile.SYMTYPE,
                    linkname=target,
                )
            )
        else:
            raise ReleaseVerificationError(f"unknown entry type: {relative}")


def create_archive(root: str | Path, archive: str | Path) -> Path:
    release_root = Path(root)
    archive_path = Path(archive)
    source_manifest = verify_manifest(release_root)
    archive_path.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="sentinel-bs-archive-") as temp_dir:
        snapshot = Path(temp_dir) / release_root.name
        try:
            shutil.copytree(release_root, snapshot, symlinks=True)
        except (OSError, shutil.Error) as exc:
            raise ReleaseVerificationError("release changed during archive snapshot") from exc
        snapshot_manifest = verify_manifest(snapshot)
        if snapshot_manifest != source_manifest:
            raise ReleaseVerificationError("release changed during archive snapshot")

        temp_archive = archive_path.with_name(f".{archive_path.name}.tmp-{os.getpid()}")
        try:
            with temp_archive.open("wb") as raw:
                with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
                    with tarfile.open(fileobj=gz, mode="w", dereference=False) as tar:
                        _write_verified_archive(
                            tar,
                            snapshot,
                            release_root.name,
                            snapshot_manifest,
                        )
            os.replace(temp_archive, archive_path)
        finally:
            try:
                temp_archive.unlink()
            except FileNotFoundError:
                pass
    return archive_path
