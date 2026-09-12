from __future__ import annotations

import hashlib
import json
import os
import re
import tarfile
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
    except (OSError, ValueError) as exc:
        raise ReleaseVerificationError("symlink escapes release root") from exc
    return target


def _iter_entries(root: Path) -> Iterable[Path]:
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        if path.name == MANIFEST_NAME and path.parent == root:
            continue
        if path.is_symlink() or path.is_file():
            yield path


def build_manifest(root: str | Path, *, release_id: str) -> dict[str, Any]:
    release_root = Path(root)
    if not release_root.is_dir():
        raise ReleaseVerificationError("release root does not exist")
    validate_release_id(release_id)
    files: dict[str, dict[str, Any]] = {}
    for path in _iter_entries(release_root):
        relative = _safe_relative(path.relative_to(release_root))
        if path.is_symlink():
            files[relative] = {
                "type": "symlink",
                "target": _validate_symlink(release_root, path),
                "mode": _mode(path),
            }
        elif path.is_file():
            files[relative] = {
                "type": "file",
                "sha256": _sha256_file(path),
                "mode": _mode(path),
                "size": path.stat().st_size,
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
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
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
        else:
            raise ReleaseVerificationError(f"unknown entry type: {relative}")

    actual = {
        _safe_relative(path.relative_to(release_root))
        for path in _iter_entries(release_root)
    }
    expected_names = set(expected)
    extras = sorted(
        relative
        for relative in actual - expected_names
        if not _allowed_extra(relative, allowed_extra_prefixes)
    )
    if extras:
        raise ReleaseVerificationError(f"unlisted release file: {extras[0]}")
    missing = sorted(expected_names - actual)
    if missing:
        raise ReleaseVerificationError(f"missing release file: {missing[0]}")
    return manifest


def create_archive(root: str | Path, archive: str | Path) -> Path:
    release_root = Path(root)
    archive_path = Path(archive)
    verify_manifest(release_root)
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "w:gz", dereference=False) as tar:
        tar.add(
            release_root,
            arcname=release_root.name,
            recursive=True,
            filter=_safe_tar_filter,
        )
    return archive_path


def _safe_tar_filter(info: tarfile.TarInfo) -> tarfile.TarInfo:
    path = Path(info.name)
    if info.name.startswith("/") or ".." in path.parts:
        raise ReleaseVerificationError("unsafe archive member")
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    info.mtime = 0
    return info
