"""Owner-only, operator-published agent packages. No secrets in packages."""
from __future__ import annotations

import hashlib
import json
import re
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from sentinel_bs_shared.release_runtime import running_release_id

DEFAULT_ROOT = Path("/opt/sentinel-bs/agent-downloads")
PLATFORMS = {"windows": "windows-x86_64.zip", "linux": "linux-x86_64.tar.gz"}


@dataclass(frozen=True)
class AgentPackage:
    platform: str
    path: Path
    sha256: str
    origin: str
    release_id: str


def valid_origin(value: str) -> bool:
    if not isinstance(value, str) or not re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?", value):
        return False
    try:
        parsed = urlsplit(value)
        return bool(parsed.hostname and (parsed.port is None or 1 <= parsed.port <= 65535))
    except ValueError:
        return False


def _trusted_production_path(path: Path) -> bool:
    """The live catalog must not be writable by the Hub or another service."""
    if os.name != "posix":
        return False
    for part in (path, *path.parents):
        info = part.lstat()
        if info.st_uid != 0 or stat.S_ISLNK(info.st_mode) or info.st_mode & 0o022:
            return False
    return True


def load_packages(root: Path) -> dict[str, AgentPackage]:
    """Catalog and files must be published into an administrator-owned directory."""
    try:
        catalog = root / "catalog.json"
        if root.is_symlink() or catalog.is_symlink() or not catalog.is_file() or catalog.stat().st_size > 8192:
            return {}
        if root == DEFAULT_ROOT and not _trusted_production_path(catalog):
            return {}
        raw = json.loads(catalog.read_text(encoding="utf-8"))
        if set(raw) != {"release_id", "origin", "sha256"}:
            return {}
        release_id, origin, hashes = raw["release_id"], raw["origin"], raw["sha256"]
        if not isinstance(release_id, str) or not re.fullmatch(r"[0-9a-f]{40}", release_id):
            return {}
        if root == DEFAULT_ROOT and running_release_id() != release_id:
            return {}
        if not valid_origin(origin) or not isinstance(hashes, dict) or set(hashes) != set(PLATFORMS):
            return {}
        result = {}
        for platform, suffix in PLATFORMS.items():
            digest = hashes[platform]
            path = root / f"sentinel-bs-{release_id[:12]}-{suffix}"
            if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                return {}
            if path.is_symlink() or not path.is_file() or not path.stat().st_size:
                return {}
            if root == DEFAULT_ROOT and not _trusted_production_path(path):
                return {}
            result[platform] = AgentPackage(platform, path, digest, origin, release_id)
        return result
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return {}


def verified(package: AgentPackage) -> bool:
    try:
        if package.path.is_symlink():
            return False
        with package.path.open("rb") as handle:
            return hashlib.file_digest(handle, "sha256").hexdigest() == package.sha256
    except OSError:
        return False
