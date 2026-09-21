from __future__ import annotations

import re
import sys
from pathlib import Path

_RELEASE_ID_RE = re.compile(r"^[0-9a-f]{40}$")


def current_release_id(root: str | Path = "/") -> str | None:
    base = Path(root)
    current = base / "opt/sentinel-bs/current"
    releases = base / "opt/sentinel-bs/releases"
    try:
        if not current.is_symlink():
            return None
        target = current.resolve(strict=True)
        releases_root = releases.resolve(strict=True)
    except OSError:
        return None
    if not target.is_dir() or target.parent != releases_root:
        return None
    release_id = target.name
    return release_id if _RELEASE_ID_RE.fullmatch(release_id) else None


def running_release_id(
    root: str | Path = "/",
    *,
    executable_path: str | Path | None = None,
) -> str | None:
    base = Path(root)
    releases = base / "opt/sentinel-bs/releases"
    executable = Path(sys.executable if executable_path is None else executable_path)
    try:
        resolved_executable = executable.resolve(strict=True)
        releases_root = releases.resolve(strict=True)
        relative = resolved_executable.relative_to(releases_root)
    except (OSError, ValueError):
        return None
    if not resolved_executable.is_file() or len(relative.parts) < 2:
        return None
    release_id = relative.parts[0]
    release_root = releases_root / release_id
    if not release_root.is_dir() or release_root.parent != releases_root:
        return None
    return release_id if _RELEASE_ID_RE.fullmatch(release_id) else None
