from __future__ import annotations

import re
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
