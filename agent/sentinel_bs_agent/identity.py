from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True, repr=False)
class AgentIdentityFile:
    host_id: str
    credential: str

    def __post_init__(self) -> None:
        if not self.host_id.strip() or not self.credential.strip():
            raise ValueError("identity fields must not be blank")

    def __repr__(self) -> str:
        return f"AgentIdentityFile(host_id={self.host_id!r}, credential=<redacted>)"


def load_identity(path: str | Path) -> AgentIdentityFile | None:
    identity_path = Path(path)
    if not identity_path.exists():
        return None
    try:
        payload = json.loads(identity_path.read_text(encoding="utf-8"))
        return AgentIdentityFile(
            host_id=str(payload["host_id"]),
            credential=str(payload["credential"]),
        )
    except Exception as exc:
        if isinstance(exc, ValueError) and str(exc) == "identity fields must not be blank":
            raise
        raise ValueError("invalid agent identity file") from exc


def save_identity(
    path: str | Path,
    identity: AgentIdentityFile,
    *,
    owner_uid: int | None = None,
    owner_gid: int | None = None,
) -> None:
    if (owner_uid is None) != (owner_gid is None):
        raise ValueError("identity owner must include uid and gid")
    identity_path = Path(path)
    identity_path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{identity_path.name}.", dir=identity_path.parent
    )
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(
                {"host_id": identity.host_id, "credential": identity.credential},
                handle,
                separators=(",", ":"),
            )
            handle.flush()
            if owner_uid is not None and owner_gid is not None:
                os.fchown(handle.fileno(), owner_uid, owner_gid)
            os.fchmod(handle.fileno(), 0o600)
            os.fsync(handle.fileno())
        os.replace(temp_path, identity_path)
        os.chmod(identity_path, 0o600)
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
        dir_fd = os.open(identity_path.parent, dir_flags)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if temp_path.exists():
            temp_path.unlink()
