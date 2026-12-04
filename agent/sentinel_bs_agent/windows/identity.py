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
        if os.name == "nt":
            from .windows_acl import verify_identity_file

            verify_identity_file(identity_path)
        payload = json.loads(identity_path.read_text(encoding="utf-8"))
        return AgentIdentityFile(
            host_id=str(payload["host_id"]),
            credential=str(payload["credential"]),
        )
    except Exception as exc:
        if isinstance(exc, ValueError) and str(exc) == "identity fields must not be blank":
            raise
        raise ValueError("invalid agent identity file") from exc


def save_identity(path: str | Path, identity: AgentIdentityFile) -> None:
    identity_path = Path(path)
    identity_path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{identity_path.name}.", dir=identity_path.parent
    )
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            if os.name == "nt":
                from .windows_acl import protect_identity_file

                protect_identity_file(temp_path)
            json.dump(
                {"host_id": identity.host_id, "credential": identity.credential},
                handle,
                separators=(",", ":"),
            )
            handle.flush()
            os.fsync(handle.fileno())
        if os.name != "nt":
            os.chmod(temp_path, 0o600)
        os.replace(temp_path, identity_path)
        if os.name == "nt":
            from .windows_acl import verify_identity_file

            verify_identity_file(identity_path)
        else:
            os.chmod(identity_path, 0o600)
    finally:
        if temp_path.exists():
            temp_path.unlink()
