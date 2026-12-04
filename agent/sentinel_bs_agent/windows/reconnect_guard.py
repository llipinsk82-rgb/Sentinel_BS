"""Acknowledge only the exact running Windows release after authenticated hello."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import tempfile

from .policy import validate_local_windows_path
from .telemetry import running_windows_release
from .windows_acl import is_local_system, verify_admin_storage

def managed_root(config_path: Path) -> Path:
    if not is_local_system():
        raise PermissionError("existing Administrator service required")
    data = Path(os.environ["ProgramData"]) / "SentinelBS"
    if config_path != data / "config.yaml":
        raise PermissionError("not the managed configuration")
    validate_local_windows_path(data)
    verify_admin_storage(data, directory=True)
    return data


def confirm_reconnect(config_path: Path) -> bool:
    try:
        release = running_windows_release()
        if release is None:
            return False
        root = managed_root(config_path)
        marker = root / ".ota-reconnect.json"
        if not marker.is_file():
            return False
        validate_local_windows_path(marker)
        verify_admin_storage(marker)
        with marker.open("rb") as stream:
            raw = stream.read(4097)
        if len(raw) > 4096:
            return False
        data = json.loads(raw)
        if (not isinstance(data, dict) or set(data) != {"target","nonce"}
                or data["target"] != release or not isinstance(data["nonce"],str)
                or re.fullmatch(r"[0-9a-f]{32}",data["nonce"]) is None):
            return False
        ack = root / (".ota-reconnect-" + data["nonce"] + ".ok")
        validate_local_windows_path(ack)
        expected = (data["nonce"] + ":" + release).encode("ascii")
        if ack.exists():
            return ack.read_bytes() == expected
        fd, name = tempfile.mkstemp(prefix=".ota-ack-",dir=root)
        temp = Path(name)
        try:
            with os.fdopen(fd,"wb") as stream:
                stream.write(expected)
                stream.flush()
                os.fsync(stream.fileno())
            # On Windows rename refuses an existing destination. Never publish a
            # partially written confirmation to the installer.
            try:
                os.rename(temp,ack)
            except FileExistsError:
                return ack.read_bytes() == expected
            return True
        finally:
            temp.unlink(missing_ok=True)
    except (OSError, ValueError, TypeError, KeyError):
        return False
