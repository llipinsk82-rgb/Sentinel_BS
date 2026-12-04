"""Verified Windows OTA payloads: extract only fixed named opaque files."""
from __future__ import annotations

import hashlib
import os
import stat
import zipfile
from pathlib import Path
from typing import BinaryIO

_MAX_BYTES = 256 * 1024 * 1024
_ALLOWED = frozenset({"agent.zip", "install_windows.ps1", "Install-SentinelBS.ps1",
    "Install-SentinelBS.cmd", "Install-SentinelBS-Monitoring.cmd",
    "Install-SentinelBS-Administrator.cmd", "README.txt"})
_REQUIRED = frozenset({"agent.zip", "install_windows.ps1"})


def read_windows_package(path: Path, expected_sha256: str, *,
                         bundle_sink: BinaryIO | None = None,
                         installer_sink: BinaryIO | None = None) -> tuple[str, str]:
    """Return SHA-256 of the raw bundle and installer in a verified outer ZIP.

    Never extract arbitrary member paths, follow links or execute the installer.
    A caller providing sinks must use disposable private files until success.
    """
    if path.is_symlink():
        raise ValueError("invalid Windows package path")
    try:
        with path.open("rb") as stream:
            if not 0 < os.fstat(stream.fileno()).st_size <= _MAX_BYTES:
                raise ValueError("invalid Windows package size")
            if hashlib.file_digest(stream, "sha256").hexdigest() != expected_sha256:
                raise ValueError("published package integrity failure")
            stream.seek(0)
            with zipfile.ZipFile(stream) as archive:
                members = archive.infolist()
                names = {entry.filename for entry in members}
                if (len(members) != len(names) or not _REQUIRED <= names <= _ALLOWED
                        or sum(entry.file_size for entry in members) > _MAX_BYTES):
                    raise ValueError("unexpected Windows package layout")
                for entry in members:
                    mode = entry.external_attr >> 16
                    file_type = stat.S_IFMT(mode)
                    if (entry.is_dir() or entry.flag_bits & 1
                            or file_type not in {0, stat.S_IFREG}
                            or entry.external_attr & 0x400):
                        raise ValueError("invalid Windows package entry")
                    if entry.filename in _REQUIRED and not entry.file_size:
                        raise ValueError("empty Windows payload")
                results = []
                for name, sink in (("agent.zip", bundle_sink),
                                   ("install_windows.ps1", installer_sink)):
                    hasher = hashlib.sha256()
                    size = 0
                    with archive.open(name) as payload:
                        while chunk := payload.read(1024 * 1024):
                            size += len(chunk)
                            if size > archive.getinfo(name).file_size:
                                raise ValueError("invalid Windows payload size")
                            hasher.update(chunk)
                            if sink is not None:
                                sink.write(chunk)
                    if size != archive.getinfo(name).file_size:
                        raise ValueError("incomplete Windows payload")
                    results.append(hasher.hexdigest())
                return results[0], results[1]
    except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError) as exc:
        raise ValueError("Windows package unavailable") from exc
