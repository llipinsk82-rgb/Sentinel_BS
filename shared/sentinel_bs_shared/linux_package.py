"""Read the single opaque raw agent archive from a verified outer package."""
from __future__ import annotations

import hashlib
import os
import tarfile
from pathlib import Path
from typing import BinaryIO


def read_linux_archive(path: Path, expected_sha256: str, *, sink: BinaryIO | None = None) -> str:
    """Identify the raw archive inside the exact published Linux installer.

    The outer digest is verified first; neither caller-provided hashes nor
    installer scripts are trusted as the source of the raw archive digest.
    """
    maximum = 256 * 1024 * 1024
    if path.is_symlink():
        raise ValueError("invalid Linux package")
    try:
        with path.open("rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            if size <= 0 or size > maximum:
                raise ValueError("invalid package size")
            if hashlib.file_digest(stream, "sha256").hexdigest() != expected_sha256:
                raise ValueError("published package integrity failure")
            stream.seek(0)
            with tarfile.open(fileobj=stream, mode="r:gz") as archive:
                seen = set()
                total = 0
                digest = None
                for member in archive:
                    if (len(seen) >= 16 or member.name in seen
                            or not member.isfile()
                            or member.name not in {"agent.tar.gz", "config.yaml",
                                "config-standard.yaml", "config-admin.yaml",
                                "install-linux.sh", "README.txt"}):
                        raise ValueError("unexpected package layout")
                    seen.add(member.name)
                    total += member.size
                    if member.size < 0 or total > maximum:
                        raise ValueError("invalid package member size")
                    if member.name == "agent.tar.gz":
                        if not member.size:
                            raise ValueError("empty agent archive")
                        inner = archive.extractfile(member)
                        if inner is None:
                            raise ValueError("missing agent archive")
                        with inner:
                            hasher = hashlib.sha256()
                            count = 0
                            while chunk := inner.read(1024 * 1024):
                                count += len(chunk)
                                if count > member.size:
                                    raise ValueError("invalid agent archive size")
                                hasher.update(chunk)
                                if sink is not None:
                                    sink.write(chunk)
                            if count != member.size:
                                raise ValueError("incomplete agent archive")
                            digest = hasher.hexdigest()
                if digest is None:
                    raise ValueError("missing agent archive")
                return digest
    except (OSError, tarfile.TarError, EOFError) as exc:
        raise ValueError("published package unavailable") from exc


