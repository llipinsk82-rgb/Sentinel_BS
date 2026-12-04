"""Download only the current published package, from the locally pinned Hub origin."""
from __future__ import annotations

import asyncio
import hashlib
import os
import stat
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from sentinel_bs_shared.lifecycle import LifecycleDownloadV1, https_origin
from sentinel_bs_shared.linux_package import read_linux_archive
from .lifecycle_update import LifecycleUpdateError, _lower_hex, apply_staged_agent_update

_MAX_BYTES = 256 * 1024 * 1024
_DOWNLOAD_SECONDS = 90


def pinned_origin(env_path: Path) -> str:
    """Read the installer-owned endpoint, not an endpoint supplied by the Hub."""
    try:
        parent = env_path.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022:
            raise ValueError("unsafe config directory")
        fd = os.open(env_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_nlink != 1 or info.st_mode & 0o022):
                raise ValueError("unsafe endpoint file")
            data = stream.read(4097)
        if len(data) > 4096:
            raise ValueError("invalid endpoint file")
        lines = data.decode("utf-8").splitlines()
        prefix = "SENTINEL_BS_HUB_WS_URL="
        if len(lines) != 1 or not lines[0].startswith(prefix):
            raise ValueError("invalid endpoint file")
        return origin_from_ws(lines[0][len(prefix):])
    except (OSError, ValueError, UnicodeError) as exc:
        raise LifecycleUpdateError("download_origin_denied") from exc


def origin_from_ws(url: str) -> str:
    parsed = urlsplit(url)
    if (parsed.scheme != "wss" or parsed.path != "/agent/ws"
            or parsed.query or parsed.fragment or parsed.username is not None
            or parsed.password is not None or not parsed.hostname
            or any(c.isspace() for c in url) or "\\" in url):
        raise ValueError("invalid pinned endpoint")
    return https_origin("https://" + parsed.netloc)


async def _fetch_package(download: LifecycleDownloadV1, destination: Path, *, platform: str = "linux") -> None:
    """No redirects, proxies, unverified TLS, unbounded response or logs."""
    if platform not in {"linux", "windows"}:
        raise LifecycleUpdateError("download_layout_invalid")
    digest = hashlib.sha256()
    size = 0
    try:
        async with asyncio.timeout(_DOWNLOAD_SECONDS):
            async with httpx.AsyncClient(verify=True, trust_env=False, follow_redirects=False,
                                  timeout=httpx.Timeout(10.0, read=10.0)) as client:
                async with client.stream("GET", download.origin + "/api/agent-download/" + platform,
                        headers={"Authorization": "Bearer " + download.ticket,
                                 "Accept-Encoding": "identity"}) as response:
                    if response.status_code != 200 or response.headers.get("Content-Encoding", "identity") != "identity":
                        raise LifecycleUpdateError("download_failed")
                    length = response.headers.get("Content-Length")
                    if length is not None and (not length.isdecimal() or not 0 < int(length) <= _MAX_BYTES):
                        raise LifecycleUpdateError("download_size_invalid")
                    with destination.open("xb") as stream:
                        if os.name == "posix":
                            os.fchmod(stream.fileno(), 0o600)
                        async for chunk in response.aiter_raw():
                            size += len(chunk)
                            if size > _MAX_BYTES:
                                raise LifecycleUpdateError("download_size_invalid")
                            stream.write(chunk)
                            digest.update(chunk)
                        stream.flush()
                        os.fsync(stream.fileno())
        if not size or (length is not None and size != int(length)):
            raise LifecycleUpdateError("download_size_invalid")
        if digest.hexdigest() != download.package_sha256:
            raise LifecycleUpdateError("download_hash_mismatch")
    except TimeoutError:
        raise LifecycleUpdateError("download_timeout") from None
    except LifecycleUpdateError:
        raise
    except (OSError, httpx.HTTPError, ValueError):
        # Never report an exception that could contain request headers or a ticket.
        raise LifecycleUpdateError("download_failed") from None


def fetch_package(download: LifecycleDownloadV1, destination: Path, *, platform: str = "linux") -> None:
    asyncio.run(_fetch_package(download, destination, platform=platform))


def apply_downloaded_agent_update(release_id: str, archive_sha256: str,
                                 download: LifecycleDownloadV1, *, env_path: Path,
                                 staging_dir: Path = Path("/var/tmp")) -> str:
    release = _lower_hex(release_id, 40)
    expected = _lower_hex(archive_sha256, 64)
    if pinned_origin(env_path) != download.origin:
        raise LifecycleUpdateError("download_origin_denied")
    with tempfile.TemporaryDirectory(prefix=".sentinel-bs-ota-", dir=staging_dir) as root:
        directory = Path(root)
        outer = directory / "package.tar.gz"
        raw = directory / f"sentinel-bs-{release[:12]}-linux-x86_64.tar.gz"
        fetch_package(download, outer)
        try:
            with raw.open("xb") as sink:
                os.fchmod(sink.fileno(), 0o600)
                digest = read_linux_archive(outer, download.package_sha256, sink=sink)
                sink.flush()
                os.fsync(sink.fileno())
            if digest != expected:
                raise LifecycleUpdateError("archive_hash_mismatch")
        except (OSError, ValueError) as exc:
            raise LifecycleUpdateError("download_layout_invalid") from None
        return apply_staged_agent_update(release, expected, staging_dir=directory)
