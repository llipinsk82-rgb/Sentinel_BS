"""Owner-only, operator-published agent packages. No secrets in packages."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
import asyncio
import json
import re
import os
import stat
import tarfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse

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

def staged_linux_archive_sha256(package: AgentPackage) -> str:
    """Identify the raw archive inside the exact published Linux installer.

    The outer digest is verified first; neither caller-provided hashes nor
    installer scripts are trusted as the source of the raw archive digest.
    """
    maximum = 256 * 1024 * 1024
    if package.platform != "linux" or package.path.is_symlink():
        raise ValueError("invalid Linux package")
    try:
        with package.path.open("rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            if size <= 0 or size > maximum:
                raise ValueError("invalid package size")
            if hashlib.file_digest(stream, "sha256").hexdigest() != package.sha256:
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
                            digest = hashlib.file_digest(inner, "sha256").hexdigest()
                if digest is None:
                    raise ValueError("missing agent archive")
                return digest
    except (OSError, tarfile.TarError, EOFError) as exc:
        raise ValueError("published package unavailable") from exc


class DownloadTickets:
    """Short-lived, release/platform-bound download authorization; never enrollment."""
    ttl_seconds = 600

    def __init__(self) -> None:
        self._key = secrets.token_bytes(32)

    def _signature(self, package: AgentPackage, expiry: int) -> str:
        payload = f"v1:{expiry}:{package.platform}:{package.release_id}:{package.sha256}:{package.origin}"
        return hmac.digest(self._key, payload.encode("ascii"), "sha256").hex()

    def issue(self, package: AgentPackage) -> str:
        expiry = int(time.time()) + self.ttl_seconds
        return f"{expiry}.{self._signature(package, expiry)}"

    def accepts(self, package: AgentPackage, ticket: str) -> bool:
        if not re.fullmatch(r"[0-9]{1,12}\.[0-9a-f]{64}", ticket):
            return False
        expiry, signature = ticket.split(".")
        deadline = int(expiry)
        now = int(time.time())
        return (
            now < deadline <= now + self.ttl_seconds
            and hmac.compare_digest(signature, self._signature(package, deadline))
        )


def build_download_router(tickets: DownloadTickets, root: Path = DEFAULT_ROOT) -> APIRouter:
    router = APIRouter()

    @router.get("/api/agent-download/{platform}")
    async def download(request: Request, platform: str):
        headers = {"Cache-Control": "no-store"}
        package = load_packages(root).get(platform)
        auth = request.headers.get("Authorization", "")
        if request.query_params or package is None or not auth.startswith("Bearer ") or not tickets.accepts(package, auth[7:]):
            raise HTTPException(status_code=403, detail="invalid download ticket", headers=headers)
        if not await asyncio.to_thread(verified, package):
            raise HTTPException(status_code=503, detail="agent package integrity failure", headers=headers)
        return FileResponse(package.path, filename=package.path.name,
                            media_type="application/octet-stream", headers=headers)

    return router


PROFILES = {
    "linux": ("monitoring", "standard", "administrator"),
    "windows": ("monitoring", "standard", "administrator"),
}


def install_command(package: AgentPackage, ticket: str, profile: str = "standard") -> str:
    """Render commands only from validated catalog values and scoped tickets."""
    if profile not in PROFILES.get(package.platform, ()):
        raise ValueError("unsupported installation profile")
    url = f"{package.origin}/api/agent-download/{package.platform}"
    if package.platform == "linux":
        return (
            """tmp=$(mktemp -d) && (trap 'rm -rf -- "$tmp"' EXIT; """
            "if command -v curl >/dev/null 2>&1; then "
            "curl --proto '=https' --tlsv1.2 --fail --silent --show-error "
            "--connect-timeout 10 --max-time 600 "
            f"-H 'Authorization: Bearer {ticket}' "
            f"--output \"$tmp/package.tar.gz\" '{url}'; "
            "elif command -v wget >/dev/null 2>&1; then "
            "wget --https-only --max-redirect=0 --timeout=30 --tries=1 "
            f"--header='Authorization: Bearer {ticket}' "
            f"-O \"$tmp/package.tar.gz\" '{url}'; "
            "else echo 'Install curl or wget first' >&2; exit 1; fi && "
            f"printf '%s  %s\\n' '{package.sha256}' \"$tmp/package.tar.gz\" | sha256sum -c - && "
            'tar -xzf "$tmp/package.tar.gz" -C "$tmp" && '
            f'if [ "$(id -u)" -eq 0 ]; then bash "$tmp/install-linux.sh" {profile}; '
            f'else sudo bash "$tmp/install-linux.sh" {profile}; fi)'
        )
    if package.platform == "windows":
        launcher = {
            "standard": "Install-SentinelBS.cmd",
            "monitoring": "Install-SentinelBS-Monitoring.cmd",
            "administrator": "Install-SentinelBS-Administrator.cmd",
        }[profile]
        return (
            "& { $ErrorActionPreference='Stop'; "
            "$tmp=Join-Path ([IO.Path]::GetTempPath()) ('SentinelBS-'+[Guid]::NewGuid().ToString('N')); "
            "$null=New-Item -ItemType Directory -Path $tmp; "
            "$oldTls=[Net.ServicePointManager]::SecurityProtocol; "
            "try { [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; "
            "$zip=Join-Path $tmp 'package.zip'; "
            f"Invoke-WebRequest -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 600 -Uri '{url}' "
            f"-Headers @{{Authorization='Bearer {ticket}'}} -OutFile $zip; "
            "$sha=[Security.Cryptography.SHA256]::Create(); "
            "$stream=[IO.File]::OpenRead($zip); "
            "try { $actual=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','') } "
            "finally { $stream.Dispose(); $sha.Dispose() }; "
            f"if ($actual -ne '{package.sha256}') "
            "{ throw 'SHA256 mismatch; installation aborted' }; "
            "$dest=Join-Path $tmp 'agent'; Add-Type -AssemblyName System.IO.Compression.FileSystem; "
            "[IO.Compression.ZipFile]::ExtractToDirectory($zip,$dest); "
            f"& (Join-Path $dest '{launcher}'); "
            "if ($LASTEXITCODE -ne 0) { throw 'SentinelBS installer failed' } "
            "} finally { [Net.ServicePointManager]::SecurityProtocol=$oldTls; "
            "Remove-Item -LiteralPath $tmp -Recurse -Force } }"
        )
    raise ValueError("unsupported agent platform")
