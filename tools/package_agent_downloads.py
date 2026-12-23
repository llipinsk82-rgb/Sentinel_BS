"""Assemble owner-downloadable packages from the same tested Git release.

Run in a clean checkout; use trusted, previously verified raw build artifacts.
The output is a staging directory, never a live Hub configuration.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import tarfile
import zipfile
from pathlib import Path

from sentinel_bs_hub.panel.agent_downloads import PLATFORMS, valid_origin
from sentinel_bs_shared.linux_package import read_linux_archive
from sentinel_bs_shared.protocol import PROTOCOL_VERSION
from sentinel_bs_shared.windows_package import read_windows_package
from tools.build_release import current_git_sha, ensure_source_matches_release


def digest(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _raw_release_ids(windows: Path, linux: Path) -> tuple[str, str]:
    with zipfile.ZipFile(windows) as bundle:
        manifest = json.loads(bundle.read("release.json"))
        if manifest["platform"] != "windows-x86_64":
            raise ValueError("wrong Windows bundle platform")
        win_id = manifest["release_id"]
    with tarfile.open(linux, "r:gz") as bundle:
        roots = {member.name.split("/")[0] for member in bundle.getmembers()}
        if len(roots) != 1:
            raise ValueError("unexpected Linux bundle root")
        root = next(iter(roots))
        member = bundle.getmember(root + "/manifest.json")
        if not member.isfile() or member.size > 16 * 1024 * 1024:
            raise ValueError("invalid Linux manifest")
        handle = bundle.extractfile(member)
        if handle is None:
            raise ValueError("missing Linux manifest")
        manifest = json.load(handle)
        if manifest["platform"] != "linux-x86_64":
            raise ValueError("wrong Linux bundle platform")
        linux_id = manifest["release_id"]
        if root != f"sentinel-bs-{linux_id[:12]}-linux-x86_64":
            raise ValueError("wrong Linux bundle directory")
    return win_id, linux_id


def _add_text(archive: tarfile.TarFile, name: str, text: str, mode: int = 0o644) -> None:
    data = text.encode("utf-8")
    member = tarfile.TarInfo(name)
    member.mode = mode
    member.size = len(data)
    archive.addfile(member, io.BytesIO(data))


def package(
    repo: Path, windows: Path, linux: Path, output: Path, origin: str, *,
    upgrade_from: tuple[str, ...] = (),
) -> Path:
    if not valid_origin(origin):
        raise ValueError("explicit approved HTTPS agent origin required")
    release = current_git_sha(repo)
    ensure_source_matches_release(repo, release)
    if _raw_release_ids(windows, linux) != (release, release):
        raise ValueError("both raw bundles must match the exact Git revision")
    if (len(upgrade_from) > 100 or len(upgrade_from) != len(set(upgrade_from))
            or any(value == release or not re.fullmatch(r"[0-9a-f]{40}", value)
                   for value in upgrade_from)):
        raise ValueError("upgrade sources must be distinct full SHAs other than the target")
    if output.exists():
        raise FileExistsError(output)
    output.mkdir(parents=True)
    short = release[:12]
    win_name = f"sentinel-bs-{short}-{PLATFORMS['windows']}"
    linux_name = f"sentinel-bs-{short}-{PLATFORMS['linux']}"
    # The install scripts use a fixed trusted payload SHA, not a value supplied by the user.
    win_start = f"""#Requires -Version 5.1
#Requires -RunAsAdministrator
param([ValidateSet('Monitoring','Standard','Administrator')][string]$Profile='Standard')
$ErrorActionPreference = 'Stop'
$flags = @{{}}
if ($Profile -eq 'Administrator') {{ $flags.Admin = $true }}
if ($Profile -eq 'Monitoring') {{ $flags.Monitoring = $true }}
& (Join-Path $PSScriptRoot 'install_windows.ps1') -Action Install @flags -Bundle (Join-Path $PSScriptRoot 'agent.zip') -SHA256 '{digest(windows)}' -HubUrl '{origin}'
"""
    with zipfile.ZipFile(output / win_name, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.write(windows, "agent.zip", compress_type=zipfile.ZIP_STORED)
        archive.write(repo / "tools/install_windows.ps1", "install_windows.ps1")
        archive.writestr("Install-SentinelBS.ps1", win_start)
        for name, profile in (
            ("Install-SentinelBS.cmd", "Standard"),
            ("Install-SentinelBS-Monitoring.cmd", "Monitoring"),
            ("Install-SentinelBS-Administrator.cmd", "Administrator"),
        ):
            archive.writestr(name, (
                "@echo off\r\n"
                "setlocal\r\n"
                "set \"SENTINELBS_INSTALL=%~dp0Install-SentinelBS.ps1\"\r\n"
                "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \""
                "$q=[char]34+$env:SENTINELBS_INSTALL+[char]34; "
                "$p=Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru "
                f"-ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$q,'-Profile','{profile}'); "
                "exit $p.ExitCode\"\r\n"
                "set rc=%errorlevel%\r\n"
                "if not \"%rc%\"==\"0\" pause\r\n"
                "exit /b %rc%\r\n"
            ))
        archive.writestr("README.txt", (
            "Verify the outer ZIP SHA-256 against the authenticated panel. "
            "Extract the full ZIP and double-click the launcher matching your chosen profile. "
            "Install-SentinelBS.cmd is Standard; the Monitoring and Administrator launchers are explicit. "
            "Administrator installs the unrestricted owner Admin profile as LocalSystem. "
            "Approve UAC only on a computer you control. ExecutionPolicy Bypass applies only to the installer process. "
            "Paste the enrollment token only into the local installer prompt. No Cloudflare credential is embedded.\n"
        ))
    root = f"sentinel-bs-{short}-linux-x86_64"
    linux_start = rf"""#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${{BASH_SOURCE[0]}}")"
if [[ "$(id -u)" != 0 ]]; then
    echo 'Run sudo bash install-linux.sh' >&2
    exit 1
fi
if [[ "$(uname -m)" != x86_64 ]]; then
    echo 'Linux x86_64 required' >&2
    exit 1
fi
if [[ -e /etc/sentinel-bs/identity.json || -e /opt/sentinel-bs/current ]]; then
    echo 'Existing Sentinel_BS installation; use the documented upgrade path' >&2
    exit 1
fi
case "${{1:-standard}}" in
    monitoring) config=config.yaml ;;
    standard) config=config-standard.yaml ;;
    administrator) config=config-admin.yaml ;;
    *) echo 'Unsupported Linux profile' >&2; exit 1 ;;
esac
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cp -- agent.tar.gz "$work/agent.tar.gz"
cp -- "$config" "$work/config.yaml"
cd -- "$work"
printf '%s  %s\n' '{digest(linux)}' agent.tar.gz | sha256sum -c -
tar -xzf agent.tar.gz -C "$work"
cd -- "$work/{root}"
read -rsp 'Enrollment token: ' enrollment
printf '\n'
printf '%s\n' "$enrollment" | runtime/bin/python3.12 -B install.py install --source . --role agent --config "$work/config.yaml" --hub-http-url '{origin}' --hub-ws-url '{origin.replace("https://", "wss://", 1)}/agent/ws' --policy-trust-bootstrap --enrollment-stdin
unset enrollment
"""
    # Compress the trusted raw archive as an opaque payload; never unpack untrusted input here.
    with tarfile.open(output / linux_name, "x:gz") as archive:
        archive.add(linux, arcname="agent.tar.gz", recursive=False)
        archive.add(repo / "config/examples/linux-onboarding.yaml", arcname="config.yaml", recursive=False)
        archive.add(repo / "config/examples/linux-standard.yaml", arcname="config-standard.yaml", recursive=False)
        archive.add(repo / "config/examples/linux-admin.yaml", arcname="config-admin.yaml", recursive=False)
        _add_text(archive, "install-linux.sh", linux_start, 0o755)
        _add_text(archive, "README.txt", (
            "Verify the outer TAR.GZ SHA-256 against the authenticated panel. "
            "Extract into a new directory. Run sudo bash install-linux.sh standard, monitoring or administrator (full root authority; owner only). "
            "Generate the enrollment token only when prompted, paste it locally, "
            "and verify the host is online. Linux x64 with systemd is required. "
            "No Cloudflare credential is embedded.\n"
        ))
    catalog = {"release_id": release, "origin": origin,
               "protocol_version": PROTOCOL_VERSION, "upgrade_from": list(upgrade_from), "sha256": {
        "windows": digest(output / win_name), "linux": digest(output / linux_name),
    }}
    win_payload_hash, win_installer_hash = read_windows_package(
        output / win_name, catalog["sha256"]["windows"]
    )
    if (win_payload_hash != digest(windows)
            or win_installer_hash != digest(repo / "tools/install_windows.ps1")):
        raise ValueError("published Windows payload differs from verified inputs")
    if read_linux_archive(output / linux_name, catalog["sha256"]["linux"]) != digest(linux):
        raise ValueError("published Linux payload differs from verified input")
    (output / "catalog.json").write_text(
        json.dumps(catalog, indent=2) + "\n", encoding="utf-8"
    )
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--windows", type=Path, required=True)
    parser.add_argument("--linux", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--upgrade-from", action="append", default=[], metavar="RELEASE_SHA")
    args = parser.parse_args()
    print(package(args.repo.resolve(), args.windows.resolve(), args.linux.resolve(),
                  args.output.resolve(), args.origin, upgrade_from=tuple(args.upgrade_from)))


if __name__ == "__main__":
    main()
