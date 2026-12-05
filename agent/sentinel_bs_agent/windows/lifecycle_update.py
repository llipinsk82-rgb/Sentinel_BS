"""Windows OTA staging, detached SYSTEM execution and local rollback confirmation."""
from __future__ import annotations

import asyncio
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import time
import uuid
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from sentinel_bs_shared.lifecycle import LifecycleDownloadV1
from sentinel_bs_shared.windows_package import read_windows_package

from .telemetry import running_windows_release
from .windows_acl import is_local_system, protect_identity_file, verify_identity_file

_MAX_OUTER_BYTES = 256 * 1024 * 1024
_DOWNLOAD_SECONDS = 90
_TRIAL_SECONDS = 150
_TASK_NAME = "SentinelBS-OTA-Guard"


class WindowsLifecycleError(RuntimeError):
    pass


def _hex(value: object, length: int) -> str:
    if not isinstance(value, str) or re.fullmatch(rf"[0-9a-f]{{{length}}}", value) is None:
        raise WindowsLifecycleError("invalid_update_request")
    return value


def origin_from_ws(url: str) -> str:
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise WindowsLifecycleError("download_origin_denied") from exc
    if (
        parsed.scheme != "wss"
        or parsed.path != "/agent/ws"
        or parsed.query
        or parsed.fragment
        or parsed.username is not None
        or parsed.password is not None
        or not parsed.hostname
        or any(char.isspace() for char in url)
        or "\\" in url
    ):
        raise WindowsLifecycleError("download_origin_denied")
    return "https://" + parsed.netloc


def _sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _read_install_state(data_root: Path) -> tuple[str, dict[str, object]]:
    path = data_root / "install-state.json"
    try:
        if path.is_symlink():
            raise WindowsLifecycleError("install_state_invalid")
        if os.name == "nt":
            verify_identity_file(path)
        document = json.loads(path.read_text(encoding="utf-8-sig"))
        active = document["active"]
        release = _hex(active["id"], 40)
    except (OSError, UnicodeError, json.JSONDecodeError, KeyError, TypeError, WindowsLifecycleError) as exc:
        raise WindowsLifecycleError("install_state_invalid") from exc
    running = running_windows_release()
    if running != release:
        raise WindowsLifecycleError("install_state_mismatch")
    return release, document


def _verify_raw_bundle(path: Path, release_id: str) -> None:
    try:
        with zipfile.ZipFile(path) as archive:
            info = archive.getinfo("release.json")
            if info.is_dir() or info.file_size <= 0 or info.file_size > 1024 * 1024 or info.flag_bits & 1:
                raise WindowsLifecycleError("release_manifest_invalid")
            document = json.loads(archive.read(info))
    except WindowsLifecycleError:
        raise
    except (OSError, KeyError, zipfile.BadZipFile, UnicodeError, json.JSONDecodeError) as exc:
        raise WindowsLifecycleError("release_manifest_invalid") from exc
    if document.get("platform") != "windows-x86_64" or document.get("release_id") != release_id:
        raise WindowsLifecycleError("release_id_mismatch")


async def _fetch_outer(download: LifecycleDownloadV1, destination: Path) -> None:
    size = 0
    digest = hashlib.sha256()
    length: str | None = None
    try:
        async with asyncio.timeout(_DOWNLOAD_SECONDS):
            async with httpx.AsyncClient(
                verify=True,
                trust_env=False,
                follow_redirects=False,
                timeout=httpx.Timeout(10.0, read=10.0),
            ) as client:
                async with client.stream(
                    "GET",
                    download.origin + "/api/agent-download/windows",
                    headers={
                        "Authorization": "Bearer " + download.ticket,
                        "Accept-Encoding": "identity",
                    },
                ) as response:
                    if response.status_code != 200 or response.headers.get("Content-Encoding", "identity") != "identity":
                        raise WindowsLifecycleError("download_failed")
                    length = response.headers.get("Content-Length")
                    if length is not None and (
                        not length.isdecimal() or not 0 < int(length) <= _MAX_OUTER_BYTES
                    ):
                        raise WindowsLifecycleError("download_size_invalid")
                    with destination.open("xb") as stream:
                        async for chunk in response.aiter_raw():
                            size += len(chunk)
                            if size > _MAX_OUTER_BYTES:
                                raise WindowsLifecycleError("download_size_invalid")
                            stream.write(chunk)
                            digest.update(chunk)
                        stream.flush()
                        os.fsync(stream.fileno())
        if not size or (length is not None and size != int(length)):
            raise WindowsLifecycleError("download_size_invalid")
        if digest.hexdigest() != download.package_sha256:
            raise WindowsLifecycleError("download_hash_mismatch")
    except TimeoutError:
        raise WindowsLifecycleError("download_timeout") from None
    except WindowsLifecycleError:
        raise
    except (OSError, httpx.HTTPError, ValueError):
        raise WindowsLifecycleError("download_failed") from None


def _ps(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _worker_script(
    *,
    trial_id: str,
    previous: str,
    target: str,
    deadline: float,
    data_root: Path,
    trial_root: Path,
    raw_sha256: str,
) -> str:
    installer = trial_root / "install_windows.ps1"
    bundle = trial_root / "agent.zip"
    confirm = trial_root / "confirmed.json"
    go = trial_root / "go.json"
    pending = data_root / "ota-pending.json"
    result = data_root / "ota-last-result.json"
    return f"""#Requires -Version 5.1
#Requires -RunAsAdministrator
$ErrorActionPreference='Stop'
$TrialId={_ps(trial_id)}
$Previous={_ps(previous)}
$Target={_ps(target)}
$Deadline={deadline!r}
$Installer={_ps(str(installer))}
$Bundle={_ps(str(bundle))}
$Confirm={_ps(str(confirm))}
$Go={_ps(str(go))}
$Pending={_ps(str(pending))}
$Result={_ps(str(result))}
$TaskName={_ps(_TASK_NAME)}
if (-not (Test-Path -LiteralPath $Pending -PathType Leaf)) {{
  & "$env:SystemRoot\\System32\\schtasks.exe" /Delete /TN $TaskName /F | Out-Null
  exit 0
}}
try {{
  $pendingState=Get-Content -LiteralPath $Pending -Raw | ConvertFrom-Json
}} catch {{ exit 1 }}
if ([string]$pendingState.trial_id -cne $TrialId -or [string]$pendingState.target -cne $Target) {{
  exit 1
}}
function Active-Release {{
  $s=Get-Content -LiteralPath {_ps(str(data_root / "install-state.json"))} -Raw | ConvertFrom-Json
  return [string]$s.active.id
}}
$outcome='failed'
$detail='unknown'
try {{
  $goDeadline=[DateTimeOffset]::UtcNow.AddSeconds(60)
  while (-not (Test-Path -LiteralPath $Go -PathType Leaf)) {{
    if (-not (Test-Path -LiteralPath $Pending -PathType Leaf)) {{
      throw 'OTA dispatch state removed before release'
    }}
    if ([DateTimeOffset]::UtcNow -ge $goDeadline) {{
      throw 'OTA dispatch completion marker missing'
    }}
    Start-Sleep -Milliseconds 250
  }}
  try {{
    $goState=Get-Content -LiteralPath $Go -Raw | ConvertFrom-Json
  }} catch {{ throw 'invalid OTA dispatch completion marker' }}
  if ([string]$goState.trial_id -cne $TrialId -or [string]$goState.target -cne $Target) {{
    throw 'OTA dispatch completion marker mismatch'
  }}
  if ((Active-Release) -cne $Previous) {{ throw 'active release changed before OTA' }}
  & $Installer -Action Upgrade -Bundle $Bundle -SHA256 {_ps(raw_sha256)} -ExpectedReleaseId $Target
  if ((Active-Release) -cne $Target) {{ throw 'target release not selected' }}
  $confirmed=$false
  while ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -lt [int64][Math]::Ceiling($Deadline)) {{
    if (Test-Path -LiteralPath $Confirm -PathType Leaf) {{
      try {{
        $c=Get-Content -LiteralPath $Confirm -Raw | ConvertFrom-Json
        if ([string]$c.trial_id -ceq $TrialId -and [string]$c.release_id -ceq $Target) {{
          $confirmed=$true
          break
        }}
      }} catch {{}}
    }}
    Start-Sleep -Seconds 2
  }}
  if ($confirmed) {{
    $outcome='confirmed'
    $detail='target release confirmed after reconnect'
  }} else {{
    & $Installer -Action Rollback
    if ((Active-Release) -cne $Previous) {{
      throw 'automatic rollback failed'
    }}
    $outcome='rolled_back'
    $detail='target release was not confirmed before deadline'
  }}
}} catch {{
  try {{
    if ((Active-Release) -ceq $Target) {{
      & $Installer -Action Rollback
      if ((Active-Release) -ceq $Previous) {{
        $outcome='rolled_back'
        $detail='update failed and previous release was restored'
      }} else {{
        $detail='update failed and rollback failed'
      }}
    }} elseif ((Active-Release) -ceq $Previous) {{
      $outcome='restored'
      $detail='update failed before target became active'
    }} else {{
      $detail='update state conflict'
    }}
  }} catch {{ $detail='update failed and recovery raised an error' }}
}} finally {{
  $row=[ordered]@{{trial_id=$TrialId;target=$Target;previous=$Previous;outcome=$outcome;detail=$detail}}
  $row | ConvertTo-Json -Compress | Set-Content -LiteralPath $Result -Encoding UTF8
  if ($outcome -in @('confirmed','rolled_back','restored')) {{
    Remove-Item -LiteralPath $Pending -Force -ErrorAction SilentlyContinue
  }}
  & "$env:SystemRoot\\System32\\schtasks.exe" /Delete /TN $TaskName /F | Out-Null
}}
if ($outcome -eq 'failed') {{ exit 1 }}
exit 0
"""


def _task_paths() -> tuple[Path, Path]:
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    return (
        system_root / "System32" / "schtasks.exe",
        system_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe",
    )


def _create_task(worker: Path) -> None:
    if os.name != "nt" or not is_local_system():
        raise WindowsLifecycleError("windows_ota_requires_local_system")
    schtasks, powershell = _task_paths()
    action = (
        f'"{powershell}" -NoLogo -NoProfile -NonInteractive '
        f'-ExecutionPolicy Bypass -File "{worker}"'
    )
    result = subprocess.run(
        [
            str(schtasks), "/Create", "/TN", _TASK_NAME, "/SC", "ONSTART",
            "/RU", "SYSTEM", "/RL", "HIGHEST", "/TR", action, "/F",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if result.returncode != 0:
        raise WindowsLifecycleError("windows_ota_task_create_failed")


def _delete_task_best_effort() -> None:
    try:
        schtasks, _ = _task_paths()
        subprocess.run(
            [str(schtasks), "/Delete", "/TN", _TASK_NAME, "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def _start_task() -> None:
    if os.name != "nt" or not is_local_system():
        raise WindowsLifecycleError("windows_ota_requires_local_system")
    schtasks, _ = _task_paths()
    result = subprocess.run(
        [str(schtasks), "/Run", "/TN", _TASK_NAME],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if result.returncode != 0:
        raise WindowsLifecycleError("windows_ota_task_start_failed")


async def prepare_windows_update(
    release_id: str,
    archive_sha256: str,
    download: LifecycleDownloadV1,
    *,
    hub_ws_url: str,
    data_root: Path,
) -> str:
    release = _hex(release_id, 40)
    expected_raw = _hex(archive_sha256, 64)
    if not is_local_system():
        raise WindowsLifecycleError("windows_ota_requires_local_system")
    if origin_from_ws(hub_ws_url) != download.origin:
        raise WindowsLifecycleError("download_origin_denied")
    previous, _state = _read_install_state(data_root)
    if previous == release:
        return release

    pending = data_root / "ota-pending.json"
    if pending.exists() or pending.is_symlink():
        raise WindowsLifecycleError("windows_ota_already_pending")
    ota_root = data_root / "ota"
    ota_root.mkdir(exist_ok=True)
    protect_identity_file(ota_root)
    trial_id = uuid.uuid4().hex
    trial_root = ota_root / trial_id
    trial_root.mkdir()
    protect_identity_file(trial_root)
    outer = trial_root / "package.zip"
    raw = trial_root / "agent.zip"
    installer = trial_root / "install_windows.ps1"
    worker = trial_root / "ota-worker.ps1"

    try:
        await _fetch_outer(download, outer)
        protect_identity_file(outer)
        with raw.open("xb") as raw_sink, installer.open("xb") as installer_sink:
            raw_digest, _installer_digest = read_windows_package(
                outer,
                download.package_sha256,
                bundle_sink=raw_sink,
                installer_sink=installer_sink,
            )
            raw_sink.flush()
            os.fsync(raw_sink.fileno())
            installer_sink.flush()
            os.fsync(installer_sink.fileno())
        protect_identity_file(raw)
        protect_identity_file(installer)
        outer.unlink()
        if raw_digest != expected_raw or _sha256(raw) != expected_raw:
            raise WindowsLifecycleError("archive_hash_mismatch")
        _verify_raw_bundle(raw, release)
        started = time.time()
        deadline = started + _TRIAL_SECONDS
        worker.write_text(
            _worker_script(
                trial_id=trial_id,
                previous=previous,
                target=release,
                deadline=deadline,
                data_root=data_root,
                trial_root=trial_root,
                raw_sha256=expected_raw,
            ),
            encoding="utf-8",
        )
        protect_identity_file(worker)
        state = {
            "trial_id": trial_id,
            "previous": previous,
            "target": release,
            "started": started,
            "deadline": deadline,
            "trial_root": str(trial_root),
        }
        pending.write_text(
            json.dumps(state, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        protect_identity_file(pending)
        _create_task(worker)
        _start_task()
    except Exception:
        _delete_task_best_effort()
        try:
            pending.unlink(missing_ok=True)
            shutil.rmtree(trial_root, ignore_errors=True)
        except OSError:
            pass
        raise
    return release


def _pending_document(data_root: Path) -> dict[str, object] | None:
    pending = data_root / "ota-pending.json"
    try:
        if pending.is_symlink():
            raise WindowsLifecycleError("windows_ota_state_invalid")
        if os.name == "nt":
            verify_identity_file(pending)
        document = json.loads(pending.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise WindowsLifecycleError("windows_ota_state_invalid") from exc
    required = {"trial_id", "previous", "target", "started", "deadline", "trial_root"}
    if not isinstance(document, dict) or set(document) != required:
        raise WindowsLifecycleError("windows_ota_state_invalid")
    if re.fullmatch(r"[0-9a-f]{32}", str(document.get("trial_id"))) is None:
        raise WindowsLifecycleError("windows_ota_state_invalid")
    previous = _hex(document.get("previous"), 40)
    target = _hex(document.get("target"), 40)
    started = document.get("started")
    deadline = document.get("deadline")
    trial_id = str(document["trial_id"])
    trial_root_raw = document.get("trial_root")
    if (
        isinstance(started, bool)
        or isinstance(deadline, bool)
        or not isinstance(started, (int, float))
        or not isinstance(deadline, (int, float))
        or not math.isfinite(float(started))
        or not math.isfinite(float(deadline))
        or float(started) < 0
        or float(deadline) <= float(started)
        or not isinstance(trial_root_raw, str)
    ):
        raise WindowsLifecycleError("windows_ota_state_invalid")
    trial_root = Path(trial_root_raw).resolve(strict=False)
    ota_root = (data_root / "ota").resolve(strict=False)
    if trial_root.parent != ota_root or trial_root.name != trial_id:
        raise WindowsLifecycleError("windows_ota_state_invalid")
    document["previous"] = previous
    document["target"] = target
    document["trial_root"] = str(trial_root)
    return document


def release_pending_update(data_root: Path) -> None:
    document = _pending_document(data_root)
    if document is None:
        raise WindowsLifecycleError("windows_ota_state_missing")
    previous = str(document["previous"])
    target = str(document["target"])
    if running_windows_release() != previous:
        raise WindowsLifecycleError("windows_ota_release_state_changed")
    trial_root = Path(str(document["trial_root"]))
    go = trial_root / "go.json"
    expected = {"trial_id": document["trial_id"], "target": target}
    if go.exists() or go.is_symlink():
        try:
            if go.is_symlink() or json.loads(go.read_text(encoding="utf-8")) != expected:
                raise WindowsLifecycleError("windows_ota_go_conflict")
            if os.name == "nt":
                verify_identity_file(go)
            return
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise WindowsLifecycleError("windows_ota_go_conflict") from exc
    with go.open("x", encoding="utf-8") as handle:
        handle.write(json.dumps(expected, sort_keys=True, separators=(",", ":")) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    protect_identity_file(go)


def confirm_pending_update(data_root: Path) -> bool:
    document = _pending_document(data_root)
    if document is None:
        return False
    running = running_windows_release()
    target = str(document["target"])
    if running != target:
        raise WindowsLifecycleError("windows_ota_target_mismatch")
    trial_root = Path(str(document["trial_root"]))
    confirm = trial_root / "confirmed.json"
    expected = {"trial_id": document["trial_id"], "release_id": target}
    if confirm.exists() or confirm.is_symlink():
        try:
            if confirm.is_symlink() or json.loads(confirm.read_text(encoding="utf-8")) != expected:
                raise WindowsLifecycleError("windows_ota_confirmation_conflict")
            if os.name == "nt":
                verify_identity_file(confirm)
            return True
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise WindowsLifecycleError("windows_ota_confirmation_conflict") from exc
    with confirm.open("x", encoding="utf-8") as handle:
        handle.write(
            json.dumps(expected, sort_keys=True, separators=(",", ":")) + "\n"
        )
        handle.flush()
        os.fsync(handle.fileno())
    protect_identity_file(confirm)
    return True


class WindowsLifecycleController:
    def __init__(self, *, data_root: Path, hub_ws_url: str) -> None:
        self.data_root = Path(data_root)
        self.hub_ws_url = hub_ws_url

    async def stage(
        self, release_id: str, archive_sha256: str, download: LifecycleDownloadV1
    ) -> str:
        return await prepare_windows_update(
            release_id,
            archive_sha256,
            download,
            hub_ws_url=self.hub_ws_url,
            data_root=self.data_root,
        )

    async def start_pending(self) -> None:
        await asyncio.to_thread(release_pending_update, self.data_root)

    async def confirm_current(self) -> bool:
        return await asyncio.to_thread(confirm_pending_update, self.data_root)
