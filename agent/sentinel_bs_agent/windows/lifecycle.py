"""Explicit LocalSystem-only OTA via the existing verified Windows installer."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from uuid import uuid4
import zipfile

from sentinel_bs_shared.lifecycle import LifecycleDownloadV1
from sentinel_bs_shared.windows_package import read_windows_package
from ..lifecycle_download import fetch_package, origin_from_ws
from ..lifecycle_update import LifecycleUpdateError
from .policy import validate_local_windows_path
from .reconnect_guard import managed_root
from .telemetry import running_windows_release
from .windows_acl import verify_admin_storage


class WindowsOTAError(RuntimeError):
    pass


def _hex(value, count):
    return isinstance(value,str) and re.fullmatch(r"[0-9a-f]{%d}" % count,value) is not None


def _context(config_path, ws, *, allow_pending_target=False):
    root = managed_root(config_path)
    origin = origin_from_ws(ws)
    running = running_windows_release()
    if not _hex(running,40):
        raise PermissionError("unknown installed release")
    app = Path(os.environ["ProgramFiles"]) / "SentinelBS"
    validate_local_windows_path(app)
    verify_admin_storage(app,directory=True)
    if Path(sys.executable).resolve() != (app/"releases"/running/"runtime/python.exe").resolve():
        raise PermissionError("not the managed installed runtime")
    state_path=root/"install-state.json"
    validate_local_windows_path(state_path)
    verify_admin_storage(state_path,inherited=True)
    with state_path.open("rb") as stream:
        raw=stream.read(65537)
    if len(raw)>65536:
        raise ValueError("invalid install state")
    state=json.loads(raw.decode("utf-8-sig"))
    if state["account"] != "LocalSystem" or state["ws"] != ws:
        raise PermissionError("managed service state mismatch")
    if state["active"]["id"] != running:
        if not allow_pending_target:
            raise PermissionError("managed service state mismatch")
        marker=root/".ota-reconnect.json"
        validate_local_windows_path(marker)
        verify_admin_storage(marker)
        with marker.open("rb") as stream:
            pending=json.loads(stream.read(4097))
        if pending.get("target")!=running or not _hex(pending.get("nonce"),32):
            raise PermissionError("managed service state mismatch")
    return root,origin,running


def available(config_path, ws):
    try:
        _context(config_path,ws,allow_pending_target=True)
        return True
    except (OSError,ValueError,TypeError,KeyError):
        return False


def _quote(value):
    return "'" + str(value).replace("'","''") + "'"


def _powershell():
    path=Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
    validate_local_windows_path(path,deny_hardlinks=False)
    if not path.is_file():
        raise WindowsOTAError("windows_handoff_unavailable")
    return path


def _queue_task(worker, task_name):
    exe=_powershell()
    # A single fixed task with no recurring trigger. Never overwrite another
    # task, invoke arbitrary commands from the Hub, or embed a credential.
    arg='-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+str(worker)+'"'
    script=f"""
$ErrorActionPreference='Stop'
try {{
  $action=New-ScheduledTaskAction -Execute {_quote(exe)} -Argument {_quote(arg)}
  $settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  Register-ScheduledTask -TaskName {_quote(task_name)} -Action $action -Settings $settings -User 'SYSTEM' -RunLevel Highest | Out-Null
}} catch {{ exit 20 }}
try {{ Start-ScheduledTask -TaskName {_quote(task_name)}; exit 0 }}
catch {{ exit 21 }}
"""
    encoded=base64.b64encode(script.encode("utf-16le")).decode("ascii")
    try:
        result=subprocess.run([str(exe),"-NoProfile","-NonInteractive","-EncodedCommand",encoded],
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
    except (OSError,subprocess.SubprocessError):
        raise WindowsOTAError("windows_handoff_unknown") from None
    if result.returncode==20:
        raise WindowsOTAError("windows_handoff_unavailable")
    if result.returncode!=0:
        raise WindowsOTAError("windows_handoff_unknown")


def _worker_text(stage,active,nonce,task_name,release,sha,installer_sha):
    return f"""
$ErrorActionPreference='Stop'
$stage={_quote(stage)}
$active={_quote(active)}
$nonce={_quote(nonce)}
$task={_quote(task_name)}
$rc=1
try {{
    # Give the old agent time to publish its queued-handoff result.
    Start-Sleep -Seconds 5
    if ((Get-FileHash -LiteralPath (Join-Path $stage 'agent.zip') -Algorithm SHA256).Hash -ne '{sha}' -or
        (Get-FileHash -LiteralPath (Join-Path $stage 'install_windows.ps1') -Algorithm SHA256).Hash -ne '{installer_sha}') {{
        throw 'Staged OTA payload changed'
    }}
    & (Join-Path $stage 'install_windows.ps1') -Action Upgrade -ExpectedReleaseId '{release}' -RequireReconnect -Bundle (Join-Path $stage 'agent.zip') -SHA256 '{sha}' *> (Join-Path $stage 'result.log')
    $rc=0
}} catch {{
    'Upgrade failed; inspect SCM and reconnect guard' | Add-Content -LiteralPath (Join-Path $stage 'result.log')
}} finally {{
    $guard=Join-Path (Split-Path -Parent $active) '.ota-reconnect.json'
    # Preserve all evidence and the active lock if the installer could not
    # restore the old service; no second OTA while this state is unresolved.
    if (-not (Test-Path -LiteralPath $guard)) {{
        if ((Test-Path -LiteralPath $active -PathType Leaf) -and [IO.File]::ReadAllText($active) -ceq $nonce) {{
            foreach ($file in @('agent.zip','install_windows.ps1')) {{
                Remove-Item -LiteralPath (Join-Path $stage $file) -Force -ErrorAction SilentlyContinue
            }}
            Remove-Item -LiteralPath $active -Force
        }}
    }}
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
}}
exit $rc
"""


def _check_target(bundle,release):
    try:
        with zipfile.ZipFile(bundle) as archive:
            if archive.namelist().count("release.json")!=1:
                raise ValueError("missing release")
            info=archive.getinfo("release.json")
            if not 0<info.file_size<=16*1024*1024:
                raise ValueError("bad manifest")
            data=json.loads(archive.read(info))
            if data["platform"]!="windows-x86_64" or data["release_id"]!=release:
                raise ValueError("wrong release")
    except (OSError,ValueError,TypeError,KeyError,zipfile.BadZipFile):
        raise WindowsOTAError("release_id_mismatch") from None


def stage_update(args, *, config_path, ws):
    if set(args)!={"release_id","archive_sha256","download"}:
        raise WindowsOTAError("invalid_update_request")
    release,sha=args["release_id"],args["archive_sha256"]
    if not _hex(release,40) or not _hex(sha,64):
        raise WindowsOTAError("invalid_update_request")
    try:
        grant=LifecycleDownloadV1.model_validate(args["download"])
        root,origin,running=_context(config_path,ws)
    except (OSError,ValueError,TypeError,KeyError):
        raise WindowsOTAError("windows_handoff_unavailable") from None
    if grant.origin!=origin:
        raise WindowsOTAError("download_origin_denied")
    if release==running:
        raise WindowsOTAError("invalid_update_request")
    active=root/".ota-active"
    nonce=uuid4().hex
    validate_local_windows_path(active)
    if (root/".ota-reconnect.json").exists():
        raise WindowsOTAError("rollback_guard_pending")
    try:
        with active.open("x",encoding="ascii") as stream:
            stream.write(nonce)
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        raise WindowsOTAError("rollback_guard_pending") from None
    stage=None
    uncertain=False
    scheduled=False
    try:
        stage=Path(tempfile.mkdtemp(prefix=".ota-stage-",dir=root))
        outer=stage/"package.zip"
        bundle=stage/"agent.zip"
        installer=stage/"install_windows.ps1"
        fetch_package(grant,outer,platform="windows")
        with bundle.open("xb") as raw, installer.open("xb") as script:
            actual,installer_sha=read_windows_package(outer,grant.package_sha256,bundle_sink=raw,installer_sink=script)
            for stream in (raw,script):
                stream.flush()
                os.fsync(stream.fileno())
        if actual!=sha:
            raise WindowsOTAError("archive_hash_mismatch")
        _check_target(bundle,release)
        outer.unlink()
        task_name="SentinelBS-OTA-"+nonce
        worker=stage/"run-upgrade.ps1"
        worker.write_text(_worker_text(stage,active,nonce,task_name,release,sha,installer_sha),encoding="utf-8")
        try:
            _queue_task(worker,task_name)
            scheduled=True
        except WindowsOTAError as exc:
            uncertain=str(exc)=="windows_handoff_unknown"
            raise
        return release
    except LifecycleUpdateError as exc:
        raise WindowsOTAError(str(exc)) from None
    except (OSError,ValueError,TypeError,KeyError):
        raise WindowsOTAError("download_layout_invalid") from None
    finally:
        # Successful scheduling transfers ownership of these files to the
        # independent task; it removes the lock only after success/rollback.
        if not scheduled and not uncertain:
            try:
                if stage is not None:
                    shutil.rmtree(stage)
                if active.is_file() and active.read_text(encoding="ascii")==nonce:
                    active.unlink()
            except OSError:
                # Preserve the lock on an uncertain cleanup rather than
                # pretending another update is safe.
                pass
