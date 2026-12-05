"""Native Windows SCM operations, called only after local policy authorization."""
from __future__ import annotations

import ctypes
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import uuid
from ctypes import wintypes

_STOPPED, _START_PENDING, _STOP_PENDING, _RUNNING = 1, 2, 3, 4
_CONTINUE_PENDING, _PAUSE_PENDING, _PAUSED = 5, 6, 7
_PENDING = {_START_PENDING, _STOP_PENDING, _CONTINUE_PENDING, _PAUSE_PENDING}
_STATES = {
    1: "stopped", 2: "start_pending", 3: "stop_pending", 4: "running",
    5: "continue_pending", 6: "pause_pending", 7: "paused",
}
_D = wintypes.DWORD
_H = wintypes.HANDLE
_B = wintypes.BOOL


class _ServiceStatus(ctypes.Structure):
    _fields_ = [(name, _D) for name in (
        "service_type", "current_state", "controls_accepted", "win32_exit_code",
        "service_specific_exit_code", "check_point", "wait_hint",
    )]


def _check(result):
    if not result:
        raise ctypes.WinError(ctypes.get_last_error())
    return result


def _api():
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    api.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, _D]
    api.OpenSCManagerW.restype = _H
    api.OpenServiceW.argtypes = [_H, wintypes.LPCWSTR, _D]
    api.OpenServiceW.restype = _H
    api.CloseServiceHandle.argtypes = [_H]
    api.CloseServiceHandle.restype = _B
    api.QueryServiceStatus.argtypes = [_H, ctypes.POINTER(_ServiceStatus)]
    api.QueryServiceStatus.restype = _B
    api.StartServiceW.argtypes = [_H, _D, ctypes.c_void_p]
    api.StartServiceW.restype = _B
    api.ControlService.argtypes = [_H, _D, ctypes.POINTER(_ServiceStatus)]
    api.ControlService.restype = _B
    return api


def _queue_self_restart(name: str, *, data_root: Path | None = None) -> None:
    if name.casefold() != "sentinelbs":
        raise ValueError("deferred restart is reserved for SentinelBS")
    root = (
        Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "SentinelBS"
        if data_root is None
        else Path(data_root)
    )
    try:
        info = root.lstat()
    except OSError as exc:
        raise OSError("managed SentinelBS data root unavailable") from exc
    reparse = getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    if not stat.S_ISDIR(info.st_mode) or root.is_symlink() or reparse:
        raise OSError("managed SentinelBS data root invalid")
    token = uuid.uuid4().hex
    task_name = f"SentinelBS-Self-Restart-{token}"
    script = root / f".self-restart-{token}.ps1"
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    schtasks = system_root / "System32" / "schtasks.exe"
    powershell = system_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    body = fr"""#Requires -Version 5.1
#Requires -RunAsAdministrator
$ErrorActionPreference='Stop'
$TaskName='{task_name}'
$ServiceName='SentinelBS'
& "$env:SystemRoot\System32\schtasks.exe" /Delete /TN $TaskName /F | Out-Null
Start-Sleep -Seconds 5
$service=Get-Service -Name $ServiceName -ErrorAction Stop
try {{
  if ($service.Status -ne 'Stopped') {{
    Stop-Service -Name $ServiceName -Force -ErrorAction Stop
    $service.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(30))
  }}
}} finally {{
  $service=Get-Service -Name $ServiceName -ErrorAction Stop
  if ($service.Status -ne 'Running') {{
    Start-Service -Name $ServiceName -ErrorAction Stop
    $service.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(30))
  }}
}}
Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
"""
    try:
        with script.open("x", encoding="utf-8") as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        action = (
            f'"{powershell}" -NoLogo -NoProfile -NonInteractive '
            f'-ExecutionPolicy Bypass -File "{script}"'
        )
        created = subprocess.run(
            [
                str(schtasks), "/Create", "/TN", task_name, "/SC", "ONSTART",
                "/RU", "SYSTEM", "/RL", "HIGHEST", "/TR", action, "/F",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if created.returncode != 0:
            raise OSError("self-restart task creation failed")
        started = subprocess.run(
            [str(schtasks), "/Run", "/TN", task_name],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if started.returncode != 0:
            subprocess.run(
                [str(schtasks), "/Delete", "/TN", task_name, "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=15,
            )
            raise OSError("self-restart task start failed")
    except Exception:
        try:
            script.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def operate(action: str, name: str) -> int:
    if action not in {"status", "is-active", "start", "stop", "restart", "queue-restart"}:
        raise ValueError("unsupported Windows service action")
    if not name or len(name) > 256 or "/" in name or "\\" in name:
        raise ValueError("invalid Windows service name")
    if action == "queue-restart":
        _queue_self_restart(name)
        print("restart_queued")
        return 0
    api = _api()
    # Least access needed for the requested action. No service configuration rights.
    access = 0x0004  # SERVICE_QUERY_STATUS
    if action in {"start", "restart"}:
        access |= 0x0010
    if action in {"stop", "restart"}:
        access |= 0x0020
    manager = _check(api.OpenSCManagerW(None, None, 0x0001))
    try:
        service = _check(api.OpenServiceW(manager, name, access))
        try:
            def query() -> int:
                status = _ServiceStatus()
                _check(api.QueryServiceStatus(service, ctypes.byref(status)))
                return status.current_state

            def stable() -> int:
                state = query()
                while state in _PENDING:
                    time.sleep(0.1)
                    state = query()
                return state

            def stop() -> None:
                state = stable()
                if state != _STOPPED:
                    status = _ServiceStatus()
                    if not api.ControlService(service, 1, ctypes.byref(status)):
                        error = ctypes.get_last_error()
                        if error != 1062:  # ERROR_SERVICE_NOT_ACTIVE
                            raise ctypes.WinError(error)
                    if stable() != _STOPPED:
                        raise OSError("service did not stop")

            def start() -> None:
                state = stable()
                if state != _RUNNING:
                    if state != _STOPPED:
                        raise OSError("service is not in a startable state")
                    if not api.StartServiceW(service, 0, None):
                        error = ctypes.get_last_error()
                        if error != 1056:  # ERROR_SERVICE_ALREADY_RUNNING
                            raise ctypes.WinError(error)
                    if stable() != _RUNNING:
                        raise OSError("service did not start")

            if action in {"stop", "restart"}:
                stop()
            if action in {"start", "restart"}:
                start()
            state = query()
            print(_STATES.get(state, f"unknown_{state}"))
            return 3 if action == "is-active" and state != _RUNNING else 0
        finally:
            api.CloseServiceHandle(service)
    finally:
        api.CloseServiceHandle(manager)


def main() -> int:
    if os.name != "nt" or len(sys.argv) != 3:
        return 2
    try:
        return operate(sys.argv[1], sys.argv[2])
    except (OSError, ValueError) as exc:
        print(f"Windows SCM: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
