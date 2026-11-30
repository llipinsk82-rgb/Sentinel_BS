"""Windows Service Control Manager entry point for the native agent."""
from __future__ import annotations

import argparse
import asyncio
import ctypes
import logging
import os
import socket
import threading
from ctypes import wintypes
from logging.handlers import RotatingFileHandler
from pathlib import Path

from .config import ConfigManager
from .main import resolve_run_identity
from .runtime import AgentRuntime
from .windows_services import _ServiceStatus

_LOG = logging.getLogger("sentinel_bs_agent.windows_service")


async def run_worker(args, stopping: threading.Event, ready) -> None:
    config = ConfigManager(args.config_path)
    config.load()  # Reject an invalid configuration before reporting RUNNING.
    identity = resolve_run_identity(args.identity_path)
    runtime = AgentRuntime(
        identity=identity,
        hostname=socket.getfqdn(),
        hub_ws_url=args.hub_ws_url,
        config_manager=config,
    )
    stop = asyncio.Event()

    async def watch_stop() -> None:
        while not stopping.is_set():
            await asyncio.sleep(0.1)
        stop.set()

    ready()
    worker = asyncio.create_task(runtime.run(stop))
    watcher = asyncio.create_task(watch_stop())
    try:
        done, _ = await asyncio.wait({worker, watcher}, return_when=asyncio.FIRST_COMPLETED)
        if worker in done:
            worker.result()
            if not stopping.is_set():
                raise RuntimeError("agent worker stopped unexpectedly")
        else:
            try:
                await asyncio.wait_for(asyncio.shield(worker), timeout=5)
            except TimeoutError:
                worker.cancel()
                await asyncio.gather(worker, return_exceptions=True)
    finally:
        for task in (worker, watcher):
            if not task.done():
                task.cancel()
        await asyncio.gather(worker, watcher, return_exceptions=True)


def run_service(args) -> int:
    if os.name != "nt":
        raise RuntimeError("Windows SCM is required")
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    handler_type = ctypes.WINFUNCTYPE(
        wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p
    )
    service_main_type = ctypes.WINFUNCTYPE(
        None, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR)
    )

    class ServiceEntry(ctypes.Structure):
        _fields_ = [
            ("name", wintypes.LPWSTR),
            ("main", service_main_type),
        ]

    api.RegisterServiceCtrlHandlerExW.argtypes = [
        wintypes.LPCWSTR, handler_type, ctypes.c_void_p,
    ]
    api.RegisterServiceCtrlHandlerExW.restype = wintypes.HANDLE
    api.SetServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ServiceStatus)]
    api.SetServiceStatus.restype = wintypes.BOOL
    api.StartServiceCtrlDispatcherW.argtypes = [ctypes.POINTER(ServiceEntry)]
    api.StartServiceCtrlDispatcherW.restype = wintypes.BOOL

    stopping = threading.Event()
    lock = threading.RLock()
    status_handle = None
    current_state = 2  # START_PENDING
    checkpoint = 0
    exit_code = 1

    def report(state: int, error: int = 0) -> None:
        nonlocal current_state, checkpoint
        with lock:
            if status_handle is None:
                raise RuntimeError("SCM status handle unavailable")
            pending = state in {2, 3}
            checkpoint = checkpoint + 1 if pending else 0
            status = _ServiceStatus(
                0x10, state, 0x5 if state == 4 else 0,
                error, 0, checkpoint, 15000 if pending else 0,
            )
            if not api.SetServiceStatus(status_handle, ctypes.byref(status)):
                raise ctypes.WinError(ctypes.get_last_error())
            current_state = state

    @handler_type
    def handler(control, event_type, event_data, context):
        try:
            with lock:
                if control in {1, 5}:  # STOP / SHUTDOWN
                    if current_state == 4:
                        report(3)
                        stopping.set()
                    return 0
                if control == 4:  # INTERROGATE
                    return 0
                return 120  # ERROR_CALL_NOT_IMPLEMENTED
        except Exception:
            _LOG.error("SCM control handler failed")
            return 1

    @service_main_type
    def service_main(argc, argv):
        nonlocal status_handle, exit_code
        status_handle = api.RegisterServiceCtrlHandlerExW(args.service_name, handler, None)
        if not status_handle:
            _LOG.error("SCM handler registration failed")
            return
        error = 0
        try:
            report(2)
            asyncio.run(run_worker(args, stopping, lambda: report(4)))
            exit_code = 0
        except Exception as exc:
            # Do not print exception values: runtime errors may involve credentials.
            _LOG.error("Agent worker failed: %s", type(exc).__name__)
            error = 1
        finally:
            try:
                report(1, error)
            except Exception:
                _LOG.error("SCM stopped status failed")
                exit_code = 1

    entries = (ServiceEntry * 2)()
    entries[0].name = args.service_name
    entries[0].main = service_main
    if not api.StartServiceCtrlDispatcherW(entries):
        raise ctypes.WinError(ctypes.get_last_error())
    return exit_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel-bs-windows-service")
    parser.add_argument("--service-name", required=True)
    parser.add_argument("--identity-path", type=Path, required=True)
    parser.add_argument("--config-path", type=Path, required=True)
    parser.add_argument("--hub-ws-url", required=True)
    parser.add_argument("--log-path", type=Path, required=True)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if os.name != "nt":
        raise SystemExit("Windows SCM is required")
    args.log_path.parent.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(args.log_path, maxBytes=1_048_576, backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    _LOG.addHandler(handler)
    _LOG.setLevel(logging.INFO)
    try:
        return run_service(args)
    except OSError as exc:
        _LOG.error("SCM dispatcher failed: error=%s", getattr(exc, "winerror", None))
        return 1
    finally:
        _LOG.removeHandler(handler)
        handler.close()


if __name__ == "__main__":
    raise SystemExit(main())
