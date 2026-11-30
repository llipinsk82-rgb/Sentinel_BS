from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import time
from pathlib import Path
from typing import Any

from .config import ConfigManager
from .executor import ExecutionResult, ExecutionStatus, OperationExecutor, OperationRequest

DEFAULT_SOCKET_PATH = Path("/run/sentinel-bs/privileged.sock")
DEFAULT_CONFIG_PATH = Path("/etc/sentinel-bs/config.yaml")
MAX_REQUEST_BYTES = 1024 * 1024
MAX_RESPONSE_BYTES = 1024 * 1024


def _result_payload(result: ExecutionResult) -> dict[str, Any]:
    return {
        "status": result.status.value,
        "exit_code": result.exit_code,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "truncated": result.truncated,
        "duration_ms": result.duration_ms,
        "error_code": result.error_code,
    }


def _result_from_payload(payload: dict[str, Any]) -> ExecutionResult:
    return ExecutionResult(
        status=ExecutionStatus(str(payload["status"])),
        exit_code=payload.get("exit_code"),
        stdout=str(payload.get("stdout", "")),
        stderr=str(payload.get("stderr", "")),
        truncated=bool(payload.get("truncated", False)),
        duration_ms=int(payload.get("duration_ms", 0)),
        error_code=(str(payload["error_code"]) if payload.get("error_code") else None),
    )


def _failure(error_code: str, *, stderr: str = "", started: float | None = None) -> ExecutionResult:
    duration = 0 if started is None else max(0, int((time.monotonic() - started) * 1000))
    return ExecutionResult(
        status=ExecutionStatus.FAILED,
        exit_code=None,
        stdout="",
        stderr=stderr,
        truncated=False,
        duration_ms=duration,
        error_code=error_code,
    )


class UnixPrivilegedClient:
    def __init__(self, socket_path: str | Path = DEFAULT_SOCKET_PATH) -> None:
        self.socket_path = Path(socket_path)

    async def execute(self, request: OperationRequest) -> ExecutionResult:
        started = time.monotonic()
        if os.name == "nt":
            return _failure("privileged_helper_unavailable", started=started)
        try:
            encoded = (
                json.dumps(
                    {
                        "operation": request.operation,
                        "args": request.args,
                        "timeout_seconds": request.timeout_seconds,
                    },
                    separators=(",", ":"),
                    ensure_ascii=False,
                ).encode("utf-8")
                + b"\n"
            )
        except (TypeError, ValueError):
            return _failure("invalid_request", started=started)
        if len(encoded) > MAX_REQUEST_BYTES:
            return _failure("request_too_large", started=started)

        try:
            reader, writer = await asyncio.open_unix_connection(
                str(self.socket_path), limit=MAX_RESPONSE_BYTES + 1024
            )
        except OSError:
            return _failure("privileged_helper_unavailable", started=started)

        try:
            writer.write(encoded)
            await writer.drain()
            response = await asyncio.wait_for(reader.readline(), timeout=10)
            if not response or len(response) > MAX_RESPONSE_BYTES:
                return _failure("invalid_helper_response", started=started)
            payload = json.loads(response)
            if not isinstance(payload, dict):
                return _failure("invalid_helper_response", started=started)
            return _result_from_payload(payload)
        except (TimeoutError, json.JSONDecodeError, KeyError, TypeError, ValueError, OSError):
            return _failure("invalid_helper_response", started=started)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


async def _execute_root_request(raw: bytes, config_path: Path) -> ExecutionResult:
    started = time.monotonic()
    if len(raw) > MAX_REQUEST_BYTES:
        return _failure("request_too_large", started=started)
    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("request must be an object")
        operation = payload.get("operation")
        args = payload.get("args")
        timeout = payload.get("timeout_seconds")
        if not isinstance(operation, str) or not isinstance(args, dict):
            raise ValueError("invalid operation request")
        request = OperationRequest(operation=operation, args=args, timeout_seconds=timeout)
        policy = ConfigManager(config_path).load().policy
    except Exception:
        return _failure("invalid_request", started=started)

    # Defense in depth: even a direct socket client cannot choose a config or
    # execution context. The root-owned policy is reloaded for every request.
    executor = OperationExecutor(policy, execution_context="privileged")
    return await executor.execute(request)


async def serve_privileged_socket(
    *,
    socket_path: str | Path,
    config_path: str | Path,
    inherited_socket: socket.socket | None = None,
) -> asyncio.AbstractServer:
    if os.name == "nt":
        raise RuntimeError("Unix privileged helper is not supported on Windows")
    config = Path(config_path)

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await reader.readline()
            if len(raw) > MAX_REQUEST_BYTES:
                result = _failure("request_too_large")
            elif not raw.endswith(b"\n"):
                result = _failure("invalid_request")
            else:
                result = await _execute_root_request(raw[:-1], config)
            encoded = json.dumps(
                _result_payload(result), separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8") + b"\n"
            if len(encoded) > MAX_RESPONSE_BYTES:
                encoded = json.dumps(
                    _result_payload(_failure("response_too_large")),
                    separators=(",", ":"),
                ).encode("utf-8") + b"\n"
            writer.write(encoded)
            await writer.drain()
        except (ConnectionError, OSError, ValueError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    if inherited_socket is not None:
        inherited_socket.setblocking(False)
        return await asyncio.start_unix_server(
            handle,
            sock=inherited_socket,
            limit=MAX_REQUEST_BYTES + 1024,
        )

    target = Path(socket_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() or target.is_socket():
        target.unlink()
    return await asyncio.start_unix_server(
        handle,
        path=str(target),
        limit=MAX_REQUEST_BYTES + 1024,
    )


def _systemd_inherited_socket() -> socket.socket | None:
    try:
        listen_pid = int(os.environ.get("LISTEN_PID", "0"))
        listen_fds = int(os.environ.get("LISTEN_FDS", "0"))
    except ValueError:
        return None
    if listen_pid != os.getpid() or listen_fds < 1:
        return None
    inherited = socket.fromfd(3, socket.AF_UNIX, socket.SOCK_STREAM)
    inherited.set_inheritable(False)
    return inherited


async def _run_server(socket_path: Path) -> None:
    inherited = _systemd_inherited_socket()
    server = await serve_privileged_socket(
        socket_path=socket_path,
        config_path=DEFAULT_CONFIG_PATH,
        inherited_socket=inherited,
    )
    async with server:
        await server.serve_forever()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel-bs-privileged")
    parser.add_argument(
        "--socket-path",
        type=Path,
        default=DEFAULT_SOCKET_PATH,
        help="standalone socket path; systemd socket activation ignores this",
    )
    return parser


def main() -> None:
    args = build_parser().parse_args()
    try:
        asyncio.run(_run_server(args.socket_path))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
