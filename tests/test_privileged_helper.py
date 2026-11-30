import asyncio
import json
import os
from pathlib import Path

import pytest

from sentinel_bs_agent.executor import ExecutionStatus, OperationRequest
from sentinel_bs_agent.privileged import (
    MAX_REQUEST_BYTES,
    UnixPrivilegedClient,
    serve_privileged_socket,
)


def _config(path: Path) -> None:
    path.write_text(
        """
allowed_commands:
  - command: echo
    allowed_subcommands: [root]
    privileged: true
  - printf
services:
  app:
    unit: app.service
    actions: [status]
    privileged: true
features:
  exec: true
  script_run: true
  services: true
""",
        encoding="utf-8",
    )


@pytest.mark.skipif(os.name == "nt", reason="Unix socket transport; Linux-only")
@pytest.mark.asyncio
async def test_real_unix_helper_allows_only_privileged_rules(tmp_path) -> None:
    config = tmp_path / "config.yaml"
    socket_path = tmp_path / "helper.sock"
    _config(config)
    server = await serve_privileged_socket(socket_path=socket_path, config_path=config)
    client = UnixPrivilegedClient(socket_path)

    try:
        privileged = await client.execute(
            OperationRequest("exec", {"argv": ["echo", "root"]}, timeout_seconds=1)
        )
        non_privileged = await client.execute(
            OperationRequest("exec", {"argv": ["printf", "no"]}, timeout_seconds=1)
        )
        root_script = await client.execute(
            OperationRequest(
                "script_run",
                {"interpreter": "printf", "content": "no"},
                timeout_seconds=1,
            )
        )
    finally:
        server.close()
        await server.wait_closed()

    assert privileged.status is ExecutionStatus.SUCCESS
    assert privileged.stdout == "root\n"
    assert non_privileged.error_code == "policy_denied"
    assert root_script.error_code == "policy_denied"


@pytest.mark.skipif(os.name == "nt", reason="Unix socket transport; Linux-only")
@pytest.mark.asyncio
async def test_helper_rejects_oversized_request_without_crashing(tmp_path) -> None:
    config = tmp_path / "config.yaml"
    socket_path = tmp_path / "helper.sock"
    _config(config)
    server = await serve_privileged_socket(socket_path=socket_path, config_path=config)

    try:
        reader, writer = await asyncio.open_unix_connection(socket_path)
        writer.write(b"{" + b"x" * MAX_REQUEST_BYTES + b"}\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.readline(), timeout=2)
        writer.close()
        await writer.wait_closed()
    finally:
        server.close()
        await server.wait_closed()

    payload = json.loads(response)
    assert payload["status"] == "failed"
    assert payload["error_code"] == "request_too_large"


@pytest.mark.asyncio
async def test_client_returns_controlled_failure_when_socket_missing(tmp_path) -> None:
    client = UnixPrivilegedClient(tmp_path / "missing.sock")
    result = await client.execute(
        OperationRequest("exec", {"argv": ["echo", "root"]}, timeout_seconds=1)
    )
    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "privileged_helper_unavailable"


@pytest.mark.skipif(os.name != "nt", reason="Windows fail-closed regression")
@pytest.mark.asyncio
async def test_windows_rejects_unix_privileged_server(tmp_path) -> None:
    with pytest.raises(RuntimeError, match="not supported on Windows"):
        await serve_privileged_socket(socket_path=tmp_path / "helper.sock",
                                      config_path=tmp_path / "config.yaml")
