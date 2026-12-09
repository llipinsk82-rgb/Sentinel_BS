import asyncio
import os
import sys
from pathlib import Path

import pytest
from websockets.asyncio.server import serve

from sentinel_bs_agent.windows.config import ConfigManager
from sentinel_bs_agent.windows.executor import (
    ExecutionResult,
    ExecutionStatus,
    OperationExecutor,
    OperationRequest,
    _normalize_windows_command_result,
)
from sentinel_bs_agent.windows.identity import AgentIdentityFile
from sentinel_bs_agent.windows.job_runner import AgentJobRunner
from sentinel_bs_agent.windows.runtime import AgentRuntime
from sentinel_bs_shared.protocol import (
    Envelope,
    JobDispatchPayload,
    JobResultPayload,
    MessageType,
)


pytestmark = pytest.mark.usefixtures("developer_python_acl")


def _dispatch(job_id: str, operation: str = "exec", args=None, timeout: float = 5.0) -> Envelope:
    payload = JobDispatchPayload(
        operation=operation,
        args=args or {"argv": ["echo", "ok"]},
        timeout_seconds=timeout,
    )
    return Envelope.new(
        MessageType.JOB_DISPATCH,
        host_id="host-1",
        job_id=job_id,
        payload=payload.model_dump(),
    )


class CountingExecutor:
    def __init__(self, delay: float = 0.0) -> None:
        self.calls = 0
        self.active = 0
        self.max_active = 0
        self.delay = delay

    async def execute(self, request):
        self.calls += 1
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        try:
            if self.delay:
                await asyncio.sleep(self.delay)
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout="ok\n",
                stderr="",
                truncated=False,
                duration_ms=1,
            )
        finally:
            self.active -= 1


@pytest.mark.parametrize("code", range(0, 8))
def test_robocopy_nonfatal_exit_codes_are_success(code: int) -> None:
    original = ExecutionResult(
        status=ExecutionStatus.FAILED if code else ExecutionStatus.SUCCESS,
        exit_code=code,
        stdout="robocopy output",
        stderr="",
        truncated=False,
        duration_ms=5,
        error_code=None if code == 0 else "exit_nonzero",
    )
    result = _normalize_windows_command_result(
        [r"C:\Windows\System32\Robocopy.exe", "src", "dst"],
        original,
    )
    assert result.status is ExecutionStatus.SUCCESS
    assert result.exit_code == code
    assert result.error_code is None


@pytest.mark.parametrize("code", [8, 16])
def test_robocopy_failure_exit_codes_remain_failed(code: int) -> None:
    original = ExecutionResult(
        status=ExecutionStatus.FAILED,
        exit_code=code,
        stdout="",
        stderr="copy error",
        truncated=False,
        duration_ms=5,
        error_code="exit_nonzero",
    )
    result = _normalize_windows_command_result(
        [r"C:\Windows\System32\Robocopy.exe", "src", "dst"],
        original,
    )
    assert result is original
    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "exit_nonzero"


@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell regression")
@pytest.mark.asyncio
async def test_powershell_script_run_executes_multiline_block_as_one_script(tmp_path) -> None:
    config = tmp_path / "config.yaml"
    config.write_text(
        """
allowed_commands:
  - powershell.exe
features:
  script_run: true
limits:
  max_timeout_seconds: 10
  max_output_bytes: 4096
  max_read_bytes: 4096
  max_write_bytes: 4096
  max_parallel_jobs: 1
  job_cache_size: 8
""",
        encoding="utf-8",
    )
    policy = ConfigManager(config).load().policy
    result = await OperationExecutor(policy).execute(
        OperationRequest(
            "script_run",
            {
                "interpreter": "powershell.exe",
                "content": (
                    "$x=1\n"
                    "if($x -eq 1){\n"
                    "  Write-Output 'BLOCK_OK'\n"
                    "}\n"
                    "Write-Output 'DONE'\n"
                    "exit 7\n"
                ),
            },
            timeout_seconds=5,
        )
    )
    assert result.status is ExecutionStatus.FAILED
    assert result.exit_code == 7
    assert result.error_code == "exit_nonzero"
    assert "BLOCK_OK" in result.stdout
    assert "DONE" in result.stdout


@pytest.mark.asyncio
async def test_duplicate_job_id_returns_cached_result_without_reexecution() -> None:
    executor = CountingExecutor()
    runner = AgentJobRunner(executor, max_parallel=2, cache_size=8)
    sent = []

    async def send(message: Envelope) -> None:
        sent.append(message)

    await runner.handle_dispatch(_dispatch("job-1"), send)
    await runner.handle_dispatch(_dispatch("job-1"), send)

    assert executor.calls == 1
    assert [message.message_type for message in sent] == [
        MessageType.JOB_ACK,
        MessageType.JOB_RESULT,
        MessageType.JOB_RESULT,
    ]
    assert JobResultPayload.model_validate(sent[-1].payload).status == "success"


@pytest.mark.asyncio
async def test_job_runner_enforces_parallel_limit() -> None:
    executor = CountingExecutor(delay=0.04)
    runner = AgentJobRunner(executor, max_parallel=2, cache_size=8)

    async def send(message: Envelope) -> None:
        return None

    await asyncio.gather(
        *(runner.handle_dispatch(_dispatch(f"job-{idx}"), send) for idx in range(3))
    )
    assert executor.calls == 3
    assert executor.max_active == 2


@pytest.mark.asyncio
async def test_policy_swap_applies_to_next_job(tmp_path) -> None:
    config = tmp_path / "config.yaml"
    config.write_text(
        f"allowed_commands: [{sys.executable if os.name == 'nt' else Path(sys.executable).name}]\nfeatures:\n  exec: true\n",
        encoding="utf-8",
    )
    manager = ConfigManager(config)
    first = manager.load()
    runner = AgentJobRunner(OperationExecutor(first.policy), max_parallel=1, cache_size=8)
    sent = []

    async def send(message: Envelope) -> None:
        sent.append(message)

    args = {"argv": [sys.executable, "-c", "print('one')"]}
    await runner.handle_dispatch(_dispatch("job-1", args=args), send)

    config.write_text("allowed_commands: []\nfeatures:\n  exec: true\n", encoding="utf-8")
    second = manager.load()
    runner.set_policy(second.policy)
    await runner.handle_dispatch(_dispatch("job-2", args=args), send)

    results = [
        JobResultPayload.model_validate(message.payload)
        for message in sent
        if message.message_type is MessageType.JOB_RESULT
    ]
    assert results[0].status == "success"
    assert results[1].status == "failed"
    assert results[1].error_code == "policy_denied"


@pytest.mark.asyncio
async def test_runtime_heartbeats_while_job_is_running(tmp_path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"""
allowed_commands: [{sys.executable if os.name == 'nt' else Path(sys.executable).name}]
features:
  exec: true
  heartbeat: true
limits:
  max_timeout_seconds: 10
  max_output_bytes: 1024
  max_read_bytes: 1024
  max_write_bytes: 1024
  max_parallel_jobs: 1
  job_cache_size: 8
""",
        encoding="utf-8",
    )
    identity = AgentIdentityFile("host-1", "credential-1")
    stop = asyncio.Event()
    observed = []

    async def handler(websocket) -> None:
        hello = Envelope.model_validate_json(await websocket.recv())
        await websocket.send(
            Envelope.new(MessageType.PONG, host_id=hello.host_id).model_dump_json()
        )
        update = Envelope.model_validate_json(await websocket.recv())
        assert update.message_type is MessageType.CAPABILITIES_UPDATE
        await websocket.send(
            _dispatch(
                "job-slow",
                args={
                    "argv": [
                        sys.executable,
                        "-c",
                        "import time; time.sleep(0.15); print('done')",
                    ]
                },
            ).model_dump_json()
        )
        while True:
            message = Envelope.model_validate_json(await websocket.recv())
            observed.append(message.message_type)
            if message.message_type is MessageType.JOB_RESULT:
                assert message.payload["status"] == "success"
                stop.set()
                return

    async with serve(handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        runtime = AgentRuntime(
            identity=identity,
            hostname="os1.blackserv.eu",
            hub_ws_url=f"ws://127.0.0.1:{port}",
            config_manager=ConfigManager(config_path),
            heartbeat_interval=0.02,
            config_poll_interval=0.01,
            jitter_fn=lambda: 0.0,
        )
        await asyncio.wait_for(runtime.run(stop), timeout=10)

    assert MessageType.JOB_ACK in observed
    assert MessageType.HEARTBEAT in observed
    assert MessageType.JOB_RESULT in observed
    assert observed.index(MessageType.HEARTBEAT) < observed.index(MessageType.JOB_RESULT)

@pytest.mark.parametrize("status,error_code", [
    (ExecutionStatus.TIMED_OUT, "timeout"),
    (ExecutionStatus.FAILED, "execution_error"),
])
def test_robocopy_cannot_hide_non_exit_failure(status, error_code):
    original = ExecutionResult(
        status=status, exit_code=1, stdout="", stderr="", truncated=False,
        duration_ms=10, error_code=error_code,
    )
    assert _normalize_windows_command_result(
        [r"C:\Windows\System32\Robocopy.exe"], original
    ) is original
