import asyncio
import os
import sys
from pathlib import Path

import pytest

from sentinel_bs_agent.config import ConfigManager
from sentinel_bs_agent.executor import ExecutionStatus, OperationExecutor, OperationRequest


def _policy(tmp_path: Path, *, output: int = 4096, timeout: int = 2):
    root = tmp_path / "root"
    root.mkdir(exist_ok=True)
    config = tmp_path / "config.yaml"
    config.write_text(
        f"""
allowed_commands:
  - {Path(sys.executable).name}
file_ops:
  paths:
    - path: {root}
      access: rw
services:
  demo:
    unit: demo.service
    actions: [status, restart]
features:
  exec: true
  script_run: true
  files: true
  services: true
  git: true
limits:
  max_timeout_seconds: {timeout}
  max_output_bytes: {output}
  max_read_bytes: 128
  max_write_bytes: 256
  max_parallel_jobs: 2
  job_cache_size: 16
""",
        encoding="utf-8",
    )
    return ConfigManager(config).load().policy, root


@pytest.mark.asyncio
async def test_exec_runs_argv_without_shell(tmp_path) -> None:
    policy, _ = _policy(tmp_path)
    executor = OperationExecutor(policy)
    result = await executor.execute(
        OperationRequest("exec", {"argv": [sys.executable, "-c", "print('ok')"]})
    )
    assert result.status is ExecutionStatus.SUCCESS
    assert result.exit_code == 0
    assert result.stdout == "ok" + os.linesep


@pytest.mark.asyncio
async def test_exec_denied_command_returns_policy_error(tmp_path) -> None:
    policy, _ = _policy(tmp_path)
    result = await OperationExecutor(policy).execute(
        OperationRequest("exec", {"argv": ["/bin/sh", "-c", "echo nope"]})
    )
    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "policy_denied"


@pytest.mark.asyncio
async def test_timeout_kills_process(tmp_path) -> None:
    policy, _ = _policy(tmp_path, timeout=1)
    result = await OperationExecutor(policy).execute(
        OperationRequest(
            "exec",
            {"argv": [sys.executable, "-c", "import time; time.sleep(1)"]},
            timeout_seconds=0.05,
        )
    )
    assert result.status is ExecutionStatus.TIMED_OUT
    assert result.error_code == "timeout"


@pytest.mark.asyncio
async def test_output_is_bounded_and_truncated(tmp_path) -> None:
    policy, _ = _policy(tmp_path, output=128)
    result = await OperationExecutor(policy).execute(
        OperationRequest(
            "exec",
            {"argv": [sys.executable, "-c", "print('x' * 4096)"]},
        )
    )
    assert result.status is ExecutionStatus.SUCCESS
    assert result.truncated is True
    assert len(result.stdout.encode()) + len(result.stderr.encode()) <= 128


@pytest.mark.asyncio
async def test_script_run_uses_authorized_interpreter(tmp_path) -> None:
    policy, _ = _policy(tmp_path)
    result = await OperationExecutor(policy).execute(
        OperationRequest(
            "script_run",
            {"interpreter": sys.executable, "content": "print('script-ok')\n"},
        )
    )
    assert result.status is ExecutionStatus.SUCCESS
    assert result.stdout == "script-ok" + os.linesep


@pytest.mark.asyncio
async def test_read_and_atomic_edit_are_scoped(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    executor = OperationExecutor(policy)
    target = root / "file.txt"

    write = await executor.execute(
        OperationRequest("edit", {"path": str(target), "mode": "write", "content": "alpha"})
    )
    assert write.status is ExecutionStatus.SUCCESS
    read = await executor.execute(OperationRequest("read", {"path": str(target)}))
    assert read.stdout == "alpha"

    replace = await executor.execute(
        OperationRequest(
            "edit",
            {"path": str(target), "mode": "replace", "old": "alpha", "content": "beta"},
        )
    )
    assert replace.status is ExecutionStatus.SUCCESS
    assert target.read_text() == "beta"

    denied = await executor.execute(
        OperationRequest("read", {"path": str(tmp_path / "outside.txt")})
    )
    assert denied.error_code == "policy_denied"


@pytest.mark.asyncio
async def test_service_uses_logical_mapping(tmp_path, monkeypatch) -> None:
    policy, _ = _policy(tmp_path)
    executor = OperationExecutor(policy)
    seen = []

    async def fake_run(argv, *, timeout_seconds, stdin=None):
        seen.append(argv)
        return executor._success_result(stdout="active\n", started_at=0.0)

    monkeypatch.setattr(executor, "_run_process", fake_run)
    result = await executor.execute(
        OperationRequest("service", {"service": "demo", "action": "status"})
    )
    assert result.status is ExecutionStatus.SUCCESS
    assert seen == [["systemctl", "status", "demo.service"]]


@pytest.mark.asyncio
async def test_git_supports_safe_actions_and_denies_dangerous(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    repo = root / "repo"
    repo.mkdir()
    proc = await asyncio.create_subprocess_exec("git", "-C", str(repo), "init", "-q")
    assert await proc.wait() == 0
    (repo / "a.txt").write_text("a")
    executor = OperationExecutor(policy)

    status = await executor.execute(
        OperationRequest("git", {"repo_path": str(repo), "action": "status"})
    )
    assert status.status is ExecutionStatus.SUCCESS
    assert "a.txt" in status.stdout

    denied = await executor.execute(
        OperationRequest("git", {"repo_path": str(repo), "action": "reset"})
    )
    assert denied.status is ExecutionStatus.FAILED
    assert denied.error_code == "policy_denied"


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel", [False, True])
async def test_termination_cleans_up_descendant_process(tmp_path, cancel) -> None:
    policy, root = _policy(tmp_path, timeout=5)
    started = root / "child-started"
    survived = root / "child-survived"
    child = (
        "import pathlib,sys,time;"
        "pathlib.Path(sys.argv[1]).touch();"
        "time.sleep(3);"
        "pathlib.Path(sys.argv[2]).touch()"
    )
    parent = "import subprocess,sys; subprocess.run(sys.argv[1:], check=True)"
    task = asyncio.create_task(OperationExecutor(policy).execute(
        OperationRequest(
            "exec",
            {"argv": [
                sys.executable, "-c", parent, sys.executable, "-c", child,
                str(started), str(survived),
            ]},
            timeout_seconds=2 if not cancel else 5,
        )
    ))
    try:
        async with asyncio.timeout(1.5):
            while not started.exists():
                await asyncio.sleep(0.02)
        if cancel:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        else:
            assert (await task).status is ExecutionStatus.TIMED_OUT
        await asyncio.sleep(3.1)
        assert not survived.exists(), "descendant survived process termination"
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
