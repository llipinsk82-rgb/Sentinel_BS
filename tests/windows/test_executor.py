import asyncio
import json
import os
import sys
from pathlib import Path

import pytest

from sentinel_bs_agent.windows.config import ConfigManager
from sentinel_bs_agent.windows.executor import ExecutionStatus, OperationExecutor, OperationRequest


pytestmark = pytest.mark.usefixtures("developer_python_acl")

def _policy(tmp_path: Path, *, output: int = 4096, timeout: int = 10):
    root = tmp_path / "root"
    root.mkdir(exist_ok=True)
    config = tmp_path / "config.yaml"
    config.write_text(
        f"""
allowed_commands:
  - {sys.executable if os.name == 'nt' else Path(sys.executable).name}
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
async def test_versioned_utf8_file_ranges_and_change_detection(tmp_path):
    policy, root = _policy(tmp_path)
    target = root / "unicode.txt"
    target.write_text("ż🙂abc\n", encoding="utf-8")
    executor = OperationExecutor(policy)
    first = await executor.execute(OperationRequest("read", {"path": str(target), "byte_offset": 0, "max_bytes": 5}))
    assert first.status is ExecutionStatus.SUCCESS
    page = json.loads(first.stdout)
    assert page["content"] == "ż" and page["next_offset"] == 2
    second = await executor.execute(OperationRequest("read", {"path": str(target), "byte_offset": 2,
                                                    "max_bytes": 6, "file_version": page["file_version"]}))
    assert json.loads(second.stdout)["content"].startswith("🙂")
    target.write_text("changed", encoding="utf-8")
    stale = await executor.execute(OperationRequest("read", {"path": str(target), "byte_offset": 2,
                                                   "max_bytes": 6, "file_version": page["file_version"]}))
    assert stale.status is ExecutionStatus.FAILED and stale.error_code == "file_changed"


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
    if os.name == "nt":
        assert seen[0][0] == sys._base_executable
        assert seen[0][1:4] == ["-I", "-B", "-S"]
        assert Path(seen[0][4]).name == "windows_services.py"
        assert seen[0][-2:] == ["status", "demo.service"]
    else:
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
    policy, root = _policy(tmp_path, timeout=15)
    started = root / "child-started"
    survived = root / "child-survived"
    release = root / "child-release"
    child = (
        "import pathlib,sys,time;"
        "pathlib.Path(sys.argv[1]).touch();"
        "exec(\"while not pathlib.Path(sys.argv[3]).exists(): time.sleep(0.02)\");"
        "pathlib.Path(sys.argv[2]).touch()"
    )
    parent = "import subprocess,sys; subprocess.run(sys.argv[1:], check=True)"
    task = asyncio.create_task(OperationExecutor(policy).execute(
        OperationRequest(
            "exec",
            {"argv": [
                sys.executable, "-c", parent, sys.executable, "-c", child,
                str(started), str(survived), str(release),
            ]},
            timeout_seconds=6 if not cancel else 15,
        )
    ))
    try:
        async with asyncio.timeout(5):
            while not started.exists():
                await asyncio.sleep(0.02)
        if cancel:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        else:
            assert (await task).status is ExecutionStatus.TIMED_OUT
        release.touch()
        await asyncio.sleep(2)
        assert not survived.exists(), "descendant survived process termination"
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@pytest.mark.skipif(os.name != "nt", reason="Windows SCM regression")
@pytest.mark.asyncio
async def test_windows_native_service_status_and_policy(tmp_path) -> None:
    config = tmp_path / "config.yaml"
    config.write_text("""
services:
  eventlog:
    unit: EventLog
    actions: [status, is-active]
features:
  services: true
""", encoding="utf-8")
    executor = OperationExecutor(ConfigManager(config).load().policy)
    status = await executor.execute(OperationRequest(
        "service", {"service": "eventlog", "action": "status"}, timeout_seconds=10))
    assert status.status is ExecutionStatus.SUCCESS, status.stderr
    assert status.stdout.strip() == "running"
    active = await executor.execute(OperationRequest(
        "service", {"service": "eventlog", "action": "is-active"}, timeout_seconds=10))
    assert active.status is ExecutionStatus.SUCCESS, active.stderr
    denied = await executor.execute(OperationRequest(
        "service", {"service": "eventlog", "action": "restart"}))
    assert denied.error_code == "policy_denied"


@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell regression")
@pytest.mark.asyncio
async def test_windows_powershell_stdin_script(tmp_path) -> None:
    config = tmp_path / "config.yaml"
    config.write_text("""
allowed_commands:
  - powershell.exe
features:
  script_run: true
""", encoding="utf-8")
    executor = OperationExecutor(ConfigManager(config).load().policy)
    result = await executor.execute(OperationRequest("script_run", {
        "interpreter": "powershell.exe", "content": "Write-Output 'ps-ok'; exit 0\n",
    }, timeout_seconds=15))
    assert result.status is ExecutionStatus.SUCCESS, result.stderr
    assert "ps-ok" in result.stdout


@pytest.mark.asyncio
async def test_windows_lifecycle_update_routes_only_verified_download_args(tmp_path) -> None:
    config = tmp_path / "lifecycle.yaml"
    config.write_text("features:\n  lifecycle_update: true\n", encoding="utf-8")
    policy = ConfigManager(config).load().policy
    calls = []

    class Lifecycle:
        async def stage(self, release_id, archive_sha256, download):
            calls.append((release_id, archive_sha256, download.origin))
            return release_id

    executor = OperationExecutor(policy, lifecycle_client=Lifecycle())
    result = await executor.execute(OperationRequest("lifecycle_update", {
        "release_id": "a" * 40,
        "archive_sha256": "b" * 64,
        "download": {
            "origin": "https://agents.example",
            "package_sha256": "c" * 64,
            "ticket": "123." + "d" * 64,
        },
    }, timeout_seconds=120))
    assert result.status is ExecutionStatus.SUCCESS
    assert calls == [("a" * 40, "b" * 64, "https://agents.example")]

    denied = await executor.execute(OperationRequest("lifecycle_update", {
        "release_id": "a" * 40,
        "archive_sha256": "b" * 64,
    }))
    assert denied.status is ExecutionStatus.FAILED
    assert denied.error_code == "invalid_request"
