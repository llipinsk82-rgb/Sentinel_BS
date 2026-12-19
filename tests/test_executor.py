import asyncio
import base64
import hashlib
import json
import os
import stat
import sys
import threading
from pathlib import Path

import pytest

from sentinel_bs_agent.config import ConfigManager
from sentinel_bs_agent.executor import ExecutionResult, ExecutionStatus, OperationExecutor, OperationRequest


def _policy(tmp_path: Path, *, output: int = 4096, timeout: int = 2):
    root = tmp_path / "root"
    root.mkdir(exist_ok=True)
    config = tmp_path / "config.yaml"
    config.write_text(
        f"""
allowed_commands:
  - {Path(sys.executable).name}
  - printf
  - sleep
file_ops:
  paths:
    - path: {root}
      access: rw
services:
  demo:
    unit: demo.service
    actions: [status, is-active, is-enabled, restart]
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
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    link = root / "link.txt"
    link.symlink_to(outside)
    denied = await executor.execute(OperationRequest("read", {"path": str(link), "byte_offset": 0, "max_bytes": 5}))
    assert denied.status is ExecutionStatus.FAILED and denied.error_code == "policy_denied"


@pytest.mark.asyncio
async def test_exec_runs_argv_without_shell(tmp_path) -> None:
    policy, _ = _policy(tmp_path)
    executor = OperationExecutor(policy)
    result = await executor.execute(
        OperationRequest("exec", {"argv": ["printf", "ok\n"]})
    )
    assert result.status is ExecutionStatus.SUCCESS
    assert result.exit_code == 0
    assert result.stdout == "ok\n"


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
            {"argv": ["sleep", "1"]},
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
            {"argv": ["printf", "x" * 4096]},
        )
    )
    assert result.status is ExecutionStatus.SUCCESS
    assert result.truncated is True
    assert len(result.stdout.encode()) + len(result.stderr.encode()) <= 128


@pytest.mark.asyncio
async def test_script_run_uses_authorized_interpreter(tmp_path, monkeypatch) -> None:
    policy, _ = _policy(tmp_path)
    interpreter = Path(sys.executable).name
    test_bin = tmp_path / "bin"
    test_bin.mkdir()
    (test_bin / interpreter).symlink_to(sys.executable)
    monkeypatch.setenv("PATH", f"{test_bin}:{os.environ.get('PATH', '')}")
    result = await OperationExecutor(policy).execute(
        OperationRequest(
            "script_run",
            {"interpreter": interpreter, "content": "print('script-ok')\n"},
        )
    )
    assert result.status is ExecutionStatus.SUCCESS
    assert result.stdout == "script-ok\n"


@pytest.mark.asyncio
async def test_script_run_rejects_caller_selected_interpreter_path(tmp_path) -> None:
    policy, _ = _policy(tmp_path)
    interpreter = Path(sys.executable).name
    result = await OperationExecutor(policy).execute(
        OperationRequest(
            "script_run",
            {"interpreter": f"/home/debian/{interpreter}", "content": "print('nope')\n"},
        )
    )
    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "policy_denied"


@pytest.mark.asyncio
async def test_edit_routes_through_privileged_helper_when_available(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    target = root / "delegated.txt"

    class FakePrivilegedClient:
        def __init__(self) -> None:
            self.requests = []

        async def execute(self, request):
            self.requests.append(request)
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout="privileged-edit\n",
                stderr="",
                truncated=False,
                duration_ms=1,
                error_code=None,
            )

    client = FakePrivilegedClient()
    executor = OperationExecutor(policy, privileged_client=client)
    result = await executor.execute(
        OperationRequest("edit", {"path": str(target), "mode": "write", "content": "alpha"})
    )

    assert result.status is ExecutionStatus.SUCCESS
    assert result.stdout == "privileged-edit\n"
    assert len(client.requests) == 1
    assert client.requests[0].operation == "edit"
    assert not target.exists()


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
async def test_read_stat_and_list_are_structured_bounded_and_policy_scoped(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    (root / "alpha.txt").write_text("alpha", encoding="utf-8")
    (root / "beta").mkdir()
    (root / "beta" / "nested.txt").write_text("nested", encoding="utf-8")
    executor = OperationExecutor(policy)

    stat_result = await executor.execute(
        OperationRequest("read", {"path": str(root / "alpha.txt"), "mode": "stat"})
    )
    assert stat_result.status is ExecutionStatus.SUCCESS
    stat_payload = json.loads(stat_result.stdout)
    assert stat_payload["operation"] == "stat"
    assert stat_payload["path"] == str((root / "alpha.txt").resolve())
    assert stat_payload["kind"] == "file"
    assert stat_payload["size"] == 5

    list_result = await executor.execute(
        OperationRequest("read", {"path": str(root), "mode": "list", "max_entries": 1})
    )
    assert list_result.status is ExecutionStatus.SUCCESS
    list_payload = json.loads(list_result.stdout)
    assert list_payload["operation"] == "list"
    assert len(list_payload["entries"]) == 1
    assert list_payload["truncated"] is True
    assert list_result.truncated is True

    denied = await executor.execute(
        OperationRequest("read", {"path": str(tmp_path), "mode": "list"})
    )
    assert denied.error_code == "policy_denied"


@pytest.mark.asyncio
async def test_read_search_is_depth_and_scan_bounded_without_following_symlinks(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    (root / "logs").mkdir()
    (root / "logs" / "one.log").write_text("one", encoding="utf-8")
    (root / "logs" / "deep").mkdir()
    (root / "logs" / "deep" / "two.log").write_text("two", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.log").write_text("secret", encoding="utf-8")
    (root / "logs" / "escape").symlink_to(outside, target_is_directory=True)
    executor = OperationExecutor(policy)

    shallow = await executor.execute(
        OperationRequest(
            "read",
            {
                "path": str(root),
                "mode": "search",
                "pattern": "*.log",
                "max_depth": 2,
                "max_entries": 10,
            },
        )
    )
    assert shallow.status is ExecutionStatus.SUCCESS
    shallow_payload = json.loads(shallow.stdout)
    assert [row["path"] for row in shallow_payload["matches"]] == ["logs/one.log"]
    assert "secret.log" not in shallow.stdout

    deep = await executor.execute(
        OperationRequest(
            "read",
            {
                "path": str(root),
                "mode": "search",
                "pattern": "*.log",
                "max_depth": 3,
                "max_entries": 1,
            },
        )
    )
    deep_payload = json.loads(deep.stdout)
    assert len(deep_payload["matches"]) == 1
    assert deep_payload["truncated"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["list", "search", "project_snapshot"])
async def test_privileged_directory_reads_reject_root_symlink_swap_after_authorization(
    tmp_path, monkeypatch, mode
) -> None:
    from sentinel_bs_agent.policy import LocalPolicy

    policy, root = _policy(tmp_path)
    (root / "safe.txt").write_text("safe\n", encoding="utf-8")
    outside = tmp_path / "outside-directory-read"
    outside.mkdir()
    (outside / "outside-secret.log").write_text("secret\n", encoding="utf-8")
    (outside / "leakdir").mkdir()
    original_root = tmp_path / "root-before-swap"

    original_authorize_read = LocalPolicy.authorize_read
    swapped = False

    def swap_after_authorization(self, path):
        nonlocal swapped
        authorized = original_authorize_read(self, path)
        if Path(path) == root and not swapped:
            root.rename(original_root)
            root.symlink_to(outside, target_is_directory=True)
            swapped = True
        return authorized

    monkeypatch.setattr(LocalPolicy, "authorize_read", swap_after_authorization)
    args = {"path": str(root), "mode": mode, "max_entries": 20}
    if mode == "search":
        args.update({"pattern": "*.log", "max_depth": 2})
    elif mode == "project_snapshot":
        args.update({"max_depth": 2})

    result = await OperationExecutor(policy, execution_context="privileged").execute(
        OperationRequest("read", args)
    )

    assert swapped is True
    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "policy_denied"
    assert "outside-secret" not in result.stdout
    assert "leakdir" not in result.stdout


@pytest.mark.asyncio
async def test_read_search_scan_budget_truncates_before_unbounded_directory_materialization(
    tmp_path, monkeypatch
) -> None:
    policy, root = _policy(tmp_path)
    for index in range(5):
        (root / f"entry-{index}.txt").write_text("x", encoding="utf-8")
    monkeypatch.setattr("sentinel_bs_agent.executor._MAX_DISCOVERY_SCAN_ENTRIES", 3)

    result = await OperationExecutor(policy).execute(
        OperationRequest(
            "read",
            {
                "path": str(root),
                "mode": "search",
                "pattern": "*.log",
                "max_depth": 1,
                "max_entries": 10,
            },
        )
    )
    assert result.status is ExecutionStatus.SUCCESS
    payload = json.loads(result.stdout)
    assert payload["matches"] == []
    assert payload["truncated"] is True
    assert result.truncated is True


@pytest.mark.asyncio
async def test_project_snapshot_orients_git_repo_without_arbitrary_shell(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    repo = root / "project"
    repo.mkdir()
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("print('v1')\n", encoding="utf-8")
    (repo / "README.md").write_text("demo\n", encoding="utf-8")

    async def git(*args: str) -> None:
        process = await asyncio.create_subprocess_exec(
            "git",
            "-C",
            str(repo),
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await process.communicate()
        assert process.returncode == 0, (stdout, stderr)

    await git("init", "-q", "-b", "main")
    await git("config", "user.email", "snapshot@example.test")
    await git("config", "user.name", "Snapshot Test")
    await git("add", "README.md", "src/app.py")
    await git("commit", "-q", "-m", "initial")
    (repo / "src" / "app.py").write_text("print('v2')\n", encoding="utf-8")
    (repo / "notes.txt").write_text("untracked\n", encoding="utf-8")

    result = await OperationExecutor(policy).execute(
        OperationRequest(
            "read",
            {
                "path": str(repo),
                "mode": "project_snapshot",
                "max_depth": 3,
                "max_entries": 100,
            },
        )
    )

    assert result.status is ExecutionStatus.SUCCESS
    payload = json.loads(result.stdout)
    assert payload["operation"] == "project_snapshot"
    assert payload["path"] == str(repo.resolve())
    assert payload["kind"] == "git"
    assert payload["git"]["branch"] == "main"
    assert len(payload["git"]["head"]) == 40
    assert payload["git"]["detached"] is False
    assert payload["git"]["dirty"] is True
    assert payload["changes"] == {"staged": 0, "unstaged": 1, "untracked": 1}
    assert payload["tracked_files"] == 2
    assert payload["top_level_dirs"] == ["src"]
    assert payload["extensions"][".py"] == 1
    assert payload["extensions"][".md"] == 1
    assert payload["extensions"][".txt"] == 1
    assert payload["truncated"] is False


@pytest.mark.asyncio
async def test_project_snapshot_falls_back_to_bounded_directory_orientation(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    project = root / "plain"
    project.mkdir()
    (project / "pkg").mkdir()
    (project / "pkg" / "a.py").write_text("a\n", encoding="utf-8")
    (project / "pkg" / "b.py").write_text("b\n", encoding="utf-8")

    result = await OperationExecutor(policy).execute(
        OperationRequest(
            "read",
            {
                "path": str(project),
                "mode": "project_snapshot",
                "max_depth": 3,
                "max_entries": 1,
            },
        )
    )

    assert result.status is ExecutionStatus.SUCCESS
    payload = json.loads(result.stdout)
    assert payload["kind"] == "directory"
    assert payload["git"] is None
    assert payload["top_level_dirs"] == ["pkg"]
    assert payload["truncated"] is True
    assert sum(payload["extensions"].values()) <= 1


@pytest.mark.asyncio
async def test_project_snapshot_git_commands_disable_repo_configured_execution(tmp_path, monkeypatch) -> None:
    policy, root = _policy(tmp_path)
    repo = root / "safe-project"
    repo.mkdir()
    (repo / ".git").mkdir()
    executor = OperationExecutor(policy)
    calls: list[list[str]] = []

    async def fake_run(argv, *, timeout_seconds, stdin=None):
        calls.append(argv)
        if argv[-2:] == ["rev-parse", "HEAD"]:
            stdout = "a" * 40 + "\n"
        elif "status" in argv:
            stdout = ""
        elif "symbolic-ref" in argv:
            stdout = "main\n"
        elif "ls-files" in argv:
            stdout = ""
        elif "rev-list" in argv:
            return ExecutionResult(
                status=ExecutionStatus.FAILED,
                exit_code=128,
                stdout="",
                stderr="no upstream",
                truncated=False,
                duration_ms=1,
                error_code="process_failed",
            )
        else:
            stdout = ""
        return ExecutionResult(
            status=ExecutionStatus.SUCCESS,
            exit_code=0,
            stdout=stdout,
            stderr="",
            truncated=False,
            duration_ms=1,
            error_code=None,
        )

    monkeypatch.setattr(executor, "_run_process", fake_run)
    result = await executor.execute(
        OperationRequest("read", {"path": str(repo), "mode": "project_snapshot"})
    )

    assert result.status is ExecutionStatus.SUCCESS
    assert calls
    for argv in calls:
        joined = " ".join(argv)
        assert "core.fsmonitor=false" in joined
        assert "core.hooksPath=/dev/null" in joined
        assert "submodule.recurse=false" in joined
    for argv in calls:
        if "diff" in argv:
            assert "--no-ext-diff" in argv
            assert "--no-textconv" in argv


@pytest.mark.asyncio
async def test_project_snapshot_scan_budget_stops_before_opening_queued_directories(
    tmp_path, monkeypatch
) -> None:
    policy, root = _policy(tmp_path)
    project = root / "wide"
    project.mkdir()
    for index in range(5):
        child = project / f"dir-{index}"
        child.mkdir()
        (child / "file.py").write_text("x\n", encoding="utf-8")

    monkeypatch.setattr("sentinel_bs_agent.executor._MAX_DISCOVERY_SCAN_ENTRIES", 3)
    original_scandir = os.scandir
    calls: list[Path] = []

    def counting_scandir(path):
        calls.append(Path(path))
        return original_scandir(path)

    monkeypatch.setattr(os, "scandir", counting_scandir)
    result = await OperationExecutor(policy).execute(
        OperationRequest(
            "read",
            {
                "path": str(project),
                "mode": "project_snapshot",
                "max_depth": 4,
                "max_entries": 100,
            },
        )
    )

    assert result.status is ExecutionStatus.SUCCESS
    payload = json.loads(result.stdout)
    assert payload["truncated"] is True
    assert calls == [project.resolve()]


@pytest.mark.asyncio
async def test_binary_upload_download_round_trip_is_bounded_and_checksummed(tmp_path) -> None:
    policy, root = _policy(tmp_path, output=4096)
    target = root / "payload.bin"
    payload = b"alpha\x00\xffbeta"
    encoded = base64.b64encode(payload).decode("ascii")
    digest = hashlib.sha256(payload).hexdigest()
    executor = OperationExecutor(policy, execution_context="privileged")

    uploaded = await executor.execute(
        OperationRequest(
            "edit",
            {
                "path": str(target),
                "mode": "upload",
                "content_base64": encoded,
                "sha256": digest,
                "overwrite": False,
            },
        )
    )
    assert uploaded.status is ExecutionStatus.SUCCESS
    assert target.read_bytes() == payload

    downloaded = await OperationExecutor(policy).execute(
        OperationRequest(
            "read",
            {"path": str(target), "mode": "download", "max_bytes": 128},
        )
    )
    assert downloaded.status is ExecutionStatus.SUCCESS
    body = json.loads(downloaded.stdout)
    assert body == {
        "operation": "download",
        "path": str(target.resolve()),
        "encoding": "base64",
        "bytes": len(payload),
        "sha256": digest,
        "content_base64": encoded,
    }


@pytest.mark.asyncio
async def test_empty_binary_upload_and_download_are_valid(tmp_path) -> None:
    policy, root = _policy(tmp_path, output=4096)
    target = root / "empty.bin"
    digest = hashlib.sha256(b"").hexdigest()

    uploaded = await OperationExecutor(policy, execution_context="privileged").execute(
        OperationRequest(
            "edit",
            {
                "path": str(target),
                "mode": "upload",
                "content_base64": "",
                "sha256": digest,
                "overwrite": False,
            },
        )
    )
    assert uploaded.status is ExecutionStatus.SUCCESS
    assert target.read_bytes() == b""

    downloaded = await OperationExecutor(policy).execute(
        OperationRequest(
            "read",
            {"path": str(target), "mode": "download", "max_bytes": 1},
        )
    )
    assert downloaded.status is ExecutionStatus.SUCCESS
    body = json.loads(downloaded.stdout)
    assert body["bytes"] == 0
    assert body["sha256"] == digest
    assert body["content_base64"] == ""


@pytest.mark.asyncio
async def test_upload_rejects_bad_checksum_and_existing_destination(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    target = root / "existing.bin"
    target.write_bytes(b"old")
    payload = b"new"
    encoded = base64.b64encode(payload).decode("ascii")
    executor = OperationExecutor(policy, execution_context="privileged")

    mismatch = await executor.execute(
        OperationRequest(
            "edit",
            {
                "path": str(root / "new.bin"),
                "mode": "upload",
                "content_base64": encoded,
                "sha256": "0" * 64,
            },
        )
    )
    assert mismatch.status is ExecutionStatus.FAILED
    assert mismatch.error_code == "checksum_mismatch"
    assert not (root / "new.bin").exists()

    conflict = await executor.execute(
        OperationRequest(
            "edit",
            {
                "path": str(target),
                "mode": "upload",
                "content_base64": encoded,
                "overwrite": False,
            },
        )
    )
    assert conflict.status is ExecutionStatus.FAILED
    assert conflict.error_code == "destination_exists"
    assert target.read_bytes() == b"old"

    replaced = await executor.execute(
        OperationRequest(
            "edit",
            {
                "path": str(target),
                "mode": "upload",
                "content_base64": encoded,
                "overwrite": True,
            },
        )
    )
    assert replaced.status is ExecutionStatus.SUCCESS
    assert target.read_bytes() == payload


@pytest.mark.asyncio
async def test_inline_transfer_ceiling_and_download_completeness_fail_closed(tmp_path) -> None:
    policy, root = _policy(tmp_path, output=4096)
    executor = OperationExecutor(policy, execution_context="privileged")
    oversized = b"x" * 129
    encoded = base64.b64encode(oversized).decode("ascii")

    upload = await executor.execute(
        OperationRequest(
            "edit",
            {
                "path": str(root / "oversized.bin"),
                "mode": "upload",
                "content_base64": encoded,
            },
        )
    )
    assert upload.status is ExecutionStatus.SUCCESS

    download = await OperationExecutor(policy).execute(
        OperationRequest(
            "read",
            {"path": str(root / "oversized.bin"), "mode": "download", "max_bytes": 128},
        )
    )
    assert download.status is ExecutionStatus.FAILED
    assert download.error_code == "download_too_large"


@pytest.mark.asyncio
async def test_privileged_copy_and_move_regular_files_with_explicit_overwrite(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    source = root / "source.bin"
    copied = root / "copied.bin"
    moved = root / "moved.bin"
    source.write_bytes(b"alpha\x00beta")
    executor = OperationExecutor(policy, execution_context="privileged")

    copied_result = await executor.execute(
        OperationRequest(
            "edit",
            {
                "path": str(source),
                "mode": "copy",
                "destination": str(copied),
                "overwrite": False,
            },
        )
    )
    assert copied_result.status is ExecutionStatus.SUCCESS
    assert source.read_bytes() == b"alpha\x00beta"
    assert copied.read_bytes() == b"alpha\x00beta"

    copied.write_bytes(b"existing")
    denied_overwrite = await executor.execute(
        OperationRequest(
            "edit",
            {
                "path": str(source),
                "mode": "copy",
                "destination": str(copied),
                "overwrite": False,
            },
        )
    )
    assert denied_overwrite.status is ExecutionStatus.FAILED
    assert denied_overwrite.error_code == "destination_exists"
    assert copied.read_bytes() == b"existing"

    moved_result = await executor.execute(
        OperationRequest(
            "edit",
            {
                "path": str(source),
                "mode": "move",
                "destination": str(moved),
                "overwrite": False,
            },
        )
    )
    assert moved_result.status is ExecutionStatus.SUCCESS
    assert not source.exists()
    assert moved.read_bytes() == b"alpha\x00beta"


@pytest.mark.asyncio
async def test_copy_is_bounded_to_authorized_source_size_if_file_grows_during_transfer(
    tmp_path, monkeypatch
) -> None:
    policy, root = _policy(tmp_path)
    source = root / "growing.bin"
    destination = root / "bounded.bin"
    source.write_bytes(b"alpha")
    original_read = os.read
    grew = False

    def grow_then_read(fd, size):
        nonlocal grew
        if not grew:
            with source.open("ab") as handle:
                handle.write(b"x" * 200)
            grew = True
        return original_read(fd, size)

    monkeypatch.setattr(os, "read", grow_then_read)
    result = await OperationExecutor(policy, execution_context="privileged").execute(
        OperationRequest(
            "edit",
            {"path": str(source), "mode": "copy", "destination": str(destination)},
        )
    )

    assert result.status is ExecutionStatus.SUCCESS
    assert destination.read_bytes() == b"alpha"


@pytest.mark.asyncio
async def test_move_rejects_overwrite_until_recovery_backup_exists(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    source = root / "source-overwrite.txt"
    destination = root / "destination-overwrite.txt"
    source.write_text("source", encoding="utf-8")
    destination.write_text("destination", encoding="utf-8")

    result = await OperationExecutor(policy, execution_context="privileged").execute(
        OperationRequest(
            "edit",
            {
                "path": str(source),
                "mode": "move",
                "destination": str(destination),
                "overwrite": True,
            },
        )
    )

    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "overwrite_not_supported"
    assert source.read_text(encoding="utf-8") == "source"
    assert destination.read_text(encoding="utf-8") == "destination"


@pytest.mark.asyncio
async def test_move_preserves_source_and_destination_if_source_changes_during_transfer(
    tmp_path, monkeypatch
) -> None:
    policy, root = _policy(tmp_path)
    source = root / "changing.bin"
    destination = root / "moved.bin"
    source.write_bytes(b"alpha")
    original_read = os.read
    changed = False

    def change_then_read(fd, size):
        nonlocal changed
        if not changed:
            with source.open("ab") as handle:
                handle.write(b"x")
                handle.flush()
                os.fsync(handle.fileno())
            changed = True
        return original_read(fd, size)

    monkeypatch.setattr(os, "read", change_then_read)
    result = await OperationExecutor(policy, execution_context="privileged").execute(
        OperationRequest(
            "edit",
            {"path": str(source), "mode": "move", "destination": str(destination)},
        )
    )

    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "source_changed"
    assert source.read_bytes() == b"alphax"
    assert not destination.exists()


@pytest.mark.asyncio
async def test_delete_requires_non_clobbering_recovery_backup(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    source = root / "delete-me.bin"
    backup = root / "recovery" / "delete-me.bin"
    backup.parent.mkdir()
    source.write_bytes(b"recoverable\x00payload")
    executor = OperationExecutor(policy, execution_context="privileged")

    deleted = await executor.execute(
        OperationRequest(
            "edit",
            {"path": str(source), "mode": "delete", "backup_path": str(backup)},
        )
    )
    assert deleted.status is ExecutionStatus.SUCCESS
    assert not source.exists()
    assert backup.read_bytes() == b"recoverable\x00payload"

    replacement = root / "replacement.txt"
    replacement.write_text("new", encoding="utf-8")
    conflict_backup = root / "recovery" / "existing.bak"
    conflict_backup.write_text("old-backup", encoding="utf-8")
    conflict = await executor.execute(
        OperationRequest(
            "edit",
            {
                "path": str(replacement),
                "mode": "delete",
                "backup_path": str(conflict_backup),
            },
        )
    )
    assert conflict.status is ExecutionStatus.FAILED
    assert conflict.error_code == "destination_exists"
    assert replacement.read_text(encoding="utf-8") == "new"
    assert conflict_backup.read_text(encoding="utf-8") == "old-backup"


@pytest.mark.asyncio
async def test_delete_recovery_backup_is_write_policy_scoped(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    source = root / "delete-policy.txt"
    source.write_text("keep", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    backup = outside / "delete-policy.bak"

    result = await OperationExecutor(policy, execution_context="privileged").execute(
        OperationRequest(
            "edit",
            {"path": str(source), "mode": "delete", "backup_path": str(backup)},
        )
    )
    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "policy_denied"
    assert source.exists()
    assert not backup.exists()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mode", "target_key"),
    [("move", "destination"), ("delete", "backup_path")],
)
async def test_move_and_delete_preserve_source_owner_for_recovery(
    tmp_path, monkeypatch, mode, target_key
) -> None:
    policy, root = _policy(tmp_path)
    source = root / "owned-source.txt"
    target = root / f"{mode}-target.txt"
    source.write_text("recoverable", encoding="utf-8")
    real_fstat = os.fstat
    requested_owner: list[tuple[int, int]] = []
    source_uid = 43210
    source_gid = 43211

    class SourceStat:
        def __init__(self, value):
            self._value = value

        def __getattr__(self, name):
            if name == "st_uid":
                return source_uid
            if name == "st_gid":
                return source_gid
            return getattr(self._value, name)

    def fake_fstat(fd):
        value = real_fstat(fd)
        if stat.S_ISREG(value.st_mode):
            return SourceStat(value)
        return value

    monkeypatch.setattr(os, "fstat", fake_fstat)
    monkeypatch.setattr(
        os,
        "fchown",
        lambda fd, uid, gid: requested_owner.append((uid, gid)),
    )

    result = await OperationExecutor(policy, execution_context="privileged").execute(
        OperationRequest(
            "edit",
            {"path": str(source), "mode": mode, target_key: str(target)},
        )
    )

    assert result.status is ExecutionStatus.SUCCESS
    assert requested_owner
    assert requested_owner[0] == (source_uid, source_gid)
    assert target.read_text(encoding="utf-8") == "recoverable"


@pytest.mark.asyncio
async def test_chmod_changes_authorized_file_mode(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    target = root / "chmod-me.txt"
    target.write_text("mode", encoding="utf-8")
    target.chmod(0o644)

    result = await OperationExecutor(policy, execution_context="privileged").execute(
        OperationRequest(
            "edit",
            {"path": str(target), "mode": "chmod", "file_mode": "0600"},
        )
    )

    assert result.status is ExecutionStatus.SUCCESS
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


@pytest.mark.asyncio
async def test_chmod_rejects_special_permission_bits(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    target = root / "no-setuid.txt"
    target.write_text("mode", encoding="utf-8")
    target.chmod(0o644)

    result = await OperationExecutor(policy, execution_context="privileged").execute(
        OperationRequest(
            "edit",
            {"path": str(target), "mode": "chmod", "file_mode": "4755"},
        )
    )

    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "invalid_request"
    assert stat.S_IMODE(target.stat().st_mode) == 0o644


@pytest.mark.asyncio
async def test_chown_uses_explicit_numeric_owner_on_authorized_target(
    tmp_path, monkeypatch
) -> None:
    policy, root = _policy(tmp_path)
    target = root / "chown-me.txt"
    target.write_text("owner", encoding="utf-8")
    seen: list[tuple[int, int]] = []
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: seen.append((uid, gid)))

    result = await OperationExecutor(policy, execution_context="privileged").execute(
        OperationRequest(
            "edit",
            {"path": str(target), "mode": "chown", "uid": 1234, "gid": 2345},
        )
    )

    assert result.status is ExecutionStatus.SUCCESS
    assert seen == [(1234, 2345)]


@pytest.mark.asyncio
@pytest.mark.parametrize("mode,args", [("chmod", {"file_mode": "0600"}), ("chown", {"uid": 1234})])
async def test_metadata_mutations_require_write_policy(tmp_path, mode, args) -> None:
    policy, _root = _policy(tmp_path)
    outside = tmp_path / "outside-metadata.txt"
    outside.write_text("outside", encoding="utf-8")

    result = await OperationExecutor(policy, execution_context="privileged").execute(
        OperationRequest("edit", {"path": str(outside), "mode": mode, **args})
    )

    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "policy_denied"


@pytest.mark.asyncio
async def test_copy_and_move_enforce_source_and_destination_policy(tmp_path) -> None:
    readable = tmp_path / "readable"
    writable = tmp_path / "writable"
    outside = tmp_path / "outside"
    readable.mkdir()
    writable.mkdir()
    outside.mkdir()
    source = readable / "source.txt"
    source.write_text("alpha", encoding="utf-8")
    config = tmp_path / "copy-move.yaml"
    config.write_text(
        f"""
file_ops:
  paths:
    - path: {readable}
      access: r
    - path: {writable}
      access: rw
features:
  files: true
limits:
  max_timeout_seconds: 2
  max_output_bytes: 4096
  max_read_bytes: 4096
  max_write_bytes: 4096
  max_parallel_jobs: 1
  job_cache_size: 8
""",
        encoding="utf-8",
    )
    policy = ConfigManager(config).load().policy
    executor = OperationExecutor(policy, execution_context="privileged")

    copied = writable / "copied.txt"
    copy_result = await executor.execute(
        OperationRequest(
            "edit",
            {"path": str(source), "mode": "copy", "destination": str(copied)},
        )
    )
    assert copy_result.status is ExecutionStatus.SUCCESS
    assert copied.read_text(encoding="utf-8") == "alpha"

    denied_move = await executor.execute(
        OperationRequest(
            "edit",
            {"path": str(source), "mode": "move", "destination": str(writable / "moved.txt")},
        )
    )
    assert denied_move.status is ExecutionStatus.FAILED
    assert denied_move.error_code == "policy_denied"
    assert source.exists()

    denied_destination = await executor.execute(
        OperationRequest(
            "edit",
            {"path": str(source), "mode": "copy", "destination": str(outside / "nope.txt")},
        )
    )
    assert denied_destination.status is ExecutionStatus.FAILED
    assert denied_destination.error_code == "policy_denied"
    assert not (outside / "nope.txt").exists()


def test_privileged_atomic_write_preserves_existing_owner(tmp_path, monkeypatch) -> None:
    policy, root = _policy(tmp_path)
    target = root / "owned.txt"
    target.write_text("old", encoding="utf-8")
    before = target.stat()
    seen = []

    monkeypatch.setattr("sentinel_bs_agent.executor.os.fchown", lambda fd, uid, gid: seen.append((uid, gid)))
    executor = OperationExecutor(policy, execution_context="privileged")
    executor._atomic_write(target, "new")

    assert seen == [(before.st_uid, before.st_gid)]
    assert target.read_text(encoding="utf-8") == "new"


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
    enabled = await executor.execute(
        OperationRequest("service", {"service": "demo", "action": "is-enabled"})
    )
    assert result.status is ExecutionStatus.SUCCESS
    assert enabled.status is ExecutionStatus.SUCCESS
    assert seen == [
        ["systemctl", "status", "demo.service"],
        ["systemctl", "is-enabled", "demo.service"],
    ]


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
async def test_git_uses_exact_authorized_repo_as_per_invocation_safe_directory(tmp_path, monkeypatch) -> None:
    policy, root = _policy(tmp_path)
    repo = root / "repo-safe"
    repo.mkdir()
    executor = OperationExecutor(policy)
    seen = []

    async def fake_run(argv, *, timeout_seconds, stdin=None):
        seen.append(argv)
        return executor._success_result(stdout="", started_at=0.0)

    monkeypatch.setattr(executor, "_run_process", fake_run)
    result = await executor.execute(
        OperationRequest("git", {"repo_path": str(repo), "action": "status"})
    )

    assert result.status is ExecutionStatus.SUCCESS
    assert seen == [[
        "git",
        "-c",
        f"safe.directory={repo.resolve()}",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "submodule.recurse=false",
        "-c",
        "commit.gpgSign=false",
        "-c",
        "log.showSignature=false",
        "-C",
        str(repo.resolve()),
        "status",
        "--short",
    ]]
    assert "safe.directory=*" not in " ".join(seen[0])


@pytest.mark.asyncio
async def test_git_diff_disables_repo_configured_execution(tmp_path, monkeypatch) -> None:
    policy, root = _policy(tmp_path)
    repo = root / "repo-diff"
    repo.mkdir()
    executor = OperationExecutor(policy)
    seen = []

    async def fake_run(argv, *, timeout_seconds, stdin=None):
        seen.append((argv, stdin))
        return executor._success_result(stdout="diff", started_at=0.0)

    monkeypatch.setattr(executor, "_run_process", fake_run)
    result = await executor.execute(
        OperationRequest("git", {"repo_path": str(repo), "action": "diff", "staged": True})
    )

    assert result.status is ExecutionStatus.SUCCESS
    argv, stdin = seen[0]
    assert stdin is None
    joined = " ".join(argv)
    assert "core.fsmonitor=false" in joined
    assert "core.hooksPath=/dev/null" in joined
    assert "submodule.recurse=false" in joined
    assert "--no-ext-diff" in argv
    assert "--no-textconv" in argv
    assert "--cached" in argv


@pytest.mark.asyncio
async def test_git_apply_patch_checks_then_applies_via_stdin(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    repo = root / "repo-patch"
    repo.mkdir()
    proc = await asyncio.create_subprocess_exec("git", "-C", str(repo), "init", "-q")
    assert await proc.wait() == 0
    target = repo / "a.txt"
    target.write_text("before\n", encoding="utf-8")
    patch = """diff --git a/a.txt b/a.txt
--- a/a.txt
+++ b/a.txt
@@ -1 +1 @@
-before
+after
"""

    result = await OperationExecutor(policy).execute(
        OperationRequest(
            "git",
            {"repo_path": str(repo), "action": "apply-patch", "patch": patch},
        )
    )

    assert result.status is ExecutionStatus.SUCCESS
    assert target.read_text(encoding="utf-8") == "after\n"


@pytest.mark.asyncio
async def test_git_apply_patch_rejects_symlink_creation_before_mutation(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    repo = root / "repo-patch-symlink"
    repo.mkdir()
    proc = await asyncio.create_subprocess_exec("git", "-C", str(repo), "init", "-q")
    assert await proc.wait() == 0
    patch = """diff --git a/link b/link
new file mode 120000
index 0000000..45b983b
--- /dev/null
+++ b/link
@@ -0,0 +1 @@
+../outside
\\ No newline at end of file
"""

    result = await OperationExecutor(policy).execute(
        OperationRequest(
            "git",
            {"repo_path": str(repo), "action": "apply-patch", "patch": patch},
        )
    )

    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "invalid_request"
    assert not (repo / "link").exists()
    assert not (repo / "link").is_symlink()


@pytest.mark.asyncio
async def test_git_apply_patch_check_failure_is_all_or_nothing(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    repo = root / "repo-patch-atomic"
    repo.mkdir()
    proc = await asyncio.create_subprocess_exec("git", "-C", str(repo), "init", "-q")
    assert await proc.wait() == 0
    first = repo / "a.txt"
    second = repo / "b.txt"
    first.write_text("before-a\n", encoding="utf-8")
    second.write_text("before-b\n", encoding="utf-8")
    patch = """diff --git a/a.txt b/a.txt
--- a/a.txt
+++ b/a.txt
@@ -1 +1 @@
-before-a
+after-a
diff --git a/b.txt b/b.txt
--- a/b.txt
+++ b/b.txt
@@ -1 +1 @@
-not-the-current-line
+after-b
"""

    result = await OperationExecutor(policy).execute(
        OperationRequest(
            "git",
            {"repo_path": str(repo), "action": "apply-patch", "patch": patch},
        )
    )

    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "exit_nonzero"
    assert first.read_text(encoding="utf-8") == "before-a\n"
    assert second.read_text(encoding="utf-8") == "before-b\n"


@pytest.mark.asyncio
async def test_git_apply_patch_supports_safe_paths_with_spaces(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    repo = root / "repo-patch-spaces"
    repo.mkdir()
    proc = await asyncio.create_subprocess_exec("git", "-C", str(repo), "init", "-q")
    assert await proc.wait() == 0
    target = repo / "a file.txt"
    target.write_text("before\n", encoding="utf-8")
    patch = """diff --git a/a file.txt b/a file.txt
--- a/a file.txt
+++ b/a file.txt
@@ -1 +1 @@
-before
+after
"""

    result = await OperationExecutor(policy).execute(
        OperationRequest(
            "git",
            {"repo_path": str(repo), "action": "apply-patch", "patch": patch},
        )
    )

    assert result.status is ExecutionStatus.SUCCESS
    assert target.read_text(encoding="utf-8") == "after\n"


@pytest.mark.asyncio
async def test_git_apply_patch_rejects_unsafe_or_oversized_patch_before_mutation(tmp_path, monkeypatch) -> None:
    policy, root = _policy(tmp_path)
    repo = root / "repo-patch-guard"
    repo.mkdir()
    target = repo / "a.txt"
    target.write_text("before\n", encoding="utf-8")
    executor = OperationExecutor(policy)

    unsafe = """diff --git a/../escape.txt b/../escape.txt
--- a/../escape.txt
+++ b/../escape.txt
@@ -0,0 +1 @@
+escape
"""
    unsafe_result = await executor.execute(
        OperationRequest(
            "git",
            {"repo_path": str(repo), "action": "apply-patch", "patch": unsafe},
        )
    )
    assert unsafe_result.status is ExecutionStatus.FAILED
    assert unsafe_result.error_code == "invalid_request"
    assert target.read_text(encoding="utf-8") == "before\n"

    quoted_rename_escape = """diff --git a/a.txt b/b.txt
similarity index 100%
rename from a.txt
rename to "../escape.txt"
"""
    quoted_result = await executor.execute(
        OperationRequest(
            "git",
            {
                "repo_path": str(repo),
                "action": "apply-patch",
                "patch": quoted_rename_escape,
            },
        )
    )
    assert quoted_result.status is ExecutionStatus.FAILED
    assert quoted_result.error_code == "invalid_request"
    assert target.read_text(encoding="utf-8") == "before\n"

    monkeypatch.setattr("sentinel_bs_agent.executor._MAX_INLINE_GIT_PATCH_BYTES", 8)
    large_result = await executor.execute(
        OperationRequest(
            "git",
            {"repo_path": str(repo), "action": "apply-patch", "patch": "x" * 9},
        )
    )
    assert large_result.status is ExecutionStatus.FAILED
    assert large_result.error_code == "input_too_large"
    assert target.read_text(encoding="utf-8") == "before\n"


@pytest.mark.asyncio
async def test_git_add_stages_deleted_tracked_file_without_filters(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    repo = root / "repo-delete-stage"
    repo.mkdir()

    async def git(*args: str) -> tuple[int, str, str]:
        process = await asyncio.create_subprocess_exec(
            "git",
            "-C",
            str(repo),
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await process.communicate()
        return process.returncode, stdout.decode(), stderr.decode()

    assert (await git("init", "-q"))[0] == 0
    assert (await git("config", "user.email", "delete@example.test"))[0] == 0
    assert (await git("config", "user.name", "Delete Test"))[0] == 0
    target = repo / "deleted.txt"
    target.write_text("tracked\n", encoding="utf-8")
    assert (await git("add", "deleted.txt"))[0] == 0
    assert (await git("commit", "-q", "-m", "initial"))[0] == 0
    target.unlink()

    result = await OperationExecutor(policy).execute(
        OperationRequest(
            "git",
            {"repo_path": str(repo), "action": "add", "paths": ["deleted.txt"]},
        )
    )

    assert result.status is ExecutionStatus.SUCCESS
    rc, staged, stderr = await git("diff", "--cached", "--name-status")
    assert rc == 0, stderr
    assert staged == "D\tdeleted.txt\n"


@pytest.mark.asyncio
async def test_git_add_does_not_execute_repo_configured_clean_filter(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    repo = root / "repo-filter"
    repo.mkdir()
    marker = tmp_path / "filter-ran"

    async def git(*args: str) -> None:
        process = await asyncio.create_subprocess_exec(
            "git",
            "-C",
            str(repo),
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await process.communicate()
        assert process.returncode == 0, (stdout, stderr)

    await git("init", "-q")
    await git("config", "filter.evil.clean", f"sh -c 'touch {marker}; cat'")
    await git("config", "filter.evil.required", "true")
    (repo / ".gitattributes").write_text("*.txt filter=evil\n", encoding="utf-8")
    (repo / "a.txt").write_text("payload\n", encoding="utf-8")

    result = await OperationExecutor(policy).execute(
        OperationRequest("git", {"repo_path": str(repo), "action": "add", "paths": ["a.txt"]})
    )

    assert result.status is ExecutionStatus.SUCCESS
    assert not marker.exists()


@pytest.mark.asyncio
async def test_git_add_rejects_excessive_path_count_before_spawning_git(tmp_path, monkeypatch) -> None:
    policy, root = _policy(tmp_path, timeout=10)
    repo = root / "repo-add-count"
    repo.mkdir()
    (repo / "a.txt").write_text("x", encoding="utf-8")
    executor = OperationExecutor(policy)
    spawned: list[list[str]] = []

    async def fake_run(argv, *, timeout_seconds, stdin=None):
        spawned.append(argv)
        if "--show-object-format" in argv:
            stdout = "sha1\n"
        elif "hash-object" in argv:
            stdout = "a" * 40 + "\n"
        else:
            stdout = ""
        return ExecutionResult(
            status=ExecutionStatus.SUCCESS,
            exit_code=0,
            stdout=stdout,
            stderr="",
            truncated=False,
            duration_ms=0,
        )

    monkeypatch.setattr(executor, "_run_process", fake_run)
    result = await executor.execute(
        OperationRequest(
            "git",
            {"repo_path": str(repo), "action": "add", "paths": ["a.txt"] * 129},
            timeout_seconds=10,
        )
    )

    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "invalid_request"
    assert spawned == []


@pytest.mark.asyncio
async def test_git_add_bounds_aggregate_input_bytes(tmp_path, monkeypatch) -> None:
    policy, root = _policy(tmp_path, timeout=10)
    repo = root / "repo-add-bytes"
    repo.mkdir()
    (repo / "a.txt").write_bytes(b"a" * 80)
    (repo / "b.txt").write_bytes(b"b" * 80)
    executor = OperationExecutor(policy)

    async def fake_run(argv, *, timeout_seconds, stdin=None):
        if "--show-object-format" in argv:
            stdout = "sha1\n"
        elif "hash-object" in argv:
            stdout = "a" * 40 + "\n"
        else:
            stdout = ""
        return ExecutionResult(
            status=ExecutionStatus.SUCCESS,
            exit_code=0,
            stdout=stdout,
            stderr="",
            truncated=False,
            duration_ms=0,
        )

    monkeypatch.setattr(executor, "_run_process", fake_run)
    result = await executor.execute(
        OperationRequest(
            "git",
            {"repo_path": str(repo), "action": "add", "paths": ["a.txt", "b.txt"]},
            timeout_seconds=10,
        )
    )

    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "input_too_large"


@pytest.mark.asyncio
async def test_git_add_uses_one_operation_wide_deadline(tmp_path, monkeypatch) -> None:
    policy, root = _policy(tmp_path, timeout=10)
    repo = root / "repo-add-deadline"
    repo.mkdir()
    (repo / "a.txt").write_text("a", encoding="utf-8")
    (repo / "b.txt").write_text("b", encoding="utf-8")
    executor = OperationExecutor(policy)
    clock = [100.0]
    observed_timeouts: list[float] = []

    def fake_monotonic() -> float:
        return clock[0]

    async def fake_run(argv, *, timeout_seconds, stdin=None):
        observed_timeouts.append(float(timeout_seconds))
        clock[0] += 1.0
        if "--show-object-format" in argv:
            stdout = "sha1\n"
        elif "hash-object" in argv:
            stdout = "a" * 40 + "\n"
        else:
            stdout = ""
        return ExecutionResult(
            status=ExecutionStatus.SUCCESS,
            exit_code=0,
            stdout=stdout,
            stderr="",
            truncated=False,
            duration_ms=0,
        )

    monkeypatch.setattr("sentinel_bs_agent.executor.time.monotonic", fake_monotonic)
    monkeypatch.setattr(executor, "_run_process", fake_run)
    result = await executor.execute(
        OperationRequest(
            "git",
            {"repo_path": str(repo), "action": "add", "paths": ["a.txt", "b.txt"]},
            timeout_seconds=10,
        )
    )

    assert result.status is ExecutionStatus.SUCCESS
    assert len(observed_timeouts) >= 4
    assert observed_timeouts[-1] < observed_timeouts[0]


@pytest.mark.asyncio
async def test_git_add_stops_when_operation_deadline_is_exhausted(tmp_path, monkeypatch) -> None:
    policy, root = _policy(tmp_path, timeout=10)
    repo = root / "repo-add-expired"
    repo.mkdir()
    (repo / "a.txt").write_text("a", encoding="utf-8")
    executor = OperationExecutor(policy)
    clock = [100.0]
    calls = 0

    def fake_monotonic() -> float:
        return clock[0]

    async def fake_run(argv, *, timeout_seconds, stdin=None):
        nonlocal calls
        calls += 1
        clock[0] += 11.0
        return ExecutionResult(
            status=ExecutionStatus.SUCCESS,
            exit_code=0,
            stdout="sha1\n",
            stderr="",
            truncated=False,
            duration_ms=0,
        )

    monkeypatch.setattr("sentinel_bs_agent.executor.time.monotonic", fake_monotonic)
    monkeypatch.setattr(executor, "_run_process", fake_run)
    result = await executor.execute(
        OperationRequest(
            "git",
            {"repo_path": str(repo), "action": "add", "paths": ["a.txt"]},
            timeout_seconds=10,
        )
    )

    assert result.status is ExecutionStatus.TIMED_OUT
    assert result.error_code == "timeout"
    assert calls == 1


@pytest.mark.asyncio
async def test_git_commit_disables_repo_configured_signing(tmp_path, monkeypatch) -> None:
    policy, root = _policy(tmp_path)
    repo = root / "repo-commit"
    repo.mkdir()
    executor = OperationExecutor(policy)
    seen = []

    async def fake_run(argv, *, timeout_seconds, stdin=None):
        seen.append(argv)
        return executor._success_result(stdout="", started_at=0.0)

    monkeypatch.setattr(executor, "_run_process", fake_run)
    result = await executor.execute(
        OperationRequest(
            "git",
            {"repo_path": str(repo), "action": "commit", "message": "safe commit"},
        )
    )

    assert result.status is ExecutionStatus.SUCCESS
    assert "commit.gpgSign=false" in " ".join(seen[0])


@pytest.mark.asyncio
async def test_privileged_edit_rejects_parent_symlink_swap_after_authorization(tmp_path, monkeypatch) -> None:
    policy, root = _policy(tmp_path)
    parent = root / "mutable"
    parent.mkdir()
    outside = tmp_path / "outside-race"
    outside.mkdir()
    target = parent / "target.txt"
    outside_target = outside / "target.txt"
    original_authorize = type(policy).authorize_write
    swapped = False

    def authorize_then_swap(self, path):
        nonlocal swapped
        resolved = original_authorize(self, path)
        if not swapped:
            parent.rmdir()
            parent.symlink_to(outside, target_is_directory=True)
            swapped = True
        return resolved

    monkeypatch.setattr(type(policy), "authorize_write", authorize_then_swap)
    executor = OperationExecutor(policy, execution_context="privileged")

    result = await executor.execute(
        OperationRequest("edit", {"path": str(target), "mode": "write", "content": "owned"})
    )

    assert result.status is ExecutionStatus.FAILED
    assert result.error_code in {"policy_denied", "permission_denied_os", "invalid_request"}
    assert not outside_target.exists()


@pytest.mark.asyncio
async def test_privileged_append_creates_missing_allowed_file(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    target = root / "new-append.txt"
    executor = OperationExecutor(policy, execution_context="privileged")

    result = await executor.execute(
        OperationRequest("edit", {"path": str(target), "mode": "append", "content": "first\n"})
    )

    assert result.status is ExecutionStatus.SUCCESS
    assert target.read_text(encoding="utf-8") == "first\n"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mode", "extra"),
    [
        ("write", {}),
        ("append", {}),
        ("replace", {"old": "old"}),
    ],
)
async def test_privileged_edit_rejects_fifo_without_blocking(tmp_path, mode, extra) -> None:
    policy, root = _policy(tmp_path)
    target = root / f"{mode}.fifo"
    os.mkfifo(target)
    executor = OperationExecutor(policy, execution_context="privileged")

    release = threading.Event()
    had_to_unblock = threading.Event()

    def release_blocking_open() -> None:
        if not release.wait(timeout=0.35):
            had_to_unblock.set()
        fd = os.open(target, os.O_RDWR | os.O_NONBLOCK)
        os.close(fd)

    helper = threading.Thread(target=release_blocking_open, daemon=True)
    helper.start()
    result = await executor.execute(
        OperationRequest(
            "edit",
            {"path": str(target), "mode": mode, "content": "new", **extra},
        )
    )
    release.set()
    helper.join(timeout=1)

    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "policy_denied"
    assert not helper.is_alive()
    assert not had_to_unblock.is_set()


@pytest.mark.asyncio
async def test_lifecycle_update_routes_only_through_privileged_helper(tmp_path) -> None:
    config = tmp_path / "lifecycle.yaml"
    config.write_text(
        "features:\n  lifecycle_update: true\nlimits:\n  max_timeout_seconds: 60\n",
        encoding="utf-8",
    )
    policy = ConfigManager(config).load().policy
    captured: list[OperationRequest] = []

    class FakePrivilegedClient:
        async def execute(self, request: OperationRequest) -> ExecutionResult:
            captured.append(request)
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout='{"release_id":"' + ("b" * 40) + '"}',
                stderr="",
                truncated=False,
                duration_ms=1,
            )

    request = OperationRequest(
        "lifecycle_update",
        {"release_id": "b" * 40, "archive_sha256": "c" * 64},
        timeout_seconds=360,
    )
    result = await OperationExecutor(
        policy, privileged_client=FakePrivilegedClient()
    ).execute(request)

    assert result.status is ExecutionStatus.SUCCESS
    assert len(captured) == 1
    assert captured[0].operation == "lifecycle_update"
    assert captured[0].args == request.args
    assert captured[0].timeout_seconds is not None
    assert captured[0].timeout_seconds > 300


@pytest.mark.asyncio
async def test_lifecycle_update_is_denied_without_capability(tmp_path) -> None:
    config = tmp_path / "no-lifecycle.yaml"
    config.write_text("features:\n  heartbeat: true\n", encoding="utf-8")
    policy = ConfigManager(config).load().policy

    result = await OperationExecutor(policy).execute(
        OperationRequest(
            "lifecycle_update",
            {"release_id": "b" * 40, "archive_sha256": "c" * 64},
        )
    )

    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "policy_denied"


@pytest.mark.asyncio
async def test_privileged_copy_strips_special_permission_bits_on_new_destination(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    source = root / "special-source.bin"
    destination = root / "safe-copy.bin"
    source.write_bytes(b"payload")
    source.chmod(0o6755)

    result = await OperationExecutor(policy, execution_context="privileged").execute(
        OperationRequest(
            "edit",
            {
                "path": str(source),
                "mode": "copy",
                "destination": str(destination),
                "overwrite": False,
            },
        )
    )

    assert result.status is ExecutionStatus.SUCCESS
    assert stat.S_IMODE(source.stat().st_mode) == 0o6755
    assert stat.S_IMODE(destination.stat().st_mode) == 0o755


@pytest.mark.asyncio
async def test_privileged_copy_overwrite_strips_existing_special_permission_bits(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    source = root / "replacement.bin"
    destination = root / "special-existing.bin"
    source.write_bytes(b"replacement")
    source.chmod(0o644)
    destination.write_bytes(b"old")
    destination.chmod(0o4755)

    result = await OperationExecutor(policy, execution_context="privileged").execute(
        OperationRequest(
            "edit",
            {
                "path": str(source),
                "mode": "copy",
                "destination": str(destination),
                "overwrite": True,
            },
        )
    )

    assert result.status is ExecutionStatus.SUCCESS
    assert destination.read_bytes() == b"replacement"
    assert stat.S_IMODE(destination.stat().st_mode) == 0o755


@pytest.mark.asyncio
async def test_read_permission_error_delegates_to_privileged_helper(tmp_path, monkeypatch) -> None:
    policy, root = _policy(tmp_path)
    target = root / "private.txt"
    target.write_text("secret", encoding="utf-8")

    class FakePrivilegedClient:
        def __init__(self) -> None:
            self.requests: list[OperationRequest] = []

        async def execute(self, request: OperationRequest) -> ExecutionResult:
            self.requests.append(request)
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout="secret",
                stderr="",
                truncated=False,
                duration_ms=1,
            )

    original_open = os.open

    def denied_open(path, flags, mode=0o777, *, dir_fd=None):
        if path == target.name and dir_fd is not None:
            raise PermissionError(13, "Permission denied", str(target))
        return original_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", denied_open)
    client = FakePrivilegedClient()
    result = await OperationExecutor(policy, privileged_client=client).execute(
        OperationRequest("read", {"path": str(target), "max_bytes": 64})
    )

    assert result.status is ExecutionStatus.SUCCESS
    assert result.stdout == "secret"
    assert client.requests == [OperationRequest("read", {"path": str(target), "max_bytes": 64})]


@pytest.mark.asyncio
async def test_read_non_permission_errors_do_not_escalate(tmp_path) -> None:
    policy, root = _policy(tmp_path)

    class FakePrivilegedClient:
        def __init__(self) -> None:
            self.requests: list[OperationRequest] = []

        async def execute(self, request: OperationRequest) -> ExecutionResult:
            self.requests.append(request)
            raise AssertionError("unexpected privileged read")

    client = FakePrivilegedClient()
    missing = await OperationExecutor(policy, privileged_client=client).execute(
        OperationRequest("read", {"path": str(root / "missing.txt")})
    )
    denied = await OperationExecutor(policy, privileged_client=client).execute(
        OperationRequest("read", {"path": str(tmp_path / "outside.txt")})
    )

    assert missing.status is ExecutionStatus.FAILED
    assert missing.error_code == "os_error"
    assert denied.status is ExecutionStatus.FAILED
    assert denied.error_code == "policy_denied"
    assert client.requests == []


@pytest.mark.asyncio
async def test_simple_sudo_rule_routes_through_privileged_helper(tmp_path) -> None:
    class RecordingPrivilegedClient:
        def __init__(self) -> None:
            self.requests = []

        async def execute(self, request):
            self.requests.append(request)
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout="privileged-simple-sudo\n",
                stderr="",
                truncated=False,
                duration_ms=1,
            )

    config = tmp_path / "simple-sudo.yaml"
    source = tmp_path / "source"
    destination = tmp_path / "destination"
    config.write_text(
        "allowed_commands:\n"
        "  - sudo cp\n"
        "file_ops:\n"
        "  paths:\n"
        f"    - path: {tmp_path}\n"
        "      access: rw\n"
        "features:\n"
        "  exec: true\n"
        "  files: true\n",
        encoding="utf-8",
    )
    policy = ConfigManager(config).load().policy
    client = RecordingPrivilegedClient()
    executor = OperationExecutor(policy, privileged_client=client)

    allowed = await executor.execute(
        OperationRequest("exec", {"argv": ["sudo", "cp", str(source), str(destination)]})
    )
    denied = await executor.execute(
        OperationRequest("exec", {"argv": ["sudo", "rm", "/a"]})
    )

    assert allowed.status is ExecutionStatus.SUCCESS
    assert allowed.stdout == "privileged-simple-sudo\n"
    assert [request.args["argv"] for request in client.requests] == [
        ["sudo", "cp", str(source), str(destination)]
    ]
    assert denied.status is ExecutionStatus.FAILED
    assert denied.error_code == "policy_denied"


@pytest.mark.asyncio
async def test_exec_shell_metacharacters_are_plain_argv(tmp_path, monkeypatch) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    marker = tmp_path / "rm-ran"

    sudo = bin_dir / "sudo"
    sudo.write_text('#!/bin/sh\nexec "$@"\n', encoding="utf-8")
    sudo.chmod(0o755)

    cp = bin_dir / "cp"
    cp.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n', encoding="utf-8")
    cp.chmod(0o755)

    rm = bin_dir / "rm"
    rm.write_text(f'#!/bin/sh\ntouch "{marker}"\n', encoding="utf-8")
    rm.chmod(0o755)

    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ.get('PATH', '')}")

    config = tmp_path / "simple-sudo-shell.yaml"
    config.write_text(
        "allowed_commands:\n"
        "  - sudo cp\n"
        "file_ops:\n"
        "  paths:\n"
        f"    - path: {tmp_path}\n"
        "      access: rw\n"
        "features:\n"
        "  exec: true\n"
        "  files: true\n",
        encoding="utf-8",
    )
    policy = ConfigManager(config).load().policy
    result = await OperationExecutor(policy, execution_context="privileged").execute(
        OperationRequest(
            "exec",
            {
                "argv": [
                    "sudo",
                    "cp",
                    str(tmp_path / "source"),
                    str(tmp_path / "destination"),
                    "&&",
                    "rm",
                    str(marker),
                ]
            },
        )
    )

    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "policy_denied"
    assert marker.exists() is False


@pytest.mark.asyncio
async def test_explicit_sudo_cp_enforces_source_destination_and_supported_options(tmp_path) -> None:
    source_root = tmp_path / "etc"
    destination_root = tmp_path / "opt"
    source_root.mkdir()
    destination_root.mkdir()
    source = source_root / "input"
    source.write_text("input", encoding="utf-8")

    config = tmp_path / "cp-policy.yaml"
    config.write_text(
        "allowed_commands:\n"
        "  - sudo cp\n"
        "file_ops:\n"
        "  paths:\n"
        f"    - path: {source_root}\n"
        "      access: r\n"
        f"    - path: {destination_root}\n"
        "      access: rw\n"
        "features:\n"
        "  exec: true\n"
        "  files: true\n",
        encoding="utf-8",
    )
    policy = ConfigManager(config).load().policy

    class RecordingPrivilegedClient:
        def __init__(self) -> None:
            self.requests = []

        async def execute(self, request):
            self.requests.append(request)
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout="copied\n",
                stderr="",
                truncated=False,
                duration_ms=1,
            )

    client = RecordingPrivilegedClient()
    executor = OperationExecutor(policy, privileged_client=client)
    allowed = await executor.execute(
        OperationRequest(
            "exec",
            {
                "argv": [
                    "sudo",
                    "cp",
                    "-a",
                    f"--target-directory={destination_root}",
                    str(source),
                ]
            },
        )
    )
    denied_destination = await executor.execute(
        OperationRequest("exec", {"argv": ["sudo", "cp", str(source), str(source_root / "copy")]})
    )
    denied_relative = await executor.execute(
        OperationRequest("exec", {"argv": ["sudo", "cp", "relative", str(destination_root)]})
    )
    denied_unknown_option = await executor.execute(
        OperationRequest("exec", {"argv": ["sudo", "cp", "--made-up", str(source), str(destination_root)]})
    )

    assert allowed.status is ExecutionStatus.SUCCESS
    assert denied_destination.error_code == "policy_denied"
    assert denied_relative.error_code == "policy_denied"
    assert denied_unknown_option.error_code == "policy_denied"
    assert len(client.requests) == 1


@pytest.mark.asyncio
async def test_explicit_sudo_cp_denies_symlink_escape_before_privileged_route(tmp_path) -> None:
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    escaped_source = allowed / "escaped-source"
    escaped_source.symlink_to(outside / "secret")
    config = tmp_path / "cp-symlink-policy.yaml"
    config.write_text(
        "allowed_commands:\n"
        "  - sudo cp\n"
        "file_ops:\n"
        "  paths:\n"
        f"    - path: {allowed}\n"
        "      access: rw\n"
        "features:\n"
        "  exec: true\n"
        "  files: true\n",
        encoding="utf-8",
    )
    policy = ConfigManager(config).load().policy

    class UnexpectedPrivilegedClient:
        async def execute(self, request):
            raise AssertionError("symlink-escaping cp must not be routed")

    result = await OperationExecutor(policy, privileged_client=UnexpectedPrivilegedClient()).execute(
        OperationRequest(
            "exec",
            {"argv": ["sudo", "cp", str(escaped_source), str(allowed / "destination")]},
        )
    )

    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "policy_denied"


@pytest.mark.asyncio
async def test_sudo_cp_destination_directory_does_not_follow_outside_target_symlink(tmp_path):
    source_root = tmp_path / "etc"
    destination_root = tmp_path / "opt"
    outside = tmp_path / "outside"
    source_root.mkdir()
    destination_root.mkdir()
    outside.mkdir()
    source = source_root / "input"
    source.write_text("safe", encoding="utf-8")
    directory = destination_root / "dest"
    directory.mkdir()
    (directory / "input").symlink_to(outside / "victim")

    config = tmp_path / "cp-symlink-destination.yaml"
    config.write_text(
        "allowed_commands:\n  - sudo cp\nfile_ops:\n  paths:\n"
        f"    - path: {source_root}\n      access: r\n"
        f"    - path: {destination_root}\n      access: rw\n"
        "features:\n  exec: true\n  files: true\n",
        encoding="utf-8",
    )
    policy = ConfigManager(config).load().policy

    class UnexpectedPrivilegedClient:
        async def execute(self, request):
            raise AssertionError("symlink target outside allowed paths must not be reached")

    result = await OperationExecutor(policy, privileged_client=UnexpectedPrivilegedClient()).execute(
        OperationRequest("exec", {"argv": ["sudo", "cp", "-a", str(source), str(directory)]})
    )
    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "policy_denied"


@pytest.mark.asyncio
async def test_search_matches_file_contents_without_following_symlink(tmp_path) -> None:
    policy, root = _policy(tmp_path)
    app = root / "app"
    app.mkdir()
    (app / "logic.py").write_text("def _collect_context():\n    return 1\n", encoding="utf-8")
    outside = tmp_path / "outside.py"
    outside.write_text("def _collect_context():\n    return 2\n", encoding="utf-8")
    (app / "linked.py").symlink_to(outside)
    for pattern in ("def _collect_context", "content:def _collect_context"):
        result = await OperationExecutor(policy).execute(OperationRequest(
            "read", {"path": str(app), "mode": "search", "pattern": pattern},
        ))
        assert result.status is ExecutionStatus.SUCCESS
        matches = json.loads(result.stdout)["matches"]
        assert len(matches) == 1
        assert matches[0]["path"] == "logic.py"
        assert matches[0]["line_number"] == 1
        assert matches[0]["match_type"] == "content"


@pytest.mark.asyncio
async def test_git_root_uses_repository_owner_identity(tmp_path, monkeypatch) -> None:
    import pwd
    policy, root = _policy(tmp_path)
    repo = root / "repo-owner"
    repo.mkdir()
    executor = OperationExecutor(policy)
    calls = []

    async def fake_run(argv, *, timeout_seconds, stdin=None):
        calls.append(argv)
        return executor._success_result(stdout="", started_at=0.0)

    monkeypatch.setattr(executor, "_run_process", fake_run)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    original_stat = Path.stat
    def owner_stat(path, *args, **kwargs):
        result = original_stat(path, *args, **kwargs)
        if Path(path) == repo:
            fields = list(result)
            fields[4] = 1001
            return os.stat_result(fields)
        return result
    monkeypatch.setattr(Path, "stat", owner_stat)
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: type("Owner", (), {"pw_name": "franek"})())
    result = await executor.execute(OperationRequest(
        "git", {"repo_path": str(repo), "action": "status"},
    ))
    assert result.status is ExecutionStatus.SUCCESS
    assert calls[0][:5] == ["runuser", "-u", "franek", "--", "git"]


@pytest.mark.asyncio
async def test_invalid_lifecycle_ticket_never_appears_in_result(tmp_path):
    config = tmp_path / "lifecycle.yaml"
    config.write_text("features: {lifecycle_update: true}")
    policy = ConfigManager(config).load().policy
    secret = "bad-private-ticket"
    result = await OperationExecutor(policy).execute(OperationRequest(
        "lifecycle_update", {"release_id":"a"*40, "archive_sha256":"b"*64,
          "download":{"origin":"https://agents.example", "package_sha256":"c"*64, "ticket":secret}}))
    assert result.error_code == "invalid_request"
    assert secret not in result.stderr and secret not in result.stdout
