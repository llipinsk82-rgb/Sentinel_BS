import os
import base64
import hashlib
import json
from pathlib import Path

import pytest

from sentinel_bs_agent.windows.config import ConfigError, ConfigManager
from sentinel_bs_agent.windows.executor import OperationExecutor, OperationRequest
from sentinel_bs_agent.windows.policy import PolicyDenied
from sentinel_bs_agent.windows.windows_files import locked_parents, read_verified

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Native Windows security regressions")


def test_default_profile_is_minimum_authority():
    path = Path(__file__).resolve().parents[2] / "config/examples/windows.yaml"
    policy = ConfigManager(path).load().policy
    policy.authorize_exec(["hostname.exe"])
    policy.authorize_exec(["whoami.exe"])
    policy.authorize_exec(["ipconfig.exe", "/all"])
    for argv in (["hostname.exe", "unexpected"], ["whoami.exe", "/all"],
                 ["ipconfig.exe", "/all", "/release"], ["ipconfig.exe", "/release"]):
        with pytest.raises(PolicyDenied):
            policy.authorize_exec(argv)
    assert "git" not in policy.capabilities and "script_run" not in policy.capabilities


def test_monitoring_profile_has_no_mutating_authority():
    path = Path(__file__).resolve().parents[2] / "config/examples/windows-monitoring.yaml"
    policy = ConfigManager(path).load().policy
    assert policy.capabilities == {"heartbeat", "exec"}
    assert not policy.file_rules and not policy.service_rules
    policy.authorize_exec(["hostname.exe"])
    with pytest.raises(PolicyDenied):
        policy.authorize_exec(["cmd.exe", "/c", "echo denied"])


def test_admin_profile_explicitly_enables_owner_admin_surface():
    path = Path(__file__).resolve().parents[2] / "config/examples/windows-admin.yaml"
    policy = ConfigManager(path).load().policy
    assert {"heartbeat", "exec", "files", "services", "git", "script_run"} <= policy.capabilities
    policy.authorize_exec(["powershell.exe", "-NoProfile", "-Command", "Get-ComputerInfo"])
    policy.authorize_exec(["cmd.exe", "/c", "ver"])
    policy.authorize_script("powershell.exe")
    roots = {str(rule.path).rstrip("\\").casefold(): rule.access for rule in policy.file_rules}
    for drive in ("c:", "d:", "e:", "f:", "g:"):
        assert roots[drive] == "rw"
    service = policy.resolve_service_rule("sentinelbs", "restart")
    assert service.unit == "SentinelBS"


def _executor(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    config = tmp_path / "config.yaml"
    config.write_text(f"features:\n  files: true\nfile_ops:\n  paths:\n    - path: '{workspace}'\n      access: rw\nlimits:\n  max_write_bytes: 32\n", encoding="utf-8")
    return OperationExecutor(ConfigManager(config).load().policy), workspace


@pytest.mark.parametrize("name", ["CON", "NUL.txt", "COM1.txt", "file.txt:hidden", "file.txt.", "file.txt "])
@pytest.mark.asyncio
async def test_special_windows_paths_refused(tmp_path, name):
    executor, workspace = _executor(tmp_path)
    result = await executor.execute(OperationRequest("edit", {"path": str(workspace/name), "mode": "write", "content": "fixture"}))
    assert result.error_code == "policy_denied"


@pytest.mark.asyncio
async def test_hardlinks_cannot_read_or_modify_outside_scope(tmp_path):
    executor, workspace = _executor(tmp_path)
    outside = tmp_path/"outside.txt"
    outside.write_text("fixture")
    link = workspace/"link.txt"
    os.link(outside, link)
    for op, extra in [("read", {}), ("edit", {"mode":"append","content":"x"}),
                      ("edit", {"mode":"write","content":"x"})]:
        result = await executor.execute(OperationRequest(op, {"path": str(link), **extra}))
        assert result.error_code == "policy_denied"
    assert outside.read_text() == "fixture"
    with pytest.raises(PolicyDenied, match="hard-linked"):
        read_verified(link, 32)


@pytest.mark.asyncio
async def test_append_and_replace_are_bounded(tmp_path):
    executor, workspace = _executor(tmp_path)
    file = workspace/"file.txt"
    file.write_text("x"*30)
    for mode, content, extra in [("append","abc",{}),("replace","abcd",{"old":"x"})]:
        result = await executor.execute(OperationRequest("edit", {"path": str(file), "mode": mode, "content": content, **extra}))
        assert result.error_code == "result_too_large"
        assert file.read_text() == "x"*30
    ok = await executor.execute(OperationRequest("edit", {"path": str(file), "mode": "append", "content":"yz"}))
    assert ok.exit_code == 0
    assert file.read_text() == "x"*30+"yz"


def test_open_directory_cannot_be_renamed_during_operation(tmp_path):
    workspace = tmp_path/"workspace"
    workspace.mkdir()
    file = workspace/"test.txt"
    file.write_text("fixture")
    with locked_parents(file.resolve()):
        with pytest.raises(OSError):
            workspace.rename(tmp_path/"other")
        assert read_verified(file.resolve(), 32) == b"fixture"


@pytest.mark.parametrize("text", [
    "features:\n  lifecycle_update: 'true'\n",
    "file_ops:\n  allowed_paths: []\n",
    "agent:\n  unknown: true\n",
    "typo: true\n",
    "allowed_commands:\n  - command: whoami.exe\n    allowed_argv: [[]]\n    allowed_subcommands: ['/all']\n",
])
def test_invalid_windows_config_rejected(tmp_path, text):
    config = tmp_path/"bad.yaml"
    config.write_text(text)
    with pytest.raises(ConfigError):
        ConfigManager(config).load()

@pytest.mark.asyncio
async def test_typed_windows_file_operations(tmp_path):
    executor, workspace = _executor(tmp_path)
    file = workspace/"binary.dat"
    data = bytes(range(16))
    args = {"path": str(file), "mode": "upload",
            "content_base64": base64.b64encode(data).decode("ascii"),
            "sha256": hashlib.sha256(data).hexdigest(), "overwrite": False}
    result = await executor.execute(OperationRequest("edit", args))
    assert result.exit_code == 0, result
    assert file.read_bytes() == data
    duplicate = await executor.execute(OperationRequest("edit", args))
    assert duplicate.error_code == "destination_exists"
    invalid = await executor.execute(OperationRequest("edit", dict(args, sha256="0"*64, overwrite=True)))
    assert invalid.error_code == "checksum_mismatch"
    assert file.read_bytes() == data
    info = await executor.execute(OperationRequest("read", {"path": str(file), "mode": "stat"}))
    assert json.loads(info.stdout)["size"] == len(data)
    listing = await executor.execute(OperationRequest("read", {"path": str(workspace), "mode": "list"}))
    assert json.loads(listing.stdout)["entries"][0]["path"] == "binary.dat"
    result = await executor.execute(OperationRequest("read", {"path": str(file), "mode": "download"}))
    payload = json.loads(result.stdout)
    assert base64.b64decode(payload["content_base64"]) == data
    assert payload["sha256"] == args["sha256"]
    small = await executor.execute(OperationRequest("read", {"path": str(file), "mode": "download", "max_bytes": 4}))
    assert small.error_code == "download_too_large"
    denied = await executor.execute(OperationRequest("read", {"path": str(workspace), "mode": "search", "pattern": "content:fixture"}))
    assert denied.error_code == "unsupported_operation"
    outside = tmp_path/"outside.dat"
    denied = await executor.execute(OperationRequest("edit", dict(args, path=str(outside))))
    assert denied.error_code == "policy_denied"
    assert not outside.exists()

@pytest.mark.asyncio
async def test_bounded_discovery_and_project_snapshot(tmp_path):
    executor, workspace = _executor(tmp_path)
    sub = workspace/"src"
    sub.mkdir()
    (sub/"Main.PY").write_text("fixture")
    (workspace/"readme.md").write_text("fixture")
    outside = tmp_path/"outside.txt"
    outside.write_text("not in scope")
    os.link(outside, workspace/"linked.py")
    found = await executor.execute(OperationRequest("read", {
        "path": str(workspace), "mode": "search", "pattern": "*.py",
    }))
    assert found.exit_code == 0, found
    assert [x["path"] for x in json.loads(found.stdout)["matches"]] == ["src/Main.PY"]
    limited = await executor.execute(OperationRequest("read", {
        "path": str(workspace), "mode": "search", "pattern": "*", "max_entries": 1,
    }))
    assert len(json.loads(limited.stdout)["matches"]) == 1 and limited.truncated
    snap = await executor.execute(OperationRequest("read", {
        "path": str(workspace), "mode": "project_snapshot",
    }))
    result = json.loads(snap.stdout)
    assert result["top_level_dirs"] == ["src"]
    assert result["extensions"] == {".md": 1, ".py": 1}
    assert result["git"] is None

@pytest.mark.asyncio
async def test_copy_move_and_backup_delete(tmp_path):
    executor, workspace = _executor(tmp_path)
    source, copied, moved, backup = [workspace/name for name in ("source.txt", "copy.txt", "moved.txt", "backup.txt")]
    source.write_bytes(b"fixture")
    async def edit(mode, path, **kwargs):
        return await executor.execute(OperationRequest("edit", {"path": str(path), "mode": mode, **kwargs}))
    result = await edit("copy", source, destination=str(copied))
    assert result.exit_code == 0, result
    assert copied.read_bytes() == source.read_bytes() == b"fixture"
    assert (await edit("copy", source, destination=str(copied))).error_code == "destination_exists"
    assert (await edit("move", copied, destination=str(source), overwrite=True)).error_code == "overwrite_not_supported"
    result = await edit("move", copied, destination=str(moved))
    assert result.exit_code == 0, result
    assert not copied.exists() and moved.read_bytes() == b"fixture"
    result = await edit("delete", moved, backup_path=str(backup))
    assert result.exit_code == 0, result
    assert not moved.exists() and backup.read_bytes() == b"fixture"
    denied = await edit("delete", source, backup_path=str(tmp_path/"outside.txt"))
    assert denied.error_code == "policy_denied" and source.exists()
    assert (await edit("delete", source, backup_path=str(backup))).error_code == "destination_exists"
    assert source.exists() and backup.read_bytes() == b"fixture"
