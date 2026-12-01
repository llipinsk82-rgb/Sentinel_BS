import os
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
    "features:\n  lifecycle_update: true\n",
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
