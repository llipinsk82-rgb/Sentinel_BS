import os
import sys
from pathlib import Path

import pytest

from sentinel_bs_agent.windows.config import ConfigError, ConfigManager
from sentinel_bs_agent.windows.policy import PolicyDenied


def _write(path: Path, text: str) -> ConfigManager:
    path.write_text(text, encoding="utf-8")
    return ConfigManager(path)


def test_policy_parses_structured_rules_and_limits(tmp_path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    manager = _write(
        tmp_path / "config.yaml",
        f"""
agent:
  label: os1
allowed_commands:
  - echo
  - command: pct
    allowed_subcommands: [list, status, start, reboot]
file_ops:
  paths:
    - path: {root}
      access: rw
services:
  panel:
    unit: blackserv-panel.service
    actions: [status, restart, is-active]
features:
  exec: true
  script_run: true
  files: true
  services: true
  git: true
limits:
  max_timeout_seconds: 30
  max_output_bytes: 4096
  max_read_bytes: 8192
  max_write_bytes: 8192
  max_parallel_jobs: 3
  job_cache_size: 64
""",
    )

    snapshot = manager.load()
    policy = snapshot.policy

    assert snapshot.label == "os1"
    assert snapshot.capabilities == ["exec", "files", "git", "script_run", "services"]
    assert policy.limits.max_timeout_seconds == 30
    assert policy.limits.max_parallel_jobs == 3
    policy.authorize_exec(["echo", "ok"])
    policy.authorize_exec(["pct", "status", "100"])
    assert policy.resolve_service("panel", "restart") == "blackserv-panel.service"
    assert policy.authorize_read(root / "a.txt").is_relative_to(root.resolve())
    assert policy.authorize_write(root / "b.txt").is_relative_to(root.resolve())


def test_proxmox_destructive_subcommands_are_denied(tmp_path) -> None:
    manager = _write(
        tmp_path / "config.yaml",
        """
allowed_commands:
  - command: pct
    allowed_subcommands: [list, status, start, reboot]
  - command: qm
    allowed_subcommands: [list, status, start, reboot]
features:
  exec: true
""",
    )
    policy = manager.load().policy

    with pytest.raises(PolicyDenied):
        policy.authorize_exec(["pct", "destroy", "100"])
    with pytest.raises(PolicyDenied):
        policy.authorize_exec(["qm", "destroy", "101"])


def test_file_policy_denies_parent_and_symlink_escape(tmp_path) -> None:
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    (allowed / "escape").symlink_to(outside, target_is_directory=True)
    manager = _write(
        tmp_path / "config.yaml",
        f"""
file_ops:
  paths:
    - path: {allowed}
      access: rw
features:
  files: true
""",
    )
    policy = manager.load().policy

    with pytest.raises(PolicyDenied):
        policy.authorize_read(allowed / ".." / "outside" / "secret.txt")
    with pytest.raises(PolicyDenied):
        policy.authorize_write(allowed / "escape" / "new.txt")


def test_read_only_rule_allows_read_but_denies_write(tmp_path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    manager = _write(
        tmp_path / "config.yaml",
        f"""
file_ops:
  paths:
    - path: {logs}
      access: r
features:
  files: true
""",
    )
    policy = manager.load().policy

    policy.authorize_read(logs / "app.log")
    with pytest.raises(PolicyDenied):
        policy.authorize_write(logs / "app.log")


@pytest.mark.parametrize(
    "snippet",
    [
        "file_ops:\n  paths:\n    - path: /tmp\n      access: x\n",
        "limits:\n  max_timeout_seconds: 0\n",
        "limits:\n  max_parallel_jobs: 0\n",
        "services:\n  bad:\n    unit: bad.service\n    actions: [destroy]\n",
    ],
)
def test_invalid_policy_config_is_rejected(tmp_path, snippet: str) -> None:
    manager = _write(tmp_path / "config.yaml", snippet)
    with pytest.raises(ConfigError):
        manager.load()


@pytest.mark.skipif(os.name == "nt", reason="Linux basename compatibility")
def test_command_basename_not_path_text_controls_authorization(tmp_path) -> None:
    manager = _write(
        tmp_path / "config.yaml",
        """
allowed_commands: [echo]
features:
  exec: true
""",
    )
    policy = manager.load().policy

    policy.authorize_exec(["/bin/echo", "ok"])
    with pytest.raises(PolicyDenied):
        policy.authorize_exec(["/bin/sh", "-c", "echo ok"])


@pytest.mark.skipif(os.name != "nt", reason="Windows executable path regression")
def test_windows_command_path_cannot_be_substituted(tmp_path) -> None:
    executable = Path(sys.executable).resolve()
    manager = _write(tmp_path / "config.yaml", f"""
allowed_commands:
  - '{executable}'
features:
  exec: true
  script_run: true
""")
    policy = manager.load().policy
    assert policy.resolve_exec_rule([str(executable)]).executable_path == str(executable)
    assert policy.resolve_exec_rule([executable.name.upper()]).executable_path == str(executable)
    impostor = tmp_path / executable.name
    impostor.touch()
    with pytest.raises(PolicyDenied, match="command path denied"):
        policy.authorize_exec([str(impostor)])
    with pytest.raises(PolicyDenied, match="command path denied"):
        policy.authorize_script(str(impostor))
    with pytest.raises(PolicyDenied, match="relative command path denied"):
        policy.authorize_exec([".\\" + executable.name])


@pytest.mark.skipif(os.name != "nt", reason="Windows trusted PATH regression")
@pytest.mark.asyncio
async def test_windows_bare_command_does_not_use_user_writable_path(tmp_path, monkeypatch) -> None:
    from sentinel_bs_agent.windows.executor import OperationExecutor, OperationRequest

    (tmp_path / "untrusted.exe").touch()
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ.get("PATH", ""))
    manager = _write(tmp_path / "config.yaml", """
allowed_commands: [untrusted.exe]
features:
  exec: true
""")
    result = await OperationExecutor(manager.load().policy).execute(
        OperationRequest("exec", {"argv": ["untrusted.exe"]}))
    assert result.error_code == "not_found"
