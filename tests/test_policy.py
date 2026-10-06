from pathlib import Path

import pytest

from sentinel_bs_agent.config import ConfigError, ConfigManager
from sentinel_bs_agent.policy import PolicyDenied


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
    assert snapshot.capabilities == ["exec", "files", "git", "heartbeat", "script_run", "services"]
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


def test_exec_requires_configured_command_name_not_caller_path(tmp_path) -> None:
    manager = _write(
        tmp_path / "config.yaml",
        """
allowed_commands: [echo]
features:
  exec: true
""",
    )
    policy = manager.load().policy

    policy.authorize_exec(["echo", "ok"])
    with pytest.raises(PolicyDenied, match="command path denied"):
        policy.authorize_exec(["/bin/echo", "ok"])
    with pytest.raises(PolicyDenied):
        policy.authorize_exec(["/bin/sh", "-c", "echo ok"])


def test_privileged_exec_rejects_caller_selected_executable_path(tmp_path) -> None:
    manager = _write(
        tmp_path / "config.yaml",
        """
allowed_commands:
  - command: pct
    allowed_subcommands: [list, status]
    privileged: true
features:
  exec: true
""",
    )
    policy = manager.load().policy

    policy.authorize_exec(["pct", "list"])
    with pytest.raises(PolicyDenied, match="privileged command path denied"):
        policy.authorize_exec(["/home/debian/pct", "list"])
    with pytest.raises(PolicyDenied, match="privileged command path denied"):
        policy.authorize_exec(["./pct", "status", "100"])


def test_nonprivileged_exec_rejects_caller_selected_executable_path(tmp_path) -> None:
    manager = _write(
        tmp_path / "config.yaml",
        """
allowed_commands: [hostname]
features:
  exec: true
""",
    )
    policy = manager.load().policy

    policy.authorize_exec(["hostname"])
    with pytest.raises(PolicyDenied, match="command path denied"):
        policy.authorize_exec(["/home/debian/hostname"])
    with pytest.raises(PolicyDenied, match="command path denied"):
        policy.authorize_exec(["./hostname"])


def test_script_run_requires_configured_interpreter_name_not_caller_path(tmp_path) -> None:
    manager = _write(
        tmp_path / "config.yaml",
        """
allowed_commands: [python3]
features:
  script_run: true
""",
    )
    policy = manager.load().policy

    policy.authorize_script("python3")
    with pytest.raises(PolicyDenied, match="interpreter path denied"):
        policy.authorize_script("/home/debian/python3")
    with pytest.raises(PolicyDenied, match="interpreter path denied"):
        policy.authorize_script("./python3")
