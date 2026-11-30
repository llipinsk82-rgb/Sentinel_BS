import os
import sys
from pathlib import Path

import pytest

from sentinel_bs_agent.config import ConfigManager
from sentinel_bs_agent.executor import ExecutionStatus, OperationExecutor, OperationRequest


class FakePrivilegedClient:
    def __init__(self) -> None:
        self.requests = []

    async def execute(self, request):
        self.requests.append(request)
        from sentinel_bs_agent.executor import ExecutionResult
        return ExecutionResult(
            status=ExecutionStatus.SUCCESS,
            exit_code=0,
            stdout="privileged-ok\n",
            stderr="",
            truncated=False,
            duration_ms=1,
        )


def _manager(tmp_path: Path, text: str) -> ConfigManager:
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return ConfigManager(path)


def test_privileged_flags_parse_and_affect_semantic_hash(tmp_path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text(
        """
allowed_commands:
  - command: pct
    allowed_subcommands: [list, status]
    privileged: true
services:
  app:
    unit: app.service
    actions: [status, restart]
    privileged: true
features:
  exec: true
  services: true
""",
        encoding="utf-8",
    )
    manager = ConfigManager(path)
    first = manager.load()

    assert first.policy.command_rules[0].privileged is True
    assert first.policy.service_rules[0].privileged is True
    canonical = first.policy.canonical()
    assert canonical["command_rules"][0]["privileged"] is True
    assert canonical["service_rules"][0]["privileged"] is True

    path.write_text(path.read_text().replace("privileged: true", "privileged: false", 1))
    second = manager.load()
    assert second.revision == 2
    assert second.capabilities_hash != first.capabilities_hash


@pytest.mark.asyncio
async def test_agent_context_delegates_only_privileged_exec_and_service(tmp_path) -> None:
    policy = _manager(
        tmp_path,
        f"""
allowed_commands:
  - {sys.executable if os.name == 'nt' else Path(sys.executable).name}
  - command: pct
    allowed_subcommands: [status]
    privileged: true
services:
  app:
    unit: app.service
    actions: [restart]
    privileged: true
features:
  exec: true
  services: true
""",
    ).load().policy
    client = FakePrivilegedClient()
    executor = OperationExecutor(policy, privileged_client=client)

    local = await executor.execute(OperationRequest("exec", {"argv": [sys.executable, "-c", "print('local')"]}))
    privileged = await executor.execute(OperationRequest("exec", {"argv": ["pct", "status", "100"]}))
    service = await executor.execute(OperationRequest("service", {"service": "app", "action": "restart"}))

    assert local.status is ExecutionStatus.SUCCESS
    assert local.stdout == "local" + os.linesep
    assert privileged.stdout == "privileged-ok\n"
    assert service.stdout == "privileged-ok\n"
    assert [request.operation for request in client.requests] == ["exec", "service"]


@pytest.mark.asyncio
async def test_missing_helper_returns_controlled_failure(tmp_path) -> None:
    policy = _manager(
        tmp_path,
        """
allowed_commands:
  - command: pct
    allowed_subcommands: [status]
    privileged: true
features:
  exec: true
""",
    ).load().policy

    result = await OperationExecutor(policy).execute(
        OperationRequest("exec", {"argv": ["pct", "status", "100"]})
    )
    assert result.status is ExecutionStatus.FAILED
    assert result.error_code == "privileged_helper_unavailable"


@pytest.mark.asyncio
async def test_privileged_context_denies_non_privileged_rules_and_root_scripts(tmp_path) -> None:
    policy = _manager(
        tmp_path,
        f"""
allowed_commands:
  - echo
  - command: {Path('/usr/bin/python3').name}
    allowed_subcommands: [run]
    privileged: true
features:
  exec: true
  script_run: true
""",
    ).load().policy
    helper = OperationExecutor(policy, execution_context="privileged")

    non_priv = await helper.execute(OperationRequest("exec", {"argv": ["echo", "no"]}))
    script = await helper.execute(
        OperationRequest(
            "script_run",
            {"interpreter": "/usr/bin/python3", "content": "print('no')\n"},
        )
    )
    assert non_priv.error_code == "policy_denied"
    assert script.error_code == "policy_denied"
