from __future__ import annotations

import pytest

from sentinel_bs_agent import telemetry


def test_telemetry_collector_clamps_cpu_count_to_protocol_ceiling(monkeypatch) -> None:
    monkeypatch.setattr(telemetry.os, "cpu_count", lambda: 5000)
    payload = telemetry.collect_host_telemetry()
    assert payload.cpu_count == 4096


def test_telemetry_includes_reported_config_summary(tmp_path) -> None:
    from sentinel_bs_agent.config import ConfigManager

    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
agent:
  label: os1
features:
  exec: true
  files: true
allowed_commands:
  - uname
  - command: systemctl
    allowed_subcommands: [status]
file_ops:
  paths:
    - path: /tmp
      access: rw
services:
  nginx:
    unit: nginx.service
    actions: [status]
limits: {}
""".strip() + "\n",
        encoding="utf-8",
    )
    snapshot = ConfigManager(config_path).load()
    payload = telemetry.collect_host_telemetry(snapshot)
    assert payload.config is not None
    assert payload.config.config_digest == snapshot.config_digest
    assert payload.config.allowed_command_count == 2
    assert payload.config.allowed_path_count == 1
    assert payload.config.allowed_service_count == 1
    assert payload.config.policy_manager_compatible is True


@pytest.mark.asyncio
async def test_service_health_uses_policy_authorized_privileged_path() -> None:
    from sentinel_bs_agent.config import AgentConfigSnapshot
    from sentinel_bs_agent.executor import ExecutionResult, ExecutionStatus
    from sentinel_bs_agent.policy import LocalPolicy, ServiceRule

    class FakePrivilegedClient:
        def __init__(self) -> None:
            self.requests = []

        async def execute(self, request):
            self.requests.append(request)
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout="active\n",
                stderr="",
                truncated=False,
                duration_ms=1,
            )

    policy = LocalPolicy(
        capabilities=frozenset({"services"}),
        service_rules=(
            ServiceRule(
                name="sentinel-agent",
                unit="sentinel-bs-agent.service",
                actions=frozenset({"status", "is-active"}),
                privileged=True,
            ),
            ServiceRule(
                name="status-only",
                unit="status-only.service",
                actions=frozenset({"status"}),
                privileged=True,
            ),
        ),
    )
    snapshot = AgentConfigSnapshot(
        label="os1",
        capabilities=["services"],
        capabilities_hash="caps",
        revision=1,
        policy=policy,
        managed_config=None,
        config_digest=None,
        policy_manager_compatible=False,
    )
    client = FakePrivilegedClient()

    health = await telemetry.collect_service_health(snapshot, client)

    assert [(item.name, item.state) for item in health.services] == [("sentinel-agent", "active")]
    assert health.truncated is False
    assert len(client.requests) == 1
    assert client.requests[0].operation == "service"
    assert client.requests[0].args == {"service": "sentinel-agent", "action": "is-active"}
    assert client.requests[0].timeout_seconds == 3


@pytest.mark.asyncio
async def test_service_health_is_bounded_and_preserves_inactive_state() -> None:
    from sentinel_bs_agent.config import AgentConfigSnapshot
    from sentinel_bs_agent.executor import ExecutionResult, ExecutionStatus
    from sentinel_bs_agent.policy import LocalPolicy, ServiceRule

    class FakePrivilegedClient:
        async def execute(self, request):
            state = "inactive" if request.args["service"] == "service-00" else "active"
            return ExecutionResult(
                status=ExecutionStatus.FAILED if state == "inactive" else ExecutionStatus.SUCCESS,
                exit_code=3 if state == "inactive" else 0,
                stdout=state + "\n",
                stderr="",
                truncated=False,
                duration_ms=1,
                error_code="exit_nonzero" if state == "inactive" else None,
            )

    rules = tuple(
        ServiceRule(
            name=f"service-{index:02d}",
            unit=f"service-{index:02d}.service",
            actions=frozenset({"is-active"}),
            privileged=True,
        )
        for index in range(17)
    )
    snapshot = AgentConfigSnapshot(
        label="os1",
        capabilities=["services"],
        capabilities_hash="caps",
        revision=1,
        policy=LocalPolicy(capabilities=frozenset({"services"}), service_rules=rules),
        managed_config=None,
        config_digest=None,
        policy_manager_compatible=False,
    )

    health = await telemetry.collect_service_health(snapshot, FakePrivilegedClient())

    assert len(health.services) == 16
    assert health.services[0].name == "service-00"
    assert health.services[0].state == "inactive"
    assert health.truncated is True


def test_telemetry_reports_exact_current_release_id(monkeypatch) -> None:
    release_id = "a" * 40
    monkeypatch.setattr(telemetry, "current_release_id", lambda: release_id)
    payload = telemetry.collect_host_telemetry()
    assert payload.release_id == release_id
