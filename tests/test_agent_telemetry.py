from __future__ import annotations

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
