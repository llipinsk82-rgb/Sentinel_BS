from __future__ import annotations

from sentinel_bs_agent import telemetry


def test_telemetry_collector_clamps_cpu_count_to_protocol_ceiling(monkeypatch) -> None:
    monkeypatch.setattr(telemetry.os, "cpu_count", lambda: 5000)
    payload = telemetry.collect_host_telemetry()
    assert payload.cpu_count == 4096
