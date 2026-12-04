import json
import os
from pathlib import Path

import pytest

from sentinel_bs_agent.windows.client import AgentClient, AgentIdentity
from sentinel_bs_agent.windows.config import ConfigManager
from sentinel_bs_agent.windows.telemetry import collect_host_telemetry, running_windows_release


@pytest.mark.skipif(os.name != "nt", reason="Native Windows host telemetry")
def test_windows_telemetry_is_real_and_protocol_compatible():
    root = Path(__file__).resolve().parents[2]
    config = ConfigManager(root/"config/examples/windows.yaml").load()
    data = collect_host_telemetry(config)
    assert data.os_name == "Windows"
    assert data.cpu_count == os.cpu_count()
    assert data.memory_total_bytes > 0
    assert 0 <= data.memory_available_bytes <= data.memory_total_bytes
    assert 0 <= data.storage_free_bytes <= data.storage_total_bytes
    assert data.uptime_seconds >= 0
    assert data.config.allowed_command_count == 3
    assert data.config.policy_manager_compatible is False
    hello = AgentClient(AgentIdentity("fixture", "host"), "ws://127.0.0.1:1", config).build_hello()
    assert hello.payload["telemetry"]["os_name"] == "Windows"
    assert hello.payload["control_features"] == []


def test_running_release_is_bound_to_runtime_and_manifest(tmp_path):
    sha = "a"*40
    root = tmp_path/"releases"/sha
    runtime = root/"runtime"
    runtime.mkdir(parents=True)
    exe = runtime/"python.exe"
    exe.touch()
    manifest = root/"release.json"
    manifest.write_text(json.dumps({"release_id": sha, "platform": "windows-x86_64"}))
    assert running_windows_release(exe) == sha
    manifest.write_text(json.dumps({"release_id": "b"*40, "platform": "windows-x86_64"}))
    assert running_windows_release(exe) is None
