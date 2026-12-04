import argparse
import asyncio
import threading

import pytest

from sentinel_bs_agent.windows import windows_service_host
from sentinel_bs_agent.windows.identity import AgentIdentityFile, save_identity


def _args(tmp_path):
    config = tmp_path / "agent.yaml"
    config.write_text("features:\n  heartbeat: true\n", encoding="utf-8")
    identity = tmp_path / "identity.json"
    save_identity(identity, AgentIdentityFile("fixture-host", "fixture-credential"))
    return argparse.Namespace(
        config_path=config,
        identity_path=identity,
        hub_ws_url="ws://127.0.0.1:1/agent/ws",
    )


@pytest.mark.asyncio
async def test_service_worker_validates_configuration_then_stops(tmp_path, monkeypatch):
    args = _args(tmp_path)
    stopping = threading.Event()
    ready = []
    ended = asyncio.Event()

    class Runtime:
        def __init__(self, **kwargs):
            assert kwargs["identity"].host_id == "fixture-host"

        async def run(self, stop):
            await stop.wait()
            ended.set()

    monkeypatch.setattr(windows_service_host, "AgentRuntime", Runtime)

    def on_ready():
        ready.append(True)
        stopping.set()

    await asyncio.wait_for(windows_service_host.run_worker(args, stopping, on_ready), timeout=3)
    assert ready == [True]
    assert ended.is_set()


@pytest.mark.asyncio
async def test_service_worker_does_not_report_running_for_invalid_config(tmp_path):
    args = _args(tmp_path)
    args.config_path.write_text("features: [", encoding="utf-8")
    ready = []
    with pytest.raises(ValueError):
        await windows_service_host.run_worker(args, threading.Event(), lambda: ready.append(True))
    assert not ready


@pytest.mark.asyncio
async def test_service_worker_reports_unexpected_exit(tmp_path, monkeypatch):
    args = _args(tmp_path)

    class Runtime:
        def __init__(self, **kwargs):
            pass

        async def run(self, stop):
            return

    monkeypatch.setattr(windows_service_host, "AgentRuntime", Runtime)
    with pytest.raises(RuntimeError, match="stopped unexpectedly"):
        await windows_service_host.run_worker(args, threading.Event(), lambda: None)
