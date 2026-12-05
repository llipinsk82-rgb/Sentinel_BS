from __future__ import annotations

from types import SimpleNamespace

import pytest

from sentinel_bs_agent.windows import windows_services
from sentinel_bs_agent.windows.executor import _windows_service_helper_action


def test_sentinelbs_restart_is_queued_but_other_services_remain_inline() -> None:
    assert _windows_service_helper_action("restart", "SentinelBS") == "queue-restart"
    assert _windows_service_helper_action("restart", "sentinelbs") == "queue-restart"
    assert _windows_service_helper_action("restart", "EventLog") == "restart"
    assert _windows_service_helper_action("status", "SentinelBS") == "status"


def test_queue_self_restart_uses_task_scheduler_and_recovery_finally(tmp_path, monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append([str(value) for value in argv])
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(windows_services.subprocess, "run", fake_run)
    monkeypatch.setattr(
        windows_services.uuid, "uuid4", lambda: SimpleNamespace(hex="a" * 32)
    )
    monkeypatch.setenv("SystemRoot", r"C:\Windows")

    windows_services._queue_self_restart("SentinelBS", data_root=tmp_path)

    script = tmp_path / (".self-restart-" + "a" * 32 + ".ps1")
    assert script.is_file()
    body = script.read_text(encoding="utf-8")
    assert "Start-Sleep -Seconds 5" in body
    assert "Stop-Service -Name $ServiceName" in body
    assert "finally {" in body
    assert "Start-Service -Name $ServiceName" in body
    assert body.index("/Delete /TN $TaskName") < body.index("Start-Sleep -Seconds 5")
    assert body.index("Stop-Service -Name $ServiceName") < body.index("finally {")
    assert body.index("finally {") < body.index("Start-Service -Name $ServiceName")

    assert len(calls) == 2
    create, start = calls
    assert "/Create" in create
    assert "/SC" in create and "ONSTART" in create
    assert "/RU" in create and "SYSTEM" in create
    assert "/TR" in create
    assert "/Run" in start
    assert create[create.index("/TN") + 1] == start[start.index("/TN") + 1]


def test_queue_self_restart_is_reserved_for_managed_service(tmp_path) -> None:
    with pytest.raises(ValueError, match="reserved"):
        windows_services._queue_self_restart("EventLog", data_root=tmp_path)


def test_queue_self_restart_refuses_missing_managed_data_root(tmp_path) -> None:
    missing = tmp_path / "missing"
    with pytest.raises(OSError, match="data root unavailable"):
        windows_services._queue_self_restart("SentinelBS", data_root=missing)
    assert not missing.exists()
