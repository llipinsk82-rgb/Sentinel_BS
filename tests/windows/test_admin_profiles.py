"""Exercise the generated profiles with the native agent in an isolated directory."""
import os

import pytest

from sentinel_bs_agent.windows.config import ConfigManager
from sentinel_bs_agent.windows.executor import OperationExecutor, OperationRequest
from sentinel_bs_agent.windows.policy import PolicyDenied
from sentinel_bs_hub.panel.editor_review import editor_config, render_editor_config


@pytest.mark.skipif(os.name != "nt", reason="Native Windows")
@pytest.mark.asyncio
async def test_windows_profile_restart_and_downgrade(tmp_path):
    config = tmp_path / "config.yaml"
    manager = ConfigManager(config)
    admin = editor_config("windows", False)
    elevated = editor_config("windows", True, admin)
    config.write_text(render_editor_config(admin), encoding="utf-8")
    initial = manager.load()
    with pytest.raises(PolicyDenied):
        initial.policy.authorize_exec(["cmd.exe"])
    config.write_text(render_editor_config(elevated), encoding="utf-8")
    active = manager.load()
    assert active.revision == initial.revision + 1
    assert ConfigManager(config).load().capabilities_hash == active.capabilities_hash
    assert "host_admin_v1" in active.capabilities
    assert active.policy.resolve_service("EventLog", "status") == "EventLog"
    with pytest.raises(PolicyDenied):
        active.policy.authorize_exec([r"..\notepad.exe"])
    executor = OperationExecutor(active.policy)
    marker = str(tmp_path / "profile.txt")
    for operation, args, expected in [
        ("exec", {"argv": ["cmd.exe", "/d", "/c", "echo profile-ok"]}, "profile-ok"),
        ("script_run", {"interpreter": "powershell.exe", "content": "Write-Output 'profile-ok'"}, "profile-ok"),
        ("edit", {"path": marker, "mode": "write", "content": "profile-ok"}, ""),
        ("read", {"path": marker}, "profile-ok"),
    ]:
        result = await executor.execute(OperationRequest(operation, args))
        assert result.exit_code == 0 and expected in result.stdout, result
    config.write_text(render_editor_config(editor_config("windows", False, elevated)), encoding="utf-8")
    reduced = manager.load()
    assert reduced.capabilities_hash == initial.capabilities_hash
    with pytest.raises(PolicyDenied):
        reduced.policy.resolve_service("EventLog", "status")
