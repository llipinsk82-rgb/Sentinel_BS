from pathlib import Path

import pytest
import yaml

from sentinel_bs_agent.config import ConfigManager
from sentinel_bs_shared.policy_control import AgentConfigV1


def test_runtime_accepts_managed_unrestricted_structured_command(tmp_path: Path):
    raw = {
        "agent": {"label": "x"},
        "features": {},
        "allowed_commands": [{"command": "hostname", "allowed_subcommands": None, "privileged": False}],
        "file_ops": {"paths": []},
        "services": {},
        "limits": {},
    }
    AgentConfigV1.model_validate(raw)
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    snap = ConfigManager(path).load()
    assert snap.policy_manager_compatible is True
