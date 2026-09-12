from pathlib import Path

import pytest

from sentinel_bs_agent.config import ConfigManager
from sentinel_bs_agent.policy import PolicyDenied


ROOT = Path(__file__).resolve().parents[1]


def test_vps_profile_parses_and_scopes_paths() -> None:
    snapshot = ConfigManager(ROOT / "config/examples/vps.yaml").load()
    policy = snapshot.policy
    assert "exec" in snapshot.capabilities
    assert "git" in snapshot.capabilities
    assert policy.resolve_service("app", "restart") == "blackserv-app.service"
    assert policy.service_rules[0].privileged is True
    policy.authorize_read("/var/log/blackserv/app.log")
    policy.authorize_write("/opt/blackserv-app/config.yaml")
    with pytest.raises(PolicyDenied):
        policy.authorize_write("/etc/shadow")


def test_proxmox_profile_allows_controlled_ops_but_denies_destroy() -> None:
    snapshot = ConfigManager(ROOT / "config/examples/proxmox.yaml").load()
    policy = snapshot.policy

    policy.authorize_exec(["pct", "list"])
    policy.authorize_exec(["pct", "status", "100"])
    policy.authorize_exec(["qm", "reboot", "101"])
    policy.authorize_exec(["pvesh", "get", "/nodes"])
    policy.authorize_exec(["pvesm", "status"])
    assert all(rule.privileged for rule in policy.command_rules)

    for argv in (["pct", "destroy", "100"], ["qm", "destroy", "101"]):
        with pytest.raises(PolicyDenied):
            policy.authorize_exec(argv)
