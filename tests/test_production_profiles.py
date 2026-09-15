from pathlib import Path

import pytest

from sentinel_bs_agent.config import ConfigManager
from sentinel_bs_agent.policy import PolicyDenied

ROOT = Path(__file__).resolve().parents[1]
PROD = ROOT / "config/production"


@pytest.mark.parametrize("name,label", [("os1","os1"), ("os2","os2"), ("franek","franek")])
def test_vm_production_profiles_have_expected_safe_control_plane(name: str, label: str) -> None:
    snapshot = ConfigManager(PROD / f"{name}.yaml").load()
    policy = snapshot.policy
    assert snapshot.label == label
    assert {"exec", "files", "git"}.issubset(set(snapshot.capabilities))
    policy.authorize_exec(["hostname"])
    policy.authorize_exec(["uptime"])
    policy.authorize_read("/etc/hostname")
    policy.authorize_read("/var/log/syslog")
    policy.authorize_write("/opt/sentinel-bs-smoke.txt")
    with pytest.raises(PolicyDenied):
        policy.authorize_write("/etc/shadow")
    with pytest.raises(PolicyDenied):
        policy.authorize_exec(["bash", "-lc", "id"])


def test_proxmox_production_profile_keeps_destructive_operations_denied() -> None:
    snapshot = ConfigManager(PROD / "proxmox.yaml").load()
    policy = snapshot.policy
    assert snapshot.label == "proxmox"
    assert policy.authorize_exec(["pvesh", "get", "/nodes"]) is None
    pvesh = next(rule for rule in policy.command_rules if rule.command == "pvesh")
    assert pvesh.privileged is True
    for argv in (["pct", "destroy", "103"], ["qm", "destroy", "100"]):
        with pytest.raises(PolicyDenied):
            policy.authorize_exec(argv)
    with pytest.raises(PolicyDenied):
        policy.authorize_write("/etc/pve/storage.cfg")


def test_all_production_profiles_are_policy_manager_compatible() -> None:
    for path in sorted(PROD.glob("*.yaml")):
        snapshot = ConfigManager(path).load()
        assert snapshot.policy_manager_compatible is True, path.name
        assert snapshot.managed_config is not None, path.name
        assert snapshot.config_digest is not None, path.name
        assert len(snapshot.config_digest) == 64, path.name
