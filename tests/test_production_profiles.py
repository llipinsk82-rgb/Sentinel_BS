from pathlib import Path

import pytest
import yaml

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


def test_proxmox_profile_uses_explicit_simple_sudo_prefixes() -> None:
    profile = PROD / "proxmox.yaml"
    raw = yaml.safe_load(profile.read_text(encoding="utf-8"))
    expected = {
        "sudo pct list",
        "sudo pct status",
        "sudo pct start",
        "sudo pct reboot",
        "sudo qm list",
        "sudo qm status",
        "sudo qm start",
        "sudo qm reboot",
        "sudo pvesh get",
        "sudo pvesm status",
    }

    assert expected <= set(raw["allowed_commands"])
    assert all(isinstance(rule, str) for rule in raw["allowed_commands"])
    assert "sudo" not in raw["allowed_commands"]

    snapshot = ConfigManager(profile).load()
    policy = snapshot.policy
    assert snapshot.label == "proxmox"
    for command in expected:
        policy.authorize_exec(command.split())

    for argv in (
        ["sudo", "pct", "destroy", "103"],
        ["sudo", "qm", "destroy", "100"],
        ["pct", "status", "103"],
        ["pvesh", "get", "/nodes"],
    ):
        with pytest.raises(PolicyDenied):
            policy.authorize_exec(argv)
    with pytest.raises(PolicyDenied):
        policy.authorize_write("/etc/pve/storage.cfg")


def test_all_production_profiles_allow_agent_restart() -> None:
    for name in ("os1", "os2", "franek", "proxmox"):
        snapshot = ConfigManager(PROD / f"{name}.yaml").load()
        service = next(
            rule for rule in snapshot.policy.service_rules
            if rule.name == "sentinel-agent"
        )
        assert "restart" in service.actions
        assert service.privileged is True


def test_all_production_profiles_are_policy_manager_compatible() -> None:
    for path in sorted(PROD.glob("*.yaml")):
        snapshot = ConfigManager(path).load()
        assert snapshot.policy_manager_compatible is True, path.name
        assert snapshot.managed_config is not None, path.name
        assert snapshot.config_digest is not None, path.name
        assert len(snapshot.config_digest) == 64, path.name
