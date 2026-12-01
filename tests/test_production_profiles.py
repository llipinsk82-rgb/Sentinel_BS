import hashlib
from pathlib import Path

import pytest
import yaml

from sentinel_bs_agent.config import ConfigManager
from sentinel_bs_agent.policy import PolicyDenied

ROOT = Path(__file__).resolve().parents[1]
PROD = ROOT / "config/production"


@pytest.mark.parametrize("name,label", [("os1","os1"), ("os2","os2")])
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


def test_franek_trusted_operator_exception_is_exact_and_not_confined() -> None:
    # Explicit historical owner-admin profile, introduced by 35a0f37.
    # Never interpret this as proof of a restricted file/command policy.
    profile = PROD / "franek.yaml"
    source = profile.read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(source).hexdigest() == "b10a924cd84deda0bf3216854a6572435e922245bda1f30edc9e546b7b727283"
    assert b"TRUSTED OPERATOR MODE" in source
    snapshot = ConfigManager(profile).load()
    assert snapshot.label == "franek"
    assert {"exec", "files", "git", "services", "script_run"} <= set(snapshot.capabilities)
    policy = snapshot.policy
    assert any(str(rule.path) == "/" and rule.access == "rw" for rule in policy.file_rules)
    # Policy authorization only: these assertions do not read or write any real file.
    assert policy.authorize_write("/etc/shadow") == Path("/etc/shadow").resolve()
    assert policy.resolve_exec_rule(["bash", "-lc", "id"]).command == "bash"
    assert not any(rule.command == "sudo" and rule.allowed_subcommands is None for rule in policy.command_rules)


def test_proxmox_profile_uses_explicit_simple_sudo_prefixes() -> None:
    profile = PROD / "proxmox.yaml"
    raw = yaml.safe_load(profile.read_text(encoding="utf-8"))
    expected = {
        "pct list",
        "pct status",
        "pct start",
        "pct reboot",
        "qm list",
        "qm status",
        "qm start",
        "qm reboot",
        "pvesh get",
        "pvesm status",
    }

    # Proxmox uses structured, restricted commands instead of blanket sudo.
    assert "sudo" not in [rule for rule in raw["allowed_commands"] if isinstance(rule, str)]
    assert any(isinstance(rule, dict) and rule.get("command") == "pct" for rule in raw["allowed_commands"])

    snapshot = ConfigManager(profile).load()
    policy = snapshot.policy
    assert snapshot.label == "proxmox"
    for command in expected:
        rule = policy.resolve_exec_rule(command.split())
        assert rule.privileged is True

    for argv in (
        ["sudo", "pct", "destroy", "103"],
        ["sudo", "qm", "destroy", "100"],
        ["sudo", "pct", "status", "103"],
        ["pvesh", "create", "/nodes"],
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
