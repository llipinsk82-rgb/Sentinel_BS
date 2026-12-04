from pathlib import Path

from sentinel_bs_agent.config import ConfigManager

ROOT = Path(__file__).resolve().parents[1]
PROFILES = ("os1", "os2", "franek", "proxmox")


def test_core_v1_profiles_enable_development_without_unrestricted_sudo() -> None:
    for name in PROFILES:
        snapshot = ConfigManager(ROOT / "config/production" / f"{name}.yaml").load()
        policy = snapshot.policy
        assert {"exec", "files", "script_run", "git", "services"}.issubset(snapshot.capabilities)
        # Script and Python run with the Unix account of the Agent, not root.
        assert any(rule.command == "python3" and not rule.privileged for rule in policy.command_rules)
        assert not any(rule.command == "sudo" and rule.allowed_subcommands is None for rule in policy.command_rules)
        root_write = any(str(rule.path) == "/" and rule.access == "rw" for rule in policy.file_rules)
        # 35a0f37 explicitly created a dedicated trusted-operator exception.
        # It is not a least-privilege/sandboxed profile. Its exact source is
        # pinned in test_production_profiles and must be reviewed if changed.
        assert root_write == (name == "franek")

        services = {rule.name: rule for rule in policy.service_rules}
        agent = services["sentinel-agent"]
        assert agent.unit == "sentinel-bs-agent.service"
        assert agent.actions == frozenset({"status", "is-active", "is-enabled", "restart"})
        assert agent.privileged is True
