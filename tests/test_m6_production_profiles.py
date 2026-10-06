from pathlib import Path

from sentinel_bs_agent.config import ConfigManager

ROOT = Path(__file__).resolve().parents[1]
PROFILES = ("os1", "os2", "franek", "proxmox")


def test_production_profiles_do_not_expose_unrestricted_interpreter_escape() -> None:
    for name in PROFILES:
        snapshot = ConfigManager(ROOT / "config/production" / f"{name}.yaml").load()
        policy = snapshot.policy
        assert "exec" in snapshot.capabilities
        assert "files" in snapshot.capabilities
        assert "script_run" not in snapshot.capabilities
        assert "services" in snapshot.capabilities

        rules = {rule.command: rule for rule in policy.command_rules}
        assert "python3" not in rules
        assert "bash" not in rules

        services = {rule.name: rule for rule in policy.service_rules}
        agent = services["sentinel-agent"]
        assert agent.unit == "sentinel-bs-agent.service"
        assert agent.actions == frozenset({"status", "is-active", "is-enabled", "restart"})
        assert agent.privileged is True
