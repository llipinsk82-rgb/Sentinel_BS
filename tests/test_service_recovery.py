from configparser import ConfigParser
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("unit", ["sentinel-bs-agent.service", "sentinel-bs-hub.service"])
def test_linux_recovery_retries_without_dropping_service_hardening(unit):
    parser = ConfigParser(interpolation=None)
    parser.read(ROOT / "deploy" / "systemd" / unit)
    assert parser["Unit"]["StartLimitIntervalSec"] == "0"
    assert parser["Service"]["Restart"] == "always"
    assert int(parser["Service"]["RestartSec"]) >= 10
    assert parser["Service"]["NoNewPrivileges"] == "yes"
    assert parser["Service"]["ProtectSystem"] == "strict"


def test_windows_recovery_is_scoped_to_managed_service():
    installer = (ROOT / "tools" / "install_windows.ps1").read_text(encoding="utf-8")
    assert "$Name = 'SentinelBS'" in installer
    assert "restart/5000/restart/15000/restart/60000" in installer
    assert "& $sc failureflag $Name 1" in installer
    assert installer.count("Set-AgentRecovery") == 3
