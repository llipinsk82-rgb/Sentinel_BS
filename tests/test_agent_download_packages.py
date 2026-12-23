from __future__ import annotations

import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest

from sentinel_bs_hub.panel.agent_downloads import load_packages, verified
from tools import package_agent_downloads as builder


@pytest.fixture
def raw_bundles(tmp_path, monkeypatch):
    release = "a" * 40
    repo = Path(__file__).resolve().parents[1]
    monkeypatch.setattr(builder, "current_git_sha", lambda repo: release)
    monkeypatch.setattr(builder, "ensure_source_matches_release", lambda *args: None)
    windows = tmp_path / "raw.zip"
    linux = tmp_path / "raw.tar.gz"
    with zipfile.ZipFile(windows, "w") as archive:
        archive.writestr("release.json", json.dumps({
            "release_id": release, "platform": "windows-x86_64",
        }))
    with tarfile.open(linux, "w:gz") as archive:
        data = json.dumps({"release_id": release, "platform": "linux-x86_64"}).encode()
        member = tarfile.TarInfo(f"sentinel-bs-{release[:12]}-linux-x86_64/manifest.json")
        member.size = len(data)
        archive.addfile(member, io.BytesIO(data))
    return repo, windows, linux, tmp_path / "published"


def test_packages_use_same_release_and_fixed_tls_origin(raw_bundles):
    repo, windows, linux, output = raw_bundles
    origin = "https://agents.example"
    assert builder.package(repo, windows, linux, output, origin) == output
    packages = load_packages(output)
    assert set(packages) == {"windows", "linux"}
    assert all(verified(package) and package.origin == origin for package in packages.values())
    with zipfile.ZipFile(packages["windows"].path) as archive:
        assert set(archive.namelist()) == {
            "agent.zip", "install_windows.ps1", "Install-SentinelBS.ps1",
            "Install-SentinelBS.cmd", "Install-SentinelBS-Monitoring.cmd",
            "Install-SentinelBS-Administrator.cmd", "README.txt",
        }
        launcher = archive.read("Install-SentinelBS.ps1").decode()
        assert origin in launcher and builder.digest(windows) in launcher
        assert "$flags.Admin = $true" in launcher
        assert "$flags.Monitoring = $true" in launcher
        assert "$Profile='Standard'" in launcher
        assert "-AllowLoopbackHttp" not in launcher and "-EnrollmentFromStdin" not in launcher
        cmd = archive.read("Install-SentinelBS.cmd").decode()
        assert "ExecutionPolicy Bypass" in cmd and "-Verb RunAs" in cmd
        assert "SENTINELBS_INSTALL=%~dp0Install-SentinelBS.ps1" in cmd
        assert "-ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$q,'-Profile','Standard')" in cmd
        assert "'-Profile','Monitoring'" in archive.read("Install-SentinelBS-Monitoring.cmd").decode()
        assert "'-Profile','Administrator'" in archive.read("Install-SentinelBS-Administrator.cmd").decode()
        assert archive.read("agent.zip") == windows.read_bytes()
    with tarfile.open(packages["linux"].path, "r:gz") as archive:
        assert set(archive.getnames()) == {"agent.tar.gz", "config.yaml", "config-standard.yaml", "config-admin.yaml", "install-linux.sh", "README.txt"}
        launcher = archive.extractfile("install-linux.sh").read().decode()
        assert "wss://agents.example/agent/ws" in launcher
        assert "--policy-trust-bootstrap" in launcher and "--enrollment-stdin" in launcher
        assert "standard) config=config-standard.yaml" in launcher
        assert "monitoring) config=config.yaml" in launcher
        assert "administrator) config=config-admin.yaml" in launcher
        assert builder.digest(linux) in launcher
        assert archive.extractfile("agent.tar.gz").read() == linux.read_bytes()


@pytest.mark.parametrize("origin", ["http://agents.example", "https://user@agents.example", "https://agents.example/api", "https://agents.example:99999", "https://agents.example;echo bad"])
def test_insecure_or_injected_endpoint_rejected(raw_bundles, origin):
    repo, windows, linux, output = raw_bundles
    with pytest.raises(ValueError, match="HTTPS"):
        builder.package(repo, windows, linux, output, origin)
    assert not output.exists()


def test_mismatched_raw_release_rejected(raw_bundles):
    repo, windows, linux, output = raw_bundles
    with zipfile.ZipFile(windows, "w") as archive:
        archive.writestr("release.json", json.dumps({
            "release_id": "b" * 40, "platform": "windows-x86_64",
        }))
    with pytest.raises(ValueError, match="exact Git revision"):
        builder.package(repo, windows, linux, output, "https://agents.example")
    assert not output.exists()


def test_catalog_rejects_bad_hash_and_missing_file(raw_bundles):
    repo, windows, linux, output = raw_bundles
    builder.package(repo, windows, linux, output, "https://agents.example")
    (output / "catalog.json").write_text("{}", encoding="utf-8")
    assert not load_packages(output)


def test_production_catalog_uses_agent_revision_and_rejects_incompatible_protocol(raw_bundles, monkeypatch):
    from sentinel_bs_hub.panel import agent_downloads
    from sentinel_bs_hub.panel import views
    repo, windows, linux, output = raw_bundles
    builder.package(repo, windows, linux, output, "https://agents.example",
                    upgrade_from=("c" * 40,))
    # Simulate trusted root ownership and a different Hub-only release.
    monkeypatch.setattr(agent_downloads, "DEFAULT_ROOT", output)
    monkeypatch.setattr(agent_downloads, "_trusted_production_path", lambda path: True)
    monkeypatch.setattr(views, "HUB_RELEASE_ID", "b" * 40)
    packages = load_packages(output)
    assert set(packages) == {"windows", "linux"}
    assert {package.release_id for package in packages.values()} == {"a" * 40}
    assert {package.upgrade_from for package in packages.values()} == {("c" * 40,)}
    catalog = output / "catalog.json"
    initial = json.loads(catalog.read_text())
    catalog.write_text(json.dumps(initial | {"protocol_version": 2}))
    assert not load_packages(output)
    # Legacy catalogs still work for manual enrollment and direct updates.
    catalog.write_text(json.dumps({key: initial[key] for key in ("release_id", "origin", "sha256")}))
    assert all(not package.upgrade_from for package in load_packages(output).values())
    monkeypatch.setattr(agent_downloads, "_trusted_production_path", lambda path: False)
    assert not load_packages(output)


def test_linux_initial_profile_supports_signed_policy_and_no_unrestricted_tools():
    from sentinel_bs_agent.config import ConfigManager
    repo = Path(__file__).resolve().parents[1]
    snapshot = ConfigManager(repo / "config/examples/linux-onboarding.yaml").load()
    assert snapshot.policy_manager_compatible
    assert snapshot.label is None
    assert set(snapshot.capabilities) == {"exec", "heartbeat"}
    assert {rule.command for rule in snapshot.managed_config.allowed_commands} == {
        "hostname", "uptime", "free", "df",
    }
    assert not any(rule.privileged for rule in snapshot.managed_config.allowed_commands)
    assert not snapshot.managed_config.file_ops.paths
    assert not snapshot.managed_config.services


@pytest.mark.parametrize("name", ["linux-onboarding.yaml", "linux-standard.yaml"])
def test_linux_presets_use_signed_policy_schema(name):
    import yaml
    from sentinel_bs_shared.policy_control import AgentConfigV1
    from sentinel_bs_agent.config import ConfigManager
    path = Path(__file__).resolve().parents[1] / "config/examples" / name
    config = AgentConfigV1.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    snap = ConfigManager(path).load()
    assert snap.policy_manager_compatible and snap.config_digest
    assert not config.features.script_run
    assert all(rule.access == "r" for rule in config.file_ops.paths)


def test_explicit_linux_admin_preset_has_online_policy_and_verified_lifecycle():
    from sentinel_bs_agent.config import ConfigManager
    repo = Path(__file__).resolve().parents[1]
    snapshot = ConfigManager(repo / "config/examples/linux-admin.yaml").load()
    assert snapshot.policy_manager_compatible and snapshot.config_digest
    assert {"heartbeat", "exec", "files", "services", "lifecycle_update"} <= set(snapshot.capabilities)
    assert snapshot.managed_config.features.lifecycle_update
    for name in ("linux-onboarding.yaml", "linux-standard.yaml"):
        restricted = ConfigManager(repo / "config/examples" / name).load()
        assert "lifecycle_update" not in restricted.capabilities
