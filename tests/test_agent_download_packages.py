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
        assert set(archive.namelist()) == {"agent.zip", "install_windows.ps1", "Install-SentinelBS.ps1", "README.txt"}
        launcher = archive.read("Install-SentinelBS.ps1").decode()
        assert origin in launcher and builder.digest(windows) in launcher
        assert "-AllowLoopbackHttp" not in launcher and "-EnrollmentFromStdin" not in launcher
        assert archive.read("agent.zip") == windows.read_bytes()
    with tarfile.open(packages["linux"].path, "r:gz") as archive:
        assert set(archive.getnames()) == {"agent.tar.gz", "config.yaml", "install-linux.sh", "README.txt"}
        launcher = archive.extractfile("install-linux.sh").read().decode()
        assert "wss://agents.example/agent/ws" in launcher
        assert "--policy-trust-bootstrap" in launcher and "--enrollment-stdin" in launcher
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
