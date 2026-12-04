import zipfile

import pytest

from tools import build_windows_release as release


def test_runtime_hash_is_checked_before_extraction(tmp_path):
    archive = tmp_path / "bad.zip"
    archive.write_bytes(b"untrusted")
    target = tmp_path / "runtime"
    with pytest.raises(ValueError, match="SHA256"):
        release.extract_runtime(archive, target)
    assert not target.exists()


def test_runtime_archive_rejects_traversal(tmp_path, monkeypatch):
    archive = tmp_path / "python.zip"
    with zipfile.ZipFile(archive, "w") as output:
        output.writestr("../escape.exe", b"bad")
    monkeypatch.setattr(release, "RUNTIME_SHA256", release.sha256(archive))
    with pytest.raises(ValueError, match="layout"):
        release.extract_runtime(archive, tmp_path / "runtime")
    assert not (tmp_path / "escape.exe").exists()


def test_runtime_has_isolated_module_search_path(tmp_path, monkeypatch):
    archive = tmp_path / "python.zip"
    with zipfile.ZipFile(archive, "w") as output:
        output.writestr("python.exe", b"fixture")
        output.writestr("python313._pth", b"old")
    monkeypatch.setattr(release, "RUNTIME_SHA256", release.sha256(archive))
    target = tmp_path / "runtime"
    release.extract_runtime(archive, target)
    assert (target / "python313._pth").read_text().splitlines() == [
        "python313.zip", ".", "Lib/site-packages", "import site"
    ]
