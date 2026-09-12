import tarfile
from pathlib import Path

import pytest

from tools.sentinel_bs_release import (
    ReleaseVerificationError,
    create_archive,
    validate_release_id,
    verify_manifest,
    write_manifest,
)


def _fixture_bundle(tmp_path: Path) -> Path:
    root = tmp_path / "sentinel-bs-release"
    (root / "runtime/bin").mkdir(parents=True)
    (root / "wheelhouse").mkdir()
    (root / "systemd").mkdir()
    py = root / "runtime/bin/python3.12"
    py.write_text("python-runtime", encoding="utf-8")
    py.chmod(0o755)
    (root / "runtime/bin/python").symlink_to("python3.12")
    (root / "wheelhouse/sentinel_bs.whl").write_bytes(b"wheel")
    install = root / "install.py"
    install.write_text("print('install')\n", encoding="utf-8")
    install.chmod(0o755)
    (root / "systemd/sentinel-bs-agent.service").write_text("[Service]\n")
    return root


def test_manifest_roundtrip_tracks_hash_modes_and_symlinks(tmp_path) -> None:
    root = _fixture_bundle(tmp_path)
    release_id = "a" * 40

    write_manifest(root, release_id=release_id)
    manifest = verify_manifest(root)

    assert manifest["release_id"] == release_id
    assert manifest["platform"] == "linux-x86_64"
    assert manifest["files"]["runtime/bin/python3.12"]["mode"] == "0755"
    assert manifest["files"]["runtime/bin/python"]["type"] == "symlink"
    assert manifest["files"]["runtime/bin/python"]["target"] == "python3.12"


def test_manifest_detects_tamper_and_unlisted_file(tmp_path) -> None:
    root = _fixture_bundle(tmp_path)
    write_manifest(root, release_id="b" * 40)

    (root / "wheelhouse/sentinel_bs.whl").write_bytes(b"changed")
    with pytest.raises(ReleaseVerificationError, match="hash"):
        verify_manifest(root)

    write_manifest(root, release_id="b" * 40)
    (root / "rogue.txt").write_text("rogue")
    with pytest.raises(ReleaseVerificationError, match="unlisted"):
        verify_manifest(root)


def test_manifest_rejects_symlink_escape(tmp_path) -> None:
    root = _fixture_bundle(tmp_path)
    (root / "runtime/bin/bad").symlink_to("../../../../etc/passwd")

    with pytest.raises(ReleaseVerificationError, match="symlink"):
        write_manifest(root, release_id="c" * 40)


def test_archive_has_one_safe_top_level_directory(tmp_path) -> None:
    root = _fixture_bundle(tmp_path)
    write_manifest(root, release_id="d" * 40)
    archive = tmp_path / "release.tar.gz"

    create_archive(root, archive)

    with tarfile.open(archive, "r:gz") as tar:
        names = tar.getnames()
    assert names
    assert all(name == root.name or name.startswith(root.name + "/") for name in names)
    assert all(not name.startswith("/") and ".." not in Path(name).parts for name in names)


@pytest.mark.parametrize("value", ["short", "g" * 40, "a" * 39, "a" * 41])
def test_release_id_must_be_full_git_sha(value: str) -> None:
    with pytest.raises(ValueError):
        validate_release_id(value)
