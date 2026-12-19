import json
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


def test_archive_is_byte_for_byte_deterministic(tmp_path) -> None:
    root = _fixture_bundle(tmp_path)
    write_manifest(root, release_id="e" * 40)
    first = tmp_path / "first.tar.gz"
    second = tmp_path / "second.tar.gz"

    create_archive(root, first)
    create_archive(root, second)

    assert first.read_bytes() == second.read_bytes()


def test_manifest_tracks_directory_modes_and_detects_directory_tamper(tmp_path) -> None:
    root = _fixture_bundle(tmp_path)
    empty = root / "empty-dir"
    empty.mkdir()
    empty.chmod(0o750)
    write_manifest(root, release_id="f" * 40)

    manifest = verify_manifest(root)
    assert manifest["files"]["empty-dir"] == {"type": "directory", "mode": "0750"}

    empty.chmod(0o755)
    with pytest.raises(ReleaseVerificationError, match="mode"):
        verify_manifest(root)


def test_manifest_rejects_unlisted_empty_directory(tmp_path) -> None:
    root = _fixture_bundle(tmp_path)
    write_manifest(root, release_id="1" * 40)
    (root / "rogue-empty-dir").mkdir()

    with pytest.raises(ReleaseVerificationError, match="unlisted"):
        verify_manifest(root)


def test_legacy_v1_manifest_without_directory_entries_ignores_only_directories(tmp_path) -> None:
    root = _fixture_bundle(tmp_path)
    manifest_path = write_manifest(root, release_id="8" * 40)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["files"] = {
        name: entry
        for name, entry in manifest["files"].items()
        if entry["type"] != "directory"
    }
    manifest_path.write_text(
        json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    manifest_path.chmod(0o644)

    verify_manifest(root)

    (root / "rogue.txt").write_text("rogue", encoding="utf-8")
    with pytest.raises(ReleaseVerificationError, match="unlisted"):
        verify_manifest(root)


def test_manifest_rejects_special_files(tmp_path) -> None:
    import os

    root = _fixture_bundle(tmp_path)
    os.mkfifo(root / "unexpected-fifo")

    with pytest.raises(ReleaseVerificationError, match="unsupported"):
        write_manifest(root, release_id="2" * 40)


def test_manifest_file_must_be_regular_mode_0644_and_canonical(tmp_path) -> None:
    root = _fixture_bundle(tmp_path)
    manifest_path = write_manifest(root, release_id="3" * 40)

    manifest_path.chmod(0o600)
    with pytest.raises(ReleaseVerificationError, match="manifest"):
        verify_manifest(root)

    manifest_path.chmod(0o644)
    canonical = manifest_path.read_text(encoding="utf-8")
    manifest_path.write_text(canonical.rstrip("\n") + "   \n", encoding="utf-8")
    with pytest.raises(ReleaseVerificationError, match="canonical"):
        verify_manifest(root)


def test_manifest_file_symlink_is_rejected(tmp_path) -> None:
    root = _fixture_bundle(tmp_path)
    manifest_path = write_manifest(root, release_id="4" * 40)
    outside = tmp_path / "outside-manifest.json"
    outside.write_bytes(manifest_path.read_bytes())
    manifest_path.unlink()
    manifest_path.symlink_to(outside)

    with pytest.raises(ReleaseVerificationError, match="manifest"):
        verify_manifest(root)


def test_archive_top_level_directory_mode_is_normalized(tmp_path) -> None:
    root = _fixture_bundle(tmp_path)
    root.chmod(0o700)
    write_manifest(root, release_id="5" * 40)
    archive = tmp_path / "release.tar.gz"

    create_archive(root, archive)

    with tarfile.open(archive, "r:gz") as tar:
        top = tar.getmember(root.name)
    assert top.mode == 0o755


def test_archive_rejects_source_change_after_initial_verify(tmp_path, monkeypatch) -> None:
    import tools.sentinel_bs_release as release_module

    root = _fixture_bundle(tmp_path)
    write_manifest(root, release_id="6" * 40)
    archive = tmp_path / "release.tar.gz"
    original_verify = release_module.verify_manifest
    calls = 0

    def verify_then_mutate(path, **kwargs):
        nonlocal calls
        result = original_verify(path, **kwargs)
        calls += 1
        if calls == 1:
            (root / "wheelhouse/sentinel_bs.whl").write_bytes(b"changed-after-verify")
        return result

    monkeypatch.setattr(release_module, "verify_manifest", verify_then_mutate)

    with pytest.raises(ReleaseVerificationError, match="hash|size|changed"):
        create_archive(root, archive)
    assert not archive.exists()


def test_archive_rejects_snapshot_change_after_snapshot_verify(tmp_path, monkeypatch) -> None:
    import tools.sentinel_bs_release as release_module

    root = _fixture_bundle(tmp_path)
    write_manifest(root, release_id="7" * 40)
    archive = tmp_path / "release.tar.gz"
    original_verify = release_module.verify_manifest
    calls = 0

    def verify_then_mutate_snapshot(path, **kwargs):
        nonlocal calls
        result = original_verify(path, **kwargs)
        calls += 1
        if calls == 2:
            snapshot_root = Path(path)
            (snapshot_root / "wheelhouse/sentinel_bs.whl").write_bytes(
                b"changed-after-snapshot-verify"
            )
        return result

    monkeypatch.setattr(release_module, "verify_manifest", verify_then_mutate_snapshot)

    with pytest.raises(ReleaseVerificationError, match="hash|size|changed"):
        create_archive(root, archive)
    assert not archive.exists()


def test_installed_venv_allows_local_python_links_and_generated_files(tmp_path):
    root = tmp_path / "release"
    runtime = root / "runtime/bin/python3.12"
    runtime.parent.mkdir(parents=True)
    runtime.write_bytes(b"bundled")
    write_manifest(root, release_id="a" * 40)
    bin_dir = root / "venv/bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "python").symlink_to("python3.12")
    (bin_dir / "python3.12").symlink_to(runtime)
    (bin_dir / "generated-script").write_bytes(b"installed locally")

    verify_manifest(root, allowed_extra_prefixes=("venv",))
    with pytest.raises(ReleaseVerificationError, match="unlisted"):
        verify_manifest(root)


@pytest.mark.parametrize("kind", ["relative-outside", "absolute-outside", "dangling", "loop", "venv-root"])
def test_installed_venv_rejects_invalid_links(tmp_path, kind):
    root = tmp_path / "release"
    root.mkdir()
    (root / "bundled").write_bytes(b"bundled")
    write_manifest(root, release_id="a" * 40)
    outside = tmp_path / "outside"
    outside.mkdir()
    venv = root / "venv"
    if kind == "venv-root":
        venv.symlink_to(outside, target_is_directory=True)
    else:
        venv.mkdir()
        target = {
            "relative-outside": "../../outside",
            "absolute-outside": outside,
            "dangling": "missing",
            "loop": "link",
        }[kind]
        (venv / "link").symlink_to(target)

    with pytest.raises(ReleaseVerificationError, match="generated release"):
        verify_manifest(root, allowed_extra_prefixes=("venv",))
