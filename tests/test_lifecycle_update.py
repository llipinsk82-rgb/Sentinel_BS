from __future__ import annotations

import hashlib
import os
import tarfile
from pathlib import Path

import pytest

from sentinel_bs_agent.lifecycle_update import LifecycleUpdateError, apply_staged_agent_update
from tools.sentinel_bs_release import create_archive, verify_manifest, write_manifest


def _staged_archive(tmp_path: Path, release_id: str) -> tuple[Path, str]:
    root = tmp_path / f"sentinel-bs-{release_id[:12]}-linux-x86_64"
    root.mkdir()
    (root / "payload.txt").write_text("fixture\n", encoding="utf-8")
    write_manifest(root, release_id=release_id)
    archive = tmp_path / f"sentinel-bs-{release_id[:12]}-linux-x86_64.tar.gz"
    create_archive(root, archive)
    archive.chmod(0o600)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    return archive, digest


def test_apply_staged_agent_update_verifies_archive_before_installer(tmp_path) -> None:
    release_id = "a" * 40
    _archive, digest = _staged_archive(tmp_path, release_id)
    seen: list[Path] = []

    def installer(source: Path) -> Path:
        seen.append(source)
        assert verify_manifest(source)["release_id"] == release_id
        return Path("/opt/sentinel-bs/releases") / release_id

    result = apply_staged_agent_update(
        release_id,
        digest,
        staging_dir=tmp_path,
        expected_uid=os.geteuid(),
        expected_gid=os.getegid(),
        installer_runner=installer,
    )

    assert result == release_id
    assert len(seen) == 1


def test_apply_staged_agent_update_rejects_nonprivate_archive_mode(tmp_path) -> None:
    release_id = "b" * 40
    archive, digest = _staged_archive(tmp_path, release_id)
    archive.chmod(0o644)

    with pytest.raises(LifecycleUpdateError, match="archive_permissions"):
        apply_staged_agent_update(
            release_id,
            digest,
            staging_dir=tmp_path,
            expected_uid=os.geteuid(),
            expected_gid=os.getegid(),
            installer_runner=lambda _source: pytest.fail("installer must not run"),
        )


def test_apply_staged_agent_update_rejects_archive_hash_mismatch(tmp_path) -> None:
    release_id = "c" * 40
    _archive, _digest = _staged_archive(tmp_path, release_id)

    with pytest.raises(LifecycleUpdateError, match="archive_hash_mismatch"):
        apply_staged_agent_update(
            release_id,
            "0" * 64,
            staging_dir=tmp_path,
            expected_uid=os.geteuid(),
            expected_gid=os.getegid(),
            installer_runner=lambda _source: pytest.fail("installer must not run"),
        )


def test_apply_staged_agent_update_rejects_manifest_release_mismatch(tmp_path) -> None:
    staged_release_id = "d" * 40
    requested_release_id = "d" * 12 + "e" * 28
    _archive, digest = _staged_archive(tmp_path, staged_release_id)

    with pytest.raises(LifecycleUpdateError, match="release_id_mismatch"):
        apply_staged_agent_update(
            requested_release_id,
            digest,
            staging_dir=tmp_path,
            expected_uid=os.geteuid(),
            expected_gid=os.getegid(),
            installer_runner=lambda _source: pytest.fail("installer must not run"),
        )


def test_apply_staged_agent_update_accepts_internal_symlink_members(tmp_path) -> None:
    release_id = "e" * 40
    root = tmp_path / f"sentinel-bs-{release_id[:12]}-linux-x86_64"
    root.mkdir()
    (root / "payload.txt").write_text("fixture\n", encoding="utf-8")
    (root / "payload-link").symlink_to("payload.txt")
    write_manifest(root, release_id=release_id)
    archive = tmp_path / f"sentinel-bs-{release_id[:12]}-linux-x86_64.tar.gz"
    create_archive(root, archive)
    archive.chmod(0o600)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    seen: list[Path] = []

    def installer(source: Path) -> Path:
        seen.append(source)
        assert (source / "payload-link").is_symlink()
        assert (source / "payload-link").read_text(encoding="utf-8") == "fixture\n"
        return Path("/opt/sentinel-bs/releases") / release_id

    assert apply_staged_agent_update(
        release_id,
        digest,
        staging_dir=tmp_path,
        expected_uid=os.geteuid(),
        expected_gid=os.getegid(),
        installer_runner=installer,
    ) == release_id
    assert len(seen) == 1


def test_apply_staged_agent_update_rejects_escaping_symlink_members(tmp_path) -> None:
    release_id = "0" * 40
    root = tmp_path / f"sentinel-bs-{release_id[:12]}-linux-x86_64"
    root.mkdir()
    (root / "payload.txt").write_text("fixture\n", encoding="utf-8")
    write_manifest(root, release_id=release_id)
    archive = tmp_path / f"sentinel-bs-{release_id[:12]}-linux-x86_64.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(root, arcname=root.name)
        link = tarfile.TarInfo(f"{root.name}/escape-link")
        link.type = tarfile.SYMTYPE
        link.linkname = "../../outside"
        tar.addfile(link)
    archive.chmod(0o600)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()

    with pytest.raises(LifecycleUpdateError, match="archive_layout_invalid"):
        apply_staged_agent_update(
            release_id,
            digest,
            staging_dir=tmp_path,
            expected_uid=os.geteuid(),
            expected_gid=os.getegid(),
            installer_runner=lambda _source: pytest.fail("installer must not run"),
        )


def test_apply_staged_agent_update_rejects_hardlink_members(tmp_path) -> None:
    release_id = "9" * 40
    root = tmp_path / f"sentinel-bs-{release_id[:12]}-linux-x86_64"
    root.mkdir()
    (root / "payload.txt").write_text("fixture\n", encoding="utf-8")
    write_manifest(root, release_id=release_id)
    archive = tmp_path / f"sentinel-bs-{release_id[:12]}-linux-x86_64.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(root, arcname=root.name)
        link = tarfile.TarInfo(f"{root.name}/hard-link")
        link.type = tarfile.LNKTYPE
        link.linkname = f"{root.name}/payload.txt"
        tar.addfile(link)
    archive.chmod(0o600)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()

    with pytest.raises(LifecycleUpdateError, match="archive_layout_invalid"):
        apply_staged_agent_update(
            release_id,
            digest,
            staging_dir=tmp_path,
            expected_uid=os.geteuid(),
            expected_gid=os.getegid(),
            installer_runner=lambda _source: pytest.fail("installer must not run"),
        )


def test_apply_staged_agent_update_retry_is_success_when_requested_release_is_already_current(
    tmp_path, monkeypatch
) -> None:
    import sentinel_bs_agent.lifecycle_update as lifecycle_module

    release_id = "f" * 40
    _archive, digest = _staged_archive(tmp_path, release_id)
    monkeypatch.setattr(lifecycle_module, "current_release_id", lambda: release_id)

    def installer_must_not_run(_source: Path) -> Path:
        pytest.fail("already-selected exact release must not be reinstalled")

    monkeypatch.setattr(lifecycle_module, "_default_installer_runner", installer_must_not_run)
    assert apply_staged_agent_update(
        release_id,
        digest,
        staging_dir=tmp_path,
        expected_uid=os.geteuid(),
        expected_gid=os.getegid(),
    ) == release_id


def test_installer_timeout_removes_only_unselected_partial_release(tmp_path, monkeypatch) -> None:
    import subprocess
    import sentinel_bs_agent.lifecycle_update as lifecycle_module

    running_release = "1" * 40
    requested_release = "2" * 40
    releases = tmp_path / "releases"
    running_root = releases / running_release
    partial_root = releases / requested_release
    running_root.mkdir(parents=True)
    (running_root / "install.py").write_text("# installer\n", encoding="utf-8")
    partial_root.mkdir()
    write_manifest(partial_root, release_id=requested_release)
    source = tmp_path / f"sentinel-bs-{requested_release[:12]}-linux-x86_64"
    source.mkdir()
    write_manifest(source, release_id=requested_release)

    monkeypatch.setattr(lifecycle_module, "_RELEASES_DIR", releases)
    monkeypatch.setattr(lifecycle_module, "running_release_id", lambda: running_release)
    monkeypatch.setattr(lifecycle_module, "current_release_id", lambda: running_release)

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(
            cmd=args[0], timeout=lifecycle_module._INSTALL_TIMEOUT_SECONDS
        )

    monkeypatch.setattr(lifecycle_module, "_run_installer", timeout)

    with pytest.raises(LifecycleUpdateError, match="installer_failed"):
        lifecycle_module._default_installer_runner(source)

    assert running_root.is_dir()
    assert not partial_root.exists()


def test_installer_timeout_keeps_release_if_cutover_already_selected(tmp_path, monkeypatch) -> None:
    import subprocess
    import sentinel_bs_agent.lifecycle_update as lifecycle_module

    running_release = "3" * 40
    requested_release = "4" * 40
    releases = tmp_path / "releases"
    running_root = releases / running_release
    selected_root = releases / requested_release
    running_root.mkdir(parents=True)
    (running_root / "install.py").write_text("# installer\n", encoding="utf-8")
    selected_root.mkdir()
    write_manifest(selected_root, release_id=requested_release)
    source = tmp_path / f"sentinel-bs-{requested_release[:12]}-linux-x86_64"
    source.mkdir()
    write_manifest(source, release_id=requested_release)

    monkeypatch.setattr(lifecycle_module, "_RELEASES_DIR", releases)
    monkeypatch.setattr(lifecycle_module, "running_release_id", lambda: running_release)
    monkeypatch.setattr(lifecycle_module, "current_release_id", lambda: requested_release)

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(
            cmd=args[0], timeout=lifecycle_module._INSTALL_TIMEOUT_SECONDS
        )

    monkeypatch.setattr(lifecycle_module, "_run_installer", timeout)

    with pytest.raises(LifecycleUpdateError, match="installer_failed"):
        lifecycle_module._default_installer_runner(source)

    assert selected_root.is_dir()


def test_installer_timeout_terminates_installer_process_group(tmp_path, monkeypatch) -> None:
    import time
    import sentinel_bs_agent.lifecycle_update as lifecycle_module

    running_release = "5" * 40
    requested_release = "6" * 40
    releases = tmp_path / "releases"
    running_root = releases / running_release
    running_root.mkdir(parents=True)
    marker = tmp_path / "orphan-child-wrote"
    installer = running_root / "install.py"
    installer.write_text(
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, '-c', {('import time, pathlib; time.sleep(0.2); pathlib.Path(' + repr(str(marker)) + ').write_text(\"orphan\\n\")')!r}])\n"
        "time.sleep(10)\n",
        encoding="utf-8",
    )
    source = tmp_path / f"sentinel-bs-{requested_release[:12]}-linux-x86_64"
    source.mkdir()
    write_manifest(source, release_id=requested_release)

    monkeypatch.setattr(lifecycle_module, "_RELEASES_DIR", releases)
    monkeypatch.setattr(lifecycle_module, "_INSTALL_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(lifecycle_module, "running_release_id", lambda: running_release)
    monkeypatch.setattr(lifecycle_module, "current_release_id", lambda: running_release)

    with pytest.raises(LifecycleUpdateError, match="installer_failed"):
        lifecycle_module._default_installer_runner(source)

    time.sleep(0.35)
    assert not marker.exists()
