from __future__ import annotations

import hashlib
import os
import tarfile
from pathlib import Path

import pytest

from sentinel_bs_agent.lifecycle_update import LifecycleUpdateError, apply_staged_agent_update
from tools.sentinel_bs_release import create_archive, verify_manifest, write_manifest


@pytest.fixture(autouse=True)
def isolated_systemd_units(tmp_path, monkeypatch):
    # Installer rollback tests must never inspect or rewrite live host units,
    # including when invoked as root in CI or on an administrative sandbox.
    import sentinel_bs_agent.lifecycle_update as lifecycle_module
    unit_dir = tmp_path / "isolated-systemd"
    unit_dir.mkdir()
    for name in lifecycle_module._AGENT_UNIT_NAMES:
        (unit_dir / name).write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
    monkeypatch.setattr(lifecycle_module, "_SYSTEMD_UNIT_DIR", unit_dir)

    monkeypatch.setattr(lifecycle_module.subprocess, "run", lambda *args, **kwargs: None)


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


def test_apply_staged_agent_update_preserves_directory_modes_under_private_umask(tmp_path) -> None:
    release_id = "7" * 40
    root = tmp_path / f"sentinel-bs-{release_id[:12]}-linux-x86_64"
    root.mkdir()
    root.chmod(0o755)
    runtime = root / "runtime"
    runtime.mkdir()
    runtime.chmod(0o755)
    (runtime / "payload.txt").write_text("fixture\n", encoding="utf-8")
    write_manifest(root, release_id=release_id)
    archive = tmp_path / f"sentinel-bs-{release_id[:12]}-linux-x86_64.tar.gz"
    create_archive(root, archive)
    archive.chmod(0o600)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()

    def installer(source: Path) -> Path:
        assert (source / "runtime").stat().st_mode & 0o777 == 0o755
        assert verify_manifest(source)["release_id"] == release_id
        return Path("/opt/sentinel-bs/releases") / release_id

    previous_umask = os.umask(0o077)
    try:
        assert apply_staged_agent_update(
            release_id,
            digest,
            staging_dir=tmp_path,
            expected_uid=os.geteuid(),
            expected_gid=os.getegid(),
            installer_runner=installer,
        ) == release_id
    finally:
        os.umask(previous_umask)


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
    (source / "install.py").write_text("# verified candidate installer\n", encoding="utf-8")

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
    (source / "install.py").write_text("# verified candidate installer\n", encoding="utf-8")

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
    source = tmp_path / f"sentinel-bs-{requested_release[:12]}-linux-x86_64"
    source.mkdir()
    write_manifest(source, release_id=requested_release)
    installer = source / "install.py"
    installer.write_text(
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, '-c', {('import time, pathlib; time.sleep(0.2); pathlib.Path(' + repr(str(marker)) + ').write_text(\"orphan\\n\")')!r}])\n"
        "time.sleep(10)\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(lifecycle_module, "_RELEASES_DIR", releases)
    monkeypatch.setattr(lifecycle_module, "_INSTALL_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(lifecycle_module, "running_release_id", lambda: running_release)
    monkeypatch.setattr(lifecycle_module, "current_release_id", lambda: running_release)

    with pytest.raises(LifecycleUpdateError, match="installer_failed"):
        lifecycle_module._default_installer_runner(source)

    time.sleep(0.35)
    assert not marker.exists()


def test_default_installer_runner_uses_verified_candidate_installer(tmp_path, monkeypatch) -> None:
    import subprocess
    import sentinel_bs_agent.lifecycle_update as lifecycle_module

    running_release = "7" * 40
    requested_release = "8" * 40
    releases = tmp_path / "releases"
    running_root = releases / running_release
    running_root.mkdir(parents=True)
    (running_root / "install.py").write_text("# old installer\n", encoding="utf-8")

    source = tmp_path / f"sentinel-bs-{requested_release[:12]}-linux-x86_64"
    source.mkdir()
    write_manifest(source, release_id=requested_release)
    candidate_installer = source / "install.py"
    candidate_installer.write_text("# candidate installer\n", encoding="utf-8")

    monkeypatch.setattr(lifecycle_module, "_RELEASES_DIR", releases)
    monkeypatch.setattr(lifecycle_module, "running_release_id", lambda: running_release)
    monkeypatch.setattr(lifecycle_module, "current_release_id", lambda: requested_release)
    seen: list[list[str]] = []

    def fake_run(command: list[str], *, env: dict[str, str]):
        seen.append(command)
        return subprocess.CompletedProcess(command, 0, "ok", "")

    monkeypatch.setattr(lifecycle_module, "_run_installer", fake_run)

    selected = lifecycle_module._default_installer_runner(source)

    assert selected == Path("/opt/sentinel-bs/releases") / requested_release
    assert len(seen) == 1
    assert Path(seen[0][2]) == candidate_installer


def test_default_installer_runner_rejects_candidate_installer_symlink(tmp_path, monkeypatch) -> None:
    import subprocess
    import sentinel_bs_agent.lifecycle_update as lifecycle_module

    running_release = "9" * 40
    requested_release = "a" * 40
    releases = tmp_path / "releases"
    running_root = releases / running_release
    running_root.mkdir(parents=True)
    old_installer = running_root / "install.py"
    old_installer.write_text("# old installer\n", encoding="utf-8")

    source = tmp_path / f"sentinel-bs-{requested_release[:12]}-linux-x86_64"
    source.mkdir()
    write_manifest(source, release_id=requested_release)
    (source / "install.py").symlink_to(old_installer)

    monkeypatch.setattr(lifecycle_module, "_RELEASES_DIR", releases)
    monkeypatch.setattr(lifecycle_module, "running_release_id", lambda: running_release)
    monkeypatch.setattr(lifecycle_module, "current_release_id", lambda: requested_release)

    def must_not_run(command: list[str], *, env: dict[str, str]):
        raise AssertionError(f"candidate symlink must fail before installer execution: {command}")

    monkeypatch.setattr(lifecycle_module, "_run_installer", must_not_run)

    with pytest.raises(LifecycleUpdateError, match="installer_unavailable"):
        lifecycle_module._default_installer_runner(source)



def test_installer_timeout_restores_agent_units_outside_killed_installer(tmp_path, monkeypatch) -> None:
    import subprocess
    import sentinel_bs_agent.lifecycle_update as lifecycle_module

    running_release = "b" * 40
    requested_release = "c" * 40
    releases = tmp_path / "releases"
    (releases / running_release).mkdir(parents=True)

    source = tmp_path / f"sentinel-bs-{requested_release[:12]}-linux-x86_64"
    source.mkdir()
    write_manifest(source, release_id=requested_release)
    (source / "install.py").write_text("# verified candidate installer\n", encoding="utf-8")

    unit_dir = tmp_path / "systemd"
    unit_dir.mkdir()
    names = (
        "sentinel-bs-agent.service",
        "sentinel-bs-privileged.socket",
        "sentinel-bs-privileged.service",
    )
    baseline: dict[str, bytes] = {}
    for index, name in enumerate(names):
        payload = f"old-unit-{index}\n".encode()
        (unit_dir / name).write_bytes(payload)
        baseline[name] = payload

    monkeypatch.setattr(lifecycle_module, "_RELEASES_DIR", releases)
    monkeypatch.setattr(lifecycle_module, "_SYSTEMD_UNIT_DIR", unit_dir, raising=False)
    monkeypatch.setattr(lifecycle_module, "running_release_id", lambda: running_release)
    monkeypatch.setattr(lifecycle_module, "current_release_id", lambda: running_release)

    def timed_out_runner(command: list[str], *, env: dict[str, str]):
        for index, name in enumerate(names):
            (unit_dir / name).write_text(f"candidate-unit-{index}\n", encoding="utf-8")
        raise subprocess.TimeoutExpired(command, 300)

    monkeypatch.setattr(lifecycle_module, "_run_installer", timed_out_runner)

    with pytest.raises(LifecycleUpdateError, match="installer_failed"):
        lifecycle_module._default_installer_runner(source)

    for name, payload in baseline.items():
        assert (unit_dir / name).read_bytes() == payload



@pytest.mark.parametrize("outcome", ["restored", "reload_failed", "reload_timeout", "changed", "unknown", "selected", "restore_failed", "cleanup_failed"])
def test_installer_nonzero_restores_units_and_removes_unselected_partial_release(tmp_path, monkeypatch, outcome) -> None:
    import subprocess
    import sentinel_bs_agent.lifecycle_update as lifecycle_module

    running_release = "d" * 40
    requested_release = "e" * 40
    releases = tmp_path / "releases"
    (releases / running_release).mkdir(parents=True)
    partial_root = releases / requested_release
    partial_root.mkdir()
    write_manifest(partial_root, release_id=requested_release)

    source = tmp_path / f"sentinel-bs-{requested_release[:12]}-linux-x86_64"
    source.mkdir()
    write_manifest(source, release_id=requested_release)
    (source / "install.py").write_text("# verified candidate installer\n", encoding="utf-8")

    unit_dir = tmp_path / "systemd-nonzero"
    unit_dir.mkdir()
    unit = unit_dir / "sentinel-bs-agent.service"
    unit.write_text("old-unit\n", encoding="utf-8")

    monkeypatch.setattr(lifecycle_module, "_RELEASES_DIR", releases)
    monkeypatch.setattr(lifecycle_module, "_SYSTEMD_UNIT_DIR", unit_dir)
    monkeypatch.setattr(lifecycle_module, "running_release_id", lambda: running_release)
    monkeypatch.setattr(lifecycle_module, "current_release_id", lambda: running_release)

    reloads = []

    def reload(command, **kwargs):
        assert unit.read_text() == "old-unit\n"
        reloads.append(command)
        if outcome == "reload_failed":
            raise subprocess.CalledProcessError(1, command)
        if outcome == "reload_timeout":
            raise subprocess.TimeoutExpired(command, 30)

    monkeypatch.setattr(lifecycle_module.subprocess, "run", reload)
    if outcome == "restore_failed":
        def fail_restore(snapshot):
            raise OSError("restore failed")
        monkeypatch.setattr(lifecycle_module, "_restore_agent_units", fail_restore)

    if outcome == "cleanup_failed":
        monkeypatch.setattr(lifecycle_module, "_cleanup_unselected_failed_release", lambda release: False)

    def failed_runner(command: list[str], *, env: dict[str, str]):
        unit.write_text("candidate-unit\n", encoding="utf-8")
        if outcome in {"changed", "unknown", "selected"}:
            selected = {"changed": "f" * 40, "unknown": None, "selected": requested_release}[outcome]
            monkeypatch.setattr(lifecycle_module, "current_release_id", lambda: selected)
        return subprocess.CompletedProcess(command, -9, "", "secret must not escape")

    monkeypatch.setattr(lifecycle_module, "_run_installer", failed_runner)

    code = "installer_failed_restored" if outcome == "restored" else "installer_result_unknown"
    with pytest.raises(LifecycleUpdateError, match=f"^{code}$"):
        lifecycle_module._default_installer_runner(source)

    if outcome not in {"selected", "restore_failed"}:
        assert unit.read_text(encoding="utf-8") == "old-unit\n"
        assert reloads == [["systemctl", "daemon-reload"]]
    if outcome == "restored":
        assert not partial_root.exists()
