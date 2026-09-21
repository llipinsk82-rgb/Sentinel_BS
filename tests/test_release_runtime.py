from __future__ import annotations

from pathlib import Path

from sentinel_bs_shared.release_runtime import current_release_id, running_release_id


def _layout(tmp_path: Path, release_id: str) -> Path:
    releases = tmp_path / "opt/sentinel-bs/releases"
    release = releases / release_id
    release.mkdir(parents=True)
    current = tmp_path / "opt/sentinel-bs/current"
    current.symlink_to(Path("releases") / release_id)
    return current


def test_current_release_id_accepts_only_installed_release_symlink(tmp_path) -> None:
    release_id = "a" * 40
    _layout(tmp_path, release_id)
    assert current_release_id(tmp_path) == release_id


def test_current_release_id_rejects_nonrelease_or_noncanonical_target(tmp_path) -> None:
    outside = tmp_path / "srv/outside"
    outside.mkdir(parents=True)
    current = tmp_path / "opt/sentinel-bs/current"
    current.parent.mkdir(parents=True)
    current.symlink_to(outside)
    assert current_release_id(tmp_path) is None

    current.unlink()
    bad_release = tmp_path / "opt/sentinel-bs/releases/not-a-sha"
    bad_release.mkdir(parents=True)
    current.symlink_to(Path("releases/not-a-sha"))
    assert current_release_id(tmp_path) is None

    current.unlink()
    current.mkdir()
    assert current_release_id(tmp_path) is None


def test_running_release_id_tracks_process_release_after_current_switch(tmp_path) -> None:
    old_release_id = "a" * 40
    new_release_id = "b" * 40
    releases = tmp_path / "opt/sentinel-bs/releases"
    old_release = releases / old_release_id
    new_release = releases / new_release_id
    executable = old_release / "runtime/bin/python3.12"
    executable.parent.mkdir(parents=True)
    executable.write_bytes(b"python")
    new_release.mkdir(parents=True)
    current = tmp_path / "opt/sentinel-bs/current"
    current.symlink_to(Path("releases") / new_release_id)

    assert current_release_id(tmp_path) == new_release_id
    assert running_release_id(tmp_path, executable_path=executable) == old_release_id
