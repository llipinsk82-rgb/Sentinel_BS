from pathlib import Path

import pytest

import tools.install as installer


def test_venv_builder_disables_bytecode_for_all_release_runtime_processes(tmp_path, monkeypatch) -> None:
    release = tmp_path / "release"
    runtime_python = release / "runtime/bin/python3.12"
    runtime_python.parent.mkdir(parents=True)
    runtime_python.write_text("fixture", encoding="utf-8")
    (release / "wheelhouse").mkdir()

    calls: list[tuple[list[str], dict[str, str] | None, int]] = []

    def fake_run(command, *, env=None, umask=-1):
        calls.append((list(command), env, umask))
        if "venv" in command:
            pip = release / "venv/bin/pip"
            pip.parent.mkdir(parents=True)
            pip.write_text("fixture", encoding="utf-8")

    monkeypatch.setattr(installer, "_run", fake_run)
    installer._default_venv_builder(release)

    assert len(calls) == 2
    assert all(env is not None and env.get("PYTHONDONTWRITEBYTECODE") == "1" for _, env, _ in calls)
    assert [umask for _, _, umask in calls] == [0o022, 0o022]


def test_runtime_child_umask_preserves_private_caller_defaults(tmp_path) -> None:
    import os
    import stat
    import sys

    runtime = tmp_path / "runtime"
    private = tmp_path / "private"
    before = os.umask(0o077)
    try:
        installer._run(
            [sys.executable, "-c", "import pathlib,sys; p=pathlib.Path(sys.argv[1]); p.mkdir(); (p/'module.py').write_text('pass')", str(runtime)],
            umask=0o022,
        )
        private.write_text("fixture")
    finally:
        os.umask(before)
    assert stat.S_IMODE(runtime.stat().st_mode) == 0o755
    assert stat.S_IMODE((runtime / "module.py").stat().st_mode) == 0o644
    assert stat.S_IMODE(private.stat().st_mode) == 0o600


def test_activate_services_restarts_hub_after_current_switch(monkeypatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(installer, "_run", lambda command, *, env=None: calls.append(list(command)))

    installer._activate_services("hub", identity_ready=True)

    assert calls == [
        ["systemctl", "daemon-reload"],
        ["systemctl", "enable", "sentinel-bs-hub.service"],
        ["systemctl", "restart", "sentinel-bs-hub.service"],
    ]


def test_activate_services_refreshes_cohosted_agent_before_hub(monkeypatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(installer, "_run", lambda command, *, env=None: calls.append(list(command)))

    installer._activate_services(
        "hub",
        identity_ready=True,
        cohost_agent=True,
        cohost_agent_identity_ready=True,
    )

    assert calls == [
        ["systemctl", "daemon-reload"],
        ["systemctl", "enable", "--now", "sentinel-bs-privileged.socket"],
        ["systemctl", "stop", "sentinel-bs-privileged.service"],
        ["systemctl", "enable", "sentinel-bs-agent.service"],
        ["systemctl", "restart", "sentinel-bs-agent.service"],
        ["systemctl", "enable", "sentinel-bs-hub.service"],
        ["systemctl", "restart", "sentinel-bs-hub.service"],
    ]


def test_activate_services_refreshes_cohost_helper_without_unenrolled_agent(monkeypatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(installer, "_run", lambda command, *, env=None: calls.append(list(command)))

    installer._activate_services(
        "hub",
        identity_ready=True,
        cohost_agent=True,
        cohost_agent_identity_ready=False,
    )

    assert calls == [
        ["systemctl", "daemon-reload"],
        ["systemctl", "enable", "--now", "sentinel-bs-privileged.socket"],
        ["systemctl", "stop", "sentinel-bs-privileged.service"],
        ["systemctl", "enable", "sentinel-bs-hub.service"],
        ["systemctl", "restart", "sentinel-bs-hub.service"],
    ]


def test_activate_services_defers_agent_until_identity_exists(monkeypatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(installer, "_run", lambda command, *, env=None: calls.append(list(command)))

    installer._activate_services("agent", identity_ready=False)

    assert calls == [
        ["systemctl", "daemon-reload"],
        ["systemctl", "enable", "--now", "sentinel-bs-privileged.socket"],
        ["systemctl", "stop", "sentinel-bs-privileged.service"],
    ]


def test_activate_services_restarts_enrolled_agent(monkeypatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(installer, "_run", lambda command, *, env=None: calls.append(list(command)))

    installer._activate_services("agent", identity_ready=True)

    assert calls == [
        ["systemctl", "daemon-reload"],
        ["systemctl", "enable", "--now", "sentinel-bs-privileged.socket"],
        ["systemctl", "stop", "sentinel-bs-privileged.service"],
        ["systemctl", "enable", "sentinel-bs-agent.service"],
        ["systemctl", "restart", "sentinel-bs-agent.service"],
    ]


def _installed_runtime(tmp_path):
    from tools.sentinel_bs_release import write_manifest

    release = tmp_path / 'opt/sentinel-bs/releases' / ('a' * 40)
    runtime = release / 'runtime/lib/python3.12'
    runtime.mkdir(parents=True)
    (runtime / 'module.py').write_text('pass\n')
    write_manifest(release, release_id=release.name)
    (release.parent.parent / 'current').symlink_to(release)
    return release, runtime


def test_upgrade_current_verification_cleans_only_untracked_runtime_bytecode(tmp_path):
    from tools.sentinel_bs_release import ReleaseVerificationError, verify_manifest

    release, runtime = _installed_runtime(tmp_path)
    cache = runtime / '__pycache__'
    cache.mkdir()
    (cache / 'module.cpython-312.pyc').write_bytes(b'generated')
    (runtime / 'legacy.pyc').write_bytes(b'generated')
    # The source verifier stays strict even for bytecode artifacts.
    with pytest.raises(ReleaseVerificationError, match='unlisted'):
        verify_manifest(release)
    assert installer._verified_current_release(tmp_path) == release
    assert not cache.exists()
    assert not (runtime / 'legacy.pyc').exists()
    verify_manifest(release)


def test_upgrade_current_verification_preserves_manifest_tracked_bytecode(tmp_path):
    from tools.sentinel_bs_release import write_manifest

    release, runtime = _installed_runtime(tmp_path)
    cache = runtime / '__pycache__'
    cache.mkdir()
    tracked = cache / 'tracked.pyc'
    tracked.write_bytes(b'tracked')
    write_manifest(release, release_id=release.name)
    (cache / 'generated.pyc').write_bytes(b'generated')
    assert installer._verified_current_release(tmp_path) == release
    assert tracked.read_bytes() == b'tracked'
    assert not (cache / 'generated.pyc').exists()


@pytest.mark.parametrize('relative', ['runtime/unexpected.txt', 'runtime/__pycache__/unexpected.txt', 'outside.pyc'])
def test_upgrade_current_verification_rejects_other_unlisted_file(tmp_path, relative):

    release, runtime = _installed_runtime(tmp_path)
    extra = release / relative
    extra.parent.mkdir(parents=True, exist_ok=True)
    extra.write_text('keep')
    with pytest.raises(installer.InstallError, match='current release verification failed'):
        installer._verified_current_release(tmp_path)
    assert extra.read_text() == 'keep'


@pytest.mark.parametrize('kind', ['symlink_file', 'symlink_cache', 'symlink_runtime', 'fifo', 'hardlink', 'writable_directory', 'foreign_owner'])
def test_upgrade_runtime_cleanup_fails_closed(tmp_path, monkeypatch, kind):
    import os
    import shutil

    release, runtime = _installed_runtime(tmp_path)
    outside = tmp_path / 'outside'
    outside.mkdir()
    sentinel = outside / 'untouched.pyc'
    sentinel.write_bytes(b'keep')
    cache = runtime / '__pycache__'
    cache.mkdir()
    artifact = cache / 'generated.pyc'
    if kind == 'symlink_file':
        artifact.symlink_to(sentinel)
    elif kind == 'symlink_cache':
        cache.rmdir()
        cache.symlink_to(outside, target_is_directory=True)
    elif kind == 'symlink_runtime':
        shutil.rmtree(release / 'runtime')
        (release / 'runtime').symlink_to(outside, target_is_directory=True)
    elif kind == 'fifo':
        os.mkfifo(artifact)
    elif kind == 'hardlink':
        os.link(sentinel, artifact)
    elif kind == 'writable_directory':
        artifact.write_bytes(b'keep')
        cache.chmod(0o777)
    elif kind == 'foreign_owner':
        from types import SimpleNamespace

        artifact.write_bytes(b'keep')
        original_stat = os.stat

        def foreign_stat(path, *args, **kwargs):
            info = original_stat(path, *args, **kwargs)
            if path == artifact.name and kwargs.get('dir_fd') is not None:
                return SimpleNamespace(st_mode=info.st_mode, st_uid=os.geteuid() + 1, st_nlink=1)
            return info

        monkeypatch.setattr(os, 'stat', foreign_stat)
    with pytest.raises(installer.InstallError, match='current release verification failed'):
        installer._verified_current_release(tmp_path)
    assert sentinel.read_bytes() == b'keep'
    if kind in {'writable_directory', 'foreign_owner'}:
        assert artifact.read_bytes() == b'keep'
