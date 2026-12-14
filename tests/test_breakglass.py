from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools import sentinel_bs_breakglass as bg
from tools.install import _install_breakglass_tools
from tools.sentinel_bs_release import write_manifest


def _release(root: Path, release_id: str) -> Path:
    release = root / "opt/sentinel-bs/releases" / release_id
    release.mkdir(parents=True)
    (release / "README.txt").write_text("known release\n", encoding="utf-8")
    source_units = Path(__file__).resolve().parents[1] / "deploy/systemd"
    target_units = release / "systemd"
    target_units.mkdir()
    for source in sorted(source_units.iterdir()):
        if source.is_file():
            (target_units / source.name).write_bytes(source.read_bytes())
    write_manifest(release, release_id=release_id)
    return release


def test_non_root_invocation_fails_before_action(tmp_path) -> None:
    calls: list[list[str]] = []
    with pytest.raises(bg.BreakGlassError, match="root"):
        bg.execute(["status", "--role", "hub"], root=tmp_path, euid=1000, runner=lambda argv: calls.append(argv))
    assert calls == []


def test_unknown_command_and_arbitrary_shell_options_are_rejected(tmp_path) -> None:
    with pytest.raises(SystemExit):
        bg.execute(["shell", "id"], root=tmp_path, euid=0)
    with pytest.raises(SystemExit):
        bg.execute(["restart", "--role", "hub", "--command", "rm -rf /"], root=tmp_path, euid=0)


def test_status_uses_fixed_systemctl_argv_without_shell(tmp_path) -> None:
    calls: list[list[str]] = []
    def runner(argv):
        calls.append(list(argv))
        return bg.CommandResult(returncode=0, stdout="active\n", stderr="")

    result = bg.execute(["status", "--role", "agent"], root=tmp_path, euid=0, runner=runner)

    assert result["ok"] is True
    assert calls == [
        ["systemctl", "is-active", "sentinel-bs-agent.service"],
        ["systemctl", "is-active", "sentinel-bs-privileged.socket"],
    ]
    assert all(isinstance(call, list) for call in calls)


def test_verify_release_accepts_only_full_sha_and_checks_manifest(tmp_path) -> None:
    release_id = "a" * 40
    _release(tmp_path, release_id)
    result = bg.execute(["verify-release", "--release-id", release_id], root=tmp_path, euid=0)
    assert result == {"ok": True, "action": "verify-release", "release_id": release_id}

    with pytest.raises(bg.BreakGlassError, match="release"):
        bg.execute(["verify-release", "--release-id", "latest"], root=tmp_path, euid=0)


def test_reinstall_release_only_reactivates_verified_installed_release(tmp_path, monkeypatch) -> None:
    release_id = "b" * 40
    release = _release(tmp_path, release_id)
    called: list[tuple[Path, str, str, bool]] = []

    def fake_rollback(root, requested_release, *, role, no_systemctl=False):
        called.append((Path(root), requested_release, role, no_systemctl))
        current = Path(root) / "opt/sentinel-bs/current"
        current.parent.mkdir(parents=True, exist_ok=True)
        current.symlink_to(release)
        return release

    monkeypatch.setattr(bg, "rollback_release", fake_rollback)
    result = bg.execute(
        ["reinstall-release", "--role", "hub", "--release-id", release_id],
        root=tmp_path,
        euid=0,
    )

    assert result["ok"] is True
    assert called == [(tmp_path, release_id, "hub", True)]


def test_breakglass_audit_is_bounded_jsonl_and_contains_no_shell_payload(tmp_path) -> None:
    audit = tmp_path / "breakglass.jsonl"
    calls: list[list[str]] = []
    def runner(argv):
        calls.append(list(argv))
        return bg.CommandResult(returncode=0, stdout="active\n", stderr="")

    bg.execute(["restart", "--role", "hub"], root=tmp_path, euid=0, runner=runner, audit_path=audit)

    rows = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 1
    assert rows[0]["action"] == "restart"
    assert rows[0]["role"] == "hub"
    assert rows[0]["result"] == "success"
    assert "command" not in rows[0]
    assert audit.stat().st_mode & 0o777 == 0o600



def test_installer_places_independent_breakglass_toolset(tmp_path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    for name in ("install.py", "sentinel_bs_release.py", "sentinel_bs_breakglass.py"):
        (source / name).write_text("#!/usr/bin/env python3\n", encoding="utf-8")
    _install_breakglass_tools(source, tmp_path / "root")

    root = tmp_path / "root"
    command = root / "usr/local/sbin/sentinel-bs-breakglass"
    assert command.is_symlink()
    assert command.readlink().as_posix() == "../lib/sentinel-bs-breakglass/sentinel_bs_breakglass.py"
    assert (root / "usr/local/lib/sentinel-bs-breakglass/install.py").is_file()
    assert (root / "usr/local/lib/sentinel-bs-breakglass/sentinel_bs_release.py").is_file()
    assert (root / "usr/local/lib/sentinel-bs-breakglass/sentinel_bs_breakglass.py").stat().st_mode & 0o777 == 0o750


def test_breakglass_entrypoint_has_executable_python_shebang() -> None:
    script = Path(__file__).resolve().parents[1] / "tools/sentinel_bs_breakglass.py"
    assert script.read_bytes().startswith(b"#!/usr/bin/env -S python3 -B\n")
    # Git preserves the executable bit, not the full POSIX mode.
    # The installed root-only tool's exact 0750 mode is tested separately.
    assert script.stat().st_mode & 0o100
    assert not script.stat().st_mode & 0o022


def test_installed_breakglass_recovers_corrupt_current_hub_without_runtime_or_sentinelx(tmp_path) -> None:
    import shutil
    import subprocess
    import sys

    source = tmp_path / "standalone-source"
    source.mkdir()
    repo_tools = Path(__file__).resolve().parents[1] / "tools"
    for name in ("install.py", "sentinel_bs_release.py", "sentinel_bs_breakglass.py"):
        shutil.copy2(repo_tools / name, source / name)
    _install_breakglass_tools(source, tmp_path)

    good_id = "c" * 40
    bad_id = "d" * 40
    good = _release(tmp_path, good_id)
    bad = _release(tmp_path, bad_id)
    current = tmp_path / "opt/sentinel-bs/current"
    current.symlink_to(bad)
    # Simulate a bad running release after its manifest was created.
    (bad / "README.txt").write_text("corrupted running release\n", encoding="utf-8")

    installed = tmp_path / "usr/local/lib/sentinel-bs-breakglass/sentinel_bs_breakglass.py"
    assert installed.is_file()
    program = f"""
import importlib.util, json, sys
from pathlib import Path
script = Path({str(installed)!r})
spec = importlib.util.spec_from_file_location('sentinel_bs_breakglass_standalone', script)
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
root = Path({str(tmp_path)!r})
try:
    module.execute(['check', '--role', 'hub'], root=root, euid=0)
except module.BreakGlassError:
    print('BAD_CURRENT_REJECTED')
else:
    raise SystemExit('corrupt current release was accepted')
print(json.dumps(module.execute(['reinstall-release', '--role', 'hub', '--release-id', {good_id!r}], root=root, euid=0), sort_keys=True))
print(json.dumps(module.execute(['check', '--role', 'hub'], root=root, euid=0), sort_keys=True))
assert not any(name.startswith('sentinelx') for name in sys.modules)
"""
    result = subprocess.run(
        [sys.executable, "-I", "-c", program],
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "BAD_CURRENT_REJECTED" in result.stdout
    assert f'"release_id": "{good_id}"' in result.stdout
    assert current.resolve() == good.resolve()

    audit = tmp_path / "var/log/sentinel-bs/breakglass.jsonl"
    rows = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
    assert [(row["action"], row["result"]) for row in rows] == [
        ("check", "failed"),
        ("reinstall-release", "success"),
        ("check", "success"),
    ]


def test_verify_release_does_not_self_contaminate_manifest(tmp_path) -> None:
    import shutil
    import subprocess
    import sys

    release_id = "e" * 40
    release = _release(tmp_path, release_id)
    repo_tools = Path(__file__).resolve().parents[1] / "tools"
    for name in ("install.py", "sentinel_bs_release.py", "sentinel_bs_breakglass.py"):
        shutil.copy2(repo_tools / name, release / name)
    write_manifest(release, release_id=release_id)

    script = release / "sentinel_bs_breakglass.py"
    program = f"""
import json, runpy
from pathlib import Path
namespace = runpy.run_path({str(script)!r}, run_name='sentinel_bs_breakglass_probe')
result = namespace['execute'](
    ['verify-release', '--release-id', {release_id!r}],
    root=Path({str(tmp_path)!r}),
    euid=0,
)
print(json.dumps(result, sort_keys=True))
"""
    result = subprocess.run(
        [sys.executable, "-I", "-c", program],
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert '"action": "verify-release"' in result.stdout
    assert not (release / "__pycache__").exists()


def test_breakglass_executable_help_does_not_write_bytecode(tmp_path) -> None:
    import os
    import shutil
    import subprocess

    repo_tools = Path(__file__).resolve().parents[1] / "tools"
    for name in ("install.py", "sentinel_bs_release.py", "sentinel_bs_breakglass.py"):
        shutil.copy2(repo_tools / name, tmp_path / name)

    script = tmp_path / "sentinel_bs_breakglass.py"
    env = os.environ.copy()
    env.pop("PYTHONDONTWRITEBYTECODE", None)
    env.pop("PYTHONPYCACHEPREFIX", None)
    result = subprocess.run(
        [str(script), "--help"],
        text=True,
        capture_output=True,
        check=False,
        env=env,
    )

    assert result.returncode == 0, result.stderr
    assert "verify-release" in result.stdout
    assert not (tmp_path / "__pycache__").exists()


@pytest.mark.parametrize("outcome", ["success", "already_previous", "cutover_failure", "cleanup_failure"])
def test_internal_ota_guard_rolls_back_exact_pending_target(tmp_path, monkeypatch, outcome) -> None:
    from tools import install as installer

    old_id = "1" * 40
    new_id = "2" * 40
    old = _release(tmp_path, old_id)
    new = _release(tmp_path, new_id)
    current = tmp_path / "opt/sentinel-bs/current"
    current.symlink_to(old if outcome == "already_previous" else new)
    state = tmp_path / "etc/sentinel-bs/.ota-trial.json"
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text(json.dumps({
        "trial_id": "3" * 32,
        "previous": old_id,
        "target": new_id,
        "started": 1.0,
        "deadline": 2.0,
    }), encoding="utf-8")
    state.chmod(0o600)
    marker = state.with_name(".lifecycle-handoff.pending")
    marker.write_text(new_id + "\n", encoding="ascii")

    if outcome == "cutover_failure":
        def fail_cutover(*args):
            raise installer.InstallError("cutover failed")
        monkeypatch.setattr(installer, "_atomic_current", fail_cutover)
    elif outcome == "cleanup_failure":
        unlink = Path.unlink
        def fail_cleanup(path, *args, **kwargs):
            if path == marker:
                raise PermissionError("cleanup failed")
            return unlink(path, *args, **kwargs)
        monkeypatch.setattr(Path, "unlink", fail_cleanup)

    if outcome.endswith("failure"):
        with pytest.raises(bg.BreakGlassError, match="automatic OTA rollback failed"):
            bg.execute(["_ota-auto-rollback"], root=tmp_path, euid=0)
        assert marker.read_text(encoding="ascii") == new_id + "\n"
        assert state.exists()
        assert current.resolve() == (new if outcome == "cutover_failure" else old)
        return

    result = bg.execute(["_ota-auto-rollback"], root=tmp_path, euid=0)

    assert result["rolled_back"] is (outcome != "already_previous")
    assert result["release_id"] == old_id
    assert current.resolve() == old.resolve()
    assert not state.exists()
    assert not marker.exists()
    lock = state.with_name(".ota-trial.lock")
    assert lock.is_file()
    assert lock.stat().st_mode & 0o777 == 0o600


def test_internal_ota_guard_refuses_unrelated_selected_release(tmp_path) -> None:
    old_id = "4" * 40
    target_id = "5" * 40
    other_id = "6" * 40
    _release(tmp_path, old_id)
    _release(tmp_path, target_id)
    other = _release(tmp_path, other_id)
    current = tmp_path / "opt/sentinel-bs/current"
    current.symlink_to(other)
    state = tmp_path / "etc/sentinel-bs/.ota-trial.json"
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text(json.dumps({
        "trial_id": "7" * 32,
        "previous": old_id,
        "target": target_id,
        "started": 1.0,
        "deadline": 2.0,
    }), encoding="utf-8")
    state.chmod(0o600)

    with pytest.raises(bg.BreakGlassError, match="conflicts"):
        bg.execute(["_ota-auto-rollback"], root=tmp_path, euid=0)

    assert current.resolve() == other.resolve()
    assert state.exists()


@pytest.mark.parametrize("start_code", [0, 1])
def test_live_guard_starts_stopped_agent_before_retiring_trial(monkeypatch, tmp_path, start_code):
    from contextlib import nullcontext

    previous, target = "1" * 40, "2" * 40
    trial = tmp_path / "trial"
    trial.touch()
    events = []
    monkeypatch.setattr(bg, "_read_ota_trial", lambda root: (trial, {
        "trial_id": "3" * 32, "previous": previous, "target": target, "deadline": 1.0,
    }))
    monkeypatch.setattr(bg, "_ota_trial_lock", lambda root: nullcontext())
    monkeypatch.setattr(bg, "_current_release_name", lambda root: target)
    monkeypatch.setattr(bg, "_verify_release", lambda root, release: None)
    monkeypatch.setattr(bg, "rollback_release", lambda *a, **kw: events.append("rollback"))

    def run(argv):
        assert trial.exists()
        events.append(argv)
        return bg.CommandResult(start_code, "", "")

    kwargs = dict(root="/", euid=0, runner=run, audit_path=tmp_path / "audit")
    if start_code:
        with pytest.raises(bg.BreakGlassError, match="agent start failed"):
            bg.execute(["_ota-auto-rollback"], **kwargs)
        assert trial.exists()
    else:
        assert bg.execute(["_ota-auto-rollback"], **kwargs)["rolled_back"]
        assert not trial.exists()
    assert events == ["rollback", ["systemctl", "start", "sentinel-bs-agent.service"]]
