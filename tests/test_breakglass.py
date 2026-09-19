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
    assert script.read_bytes().startswith(b"#!/usr/bin/env python3\n")
    assert script.stat().st_mode & 0o777 == 0o750
