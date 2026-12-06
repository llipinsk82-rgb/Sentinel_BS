from pathlib import Path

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
