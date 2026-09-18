from pathlib import Path

import tools.install as installer


def test_venv_builder_disables_bytecode_for_all_release_runtime_processes(tmp_path, monkeypatch) -> None:
    release = tmp_path / "release"
    runtime_python = release / "runtime/bin/python3.12"
    runtime_python.parent.mkdir(parents=True)
    runtime_python.write_text("fixture", encoding="utf-8")
    (release / "wheelhouse").mkdir()

    calls: list[tuple[list[str], dict[str, str] | None]] = []

    def fake_run(command, *, env=None):
        calls.append((list(command), env))
        if "venv" in command:
            pip = release / "venv/bin/pip"
            pip.parent.mkdir(parents=True)
            pip.write_text("fixture", encoding="utf-8")

    monkeypatch.setattr(installer, "_run", fake_run)
    installer._default_venv_builder(release)

    assert len(calls) == 2
    assert all(env is not None and env.get("PYTHONDONTWRITEBYTECODE") == "1" for _, env in calls)


def test_activate_services_restarts_hub_after_current_switch(monkeypatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(installer, "_run", lambda command, *, env=None: calls.append(list(command)))

    installer._activate_services("hub", identity_ready=True)

    assert calls == [
        ["systemctl", "daemon-reload"],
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
