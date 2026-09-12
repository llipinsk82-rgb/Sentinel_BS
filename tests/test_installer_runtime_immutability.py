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
