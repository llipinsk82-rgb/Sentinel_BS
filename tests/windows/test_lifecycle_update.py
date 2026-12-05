import json
from pathlib import Path

import pytest

from sentinel_bs_agent.windows import lifecycle_update as ota
from sentinel_bs_shared.lifecycle import LifecycleDownloadV1


def test_origin_from_ws_is_pinned_and_strict():
    assert ota.origin_from_ws("wss://agents.example/agent/ws") == "https://agents.example"
    for value in (
        "ws://agents.example/agent/ws",
        "wss://agents.example/other",
        "wss://user@agents.example/agent/ws",
        "wss://agents.example/agent/ws?x=1",
    ):
        with pytest.raises(ota.WindowsLifecycleError, match="download_origin_denied"):
            ota.origin_from_ws(value)


def test_worker_is_bound_to_exact_release_hash_and_trial(tmp_path):
    data = tmp_path / "SentinelBS"
    trial = data / "ota" / ("c" * 32)
    script = ota._worker_script(
        trial_id="c" * 32,
        previous="a" * 40,
        target="b" * 40,
        data_root=data,
        trial_root=trial,
        raw_sha256="d" * 64,
    )
    assert "$Target='" + ("b" * 40) + "'" in script
    assert "-ExpectedReleaseId $Target" in script
    assert "-SHA256 '" + ("d" * 64) + "'" in script
    assert "-Action Rollback" in script
    assert "confirmed.json" in script
    assert "OTA-Guard" in script
    assert "Authorization" not in script


def test_pending_confirmation_is_exact_target(tmp_path, monkeypatch):
    data = tmp_path / "SentinelBS"
    trial = data / "ota" / ("1" * 32)
    trial.mkdir(parents=True)
    pending = {
        "trial_id": "1" * 32,
        "previous": "a" * 40,
        "target": "b" * 40,
        "started": 1.0,
        "deadline": 2.0,
        "trial_root": str(trial),
    }
    (data / "ota-pending.json").write_text(json.dumps(pending), encoding="utf-8")
    monkeypatch.setattr(ota, "running_windows_release", lambda: "b" * 40)
    monkeypatch.setattr(ota, "protect_identity_file", lambda _path: None)
    monkeypatch.setattr(ota, "verify_identity_file", lambda _path: None)

    assert ota.confirm_pending_update(data) is True
    assert json.loads((trial / "confirmed.json").read_text()) == {
        "trial_id": "1" * 32,
        "release_id": "b" * 40,
    }

    monkeypatch.setattr(ota, "running_windows_release", lambda: "c" * 40)
    with pytest.raises(ota.WindowsLifecycleError, match="target_mismatch"):
        ota.confirm_pending_update(data)


@pytest.mark.asyncio
async def test_prepare_rejects_unpinned_origin_before_download(tmp_path, monkeypatch):
    monkeypatch.setattr(ota, "is_local_system", lambda: True)
    monkeypatch.setattr(ota, "_read_install_state", lambda _root: ("a" * 40, {}))
    download = LifecycleDownloadV1(
        origin="https://other.example",
        package_sha256="c" * 64,
        ticket="123." + "d" * 64,
    )
    with pytest.raises(ota.WindowsLifecycleError, match="download_origin_denied"):
        await ota.prepare_windows_update(
            "b" * 40,
            "e" * 64,
            download,
            hub_ws_url="wss://agents.example/agent/ws",
            data_root=tmp_path,
        )


def test_worker_does_not_use_stale_native_exit_code_for_powershell_script(tmp_path):
    data = tmp_path / "SentinelBS"
    trial = data / "ota" / ("f" * 32)
    script = ota._worker_script(
        trial_id="f" * 32,
        previous="a" * 40,
        target="b" * 40,
        data_root=data,
        trial_root=trial,
        raw_sha256="d" * 64,
    )
    assert "$LASTEXITCODE" not in script
    assert "ota-pending.json" in script
    assert "SentinelBS-OTA-Guard" in script


def test_confirmation_is_idempotent_for_exact_trial(tmp_path, monkeypatch):
    data = tmp_path / "SentinelBS"
    trial = data / "ota" / ("2" * 32)
    trial.mkdir(parents=True)
    pending = {
        "trial_id": "2" * 32,
        "previous": "a" * 40,
        "target": "b" * 40,
        "started": 1.0,
        "deadline": 2.0,
        "trial_root": str(trial),
    }
    (data / "ota-pending.json").write_text(json.dumps(pending), encoding="utf-8")
    monkeypatch.setattr(ota, "running_windows_release", lambda: "b" * 40)
    monkeypatch.setattr(ota, "protect_identity_file", lambda _path: None)
    monkeypatch.setattr(ota, "verify_identity_file", lambda _path: None)
    assert ota.confirm_pending_update(data) is True
    assert ota.confirm_pending_update(data) is True


def test_release_pending_update_writes_exact_go_marker(tmp_path, monkeypatch):
    data = tmp_path / "SentinelBS"
    trial = data / "ota" / ("4" * 32)
    trial.mkdir(parents=True)
    pending = {
        "trial_id": "4" * 32,
        "previous": "a" * 40,
        "target": "b" * 40,
        "started": 100.0,
        "deadline": 250.0,
        "trial_root": str(trial),
    }
    (data / "ota-pending.json").write_text(json.dumps(pending), encoding="utf-8")
    monkeypatch.setattr(ota, "running_windows_release", lambda: "a" * 40)
    monkeypatch.setattr(ota, "protect_identity_file", lambda _path: None)
    monkeypatch.setattr(ota, "verify_identity_file", lambda _path: None)

    ota.release_pending_update(data)
    assert json.loads((trial / "go.json").read_text()) == {
        "trial_id": "4" * 32,
        "target": "b" * 40,
    }
    ota.release_pending_update(data)


def test_worker_waits_for_dispatch_completion_marker(tmp_path):
    data = tmp_path / "SentinelBS"
    trial = data / "ota" / ("5" * 32)
    script = ota._worker_script(
        trial_id="5" * 32,
        previous="a" * 40,
        target="b" * 40,
        data_root=data,
        trial_root=trial,
        raw_sha256="d" * 64,
    )
    assert "go.json" in script
    assert "dispatch completion marker missing" in script


def test_release_pending_update_is_safe_noop_without_trial(tmp_path):
    assert ota.release_pending_update(tmp_path) is False
