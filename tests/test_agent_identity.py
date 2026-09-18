import os
import stat

import pytest

from sentinel_bs_agent.identity import AgentIdentityFile, load_identity, save_identity


def test_identity_roundtrip_is_atomic_and_private(tmp_path) -> None:
    path = tmp_path / "identity.json"
    identity = AgentIdentityFile(host_id="host-1", credential="super-secret")

    save_identity(path, identity)

    assert load_identity(path) == identity
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert "super-secret" not in repr(identity)


def test_missing_identity_returns_none(tmp_path) -> None:
    assert load_identity(tmp_path / "missing.json") is None


def test_invalid_identity_does_not_echo_secret_payload(tmp_path) -> None:
    path = tmp_path / "identity.json"
    path.write_text('{"host_id":"host-1","credential":"leak-me"')

    with pytest.raises(ValueError) as exc_info:
        load_identity(path)

    assert "leak-me" not in str(exc_info.value)


def test_save_identity_fsyncs_parent_directory_after_atomic_replace(tmp_path, monkeypatch) -> None:
    import sentinel_bs_agent.identity as identity_module

    path = tmp_path / "identity.json"
    fsync_types: list[int] = []
    real_fsync = os.fsync

    def record_fsync(fd: int) -> None:
        fsync_types.append(stat.S_IFMT(os.fstat(fd).st_mode))
        real_fsync(fd)

    monkeypatch.setattr(identity_module.os, "fsync", record_fsync)
    save_identity(path, AgentIdentityFile(host_id="host-durable", credential="secret"))

    assert fsync_types[-1] == stat.S_IFDIR
    assert stat.S_IFREG in fsync_types
