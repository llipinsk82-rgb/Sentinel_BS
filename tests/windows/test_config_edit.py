from pathlib import Path
import os
import ctypes

import pytest

from sentinel_bs_agent.windows import config_edit as editor
from sentinel_bs_agent.windows.config import ConfigManager, ConfigError
from sentinel_bs_shared.protocol import WindowsRuntimeConfigV1

BASE = "agent: {}\nfeatures: {heartbeat: true}\n"
NEXT = "agent: {label: fixture}\nfeatures: {heartbeat: true}\n"


def test_config_editor_read_only_without_existing_admin(tmp_path, monkeypatch):
    path = tmp_path / "config.yaml"
    path.write_bytes(BASE.encode())
    manager = ConfigManager(path)
    monkeypatch.setattr(editor, "is_local_system", lambda: False)
    assert editor.read_config(manager).yaml_text == BASE
    assert not editor.read_config(manager).writable
    with pytest.raises(PermissionError):
        editor.save_config(manager, editor.digest(BASE), WindowsRuntimeConfigV1(yaml_text=NEXT))
    assert path.read_bytes() == BASE.encode()


@pytest.mark.parametrize("desired", ["features: [", "agent: {}\nagent: {}\n", "unexpected: true\n"])
def test_invalid_yaml_never_writes_active_file(tmp_path, monkeypatch, desired):
    path = tmp_path / "config.yaml"
    path.write_bytes(BASE.encode())
    manager = ConfigManager(path)
    monkeypatch.setattr(editor, "is_local_system", lambda: True)
    with pytest.raises(ConfigError):
        editor.save_config(manager, editor.digest(BASE), WindowsRuntimeConfigV1(yaml_text=desired))
    assert path.read_bytes() == BASE.encode()
    assert list(tmp_path.iterdir()) == [path]


def test_stale_digest_never_writes(tmp_path, monkeypatch):
    path = tmp_path / "config.yaml"
    path.write_bytes(BASE.encode())
    manager = ConfigManager(path)
    monkeypatch.setattr(editor, "is_local_system", lambda: True)
    with pytest.raises(editor.ConfigConflict):
        editor.save_config(manager, "0"*64, WindowsRuntimeConfigV1(yaml_text=NEXT))
    assert path.read_bytes() == BASE.encode()
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.skipif(os.name != "nt", reason="native ReplaceFileW and ACL")
def test_native_windows_yaml_save_preserves_acl_and_backups(tmp_path, monkeypatch):
    # A disposable fixture, never the installed agent configuration.
    path = tmp_path / "config.yaml"
    path.write_bytes(BASE.encode())
    manager = ConfigManager(path)
    old = manager.load()
    from sentinel_bs_agent.windows.windows_acl import _api, _P, _check, _SE_FILE_OBJECT, _DACL_SECURITY_INFORMATION
    from ctypes import wintypes
    def acl():
        advapi, kernel = _api()
        descriptor, dacl = _P(), _P()
        error = advapi.GetNamedSecurityInfoW(str(path), _SE_FILE_OBJECT,
            _DACL_SECURITY_INFORMATION, None, None, ctypes.byref(dacl), None, ctypes.byref(descriptor))
        assert error == 0 and dacl.value
        try:
            control, revision = wintypes.WORD(), wintypes.DWORD()
            _check(advapi.GetSecurityDescriptorControl(descriptor, ctypes.byref(control), ctypes.byref(revision)))
            length = wintypes.WORD.from_address(dacl.value + 2).value
            return control.value & 0x1000, ctypes.string_at(dacl.value,length)
        finally:
            kernel.LocalFree(descriptor)
    before = acl()
    monkeypatch.setattr(editor, "is_local_system", lambda: True)
    result = editor.save_config(manager, editor.digest(BASE), WindowsRuntimeConfigV1(yaml_text=NEXT))
    assert result.label == "fixture" and result.revision == old.revision+1
    assert path.read_bytes() == NEXT.encode()
    backups = list(tmp_path.glob("config.yaml.bak-*"))
    assert len(backups) == 1 and backups[0].read_bytes() == BASE.encode()
    assert acl() == before
    assert editor.read_config(manager).yaml_text == NEXT
    with pytest.raises(editor.ConfigConflict):
        editor.save_config(manager, editor.digest(BASE), WindowsRuntimeConfigV1(yaml_text=NEXT))

def test_restore_after_partial_native_replace_failure(tmp_path, monkeypatch):
    path = tmp_path / "config.yaml"
    path.write_bytes(BASE.encode())
    manager = ConfigManager(path)
    monkeypatch.setattr(editor, "is_local_system", lambda: True)
    def partial(destination, candidate, backup):
        os.replace(destination, backup)
        raise OSError("simulated replace failure after backup")
    monkeypatch.setattr(editor, "_replace_file", partial)
    with pytest.raises(OSError):
        editor.save_config(manager, editor.digest(BASE), WindowsRuntimeConfigV1(yaml_text=NEXT))
    assert path.read_bytes() == BASE.encode()
    assert list(tmp_path.iterdir()) == [path]
