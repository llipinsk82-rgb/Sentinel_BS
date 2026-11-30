import os
import subprocess

import pytest

from sentinel_bs_agent.windows.identity import AgentIdentityFile, load_identity, save_identity


def test_identity_roundtrip_is_atomic_and_private(tmp_path) -> None:
    path = tmp_path / "identity.json"
    identity = AgentIdentityFile(host_id="host-1", credential="super-secret")

    save_identity(path, identity)

    assert load_identity(path) == identity
    if os.name == "nt":
        from sentinel_bs_agent.windows.windows_acl import verify_identity_file

        verify_identity_file(path)
    else:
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


@pytest.mark.skipif(os.name != "nt", reason="Windows ACL regression")
def test_windows_identity_rejects_untrusted_ace(tmp_path) -> None:
    path = tmp_path / "identity.json"
    save_identity(path, AgentIdentityFile("host-1", "fixture"))
    icacls = os.path.join(os.environ["SystemRoot"], "System32", "icacls.exe")
    subprocess.run([icacls, str(path), "/grant", "*S-1-1-0:(R)"],
                   check=True, capture_output=True)
    with pytest.raises(ValueError, match="invalid agent identity file"):
        load_identity(path)
