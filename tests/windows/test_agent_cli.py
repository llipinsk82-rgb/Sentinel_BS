from io import BytesIO
from pathlib import Path

import pytest

from sentinel_bs_agent.windows.identity import AgentIdentityFile, load_identity, save_identity
from sentinel_bs_agent.windows.main import enroll_identity, resolve_run_identity, read_enrollment_input


@pytest.mark.asyncio
async def test_explicit_enrollment_writes_identity_without_enrollment_input(tmp_path) -> None:
    path = tmp_path / "identity.json"
    enrollment_value = "fixture-enroll-value"
    calls = []

    async def fake_enroll(hub_url, supplied_value, hostname, agent_version):
        calls.append((hub_url, supplied_value, hostname, agent_version))
        return AgentIdentityFile("host-new", "issued-value")

    identity = await enroll_identity(
        identity_path=path,
        hub_http_url="http://hub.local:8780",
        token=enrollment_value,
        hostname="os1.blackserv.eu",
        enroll_func=fake_enroll,
    )

    assert identity.host_id == "host-new"
    assert load_identity(path) == identity
    assert enrollment_value not in path.read_text()
    assert calls and calls[0][1] == enrollment_value


@pytest.mark.asyncio
async def test_enrollment_refuses_to_overwrite_existing_identity(tmp_path) -> None:
    path = tmp_path / "identity.json"
    save_identity(path, AgentIdentityFile("existing", "keep-value"))

    async def must_not_run(*args, **kwargs):
        raise AssertionError("enrollment called despite existing identity")

    with pytest.raises(RuntimeError, match="identity already exists"):
        await enroll_identity(
            identity_path=path,
            hub_http_url="http://hub.local:8780",
            token="new-value",
            hostname="os1.blackserv.eu",
            enroll_func=must_not_run,
        )

    assert load_identity(path) == AgentIdentityFile("existing", "keep-value")


def test_run_requires_preexisting_identity(tmp_path) -> None:
    missing = tmp_path / "missing.json"
    with pytest.raises(RuntimeError, match="enroll"):
        resolve_run_identity(missing)

    existing = tmp_path / "identity.json"
    save_identity(existing, AgentIdentityFile("host-1", "value-1"))
    assert resolve_run_identity(existing) == AgentIdentityFile("host-1", "value-1")

@pytest.mark.parametrize("prefix", [b"", bytes([239, 187, 191])])
def test_enrollment_stdin_accepts_windows_utf8_bom(prefix):
    assert read_enrollment_input(BytesIO(prefix + b"fixture-input\r\n")) == "fixture-input"


@pytest.mark.parametrize("raw", [b"", b"fixture input\n", b"\xff", b"x"*4097])
def test_enrollment_stdin_rejects_malformed_input(raw):
    with pytest.raises(RuntimeError):
        read_enrollment_input(BytesIO(raw))
