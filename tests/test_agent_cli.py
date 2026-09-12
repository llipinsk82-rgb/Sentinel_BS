from pathlib import Path

import pytest

from sentinel_bs_agent.identity import AgentIdentityFile, load_identity
from sentinel_bs_agent.main import enroll_identity, resolve_run_identity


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
    path.write_text('{"host_id":"existing","credential":"keep-value"}', encoding="utf-8")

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
    existing.write_text('{"host_id":"host-1","credential":"value-1"}', encoding="utf-8")
    assert resolve_run_identity(existing) == AgentIdentityFile("host-1", "value-1")
