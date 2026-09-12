import pytest

from sentinel_bs_agent.client import AgentClient, AgentIdentity
from sentinel_bs_agent.main import main
from sentinel_bs_shared.protocol import HelloPayload, MessageType


def test_build_hello_contains_stable_identity() -> None:
    client = AgentClient(
        AgentIdentity("host-test", "os1.blackserv.eu"),
        "ws://127.0.0.1:8780/agent/ws",
    )

    message = client.build_hello()
    payload = HelloPayload.model_validate(message.payload)

    assert message.host_id == "host-test"
    assert message.message_type is MessageType.HELLO
    assert payload.hostname == "os1.blackserv.eu"
    assert payload.capabilities == ["ping"]
    assert payload.config_revision == 1
    assert payload.capabilities_hash


def test_main_requires_host_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SENTINEL_BS_HOST_ID", raising=False)

    with pytest.raises(SystemExit, match="SENTINEL_BS_HOST_ID is required"):
        main()
