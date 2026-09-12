from datetime import timedelta

import pytest
from pydantic import ValidationError

from sentinel_bs_shared.protocol import Envelope, HelloPayload, MessageType, PROTOCOL_VERSION


def test_hello_envelope_roundtrip() -> None:
    hello = HelloPayload(
        hostname="os1.blackserv.eu",
        agent_version="0.1.0",
        capabilities=["ping"],
        capabilities_hash="abc",
        config_revision=1,
    )
    msg = Envelope.new(MessageType.HELLO, host_id="host-test", payload=hello.model_dump())
    decoded = Envelope.model_validate_json(msg.model_dump_json())

    assert decoded.protocol_version == PROTOCOL_VERSION
    assert decoded.host_id == "host-test"
    assert decoded.message_type is MessageType.HELLO
    assert decoded.timestamp.utcoffset() == timedelta(0)
    assert decoded.message_id


def test_protocol_version_zero_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Envelope(
            protocol_version=0,
            message_id="message-1",
            message_type=MessageType.PING,
            host_id="host-test",
            payload={},
        )


@pytest.mark.parametrize("field", ["host_id", "message_id"])
def test_blank_identifiers_are_rejected(field: str) -> None:
    values = {
        "protocol_version": PROTOCOL_VERSION,
        "message_id": "message-1",
        "message_type": MessageType.PING,
        "host_id": "host-test",
        "payload": {},
    }
    values[field] = "   "

    with pytest.raises(ValidationError):
        Envelope(**values)
