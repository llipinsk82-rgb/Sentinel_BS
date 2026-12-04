import pytest

from sentinel_bs_agent.windows.client import AgentIdentity
from sentinel_bs_agent.windows.transport import validate_endpoint, DirectConnect


@pytest.mark.parametrize("url,ws", [
    ("http://192.168.1.200:8780", False),
    ("ws://192.168.1.200:8780/agent/ws", True),
    ("https://user:pass@example.org", False),
    ("wss://example.org/other", True),
    ("https://example.org/path", False),
    ("https://example.org/?x=1", False),
    ("https://example.org/#fragment", False),
])
def test_unsafe_endpoint_rejected(url, ws):
    with pytest.raises(ValueError):
        validate_endpoint(url, websocket=ws)


@pytest.mark.parametrize("url,ws", [
    ("https://example.org", False),
    ("wss://example.org/agent/ws", True),
    ("http://127.0.0.1:12345", False),
    ("ws://127.0.0.1:12345/agent/ws", True),
])
def test_verified_transport_or_local_fixture(url, ws):
    assert validate_endpoint(url, websocket=ws) == url


def test_redirect_is_not_followed():
    error = RuntimeError("fixture redirect")
    assert DirectConnect.process_redirect(None, error) is error


def test_credential_not_in_repr():
    identity = AgentIdentity("fixture", "host", credential="fixture-sensitive-value")
    assert "fixture-sensitive-value" not in repr(identity)
