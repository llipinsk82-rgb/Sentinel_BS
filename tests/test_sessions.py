import pytest

from sentinel_bs_hub.sessions import AgentSessionRegistry, SessionAlreadyConnected


def test_duplicate_connect_is_rejected_and_stale_handle_cannot_disconnect_current() -> None:
    sessions = AgentSessionRegistry()
    first_ws = object()
    second_ws = object()

    first = sessions.connect("host-1", first_ws)
    with pytest.raises(SessionAlreadyConnected):
        sessions.connect("host-1", second_ws)

    assert sessions.is_connected("host-1")
    assert sessions.disconnect("host-1", first) is True

    second = sessions.connect("host-1", second_ws)
    assert sessions.disconnect("host-1", first) is False
    assert sessions.is_connected("host-1")
    assert sessions.disconnect("host-1", second) is True
