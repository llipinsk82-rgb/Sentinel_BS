import asyncio

import pytest

from sentinel_bs_hub.sessions import AgentSessionRegistry, SessionAlreadyConnected, SessionUnavailable
from sentinel_bs_shared.protocol import Envelope, MessageType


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


class _BlockingWebSocket:
    def __init__(self) -> None:
        self.started = asyncio.Event()
        self.release = asyncio.Event()
        self.sent: list[str] = []

    async def send_text(self, value: str) -> None:
        self.started.set()
        await self.release.wait()
        self.sent.append(value)


class _RecordingWebSocket:
    def __init__(self) -> None:
        self.sent: list[str] = []

    async def send_text(self, value: str) -> None:
        self.sent.append(value)


@pytest.mark.asyncio
async def test_waiting_send_is_fenced_after_session_reconnect() -> None:
    sessions = AgentSessionRegistry()
    first_ws = _BlockingWebSocket()
    second_ws = _RecordingWebSocket()
    first_handle = sessions.connect("host-1", first_ws)
    first_message = Envelope.new(MessageType.PING, host_id="host-1")
    stale_message = Envelope.new(MessageType.PING, host_id="host-1")

    first_send = asyncio.create_task(sessions.send("host-1", first_message))
    await first_ws.started.wait()
    stale_send = asyncio.create_task(sessions.send("host-1", stale_message))
    await asyncio.sleep(0)

    assert sessions.disconnect("host-1", first_handle) is True
    sessions.connect("host-1", second_ws)
    first_ws.release.set()
    await first_send

    with pytest.raises(SessionUnavailable) as exc_info:
        await stale_send
    assert exc_info.value.invalidated_current is False
    assert second_ws.sent == []


class _ClosableWebSocket(_RecordingWebSocket):
    def __init__(self) -> None:
        super().__init__()
        self.closed: list[int] = []

    async def close(self, code: int = 1000) -> None:
        self.closed.append(code)


@pytest.mark.asyncio
async def test_force_close_invalidates_current_session_before_socket_close() -> None:
    sessions = AgentSessionRegistry()
    websocket = _ClosableWebSocket()
    sessions.connect("host-1", websocket)

    assert await sessions.close("host-1", code=1008) is True
    assert sessions.is_connected("host-1") is False
    assert websocket.closed == [1008]
    assert await sessions.close("host-1", code=1008) is False


class _FailingWebSocket(_RecordingWebSocket):
    async def send_text(self, value: str) -> None:
        raise OSError("simulated write failure")


def test_session_removal_callback_runs_for_disconnect_invalidate_and_only_current() -> None:
    removed: list[tuple[str, int]] = []
    sessions = AgentSessionRegistry(
        on_remove=lambda host_id, handle: removed.append((host_id, handle.generation))
    )
    first = sessions.connect("host-1", object())
    assert sessions.disconnect("host-1", first) is True
    assert removed == [("host-1", first.generation)]

    second = sessions.connect("host-1", object())
    assert sessions.disconnect("host-1", first) is False
    assert removed == [("host-1", first.generation)]
    assert sessions.invalidate("host-1") is True
    assert removed == [
        ("host-1", first.generation),
        ("host-1", second.generation),
    ]


@pytest.mark.asyncio
async def test_session_removal_callback_runs_for_close_and_send_failure() -> None:
    removed: list[tuple[str, int]] = []
    sessions = AgentSessionRegistry(
        on_remove=lambda host_id, handle: removed.append((host_id, handle.generation))
    )
    close_ws = _ClosableWebSocket()
    close_handle = sessions.connect("close-host", close_ws)
    assert await sessions.close("close-host", code=1008) is True
    assert removed == [("close-host", close_handle.generation)]

    fail_ws = _FailingWebSocket()
    fail_handle = sessions.connect("fail-host", fail_ws)
    with pytest.raises(SessionUnavailable) as exc_info:
        await sessions.send(
            "fail-host", Envelope.new(MessageType.PING, host_id="fail-host")
        )
    assert exc_info.value.invalidated_current is True
    assert removed == [
        ("close-host", close_handle.generation),
        ("fail-host", fail_handle.generation),
    ]


@pytest.mark.asyncio
async def test_windows_config_session_cannot_send_posix_documents():
    from sentinel_bs_shared.protocol import WindowsRuntimeConfigV1
    from sentinel_bs_shared.policy_control import AgentConfigV1
    sessions = AgentSessionRegistry()
    windows = _RecordingWebSocket()
    linux = _RecordingWebSocket()
    read_only = _RecordingWebSocket()
    sessions.connect("win",windows,control_features=frozenset({"windows_runtime_config_v1","runtime_config_read_v1","runtime_config_save_v1"}))
    sessions.connect("linux",linux,control_features=frozenset({"runtime_config_read_v1","runtime_config_save_v1"}))
    sessions.connect("readonly",read_only,control_features=frozenset({"windows_runtime_config_v1","runtime_config_read_v1"}))
    native = WindowsRuntimeConfigV1(yaml_text="agent: {}")
    for host,config in [("win",AgentConfigV1()),("linux",native),("readonly",native)]:
        with pytest.raises(SessionUnavailable):
            await sessions.save_runtime_config(host,expected_config_digest="a"*64,config=config)
    assert not windows.sent and not linux.sent and not read_only.sent


@pytest.mark.asyncio
async def test_typed_windows_session_read_save_observation_and_transport_gating():
    from sentinel_bs_shared.protocol import (WindowsManagedRuntimeConfigV1, WindowsRuntimeConfigV1,
        RuntimeConfigPayloadV1, RuntimeConfigSaveResultPayloadV1)
    from sentinel_bs_shared.windows_config import WindowsManagedConfigV1
    sessions = AgentSessionRegistry()
    ws = _RecordingWebSocket()
    features = frozenset({'windows_runtime_config_v1', 'windows_managed_config_v1',
                          'runtime_config_read_v1', 'runtime_config_save_v1'})
    handle = sessions.connect('win', ws, control_features=features)
    document = WindowsManagedRuntimeConfigV1(config=WindowsManagedConfigV1())
    task = asyncio.create_task(sessions.request_runtime_config('win'))
    await asyncio.sleep(0)
    request = Envelope.model_validate_json(ws.sent[-1])
    legacy = WindowsRuntimeConfigV1(yaml_text='agent: {}')
    assert not sessions.resolve_runtime_config('win', handle, RuntimeConfigPayloadV1(
        request_id=request.payload['request_id'], config=legacy))
    reply = RuntimeConfigPayloadV1(request_id=request.payload['request_id'], config=document,
                                  observed_config_digest='b'*64, runtime_config_revision=3)
    assert sessions.resolve_runtime_config('win', handle, reply)
    assert await task == reply
    for status in ('saved', 'conflict', 'failed'):
        task = asyncio.create_task(sessions.save_runtime_config('win', expected_config_digest='b'*64, config=document))
        await asyncio.sleep(0)
        assert not task.done()  # Dispatch alone never indicates success.
        request = Envelope.model_validate_json(ws.sent[-1])
        assert request.payload['config']['config'] == document.config.model_dump(mode='json')
        result = RuntimeConfigSaveResultPayloadV1(request_id=request.payload['request_id'], status=status,
            observed_config_digest='c'*64, runtime_config_revision=4)
        assert sessions.resolve_runtime_config_save('win', handle, result)
        assert await task == result
    with pytest.raises(SessionUnavailable):
        await sessions.save_runtime_config('win', expected_config_digest='b'*64, config=legacy)
    for host, features in [('old', {'windows_runtime_config_v1', 'runtime_config_save_v1'}),
                           ('linux', {'runtime_config_save_v1'})]:
        sessions.connect(host, _RecordingWebSocket(), control_features=frozenset(features))
        with pytest.raises(SessionUnavailable):
            await sessions.save_runtime_config(host, expected_config_digest='b'*64, config=document)
