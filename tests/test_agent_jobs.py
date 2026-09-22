import asyncio
import sys
from pathlib import Path

import pytest
from websockets.asyncio.server import serve

from sentinel_bs_agent.config import ConfigManager
from sentinel_bs_agent.executor import ExecutionResult, ExecutionStatus, OperationExecutor
from sentinel_bs_agent.identity import AgentIdentityFile
from sentinel_bs_agent.job_runner import AgentJobRunner
from sentinel_bs_agent.policy import LocalPolicy
from sentinel_bs_agent.runtime import AgentRuntime
from sentinel_bs_shared.protocol import (
    Envelope,
    JobDispatchPayload,
    JobResultPayload,
    MessageType,
)


def _dispatch(job_id: str, operation: str = "exec", args=None, timeout: float = 1.0) -> Envelope:
    payload = JobDispatchPayload(
        operation=operation,
        args=args or {"argv": ["echo", "ok"]},
        timeout_seconds=timeout,
    )
    return Envelope.new(
        MessageType.JOB_DISPATCH,
        host_id="host-1",
        job_id=job_id,
        payload=payload.model_dump(),
    )


class CountingExecutor:
    def __init__(self, delay: float = 0.0) -> None:
        self.calls = 0
        self.active = 0
        self.max_active = 0
        self.delay = delay

    def with_policy(self, policy):
        return self

    async def execute(self, request):
        self.calls += 1
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        try:
            if self.delay:
                await asyncio.sleep(self.delay)
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout="ok\n",
                stderr="",
                truncated=False,
                duration_ms=1,
            )
        finally:
            self.active -= 1


@pytest.mark.asyncio
async def test_duplicate_job_id_returns_cached_result_without_reexecution() -> None:
    executor = CountingExecutor()
    runner = AgentJobRunner(executor, max_parallel=2, cache_size=8)
    sent = []

    async def send(message: Envelope) -> None:
        sent.append(message)

    await runner.handle_dispatch(_dispatch("job-1"), send)
    await runner.handle_dispatch(_dispatch("job-1"), send)

    assert executor.calls == 1
    assert [message.message_type for message in sent] == [
        MessageType.JOB_ACK,
        MessageType.JOB_RESULT,
        MessageType.JOB_RESULT,
    ]
    assert JobResultPayload.model_validate(sent[-1].payload).status == "success"


@pytest.mark.asyncio
async def test_job_runner_enforces_parallel_limit() -> None:
    executor = CountingExecutor(delay=0.04)
    runner = AgentJobRunner(executor, max_parallel=2, cache_size=8)

    async def send(message: Envelope) -> None:
        return None

    await asyncio.gather(
        *(runner.handle_dispatch(_dispatch(f"job-{idx}"), send) for idx in range(3))
    )
    assert executor.calls == 3
    assert executor.max_active == 2


@pytest.mark.asyncio
async def test_policy_swap_applies_to_next_job(tmp_path) -> None:
    config = tmp_path / "config.yaml"
    config.write_text(
        f"allowed_commands: [{Path(sys.executable).name}]\nfeatures:\n  exec: true\n",
        encoding="utf-8",
    )
    manager = ConfigManager(config)
    first = manager.load()
    runner = AgentJobRunner(OperationExecutor(first.policy), max_parallel=1, cache_size=8)
    sent = []

    async def send(message: Envelope) -> None:
        sent.append(message)

    args = {"argv": [sys.executable, "-c", "print('one')"]}
    await runner.handle_dispatch(_dispatch("job-1", args=args), send)

    config.write_text("allowed_commands: []\nfeatures:\n  exec: true\n", encoding="utf-8")
    second = manager.load()
    runner.set_policy(second.policy)
    await runner.handle_dispatch(_dispatch("job-2", args=args), send)

    results = [
        JobResultPayload.model_validate(message.payload)
        for message in sent
        if message.message_type is MessageType.JOB_RESULT
    ]
    assert results[0].status == "success"
    assert results[1].status == "failed"
    assert results[1].error_code == "policy_denied"


@pytest.mark.asyncio
async def test_runtime_heartbeats_while_job_is_running(tmp_path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"""
allowed_commands: [{Path(sys.executable).name}]
features:
  exec: true
  heartbeat: true
limits:
  max_timeout_seconds: 2
  max_output_bytes: 1024
  max_read_bytes: 1024
  max_write_bytes: 1024
  max_parallel_jobs: 1
  job_cache_size: 8
""",
        encoding="utf-8",
    )
    identity = AgentIdentityFile("host-1", "credential-1")
    stop = asyncio.Event()
    observed = []

    async def handler(websocket) -> None:
        hello = Envelope.model_validate_json(await websocket.recv())
        await websocket.send(
            Envelope.new(MessageType.PONG, host_id=hello.host_id).model_dump_json()
        )
        update = Envelope.model_validate_json(await websocket.recv())
        assert update.message_type is MessageType.CAPABILITIES_UPDATE
        await websocket.send(
            _dispatch(
                "job-slow",
                args={
                    "argv": [
                        sys.executable,
                        "-c",
                        "import time; time.sleep(0.15); print('done')",
                    ]
                },
            ).model_dump_json()
        )
        while True:
            message = Envelope.model_validate_json(await websocket.recv())
            observed.append(message.message_type)
            if message.message_type is MessageType.JOB_RESULT:
                stop.set()
                return

    async with serve(handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        runtime = AgentRuntime(
            identity=identity,
            hostname="os1.blackserv.eu",
            hub_ws_url=f"ws://127.0.0.1:{port}",
            config_manager=ConfigManager(config_path),
            heartbeat_interval=0.02,
            config_poll_interval=0.01,
            jitter_fn=lambda: 0.0,
        )
        await asyncio.wait_for(runtime.run(stop), timeout=3)

    assert MessageType.JOB_ACK in observed
    assert MessageType.HEARTBEAT in observed
    assert MessageType.JOB_RESULT in observed
    assert observed.index(MessageType.HEARTBEAT) < observed.index(MessageType.JOB_RESULT)


class BlockingExecutor:
    def __init__(self, slots: int = 4) -> None:
        self.calls = 0
        self.active = 0
        self.max_active = 0
        self.releases = [asyncio.Event() for _ in range(slots)]

    def with_policy(self, policy):
        return self

    async def execute(self, request):
        index = self.calls
        self.calls += 1
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        try:
            await self.releases[index].wait()
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout="ok\n",
                stderr="",
                truncated=False,
                duration_ms=1,
            )
        finally:
            self.active -= 1


async def _wait_until(predicate, *, timeout: float = 1.0) -> None:
    async def wait_loop() -> None:
        while not predicate():
            await asyncio.sleep(0)
    await asyncio.wait_for(wait_loop(), timeout=timeout)


@pytest.mark.asyncio
async def test_runner_decrease_limit_does_not_cancel_running_jobs() -> None:
    executor = BlockingExecutor(slots=3)
    runner = AgentJobRunner(executor, max_parallel=2, cache_size=8)

    async def send(message: Envelope) -> None:
        return None

    first = asyncio.create_task(runner.handle_dispatch(_dispatch("job-1"), send))
    second = asyncio.create_task(runner.handle_dispatch(_dispatch("job-2"), send))
    await _wait_until(lambda: executor.active == 2)

    runner.apply_policy(LocalPolicy(), max_parallel=1, cache_size=8)
    third = asyncio.create_task(runner.handle_dispatch(_dispatch("job-3"), send))
    await asyncio.sleep(0)
    assert executor.calls == 2

    executor.releases[0].set()
    await first
    await asyncio.sleep(0)
    assert executor.active == 1
    assert executor.calls == 2

    executor.releases[1].set()
    await second
    await _wait_until(lambda: executor.calls == 3)
    assert not third.done()
    executor.releases[2].set()
    await third


@pytest.mark.asyncio
async def test_runner_increase_limit_releases_waiting_jobs_immediately() -> None:
    executor = BlockingExecutor(slots=3)
    runner = AgentJobRunner(executor, max_parallel=1, cache_size=8)

    async def send(message: Envelope) -> None:
        return None

    tasks = [
        asyncio.create_task(runner.handle_dispatch(_dispatch(f"job-{idx}"), send))
        for idx in range(3)
    ]
    await _wait_until(lambda: executor.active == 1)
    assert executor.calls == 1

    runner.apply_policy(LocalPolicy(), max_parallel=3, cache_size=8)
    await _wait_until(lambda: executor.active == 3)
    assert executor.calls == 3

    for event in executor.releases[:3]:
        event.set()
    await asyncio.gather(*tasks)


@pytest.mark.asyncio
async def test_runner_cache_shrink_keeps_newest_terminal_results() -> None:
    executor = CountingExecutor()
    runner = AgentJobRunner(executor, max_parallel=1, cache_size=3)
    sent: list[Envelope] = []

    async def send(message: Envelope) -> None:
        sent.append(message)

    for idx in range(1, 4):
        await runner.handle_dispatch(_dispatch(f"job-{idx}"), send)
    assert executor.calls == 3

    runner.apply_policy(LocalPolicy(), max_parallel=1, cache_size=2)
    await runner.handle_dispatch(_dispatch("job-3"), send)
    assert executor.calls == 3

    await runner.handle_dispatch(_dispatch("job-1"), send)
    assert executor.calls == 4


@pytest.mark.asyncio
async def test_lifecycle_update_callback_runs_only_after_success_result_is_sent() -> None:
    events: list[object] = []

    class LifecycleExecutor:
        def with_policy(self, policy):
            return self

        async def execute(self, request):
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout='{"release_id":"' + ("b" * 40) + '","restart_required":true}',
                stderr="",
                truncated=False,
                duration_ms=1,
            )

    async def after_update() -> None:
        events.append("after_update")

    runner = AgentJobRunner(
        LifecycleExecutor(),
        max_parallel=1,
        cache_size=8,
        after_lifecycle_update=after_update,
    )

    async def send(message: Envelope) -> None:
        events.append(message.message_type)

    await runner.handle_dispatch(
        _dispatch(
            "job-update",
            operation="lifecycle_update",
            args={"release_id": "b" * 40, "archive_sha256": "c" * 64},
            timeout=120,
        ),
        send,
    )

    assert events == [MessageType.JOB_ACK, MessageType.JOB_RESULT, "after_update"]


@pytest.mark.asyncio
async def test_failed_lifecycle_update_does_not_run_restart_callback() -> None:
    called = False

    class FailedLifecycleExecutor:
        def with_policy(self, policy):
            return self

        async def execute(self, request):
            return ExecutionResult(
                status=ExecutionStatus.FAILED,
                exit_code=None,
                stdout="",
                stderr="denied",
                truncated=False,
                duration_ms=1,
                error_code="policy_denied",
            )

    async def after_update() -> None:
        nonlocal called
        called = True

    runner = AgentJobRunner(
        FailedLifecycleExecutor(),
        max_parallel=1,
        cache_size=8,
        after_lifecycle_update=after_update,
    )
    sent: list[Envelope] = []

    async def send(message: Envelope) -> None:
        sent.append(message)

    await runner.handle_dispatch(
        _dispatch(
            "job-update-fail",
            operation="lifecycle_update",
            args={"release_id": "b" * 40, "archive_sha256": "c" * 64},
            timeout=120,
        ),
        send,
    )

    assert called is False
    assert JobResultPayload.model_validate(sent[-1].payload).status == "failed"


@pytest.mark.asyncio
async def test_lifecycle_update_waits_for_concurrent_job_before_restart() -> None:
    regular_started = asyncio.Event()
    release_regular = asyncio.Event()
    restart_active_regular: list[int] = []

    class ConcurrentLifecycleExecutor:
        def __init__(self) -> None:
            self.active_regular = 0

        def with_policy(self, policy):
            return self

        async def execute(self, request):
            if request.operation == "exec":
                self.active_regular += 1
                regular_started.set()
                try:
                    await release_regular.wait()
                finally:
                    self.active_regular -= 1
                return ExecutionResult(
                    status=ExecutionStatus.SUCCESS,
                    exit_code=0,
                    stdout="regular done\n",
                    stderr="",
                    truncated=False,
                    duration_ms=1,
                )
            assert request.operation == "lifecycle_update"
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout='{"release_id":"' + ("b" * 40) + '","restart_required":true}',
                stderr="",
                truncated=False,
                duration_ms=1,
            )

    executor = ConcurrentLifecycleExecutor()

    async def after_update() -> None:
        restart_active_regular.append(executor.active_regular)

    runner = AgentJobRunner(
        executor,
        max_parallel=2,
        cache_size=8,
        after_lifecycle_update=after_update,
    )
    sent: list[Envelope] = []

    async def send(message: Envelope) -> None:
        sent.append(message)

    regular = asyncio.create_task(runner.handle_dispatch(_dispatch("job-regular"), send))
    await regular_started.wait()
    lifecycle = asyncio.create_task(
        runner.handle_dispatch(
            _dispatch(
                "job-update-exclusive",
                operation="lifecycle_update",
                args={"release_id": "b" * 40, "archive_sha256": "c" * 64},
                timeout=120,
            ),
            send,
        )
    )
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    release_regular.set()
    await asyncio.gather(regular, lifecycle)

    assert restart_active_regular == [0]


@pytest.mark.asyncio
async def test_lifecycle_update_blocks_later_jobs_until_restart_callback_finishes() -> None:
    first_started = asyncio.Event()
    release_first = asyncio.Event()
    order: list[str] = []

    class OrderedExecutor:
        def with_policy(self, policy):
            return self

        async def execute(self, request):
            if request.operation == "lifecycle_update":
                order.append("lifecycle")
                return ExecutionResult(
                    status=ExecutionStatus.SUCCESS,
                    exit_code=0,
                    stdout='{"release_id":"' + ("b" * 40) + '","restart_required":true}',
                    stderr="",
                    truncated=False,
                    duration_ms=1,
                )
            label = str(request.args.get("label"))
            order.append(label)
            if label == "first":
                first_started.set()
                await release_first.wait()
            return ExecutionResult(
                status=ExecutionStatus.SUCCESS,
                exit_code=0,
                stdout="ok\n",
                stderr="",
                truncated=False,
                duration_ms=1,
            )

    async def after_update() -> None:
        order.append("restart")

    runner = AgentJobRunner(
        OrderedExecutor(),
        max_parallel=2,
        cache_size=8,
        after_lifecycle_update=after_update,
    )

    async def send(_message: Envelope) -> None:
        return None

    first = asyncio.create_task(
        runner.handle_dispatch(_dispatch("job-first", args={"label": "first"}), send)
    )
    await first_started.wait()
    lifecycle = asyncio.create_task(
        runner.handle_dispatch(
            _dispatch(
                "job-update-order",
                operation="lifecycle_update",
                args={"release_id": "b" * 40, "archive_sha256": "c" * 64},
                timeout=120,
            ),
            send,
        )
    )
    await asyncio.sleep(0)
    later = asyncio.create_task(
        runner.handle_dispatch(_dispatch("job-later", args={"label": "later"}), send)
    )
    await asyncio.sleep(0)
    assert order == ["first"]

    release_first.set()
    await asyncio.gather(first, lifecycle, later)

    assert order == ["first", "lifecycle", "restart", "later"]
