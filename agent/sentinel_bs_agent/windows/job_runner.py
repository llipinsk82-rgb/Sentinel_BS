from __future__ import annotations

import asyncio
import time
from collections import OrderedDict, deque
from collections.abc import Awaitable, Callable

from pydantic import ValidationError

from sentinel_bs_shared.protocol import (
    Envelope,
    JobAckPayload,
    JobCancelPayload,
    JobDispatchPayload,
    JobProgressPayload,
    JobResultPayload,
    MessageType,
)
from sentinel_bs_shared.redaction import redact_text

from .executor import ExecutionStatus, OperationExecutor, OperationRequest
from .policy import LocalPolicy
from ..progress import LiveJobProgress

SendEnvelope = Callable[[Envelope], Awaitable[None]]
LifecycleUpdateCallback = Callable[[], Awaitable[None]]


class _ResizableAdmissionGate:
    def __init__(self, limit: int) -> None:
        if limit <= 0:
            raise ValueError("limit must be positive")
        self._limit = limit
        self._active = 0
        self._exclusive_active = False
        self._waiters: deque[tuple[asyncio.Future[None], bool]] = deque()

    @property
    def limit(self) -> int:
        return self._limit

    async def acquire(self) -> None:
        await self._acquire(exclusive=False)

    async def acquire_exclusive(self) -> None:
        await self._acquire(exclusive=True)

    async def _acquire(self, *, exclusive: bool) -> None:
        future = asyncio.get_running_loop().create_future()
        waiter = (future, exclusive)
        self._waiters.append(waiter)
        self._drain()
        try:
            await future
        except BaseException:
            if future.done() and not future.cancelled():
                if exclusive:
                    self.release_exclusive()
                else:
                    self.release()
            else:
                try:
                    self._waiters.remove(waiter)
                except ValueError:
                    pass
                self._drain()
            raise

    def release(self) -> None:
        if self._active <= 0:
            raise RuntimeError("admission gate release without active slot")
        self._active -= 1
        self._drain()

    def release_exclusive(self) -> None:
        if not self._exclusive_active:
            raise RuntimeError("admission gate release without exclusive slot")
        self._exclusive_active = False
        self._drain()

    def resize(self, limit: int) -> None:
        if limit <= 0:
            raise ValueError("limit must be positive")
        self._limit = limit
        self._drain()

    def _drain(self) -> None:
        if self._exclusive_active:
            return
        while self._waiters:
            future, exclusive = self._waiters[0]
            if future.cancelled():
                self._waiters.popleft()
                continue
            if exclusive:
                if self._active != 0:
                    return
                self._waiters.popleft()
                self._exclusive_active = True
                future.set_result(None)
                return
            if self._active >= self._limit:
                return
            self._waiters.popleft()
            self._active += 1
            future.set_result(None)


class AgentJobRunner:
    def __init__(
        self,
        executor: OperationExecutor,
        *,
        max_parallel: int,
        cache_size: int,
        after_lifecycle_update: LifecycleUpdateCallback | None = None,
    ) -> None:
        if max_parallel <= 0 or cache_size <= 0:
            raise ValueError("max_parallel and cache_size must be positive")
        self._executor = executor
        self._admission = _ResizableAdmissionGate(max_parallel)
        self._cache_size = cache_size
        self._cache: OrderedDict[str, JobResultPayload] = OrderedDict()
        self._after_lifecycle_update = after_lifecycle_update
        self._active: dict[str, asyncio.Task[None]] = {}
        self._progress_enabled = False
        self._pending_acks: set[str] = set()
        self._latest_progress: dict[str, JobProgressPayload] = {}
        self._pending_results: OrderedDict[str, JobResultPayload] = OrderedDict()

    def set_progress_enabled(self, enabled: bool) -> None:
        self._progress_enabled = bool(enabled)

    def set_policy(self, policy: LocalPolicy) -> None:
        self._executor = self._executor.with_policy(policy)

    def apply_policy(
        self,
        policy: LocalPolicy,
        *,
        max_parallel: int,
        cache_size: int,
    ) -> None:
        if max_parallel <= 0 or cache_size <= 0:
            raise ValueError("max_parallel and cache_size must be positive")
        self._executor = self._executor.with_policy(policy)
        self._admission.resize(max_parallel)
        self._cache_size = cache_size
        while len(self._cache) > self._cache_size:
            evicted_job_id, _ = self._cache.popitem(last=False)
            self._pending_results.pop(evicted_job_id, None)
            self._latest_progress.pop(evicted_job_id, None)
            self._pending_acks.discard(evicted_job_id)

    @staticmethod
    async def _try_send(send: SendEnvelope, envelope: Envelope) -> bool:
        try:
            await send(envelope)
            return True
        except asyncio.CancelledError:
            raise
        except Exception:
            return False

    async def replay_pending(self, host_id: str, send: SendEnvelope) -> None:
        for job_id in list(self._pending_acks):
            delivered = await self._try_send(
                send,
                Envelope.new(
                    MessageType.JOB_ACK,
                    host_id=host_id,
                    job_id=job_id,
                    payload=JobAckPayload().model_dump(),
                ),
            )
            if delivered:
                self._pending_acks.discard(job_id)

        if self._progress_enabled:
            for job_id, payload in list(self._latest_progress.items()):
                delivered = await self._try_send(
                    send,
                    Envelope.new(
                        MessageType.JOB_PROGRESS,
                        host_id=host_id,
                        job_id=job_id,
                        payload=payload.model_dump(),
                    ),
                )
                if not delivered:
                    return

        for job_id, payload in list(self._pending_results.items()):
            delivered = await self._try_send(
                send,
                Envelope.new(
                    MessageType.JOB_RESULT,
                    host_id=host_id,
                    job_id=job_id,
                    payload=payload.model_dump(),
                ),
            )
            if not delivered:
                return
            self._pending_results.pop(job_id, None)
            self._latest_progress.pop(job_id, None)
            self._pending_acks.discard(job_id)

    async def cancel_all(self) -> None:
        tasks = [task for task in self._active.values() if not task.done()]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def handle_cancel(self, message: Envelope) -> bool:
        if message.message_type is not MessageType.JOB_CANCEL or not message.job_id:
            raise ValueError("expected job_cancel")
        try:
            JobCancelPayload.model_validate(message.payload)
        except ValidationError as exc:
            raise ValueError("invalid job_cancel payload") from exc
        task = self._active.get(message.job_id)
        if task is not None and not task.done():
            task.cancel()
            return True
        return message.job_id in self._cache

    async def handle_dispatch(self, message: Envelope, send: SendEnvelope) -> None:
        if message.message_type is not MessageType.JOB_DISPATCH:
            raise ValueError("expected job_dispatch")
        if not message.job_id:
            raise ValueError("job_dispatch requires job_id")
        try:
            dispatch = JobDispatchPayload.model_validate(message.payload)
        except ValidationError as exc:
            raise ValueError("invalid job_dispatch payload") from exc

        cached = self._cache.get(message.job_id)
        if cached is not None:
            self._cache.move_to_end(message.job_id)
            delivered = await self._try_send(
                send, self._result_envelope(message, cached)
            )
            if not delivered:
                self._pending_results[message.job_id] = cached
            return

        current_task = asyncio.current_task()
        if current_task is None:
            raise RuntimeError("job dispatch requires asyncio task")
        self._active[message.job_id] = current_task
        exclusive = dispatch.operation == "lifecycle_update"
        acquired = False
        heartbeat_task: asyncio.Task[None] | None = None
        execution_started: float | None = None
        terminal_sent = False
        live = LiveJobProgress.for_dispatch(dispatch.operation, dispatch.args)
        last_emit = 0.0

        async def emit_progress(*, force: bool = False) -> None:
            nonlocal last_emit
            if not self._progress_enabled or execution_started is None:
                return
            now = time.monotonic()
            if not force and now - last_emit < 1.0:
                return
            snapshot = live.snapshot(
                execution_ms=max(0, int((now - execution_started) * 1000))
            )
            snapshot["stdout_tail"] = redact_text(str(snapshot["stdout_tail"]))
            snapshot["stderr_tail"] = redact_text(str(snapshot["stderr_tail"]))
            payload = JobProgressPayload.model_validate(snapshot)
            self._latest_progress[message.job_id] = payload
            await self._try_send(
                send,
                Envelope.new(
                    MessageType.JOB_PROGRESS,
                    host_id=message.host_id,
                    job_id=message.job_id,
                    payload=payload.model_dump(),
                ),
            )
            last_emit = now

        async def on_output(stream: str, chunk: bytes) -> None:
            live.feed(stream, chunk)
            await emit_progress()

        async def heartbeat() -> None:
            while True:
                await asyncio.sleep(2.0)
                await emit_progress(force=True)

        try:
            if exclusive:
                await self._admission.acquire_exclusive()
            else:
                await self._admission.acquire()
            acquired = True

            cached = self._cache.get(message.job_id)
            if cached is not None:
                self._cache.move_to_end(message.job_id)
                await send(self._result_envelope(message, cached))
                terminal_sent = True
                return

            ack = Envelope.new(
                MessageType.JOB_ACK,
                host_id=message.host_id,
                job_id=message.job_id,
                payload=JobAckPayload().model_dump(),
            )
            if not await self._try_send(send, ack):
                self._pending_acks.add(message.job_id)
            else:
                self._pending_acks.discard(message.job_id)
            execution_started = time.monotonic()
            await emit_progress(force=True)
            heartbeat_task = asyncio.create_task(heartbeat())
            executor = self._executor
            result = await executor.execute(
                OperationRequest(
                    operation=dispatch.operation,
                    args=dispatch.args,
                    timeout_seconds=dispatch.timeout_seconds,
                    progress=on_output if self._progress_enabled else None,
                )
            )
            live.stage = "completed" if result.status is ExecutionStatus.SUCCESS else "failed"
            await emit_progress(force=True)
            payload = JobResultPayload(
                status=self._protocol_status(result.status),
                exit_code=result.exit_code,
                stdout=redact_text(result.stdout),
                stderr=redact_text(result.stderr),
                truncated=result.truncated,
                duration_ms=result.duration_ms,
                error_code=result.error_code,
            )
            self._remember(message.job_id, payload)
            self._pending_results[message.job_id] = payload
            delivered = await self._try_send(
                send, self._result_envelope(message, payload)
            )
            if delivered:
                self._pending_results.pop(message.job_id, None)
                self._latest_progress.pop(message.job_id, None)
                self._pending_acks.discard(message.job_id)
                terminal_sent = True
            if (
                dispatch.operation == "lifecycle_update"
                and result.status is ExecutionStatus.SUCCESS
                and self._after_lifecycle_update is not None
            ):
                await self._after_lifecycle_update()
        except asyncio.CancelledError:
            if terminal_sent:
                return
            if execution_started is not None:
                live.stage = "cancelled"
                try:
                    await emit_progress(force=True)
                except Exception:
                    pass
                duration_ms = max(
                    0, int((time.monotonic() - execution_started) * 1000)
                )
            else:
                duration_ms = 0
            payload = JobResultPayload(
                status="cancelled",
                exit_code=None,
                stdout="",
                stderr="",
                truncated=False,
                duration_ms=duration_ms,
                error_code="operator_cancelled",
            )
            self._remember(message.job_id, payload)
            self._pending_results[message.job_id] = payload
            delivered = await self._try_send(
                send, self._result_envelope(message, payload)
            )
            if delivered:
                self._pending_results.pop(message.job_id, None)
                self._latest_progress.pop(message.job_id, None)
                self._pending_acks.discard(message.job_id)
            return
        finally:
            if heartbeat_task is not None:
                heartbeat_task.cancel()
                await asyncio.gather(heartbeat_task, return_exceptions=True)
            if acquired:
                if exclusive:
                    self._admission.release_exclusive()
                else:
                    self._admission.release()
            if self._active.get(message.job_id) is current_task:
                self._active.pop(message.job_id, None)

    def _remember(self, job_id: str, payload: JobResultPayload) -> None:
        self._cache[job_id] = payload
        self._cache.move_to_end(job_id)
        while len(self._cache) > self._cache_size:
            self._cache.popitem(last=False)

    @staticmethod
    def _protocol_status(status: ExecutionStatus) -> str:
        if status is ExecutionStatus.SUCCESS:
            return "success"
        if status is ExecutionStatus.TIMED_OUT:
            return "timed_out"
        return "failed"

    @staticmethod
    def _result_envelope(message: Envelope, payload: JobResultPayload) -> Envelope:
        assert message.job_id is not None
        return Envelope.new(
            MessageType.JOB_RESULT,
            host_id=message.host_id,
            job_id=message.job_id,
            payload=payload.model_dump(),
        )
