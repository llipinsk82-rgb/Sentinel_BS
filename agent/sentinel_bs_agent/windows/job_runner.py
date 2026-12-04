from __future__ import annotations

import asyncio
from collections import OrderedDict, deque
from collections.abc import Awaitable, Callable

from pydantic import ValidationError

from sentinel_bs_shared.protocol import (
    Envelope,
    JobAckPayload,
    JobDispatchPayload,
    JobResultPayload,
    MessageType,
)
from sentinel_bs_shared.redaction import redact_text

from .executor import ExecutionStatus, OperationExecutor, OperationRequest
from .policy import LocalPolicy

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
            self._cache.popitem(last=False)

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
            await send(self._result_envelope(message, cached))
            return

        exclusive = dispatch.operation == "lifecycle_update"
        if exclusive:
            await self._admission.acquire_exclusive()
        else:
            await self._admission.acquire()
        try:
            cached = self._cache.get(message.job_id)
            if cached is not None:
                self._cache.move_to_end(message.job_id)
                await send(self._result_envelope(message, cached))
                return

            await send(
                Envelope.new(
                    MessageType.JOB_ACK,
                    host_id=message.host_id,
                    job_id=message.job_id,
                    payload=JobAckPayload().model_dump(),
                )
            )
            executor = self._executor
            result = await executor.execute(
                OperationRequest(
                    operation=dispatch.operation,
                    args=dispatch.args,
                    timeout_seconds=dispatch.timeout_seconds,
                )
            )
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
            await send(self._result_envelope(message, payload))
            if (
                dispatch.operation == "lifecycle_update"
                and result.status is ExecutionStatus.SUCCESS
                and self._after_lifecycle_update is not None
            ):
                await self._after_lifecycle_update()
        finally:
            if exclusive:
                self._admission.release_exclusive()
            else:
                self._admission.release()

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
