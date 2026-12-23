"""Sequential verified fleet rollout for lifecycle updates.

No host N+1 is touched until host N reports the exact target release in fresh
online telemetry. Any ambiguity stops the rollout; there is no blind replay.
"""
from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Awaitable, Callable

from sentinel_bs_shared.lifecycle import LifecycleDownloadV1

from .jobs import FINAL_JOB_STATUSES, JobStatus
from .models import HostStatus
from .update_verification import verify_update


@dataclass(frozen=True, slots=True)
class FleetUpdateItem:
    host_id: str
    release_id: str
    archive_sha256: str
    download: LifecycleDownloadV1 | None = None

    def __post_init__(self) -> None:
        if not self.host_id.strip():
            raise ValueError("host_id required")
        if re.fullmatch(r"[0-9a-f]{40}", self.release_id) is None:
            raise ValueError("invalid release id")
        if re.fullmatch(r"[0-9a-f]{64}", self.archive_sha256) is None:
            raise ValueError("invalid archive sha256")


@dataclass(frozen=True, slots=True)
class FleetUpdateResult:
    updated: tuple[str, ...]
    skipped: tuple[str, ...]


class FleetUpdateError(RuntimeError):
    def __init__(self, host_id: str, code: str, *, completed: tuple[str, ...]) -> None:
        self.host_id = host_id
        self.code = code
        self.completed = completed
        super().__init__(f"{host_id}:{code}")


Sleep = Callable[[float], Awaitable[None]]
DownloadProvider = Callable[[FleetUpdateItem], LifecycleDownloadV1 | None]


class FleetUpdateCoordinator:
    def __init__(
        self,
        lifecycle,
        storage,
        jobs,
        *,
        now_fn: Callable[[], datetime] | None = None,
        sleep_fn: Sleep = asyncio.sleep,
    ) -> None:
        self.lifecycle = lifecycle
        self.storage = storage
        self.jobs = jobs
        self._now = now_fn or (lambda: datetime.now(UTC))
        self._sleep = sleep_fn
        self._lock = asyncio.Lock()

    @property
    def running(self) -> bool:
        return self._lock.locked()

    @staticmethod
    def _host_mapping(host) -> dict[str, object]:
        return {
            "host_id": host.host_id,
            "status": host.status.value,
            "telemetry": host.telemetry,
            "telemetry_updated_at": host.telemetry_updated_at,
        }

    async def rollout(
        self,
        items: list[FleetUpdateItem] | tuple[FleetUpdateItem, ...],
        *,
        actor: str,
        verification_timeout_seconds: float = 180.0,
        poll_seconds: float = 2.0,
        download_provider: DownloadProvider | None = None,
        admit: Callable[[FleetUpdateItem], bool] | None = None,
    ) -> FleetUpdateResult:
        if not actor.strip():
            raise ValueError("actor required")
        if not 1 <= len(items) <= 50:
            raise ValueError("fleet rollout must contain 1..50 hosts")
        if verification_timeout_seconds < 120 or verification_timeout_seconds > 900:
            raise ValueError("verification timeout must be 120..900 seconds")
        if poll_seconds <= 0 or poll_seconds > 30:
            raise ValueError("invalid poll interval")
        ids = [item.host_id for item in items]
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate host in fleet rollout")

        async with self._lock:
            updated: list[str] = []
            skipped: list[str] = []
            for item in items:
                if admit is not None and not admit(item):
                    skipped.append(item.host_id)
                    continue
                host = self.storage.get_host(item.host_id)
                if host is None:
                    raise FleetUpdateError(
                        item.host_id, "unknown_host", completed=tuple(updated)
                    )
                observed = host.telemetry.get("release_id") if isinstance(host.telemetry, dict) else None
                if observed == item.release_id and host.status is HostStatus.ONLINE:
                    latest = self.jobs.latest_lifecycle_update(item.host_id)
                    if (
                        latest is not None
                        and latest.args_summary.get("release_id") == item.release_id
                        and latest.args_summary.get("verification_mode") == "local-v1"
                    ):
                        verification = verify_update(
                            self._host_mapping(host), latest, now=self._now()
                        )
                        if verification.state != "verified":
                            raise FleetUpdateError(
                                item.host_id,
                                "target_unverified",
                                completed=tuple(updated),
                            )
                    skipped.append(item.host_id)
                    continue
                if (
                    host.status is not HostStatus.ONLINE
                    or "lifecycle_update" not in host.capabilities
                ):
                    raise FleetUpdateError(
                        item.host_id, "host_not_eligible", completed=tuple(updated)
                    )
                try:
                    download = (
                        download_provider(item)
                        if download_provider is not None
                        else item.download
                    )
                except Exception as exc:
                    raise FleetUpdateError(
                        item.host_id,
                        "download_authorization_failed",
                        completed=tuple(updated),
                    ) from exc
                try:
                    job = await self.lifecycle.update_host(
                        item.host_id,
                        release_id=item.release_id,
                        archive_sha256=item.archive_sha256,
                        actor=actor,
                        download=download,
                    )
                except Exception as exc:
                    code = getattr(exc, "code", None)
                    if not isinstance(code, str) or not code:
                        code = type(exc).__name__
                    raise FleetUpdateError(
                        item.host_id, code, completed=tuple(updated)
                    ) from exc

                deadline = self._now() + timedelta(seconds=verification_timeout_seconds)
                while True:
                    current_job = self.jobs.get(job.job_id)
                    host = self.storage.get_host(item.host_id)
                    if current_job is None or host is None:
                        raise FleetUpdateError(
                            item.host_id, "rollout_state_lost", completed=tuple(updated)
                        )
                    if current_job.status in FINAL_JOB_STATUSES:
                        if current_job.status is not JobStatus.SUCCESS:
                            raise FleetUpdateError(
                                item.host_id,
                                current_job.error_code or current_job.status.value,
                                completed=tuple(updated),
                            )
                        verification = verify_update(
                            self._host_mapping(host), current_job, now=self._now()
                        )
                        if verification.state == "verified":
                            updated.append(item.host_id)
                            break
                        if verification.state in {"failed", "mismatch", "unconfirmed", "unknown"}:
                            raise FleetUpdateError(
                                item.host_id,
                                "verification_" + verification.state,
                                completed=tuple(updated),
                            )
                    if self._now() >= deadline:
                        raise FleetUpdateError(
                            item.host_id, "verification_timeout", completed=tuple(updated)
                        )
                    await self._sleep(poll_seconds)

            return FleetUpdateResult(tuple(updated), tuple(skipped))
