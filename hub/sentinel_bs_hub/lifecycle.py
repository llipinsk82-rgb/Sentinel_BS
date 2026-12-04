from __future__ import annotations

import hashlib
import re
import secrets
import time
from collections.abc import Callable
from typing import Any
from datetime import UTC, datetime
from uuid import uuid4

from sentinel_bs_shared.lifecycle import LIFECYCLE_UPDATE_TIMEOUT_SECONDS, LifecycleDownloadV1

from .audit import AuditEvent, AuditLog
from .models import HostStatus
from .jobs import FINAL_JOB_STATUSES
from .update_verification import verify_update
from .sessions import AgentSessionRegistry
from .storage import SQLiteStorage


class HostLifecycleService:
    def __init__(
        self,
        storage: SQLiteStorage,
        sessions: AgentSessionRegistry,
        audit: AuditLog,
        *,
        jobs: Any | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self.storage = storage
        self.sessions = sessions
        self.audit = audit
        self.jobs = jobs
        self._now = now_fn or (lambda: datetime.now(UTC))

    async def revoke_host(self, host_id: str, *, actor: str) -> bool:
        host = self.storage.get_host(host_id)
        if host is None:
            raise KeyError(host_id)
        started = time.monotonic()
        now = self._now()
        tombstone_hash = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
        job_id = f"lifecycle-{uuid4()}"
        correlation_id = str(uuid4())

        def audit_revoke(connection) -> None:
            self.audit.append_in_transaction(
                connection,
                AuditEvent(
                    timestamp=now.isoformat(),
                    actor=actor,
                    host_id=host_id,
                    operation="host_revoke",
                    args_summary={"status": HostStatus.REVOKED.value},
                    job_id=job_id,
                    result="success",
                    duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                    correlation_id=correlation_id,
                ),
            )

        changed = self.storage.revoke_host(
            host_id,
            revoked_credential_hash=tombstone_hash,
            revoked_at=now,
            audit_callback=audit_revoke,
        )
        await self.sessions.close(host_id, code=1008)
        if not changed:
            self.audit.append(
                AuditEvent(
                    timestamp=now.isoformat(),
                    actor=actor,
                    host_id=host_id,
                    operation="host_revoke",
                    args_summary={"status": HostStatus.REVOKED.value},
                    job_id=job_id,
                    result="already_revoked",
                    duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                    correlation_id=correlation_id,
                )
            )
        return changed

    def download_platform(self, host_id: str) -> str | None:
        if self.sessions.supports(host_id,"windows_lifecycle_download_v1"):
            return "windows"
        if self.sessions.supports(host_id,"lifecycle_download_v1"):
            return "linux"
        return None

    def supports_download(self, host_id: str) -> bool:
        return self.download_platform(host_id) is not None

    async def update_host(
        self,
        host_id: str,
        *,
        release_id: str,
        archive_sha256: str,
        actor: str,
        download: LifecycleDownloadV1 | None = None,
        attempt_key: str | None = None,
    ):
        if self.jobs is None:
            raise RuntimeError("lifecycle update unavailable")
        if re.fullmatch(r"[0-9a-f]{40}", release_id) is None:
            raise ValueError("invalid release id")
        if re.fullmatch(r"[0-9a-f]{64}", archive_sha256) is None:
            raise ValueError("invalid archive sha256")
        host = self.storage.get_host(host_id)
        if host is None:
            raise KeyError(host_id)
        args = {"release_id": release_id, "archive_sha256": archive_sha256}
        key = f"lifecycle-update-{release_id[:12]}-{archive_sha256[:12]}"
        if download is not None:
            if not self.supports_download(host_id):
                raise ValueError("host download unavailable")
            args["download"] = download.model_dump()
            key += "-download-" + download.package_sha256[:12]
        if attempt_key is not None:
            # A rollout attempt has its own persistent idempotency identity.
            key = attempt_key
        else:
            latest = getattr(self.jobs,"latest_lifecycle_update",lambda _id:None)(host_id)
            if latest is not None:
                same_target = (latest.args_summary.get("release_id") == release_id
                               and latest.args_summary.get("archive_sha256") == archive_sha256)
                if latest.status not in FINAL_JOB_STATUSES:
                    if same_target:
                        return latest
                    raise ValueError("another lifecycle update is active")
                verification = verify_update(
                    {"host_id":host_id,"status":host.status.value,"telemetry":host.telemetry,
                     "telemetry_updated_at":host.telemetry_updated_at}, latest,now=self._now())
                if same_target and verification.state in {"mismatch", "failed"}:
                    # An explicit retry after a failed attempt/rollback needs
                    # a new identity even when an earlier attempt succeeded.
                    key += "-after-" + latest.job_id
                elif same_target and verification.state in {"awaiting", "unconfirmed", "not_current", "verified"}:
                    return latest
        return await self.jobs.submit(
            host_id,
            "lifecycle_update",
            args,
            actor=actor,
            timeout_seconds=LIFECYCLE_UPDATE_TIMEOUT_SECONDS,
            idempotency_key=key,
            retry_terminal_failures=attempt_key is None,
        )
