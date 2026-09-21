from __future__ import annotations

import hashlib
import secrets
import time
from collections.abc import Callable
from datetime import UTC, datetime
from uuid import uuid4

from .audit import AuditEvent, AuditLog
from .models import HostStatus
from .sessions import AgentSessionRegistry
from .storage import SQLiteStorage


class HostLifecycleService:
    def __init__(
        self,
        storage: SQLiteStorage,
        sessions: AgentSessionRegistry,
        audit: AuditLog,
        *,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self.storage = storage
        self.sessions = sessions
        self.audit = audit
        self._now = now_fn or (lambda: datetime.now(UTC))

    async def revoke_host(self, host_id: str, *, actor: str) -> bool:
        host = self.storage.get_host(host_id)
        if host is None:
            raise KeyError(host_id)
        started = time.monotonic()
        now = self._now()
        tombstone_hash = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
        changed = self.storage.revoke_host(
            host_id,
            revoked_credential_hash=tombstone_hash,
            revoked_at=now,
        )
        await self.sessions.close(host_id, code=1008)
        self.audit.append(
            AuditEvent(
                timestamp=now.isoformat(),
                actor=actor,
                host_id=host_id,
                operation="host_revoke",
                args_summary={"status": HostStatus.REVOKED.value},
                job_id=f"lifecycle-{uuid4()}",
                result="success" if changed else "already_revoked",
                duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                correlation_id=str(uuid4()),
            )
        )
        return changed
