from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from .models import HostRecord, HostStatus
from .storage import SQLiteStorage


class EnrollmentError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class EnrollmentResult:
    host_id: str
    credential: str


def secret_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class EnrollmentService:
    def __init__(self, storage: SQLiteStorage) -> None:
        self.storage = storage

    def create_token(self, ttl_seconds: int = 600) -> str:
        token = secrets.token_urlsafe(32)
        expires_at = datetime.now(UTC) + timedelta(seconds=ttl_seconds)
        self.storage.create_enrollment_token(secret_hash(token), expires_at)
        return token

    def enroll(self, token: str, hostname: str, agent_version: str) -> EnrollmentResult:
        if not self.storage.consume_enrollment_token(secret_hash(token), datetime.now(UTC)):
            raise EnrollmentError("invalid enrollment token")

        host_id = str(uuid4())
        credential = secrets.token_urlsafe(32)
        self.storage.create_host(
            HostRecord(
                host_id=host_id,
                hostname=hostname,
                label=None,
                agent_version=agent_version,
                credential_hash=secret_hash(credential),
                status=HostStatus.OFFLINE,
                last_seen_at=None,
                capabilities=[],
                capabilities_hash="",
                config_revision=1,
            )
        )
        return EnrollmentResult(host_id=host_id, credential=credential)
