from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from sentinel_bs_shared.credential_recovery import credential_recovery_message
from sentinel_bs_shared.policy_crypto import key_id_for_public_key

from .models import HostRecord, HostStatus
from .storage import SQLiteStorage


class EnrollmentError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class EnrollmentResult:
    host_id: str
    credential: str
    authority_public_key: bytes | None = None
    authority_key_id: str | None = None


@dataclass(frozen=True, slots=True)
class CredentialRecoveryResult:
    host_id: str
    credential: str


def secret_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _recovery_key(token: str) -> bytes:
    return hashlib.sha256(b"sentinel-bs-enrollment-recovery\0" + token.encode("utf-8")).digest()


def _seal_recovery(token: str, host_id: str, credential: str) -> bytes:
    nonce = secrets.token_bytes(12)
    payload = json.dumps(
        {"host_id": host_id, "credential": credential}, separators=(",", ":")
    ).encode("utf-8")
    return nonce + AESGCM(_recovery_key(token)).encrypt(nonce, payload, None)


def _open_recovery(token: str, blob: bytes) -> tuple[str, str]:
    if len(blob) < 29:
        raise EnrollmentError("invalid enrollment recovery")
    try:
        payload = json.loads(
            AESGCM(_recovery_key(token)).decrypt(blob[:12], blob[12:], None).decode("utf-8")
        )
        host_id = str(payload["host_id"])
        credential = str(payload["credential"])
        if not host_id or not credential:
            raise ValueError
        return host_id, credential
    except Exception as exc:
        raise EnrollmentError("invalid enrollment recovery") from exc


def _credential_recovery_key(token: str) -> bytes:
    return hashlib.sha256(
        b"sentinel-bs-credential-recovery-result\0" + token.encode("utf-8")
    ).digest()


def _seal_credential_recovery(token: str, host_id: str, credential: str) -> bytes:
    nonce = secrets.token_bytes(12)
    payload = json.dumps(
        {"host_id": host_id, "credential": credential}, separators=(",", ":")
    ).encode("utf-8")
    return nonce + AESGCM(_credential_recovery_key(token)).encrypt(nonce, payload, None)


def _open_credential_recovery(token: str, blob: bytes) -> CredentialRecoveryResult:
    if len(blob) < 29:
        raise EnrollmentError("invalid credential recovery")
    try:
        payload = json.loads(
            AESGCM(_credential_recovery_key(token))
            .decrypt(blob[:12], blob[12:], None)
            .decode("utf-8")
        )
        host_id = str(payload["host_id"])
        credential = str(payload["credential"])
        if not host_id or not credential:
            raise ValueError
        return CredentialRecoveryResult(host_id=host_id, credential=credential)
    except Exception as exc:
        raise EnrollmentError("invalid credential recovery") from exc


class EnrollmentService:
    def __init__(
        self,
        storage: SQLiteStorage,
        *,
        authority_public_key: bytes | None = None,
    ) -> None:
        self.storage = storage
        self._authority_public_key = authority_public_key
        self._authority_key_id: str | None = None
        if authority_public_key is not None:
            if len(authority_public_key) != 32:
                raise ValueError("authority public key must be 32 bytes")
            try:
                public_key = Ed25519PublicKey.from_public_bytes(authority_public_key)
            except ValueError as exc:
                raise ValueError("invalid authority public key") from exc
            self._authority_key_id = key_id_for_public_key(public_key)

    @property
    def authority_public_key(self) -> bytes | None:
        return self._authority_public_key

    @property
    def authority_key_id(self) -> str | None:
        return self._authority_key_id

    def create_token(self, ttl_seconds: int = 600) -> str:
        token = secrets.token_urlsafe(32)
        expires_at = datetime.now(UTC) + timedelta(seconds=ttl_seconds)
        self.storage.create_enrollment_token(secret_hash(token), expires_at)
        return token

    def _validate_attestation_binding(
        self,
        attestation_public_key: bytes | None,
        attestation_key_id: str | None,
    ) -> tuple[bytes, str, str] | None:
        if attestation_public_key is None and attestation_key_id is None:
            return None
        if attestation_public_key is None or attestation_key_id is None:
            raise EnrollmentError("incomplete attestation binding")
        if self._authority_public_key is None or self._authority_key_id is None:
            raise EnrollmentError("policy authority unavailable")
        if len(attestation_public_key) != 32:
            raise EnrollmentError("invalid attestation public key")
        try:
            public_key = Ed25519PublicKey.from_public_bytes(attestation_public_key)
        except ValueError as exc:
            raise EnrollmentError("invalid attestation public key") from exc
        derived_key_id = key_id_for_public_key(public_key)
        if not secrets.compare_digest(derived_key_id, attestation_key_id):
            raise EnrollmentError("attestation key id mismatch")
        return attestation_public_key, derived_key_id, self._authority_key_id

    def enroll(
        self,
        token: str,
        hostname: str,
        agent_version: str,
        *,
        attestation_public_key: bytes | None = None,
        attestation_key_id: str | None = None,
    ) -> EnrollmentResult:
        binding = self._validate_attestation_binding(
            attestation_public_key,
            attestation_key_id,
        )
        host_id = str(uuid4())
        credential = secrets.token_urlsafe(32)
        host = HostRecord(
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
        recovery_blob = _seal_recovery(token, host_id, credential) if binding else None
        committed = self.storage.consume_enrollment_token_and_create_host(
            secret_hash(token),
            datetime.now(UTC),
            host,
            attestation_public_key=(binding[0] if binding else None),
            attestation_key_id=(binding[1] if binding else None),
            authority_key_id=(binding[2] if binding else None),
            recovery_blob=recovery_blob,
        )
        if committed is None:
            raise EnrollmentError("invalid enrollment token")
        if binding and committed != recovery_blob:
            host_id, credential = _open_recovery(token, committed)
        return EnrollmentResult(
            host_id=host_id,
            credential=credential,
            authority_public_key=(self._authority_public_key if binding else None),
            authority_key_id=(self._authority_key_id if binding else None),
        )

    def create_credential_recovery_token(
        self,
        host_id: str,
        *,
        ttl_seconds: int = 600,
    ) -> str:
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, int)
            or not 1 <= ttl_seconds <= 600
        ):
            raise EnrollmentError("credential recovery ttl must be 1..600 seconds")
        host = self.storage.get_host(host_id)
        if host is None:
            raise EnrollmentError("unknown host")
        if host.status in {HostStatus.DISABLED, HostStatus.REVOKED}:
            raise EnrollmentError("terminal host cannot recover credential")
        if self.storage.get_host_trust(host_id) is None:
            raise EnrollmentError("host trust unavailable")
        token = secrets.token_urlsafe(32)
        expires_at = datetime.now(UTC) + timedelta(seconds=ttl_seconds)
        self.storage.create_credential_recovery_token(
            secret_hash(token), host_id, expires_at
        )
        return token

    def recover_credential(
        self,
        token: str,
        host_id: str,
        *,
        attestation_key_id: str,
        signature: bytes,
    ) -> CredentialRecoveryResult:
        if not token or not isinstance(signature, bytes) or len(signature) != 64:
            raise EnrollmentError("invalid credential recovery")
        trust = self.storage.get_host_trust(host_id)
        if trust is None or not secrets.compare_digest(
            trust.attestation_key_id, attestation_key_id
        ):
            raise EnrollmentError("invalid credential recovery")
        try:
            public_key = Ed25519PublicKey.from_public_bytes(trust.attestation_public_key)
            public_key.verify(signature, credential_recovery_message(host_id, token))
        except (InvalidSignature, ValueError) as exc:
            raise EnrollmentError("invalid credential recovery") from exc
        credential = secrets.token_urlsafe(32)
        proposed_blob = _seal_credential_recovery(token, host_id, credential)
        committed = self.storage.consume_credential_recovery_token_and_rotate(
            secret_hash(token),
            host_id,
            datetime.now(UTC),
            attestation_public_key=trust.attestation_public_key,
            attestation_key_id=trust.attestation_key_id,
            credential_hash=secret_hash(credential),
            recovery_blob=proposed_blob,
        )
        if committed is None:
            raise EnrollmentError("invalid credential recovery")
        result = _open_credential_recovery(token, committed)
        if result.host_id != host_id:
            raise EnrollmentError("invalid credential recovery")
        return result

    def create_trust_migration_token(
        self,
        host_id: str,
        *,
        ttl_seconds: int = 600,
    ) -> str:
        if self._authority_public_key is None or self._authority_key_id is None:
            raise EnrollmentError("policy authority unavailable")
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, int)
            or not 1 <= ttl_seconds <= 600
        ):
            raise EnrollmentError("trust migration ttl must be 1..600 seconds")
        if self.storage.get_host(host_id) is None:
            raise EnrollmentError("unknown host")
        token = secrets.token_urlsafe(32)
        expires_at = datetime.now(UTC) + timedelta(seconds=ttl_seconds)
        self.storage.create_trust_migration_token(
            secret_hash(token),
            host_id,
            expires_at,
        )
        return token

    def bind_existing_host_trust(
        self,
        migration_token: str,
        host_id: str,
        *,
        attestation_public_key: bytes,
        attestation_key_id: str,
    ) -> None:
        binding = self._validate_attestation_binding(
            attestation_public_key,
            attestation_key_id,
        )
        if binding is None:
            raise EnrollmentError("attestation binding required")
        accepted = self.storage.consume_trust_migration_token_and_bind(
            secret_hash(migration_token),
            host_id,
            datetime.now(UTC),
            attestation_public_key=binding[0],
            attestation_key_id=binding[1],
            authority_key_id=binding[2],
        )
        if not accepted:
            raise EnrollmentError("invalid trust migration token")
