from __future__ import annotations

import base64
import hashlib
import json
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from sentinel_bs_shared.credential_recovery import credential_recovery_message
from sentinel_bs_shared.policy_crypto import (
    SignatureEnvelopeV1,
    SignatureValidationError,
    key_id_for_public_key,
    verify_signed_model,
)
from sentinel_bs_shared.trust_rotation import (
    AttestationRotationAbortV1,
    AttestationRotationActivationV1,
    AttestationRotationStageV1,
    AttestationRotationStatusProofV1,
    encode_rotation_token,
    parse_rotation_token,
    rotation_token_digest,
)

from .models import HostRecord, HostStatus
from .storage import AttestationRotationRecord, SQLiteStorage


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


def _rotation_public_key_b64u_decode(value: str) -> bytes:
    padding = "=" * ((4 - len(value) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(value + padding)
    except ValueError as exc:
        raise EnrollmentError("invalid attestation rotation") from exc
    if len(raw) != 32:
        raise EnrollmentError("invalid attestation rotation")
    return raw


def _rotation_signed_time_is_current(*, issued_at: int, expires_at: int) -> bool:
    now = int(datetime.now(UTC).timestamp())
    return issued_at <= now < expires_at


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
        authority_public_key: bytes | None = None,
        *,
        authority_provider: Callable[[], tuple[bytes, str] | None] | None = None,
    ) -> None:
        if authority_public_key is not None and authority_provider is not None:
            raise ValueError("exactly one authority source may be configured")
        self.storage = storage
        self._authority_public_key = authority_public_key
        self._authority_key_id: str | None = None
        self._authority_provider = authority_provider
        if authority_public_key is not None:
            if len(authority_public_key) != 32:
                raise ValueError("authority public key must be 32 bytes")
            try:
                public_key = Ed25519PublicKey.from_public_bytes(authority_public_key)
            except ValueError as exc:
                raise ValueError("invalid authority public key") from exc
            self._authority_key_id = key_id_for_public_key(public_key)

    def _authority_binding(self) -> tuple[bytes, str] | None:
        if self._authority_provider is None:
            if self._authority_public_key is None or self._authority_key_id is None:
                return None
            return self._authority_public_key, self._authority_key_id
        binding = self._authority_provider()
        if binding is None:
            return None
        public_bytes, key_id = binding
        if not isinstance(public_bytes, bytes) or len(public_bytes) != 32:
            raise EnrollmentError("policy authority unavailable")
        try:
            public_key = Ed25519PublicKey.from_public_bytes(public_bytes)
        except ValueError as exc:
            raise EnrollmentError("policy authority unavailable") from exc
        derived_key_id = key_id_for_public_key(public_key)
        if not isinstance(key_id, str) or not secrets.compare_digest(derived_key_id, key_id):
            raise EnrollmentError("policy authority unavailable")
        return public_bytes, key_id

    @property
    def authority_public_key(self) -> bytes | None:
        binding = self._authority_binding()
        return binding[0] if binding is not None else None

    @property
    def authority_key_id(self) -> str | None:
        binding = self._authority_binding()
        return binding[1] if binding is not None else None

    def create_token(self, ttl_seconds: int = 600) -> str:
        token = secrets.token_urlsafe(32)
        expires_at = datetime.now(UTC) + timedelta(seconds=ttl_seconds)
        self.storage.create_enrollment_token(secret_hash(token), expires_at)
        return token

    def _validate_attestation_binding(
        self,
        attestation_public_key: bytes | None,
        attestation_key_id: str | None,
        *,
        authority_binding: tuple[bytes, str] | None,
    ) -> tuple[bytes, str, str] | None:
        if attestation_public_key is None and attestation_key_id is None:
            return None
        if attestation_public_key is None or attestation_key_id is None:
            raise EnrollmentError("incomplete attestation binding")
        if authority_binding is None:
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
        return attestation_public_key, derived_key_id, authority_binding[1]

    def enroll(
        self,
        token: str,
        hostname: str,
        agent_version: str,
        *,
        attestation_public_key: bytes | None = None,
        attestation_key_id: str | None = None,
    ) -> EnrollmentResult:
        authority_binding = self._authority_binding()
        binding = self._validate_attestation_binding(
            attestation_public_key,
            attestation_key_id,
            authority_binding=authority_binding,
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
            authority_public_key=(authority_binding[0] if binding and authority_binding else None),
            authority_key_id=(authority_binding[1] if binding and authority_binding else None),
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
        audit_callback=None,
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
            audit_callback=audit_callback,
        )
        if committed is None:
            raise EnrollmentError("invalid credential recovery")
        result = _open_credential_recovery(token, committed)
        if result.host_id != host_id:
            raise EnrollmentError("invalid credential recovery")
        return result

    def create_attestation_rotation_token(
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
            raise EnrollmentError("attestation rotation ttl must be 1..600 seconds")
        host = self.storage.get_host(host_id)
        if host is None:
            raise EnrollmentError("unknown host")
        if host.status in {HostStatus.DISABLED, HostStatus.REVOKED}:
            raise EnrollmentError("terminal host cannot rotate trust")
        if self.storage.get_host_trust(host_id) is None:
            raise EnrollmentError("host trust unavailable")
        rotation_id = str(uuid4())
        token = encode_rotation_token(rotation_id, secrets.token_urlsafe(32))
        expires_at = datetime.now(UTC) + timedelta(seconds=ttl_seconds)
        try:
            self.storage.create_attestation_rotation(
                rotation_id,
                rotation_token_digest(token),
                host_id,
                expires_at,
            )
        except Exception as exc:
            raise EnrollmentError("attestation rotation unavailable") from exc
        return token

    def stage_attestation_rotation(
        self,
        token: str,
        envelope: SignatureEnvelopeV1,
        *,
        audit_callback=None,
    ) -> AttestationRotationRecord:
        try:
            rotation_id, _ = parse_rotation_token(token)
            record = self.storage.get_attestation_rotation(rotation_id)
            if record is None or record.state not in {"issued", "staged"}:
                raise EnrollmentError("invalid attestation rotation")
            current = self.storage.get_host_trust(record.host_id)
            if current is None:
                raise EnrollmentError("invalid attestation rotation")
            stage = verify_signed_model(
                Ed25519PublicKey.from_public_bytes(current.attestation_public_key),
                envelope,
                AttestationRotationStageV1,
            )
            if not _rotation_signed_time_is_current(
                issued_at=stage.issued_at,
                expires_at=stage.expires_at,
            ):
                raise EnrollmentError("invalid attestation rotation")
            target_public = _rotation_public_key_b64u_decode(
                stage.new_attestation_public_key_b64u
            )
            target_key_id = key_id_for_public_key(
                Ed25519PublicKey.from_public_bytes(target_public)
            )
            if (
                stage.rotation_id != rotation_id
                or stage.host_id != record.host_id
                or stage.token_digest != rotation_token_digest(token)
                or stage.current_attestation_key_id != current.attestation_key_id
                or stage.current_attestation_key_id != record.expected_key_id
                or stage.new_attestation_key_id != target_key_id
                or stage.expected_generation != current.attestation_generation
                or stage.expected_generation != record.expected_generation
                or stage.target_generation != record.target_generation
            ):
                raise EnrollmentError("invalid attestation rotation")
            activation_nonce = (
                record.activation_nonce
                if record.activation_nonce is not None
                else secrets.token_bytes(32)
            )
            committed = self.storage.stage_attestation_rotation(
                rotation_id,
                rotation_token_digest(token),
                record.host_id,
                datetime.now(UTC),
                expected_generation=stage.expected_generation,
                target_generation=stage.target_generation,
                expected_key_id=stage.current_attestation_key_id,
                target_key_id=stage.new_attestation_key_id,
                target_public_key=target_public,
                activation_nonce=activation_nonce,
                audit_callback=audit_callback,
            )
            if committed is None:
                raise EnrollmentError("invalid attestation rotation")
            return committed
        except EnrollmentError:
            raise
        except (SignatureValidationError, ValueError, TypeError) as exc:
            raise EnrollmentError("invalid attestation rotation") from exc

    def activate_attestation_rotation(
        self,
        token: str,
        envelope: SignatureEnvelopeV1,
        *,
        audit_callback=None,
    ) -> AttestationRotationRecord:
        try:
            rotation_id, _ = parse_rotation_token(token)
            record = self.storage.get_attestation_rotation(rotation_id)
            if (
                record is None
                or record.state not in {"staged", "activated"}
                or record.target_public_key is None
                or record.target_key_id is None
                or record.activation_nonce is None
            ):
                raise EnrollmentError("invalid attestation rotation")
            activation = verify_signed_model(
                Ed25519PublicKey.from_public_bytes(record.target_public_key),
                envelope,
                AttestationRotationActivationV1,
            )
            if not _rotation_signed_time_is_current(
                issued_at=activation.issued_at,
                expires_at=activation.expires_at,
            ):
                raise EnrollmentError("invalid attestation rotation")
            expected_nonce = base64.urlsafe_b64encode(record.activation_nonce).rstrip(b"=").decode("ascii")
            if (
                activation.rotation_id != rotation_id
                or activation.host_id != record.host_id
                or activation.new_attestation_key_id != record.target_key_id
                or activation.target_generation != record.target_generation
                or activation.activation_nonce_b64u != expected_nonce
            ):
                raise EnrollmentError("invalid attestation rotation")
            committed = self.storage.activate_attestation_rotation(
                rotation_id,
                rotation_token_digest(token),
                record.host_id,
                datetime.now(UTC),
                target_generation=activation.target_generation,
                target_key_id=activation.new_attestation_key_id,
                activation_nonce=record.activation_nonce,
                audit_callback=audit_callback,
            )
            if committed is None:
                raise EnrollmentError("invalid attestation rotation")
            return committed
        except EnrollmentError:
            raise
        except (SignatureValidationError, ValueError, TypeError) as exc:
            raise EnrollmentError("invalid attestation rotation") from exc

    def abort_attestation_rotation(
        self,
        token: str,
        envelope: SignatureEnvelopeV1,
        *,
        audit_callback=None,
    ) -> AttestationRotationRecord:
        try:
            rotation_id, _ = parse_rotation_token(token)
            record = self.storage.get_attestation_rotation(rotation_id)
            if record is None or record.state == "activated":
                raise EnrollmentError("invalid attestation rotation")
            current = self.storage.get_host_trust(record.host_id)
            if current is None:
                raise EnrollmentError("invalid attestation rotation")
            abort = verify_signed_model(
                Ed25519PublicKey.from_public_bytes(current.attestation_public_key),
                envelope,
                AttestationRotationAbortV1,
            )
            if not _rotation_signed_time_is_current(
                issued_at=abort.issued_at,
                expires_at=abort.expires_at,
            ):
                raise EnrollmentError("invalid attestation rotation")
            if (
                abort.rotation_id != rotation_id
                or abort.host_id != record.host_id
                or abort.token_digest != rotation_token_digest(token)
                or abort.current_attestation_key_id != current.attestation_key_id
                or abort.current_attestation_key_id != record.expected_key_id
                or abort.expected_generation != record.expected_generation
                or abort.target_generation != record.target_generation
            ):
                raise EnrollmentError("invalid attestation rotation")
            committed = self.storage.abort_attestation_rotation(
                rotation_id,
                rotation_token_digest(token),
                record.host_id,
                datetime.now(UTC),
                expected_generation=abort.expected_generation,
                target_generation=abort.target_generation,
                expected_key_id=abort.current_attestation_key_id,
                audit_callback=audit_callback,
            )
            if committed is None:
                raise EnrollmentError("invalid attestation rotation")
            return committed
        except EnrollmentError:
            raise
        except (SignatureValidationError, ValueError, TypeError) as exc:
            raise EnrollmentError("invalid attestation rotation") from exc

    def attestation_rotation_status(
        self,
        rotation_id: str,
        envelope: SignatureEnvelopeV1,
    ) -> AttestationRotationRecord:
        try:
            record = self.storage.get_attestation_rotation(rotation_id)
            if (
                record is None
                or record.target_public_key is None
                or record.target_key_id is None
            ):
                raise EnrollmentError("invalid attestation rotation")
            status = verify_signed_model(
                Ed25519PublicKey.from_public_bytes(record.target_public_key),
                envelope,
                AttestationRotationStatusProofV1,
            )
            if not _rotation_signed_time_is_current(
                issued_at=status.issued_at,
                expires_at=status.expires_at,
            ):
                raise EnrollmentError("invalid attestation rotation")
            if (
                status.rotation_id != record.rotation_id
                or status.host_id != record.host_id
                or status.attestation_key_id != record.target_key_id
                or status.target_generation != record.target_generation
            ):
                raise EnrollmentError("invalid attestation rotation")
            host = self.storage.get_host(record.host_id)
            if host is None or host.status in {HostStatus.DISABLED, HostStatus.REVOKED}:
                raise EnrollmentError("invalid attestation rotation")
            return record
        except EnrollmentError:
            raise
        except (SignatureValidationError, ValueError, TypeError) as exc:
            raise EnrollmentError("invalid attestation rotation") from exc

    def create_trust_migration_token(
        self,
        host_id: str,
        *,
        ttl_seconds: int = 600,
    ) -> str:
        if self._authority_binding() is None:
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
        audit_callback=None,
    ) -> None:
        authority_binding = self._authority_binding()
        binding = self._validate_attestation_binding(
            attestation_public_key,
            attestation_key_id,
            authority_binding=authority_binding,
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
            audit_callback=audit_callback,
        )
        if not accepted:
            raise EnrollmentError("invalid trust migration token")
