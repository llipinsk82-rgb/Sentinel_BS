from __future__ import annotations

import base64
import secrets
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from sentinel_bs_shared.policy_crypto import (
    SignatureEnvelopeV1,
    SignatureValidationError,
    sign_model,
    verify_signed_model,
)
from sentinel_bs_shared.trust_rotation import (
    AuthorityRotationAbortV1,
    AuthorityRotationAcceptanceV1,
    AuthorityRotationActivationV1,
    AuthorityRotationAuthorizationV1,
    AuthorityRotationRequestV1,
    AuthorityRotationStatusProofV1,
    authority_rotation_token_digest,
    encode_authority_rotation_token,
    parse_authority_rotation_token,
)

from .authority_keys import AuthorityKeyError, PolicyAuthorityKeyring
from .storage import SQLiteStorage, TrustRotationRecord


class AuthorityRotationError(RuntimeError):
    pass


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _decode_b64u32(value: str) -> bytes:
    padding = "=" * ((4 - len(value) % 4) % 4)
    try:
        raw = base64.b64decode(value + padding, altchars=b"-_", validate=True)
    except (ValueError, TypeError) as exc:
        raise AuthorityRotationError("invalid authority rotation") from exc
    if len(raw) != 32 or _b64u(raw) != value:
        raise AuthorityRotationError("invalid authority rotation")
    return raw


def _signed_time_is_current(issued_at: int, expires_at: int) -> bool:
    now = int(datetime.now(UTC).timestamp())
    return issued_at <= now < expires_at


class AuthorityRotationService:
    def __init__(
        self,
        storage: SQLiteStorage,
        *,
        authority_keyring_provider: Callable[[], PolicyAuthorityKeyring],
        policy_control: Any | None = None,
    ) -> None:
        self.storage = storage
        self.authority_keyring_provider = authority_keyring_provider
        self.policy_control = policy_control

    def _ring(self) -> PolicyAuthorityKeyring:
        try:
            return self.authority_keyring_provider()
        except Exception as exc:
            raise AuthorityRotationError("invalid authority rotation") from exc

    def create_token(self, host_id: str, ttl_seconds: int = 600) -> str:
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, int)
            or not 1 <= ttl_seconds <= 600
        ):
            raise AuthorityRotationError("authority rotation ttl must be 1..600 seconds")
        campaign = self.storage.get_authority_campaign_state()
        if (
            campaign is None
            or campaign.campaign_id is None
            or campaign.target_key_id is None
            or campaign.target_public_key is None
            or campaign.target_generation is None
        ):
            raise AuthorityRotationError("authority rotation unavailable")
        rotation_id = str(uuid4())
        token = encode_authority_rotation_token(rotation_id, secrets.token_urlsafe(32))
        now = datetime.now(UTC)
        try:
            self.storage.create_authority_rotation(
                rotation_id,
                authority_rotation_token_digest(token),
                host_id,
                now + timedelta(seconds=ttl_seconds),
                now=now,
            )
        except Exception as exc:
            raise AuthorityRotationError("authority rotation unavailable") from exc
        return token

    def _record_from_token(self, token: str) -> tuple[str, TrustRotationRecord]:
        try:
            rotation_id, _ = parse_authority_rotation_token(token)
            record = self.storage.get_authority_rotation(rotation_id)
        except Exception as exc:
            raise AuthorityRotationError("invalid authority rotation") from exc
        if record is None:
            raise AuthorityRotationError("invalid authority rotation")
        return rotation_id, record

    def _trust_and_attestation_key(self, record: TrustRotationRecord):
        trust = self.storage.get_host_trust(record.host_id)
        if trust is None:
            raise AuthorityRotationError("invalid authority rotation")
        try:
            public = Ed25519PublicKey.from_public_bytes(trust.attestation_public_key)
        except ValueError as exc:
            raise AuthorityRotationError("invalid authority rotation") from exc
        return trust, public

    @staticmethod
    def _verify_time(model: Any) -> None:
        if not _signed_time_is_current(model.issued_at, model.expires_at):
            raise AuthorityRotationError("invalid authority rotation")

    def stage(
        self,
        token: str,
        envelope: SignatureEnvelopeV1,
        *,
        audit_callback=None,
    ) -> SignatureEnvelopeV1:
        try:
            rotation_id, record = self._record_from_token(token)
            if record.state not in {"issued", "staged"}:
                raise AuthorityRotationError("invalid authority rotation")
            trust, attestation_public = self._trust_and_attestation_key(record)
            request = verify_signed_model(
                attestation_public,
                envelope,
                AuthorityRotationRequestV1,
            )
            self._verify_time(request)
            if (
                request.rotation_id != rotation_id
                or request.host_id != record.host_id
                or request.token_digest != authority_rotation_token_digest(token)
                or request.current_authority_key_id != record.expected_key_id
                or request.current_authority_key_id != trust.authority_key_id
                or request.expected_generation != record.expected_generation
                or request.expected_generation != trust.authority_generation
                or request.target_generation != record.target_generation
                or record.target_key_id is None
                or record.target_public_key is None
            ):
                raise AuthorityRotationError("invalid authority rotation")
            nonce = record.activation_nonce or secrets.token_bytes(32)
            committed = self.storage.stage_authority_rotation(
                rotation_id,
                authority_rotation_token_digest(token),
                record.host_id,
                datetime.now(UTC),
                expected_generation=request.expected_generation,
                target_generation=request.target_generation,
                expected_key_id=request.current_authority_key_id,
                target_key_id=record.target_key_id,
                activation_nonce=nonce,
                audit_callback=audit_callback,
            )
            if committed is None or committed.activation_nonce is None:
                raise AuthorityRotationError("invalid authority rotation")
            ring = self._ring()
            signer = ring.signer_for(committed.expected_key_id)
            target_signer = ring.signer_for(committed.target_key_id or "")
            target_public = target_signer.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            if target_public != committed.target_public_key:
                raise AuthorityRotationError("invalid authority rotation")
            authorization = AuthorityRotationAuthorizationV1(
                rotation_id=committed.rotation_id,
                host_id=committed.host_id,
                old_authority_key_id=committed.expected_key_id,
                new_authority_key_id=committed.target_key_id,
                new_authority_public_key_b64u=_b64u(target_public),
                expected_generation=committed.expected_generation,
                target_generation=committed.target_generation,
                authorization_nonce_b64u=_b64u(committed.activation_nonce),
                issued_at=request.issued_at,
                expires_at=request.expires_at,
            )
            return sign_model(signer, authorization, key_id=committed.expected_key_id)
        except AuthorityRotationError:
            raise
        except (SignatureValidationError, AuthorityKeyError, ValueError, TypeError) as exc:
            raise AuthorityRotationError("invalid authority rotation") from exc

    def activate(
        self,
        token: str,
        envelope: SignatureEnvelopeV1,
        *,
        audit_callback=None,
    ) -> TrustRotationRecord:
        try:
            rotation_id, record = self._record_from_token(token)
            if record.state not in {"staged", "activated"}:
                raise AuthorityRotationError("invalid authority rotation")
            _trust, attestation_public = self._trust_and_attestation_key(record)
            activation = verify_signed_model(
                attestation_public,
                envelope,
                AuthorityRotationActivationV1,
            )
            self._verify_time(activation)
            if (
                activation.rotation_id != rotation_id
                or activation.host_id != record.host_id
                or activation.new_authority_key_id != record.target_key_id
                or activation.target_generation != record.target_generation
                or record.activation_nonce is None
                or _decode_b64u32(activation.authorization_nonce_b64u)
                != record.activation_nonce
            ):
                raise AuthorityRotationError("invalid authority rotation")
            committed = self.storage.activate_authority_rotation(
                rotation_id,
                authority_rotation_token_digest(token),
                record.host_id,
                datetime.now(UTC),
                target_generation=activation.target_generation,
                target_key_id=activation.new_authority_key_id,
                activation_nonce=record.activation_nonce,
                audit_callback=audit_callback,
            )
            if committed is None:
                raise AuthorityRotationError("invalid authority rotation")
            return committed
        except AuthorityRotationError:
            raise
        except (SignatureValidationError, ValueError, TypeError) as exc:
            raise AuthorityRotationError("invalid authority rotation") from exc

    def abort(
        self,
        token: str,
        envelope: SignatureEnvelopeV1,
        *,
        audit_callback=None,
    ) -> TrustRotationRecord:
        try:
            rotation_id, record = self._record_from_token(token)
            if record.state not in {"issued", "staged", "aborted"}:
                raise AuthorityRotationError("invalid authority rotation")
            trust, attestation_public = self._trust_and_attestation_key(record)
            request = verify_signed_model(
                attestation_public,
                envelope,
                AuthorityRotationAbortV1,
            )
            self._verify_time(request)
            if (
                request.rotation_id != rotation_id
                or request.host_id != record.host_id
                or request.token_digest != authority_rotation_token_digest(token)
                or request.current_authority_key_id != record.expected_key_id
                or request.current_authority_key_id != trust.authority_key_id
                or request.expected_generation != record.expected_generation
                or request.target_generation != record.target_generation
            ):
                raise AuthorityRotationError("invalid authority rotation")
            committed = self.storage.abort_authority_rotation(
                rotation_id,
                authority_rotation_token_digest(token),
                record.host_id,
                datetime.now(UTC),
                expected_generation=request.expected_generation,
                target_generation=request.target_generation,
                expected_key_id=request.current_authority_key_id,
                audit_callback=audit_callback,
            )
            if committed is None:
                raise AuthorityRotationError("invalid authority rotation")
            return committed
        except AuthorityRotationError:
            raise
        except (SignatureValidationError, ValueError, TypeError) as exc:
            raise AuthorityRotationError("invalid authority rotation") from exc

    def _status_proof(
        self,
        rotation_id: str,
        envelope: SignatureEnvelopeV1,
    ) -> tuple[TrustRotationRecord, AuthorityRotationStatusProofV1]:
        try:
            record = self.storage.get_authority_rotation(rotation_id)
            if record is None:
                raise AuthorityRotationError("invalid authority rotation")
            trust, attestation_public = self._trust_and_attestation_key(record)
            proof = verify_signed_model(
                attestation_public,
                envelope,
                AuthorityRotationStatusProofV1,
            )
            self._verify_time(proof)
            if (
                proof.rotation_id != rotation_id
                or proof.host_id != record.host_id
                or proof.attestation_key_id != trust.attestation_key_id
                or proof.target_generation != record.target_generation
            ):
                raise AuthorityRotationError("invalid authority rotation")
            return record, proof
        except AuthorityRotationError:
            raise
        except (SignatureValidationError, ValueError, TypeError) as exc:
            raise AuthorityRotationError("invalid authority rotation") from exc

    def status(
        self,
        rotation_id: str,
        envelope: SignatureEnvelopeV1,
    ) -> TrustRotationRecord:
        record, _proof = self._status_proof(rotation_id, envelope)
        return record

    async def accept(
        self,
        rotation_id: str,
        envelope: SignatureEnvelopeV1,
    ) -> SignatureEnvelopeV1:
        record, proof = self._status_proof(rotation_id, envelope)
        if (
            record.state != "activated"
            or record.target_key_id is None
            or self.policy_control is None
        ):
            raise AuthorityRotationError("invalid authority rotation")
        trust = self.storage.get_host_trust(record.host_id)
        if (
            trust is None
            or trust.authority_key_id != record.target_key_id
            or trust.authority_generation != record.target_generation
        ):
            raise AuthorityRotationError("invalid authority rotation")
        try:
            verified = await self.policy_control.attest(record.host_id)
            signer = self._ring().signer_for(record.target_key_id)
            now = int(datetime.now(UTC).timestamp())
            acceptance = AuthorityRotationAcceptanceV1(
                rotation_id=record.rotation_id,
                host_id=record.host_id,
                authority_key_id=record.target_key_id,
                authority_generation=record.target_generation,
                client_nonce_b64u=proof.client_nonce_b64u,
                config_digest=verified.config_digest,
                issued_at=now,
                expires_at=now + 60,
            )
            return sign_model(signer, acceptance, key_id=record.target_key_id)
        except AuthorityRotationError:
            raise
        except (AuthorityKeyError, ValueError, TypeError) as exc:
            raise AuthorityRotationError("invalid authority rotation") from exc
