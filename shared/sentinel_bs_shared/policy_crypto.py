from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import unicodedata
from typing import Literal, TypeVar
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    field_validator,
    model_validator,
)

from .policy_control import AgentConfigV1, PolicyDocumentV1, canonical_bytes


TModel = TypeVar("TModel", bound=BaseModel)
_B64U_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


class SignatureValidationError(ValueError):
    pass


def _canonical_uuid(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("identifier must be a UUID string")
    try:
        parsed = UUID(value)
    except (ValueError, AttributeError) as exc:
        raise ValueError("identifier must be a UUID string") from exc
    canonical = str(parsed)
    if value != canonical:
        raise ValueError("UUID string must be canonical")
    return canonical


def _digest(value: object) -> str:
    if not isinstance(value, str) or _DIGEST_RE.fullmatch(value) is None:
        raise ValueError("digest must be lowercase sha256 hex")
    return value


def _subject(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("operator_subject must be a string")
    normalized = unicodedata.normalize("NFC", value)
    if not 1 <= len(normalized) <= 256 or not normalized.strip():
        raise ValueError("operator_subject is invalid")
    return normalized


def _key_id(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("key_id must be a string")
    normalized = unicodedata.normalize("NFC", value)
    if not 1 <= len(normalized) <= 128 or not normalized.strip():
        raise ValueError("key_id is invalid")
    return normalized


def _nonce_b64u_32(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or "=" in value
        or _B64U_RE.fullmatch(value) is None
    ):
        raise ValueError("nonce must be unpadded base64url")
    padding = "=" * ((4 - len(value) % 4) % 4)
    try:
        decoded = base64.b64decode(value + padding, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("nonce must be unpadded base64url") from exc
    if len(decoded) != 32:
        raise ValueError("nonce must encode exactly 32 bytes")
    return value


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class PolicyConfirmationBindingV1(_StrictModel):
    version: Literal["policy-confirmation-binding-v1"] = "policy-confirmation-binding-v1"
    review_id: str
    host_id: str
    operator_subject: str
    expected_config_digest: str
    desired_config_digest: str
    risk_class: Literal["no_expansion", "expands_access", "high_risk"]
    expires_at: StrictInt = Field(gt=0)

    @field_validator("review_id", "host_id")
    @classmethod
    def canonical_uuid(cls, value: str) -> str:
        if not isinstance(value, str):
            raise ValueError("identifier must be a UUID string")
        try:
            parsed = UUID(value)
        except (ValueError, AttributeError) as exc:
            raise ValueError("identifier must be a UUID string") from exc
        canonical = str(parsed)
        if value != canonical:
            raise ValueError("UUID string must be canonical")
        return canonical

    @field_validator("operator_subject", mode="before")
    @classmethod
    def normalize_subject(cls, value: object) -> str:
        if not isinstance(value, str):
            raise ValueError("operator_subject must be a string")
        normalized = unicodedata.normalize("NFC", value)
        if not 1 <= len(normalized) <= 256 or not normalized.strip():
            raise ValueError("operator_subject is invalid")
        return normalized

    @field_validator("expected_config_digest", "desired_config_digest")
    @classmethod
    def validate_digest(cls, value: str) -> str:
        if not isinstance(value, str) or _DIGEST_RE.fullmatch(value) is None:
            raise ValueError("digest must be lowercase sha256 hex")
        return value


class SignatureEnvelopeV1(_StrictModel):
    version: Literal["sentinel-signature-v1"] = "sentinel-signature-v1"
    algorithm: Literal["Ed25519"] = "Ed25519"
    key_id: str
    payload_b64u: str
    signature_b64u: str

    @field_validator("key_id", mode="before")
    @classmethod
    def normalize_key_id(cls, value: object) -> str:
        return _key_id(value)

    @field_validator("payload_b64u", "signature_b64u")
    @classmethod
    def validate_unpadded_b64u(cls, value: str) -> str:
        if (
            not isinstance(value, str)
            or not value
            or "=" in value
            or _B64U_RE.fullmatch(value) is None
        ):
            raise ValueError("invalid unpadded base64url")
        return value

    @field_validator("signature_b64u")
    @classmethod
    def validate_signature_length(cls, value: str) -> str:
        try:
            decoded = _b64u_decode(value)
        except SignatureValidationError as exc:
            raise ValueError("invalid signature encoding") from exc
        if len(decoded) != 64:
            raise ValueError("signature must encode exactly 64 bytes")
        return value


class PolicyStateAttestationSignedV1(_StrictModel):
    version: Literal["policy-state-attestation-v1"] = "policy-state-attestation-v1"
    host_id: str
    challenge_id: str
    nonce_b64u: str
    attestation_key_id: str
    config_digest: str
    policy_digest: str
    config_document: AgentConfigV1
    issued_at: StrictInt = Field(gt=0)

    @field_validator("host_id", "challenge_id", mode="before")
    @classmethod
    def validate_uuid(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("nonce_b64u", mode="before")
    @classmethod
    def validate_nonce(cls, value: object) -> str:
        return _nonce_b64u_32(value)

    @field_validator("attestation_key_id", mode="before")
    @classmethod
    def validate_key_id(cls, value: object) -> str:
        return _key_id(value)

    @field_validator("config_digest", "policy_digest", mode="before")
    @classmethod
    def validate_digest(cls, value: object) -> str:
        return _digest(value)


class PolicyApplyAuthorizationV1(_StrictModel):
    version: Literal["policy-apply-authorization-v1"] = "policy-apply-authorization-v1"
    request_id: str
    review_id: str
    host_id: str
    authority_key_id: str
    expected_config_digest: str
    desired_config_digest: str
    desired_policy_document: PolicyDocumentV1
    base_attestation_digest: str
    issued_at: StrictInt = Field(gt=0)
    expires_at: StrictInt = Field(gt=0)
    operator_subject: str
    risk_class: Literal["no_expansion", "expands_access", "high_risk"]
    confirmation_digest: str | None = None

    @field_validator("request_id", "review_id", "host_id", mode="before")
    @classmethod
    def validate_uuid(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("authority_key_id", mode="before")
    @classmethod
    def validate_key_id(cls, value: object) -> str:
        return _key_id(value)

    @field_validator(
        "expected_config_digest",
        "desired_config_digest",
        "base_attestation_digest",
        mode="before",
    )
    @classmethod
    def validate_digest(cls, value: object) -> str:
        return _digest(value)

    @field_validator("confirmation_digest", mode="before")
    @classmethod
    def validate_optional_digest(cls, value: object) -> str | None:
        if value is None:
            return None
        return _digest(value)

    @field_validator("operator_subject", mode="before")
    @classmethod
    def normalize_subject(cls, value: object) -> str:
        return _subject(value)

    @model_validator(mode="after")
    def validate_authorization_contract(self) -> "PolicyApplyAuthorizationV1":
        if not self.issued_at < self.expires_at <= self.issued_at + 60:
            raise ValueError("authorization expiry must be within 60 seconds")
        if self.risk_class == "no_expansion":
            if self.confirmation_digest is not None:
                raise ValueError("confirmation digest must be absent")
        elif self.confirmation_digest is None:
            raise ValueError("confirmation digest is required")
        return self


class PolicyApplyAuthorizationV2(_StrictModel):
    version: Literal["policy-apply-authorization-v2"] = "policy-apply-authorization-v2"
    request_id: str
    review_id: str
    host_id: str
    authority_key_id: str
    expected_config_digest: str
    desired_config_digest: str
    desired_config_document: AgentConfigV1
    base_attestation_digest: str
    issued_at: StrictInt = Field(gt=0)
    expires_at: StrictInt = Field(gt=0)
    operator_subject: str
    risk_class: Literal["no_expansion", "expands_access", "high_risk"]
    confirmation_digest: str | None = None

    @field_validator("request_id", "review_id", "host_id", mode="before")
    @classmethod
    def validate_uuid(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("authority_key_id", mode="before")
    @classmethod
    def validate_key_id(cls, value: object) -> str:
        return _key_id(value)

    @field_validator(
        "expected_config_digest",
        "desired_config_digest",
        "base_attestation_digest",
        mode="before",
    )
    @classmethod
    def validate_digest(cls, value: object) -> str:
        return _digest(value)

    @field_validator("confirmation_digest", mode="before")
    @classmethod
    def validate_optional_digest(cls, value: object) -> str | None:
        if value is None:
            return None
        return _digest(value)

    @field_validator("operator_subject", mode="before")
    @classmethod
    def normalize_subject(cls, value: object) -> str:
        return _subject(value)

    @model_validator(mode="after")
    def validate_authorization_contract(self) -> "PolicyApplyAuthorizationV2":
        if not self.issued_at < self.expires_at <= self.issued_at + 60:
            raise ValueError("authorization expiry must be within 60 seconds")
        if self.risk_class == "no_expansion":
            if self.confirmation_digest is not None:
                raise ValueError("confirmation digest must be absent")
        elif self.confirmation_digest is None:
            raise ValueError("confirmation digest is required")
        return self


def _b64u_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64u_decode(value: str) -> bytes:
    if not value or "=" in value or _B64U_RE.fullmatch(value) is None:
        raise SignatureValidationError("invalid base64url")
    padding = "=" * ((4 - len(value) % 4) % 4)
    try:
        decoded = base64.b64decode(value + padding, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SignatureValidationError("invalid base64url") from exc
    if _b64u_encode(decoded) != value:
        raise SignatureValidationError("non-canonical base64url")
    return decoded


def key_id_for_public_key(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return f"ed25519-sha256:{hashlib.sha256(raw).hexdigest()}"


def sign_model(
    private_key: Ed25519PrivateKey,
    model: BaseModel,
    *,
    key_id: str,
) -> SignatureEnvelopeV1:
    expected_key_id = key_id_for_public_key(private_key.public_key())
    if key_id != expected_key_id:
        raise ValueError("key_id does not match signing key")
    payload = canonical_bytes(model)
    signature = private_key.sign(payload)
    return SignatureEnvelopeV1(
        key_id=key_id,
        payload_b64u=_b64u_encode(payload),
        signature_b64u=_b64u_encode(signature),
    )


def _json_without_duplicate_keys(raw: bytes) -> object:
    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in items:
            if key in result:
                raise SignatureValidationError("duplicate JSON key")
            result[key] = value
        return result

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    except SignatureValidationError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SignatureValidationError("invalid signed payload") from exc


def verify_signed_model(
    public_key: Ed25519PublicKey,
    envelope: SignatureEnvelopeV1,
    model_type: type[TModel],
) -> TModel:
    try:
        expected_key_id = key_id_for_public_key(public_key)
        if envelope.key_id != expected_key_id:
            raise SignatureValidationError("key id mismatch")

        payload = _b64u_decode(envelope.payload_b64u)
        signature = _b64u_decode(envelope.signature_b64u)
        if len(signature) != 64:
            raise SignatureValidationError("invalid signature length")
        public_key.verify(signature, payload)

        decoded = _json_without_duplicate_keys(payload)
        model = model_type.model_validate(decoded)
        if canonical_bytes(model) != payload:
            raise SignatureValidationError("non-canonical signed payload")
        return model
    except SignatureValidationError:
        raise
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise SignatureValidationError("invalid signed object") from exc
