from __future__ import annotations

import base64
import binascii
import hashlib
import re
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictInt, field_validator, model_validator


_B64U_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_KEY_ID_RE = re.compile(r"^ed25519-sha256:[0-9a-f]{64}$")


class _StrictRotationModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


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


def _key_id(value: object) -> str:
    if not isinstance(value, str) or _KEY_ID_RE.fullmatch(value) is None:
        raise ValueError("key_id must be canonical Ed25519 SHA-256 id")
    return value


def _canonical_b64u(value: object, *, exact_size: int | None = None) -> str:
    if (
        not isinstance(value, str)
        or not value
        or "=" in value
        or _B64U_RE.fullmatch(value) is None
    ):
        raise ValueError("value must be unpadded base64url")
    padding = "=" * ((4 - len(value) % 4) % 4)
    try:
        decoded = base64.b64decode(value + padding, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("value must be unpadded base64url") from exc
    canonical = base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii")
    if canonical != value:
        raise ValueError("value must be canonical base64url")
    if exact_size is not None and len(decoded) != exact_size:
        raise ValueError(f"value must encode exactly {exact_size} bytes")
    return value


def _validate_window(issued_at: int, expires_at: int) -> None:
    if not issued_at < expires_at <= issued_at + 60:
        raise ValueError("signed rotation object expiry must be within 60 seconds")


class AttestationRotationStageV1(_StrictRotationModel):
    version: Literal["attestation-rotation-stage-v1"] = "attestation-rotation-stage-v1"
    rotation_id: str
    host_id: str
    token_digest: str
    current_attestation_key_id: str
    new_attestation_key_id: str
    new_attestation_public_key_b64u: str
    expected_generation: StrictInt = Field(ge=1)
    target_generation: StrictInt = Field(ge=2)
    issued_at: StrictInt = Field(gt=0)
    expires_at: StrictInt = Field(gt=0)

    @field_validator("rotation_id", "host_id", mode="before")
    @classmethod
    def validate_uuid(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("token_digest", mode="before")
    @classmethod
    def validate_digest(cls, value: object) -> str:
        return _digest(value)

    @field_validator("current_attestation_key_id", "new_attestation_key_id", mode="before")
    @classmethod
    def validate_key_id(cls, value: object) -> str:
        return _key_id(value)

    @field_validator("new_attestation_public_key_b64u", mode="before")
    @classmethod
    def validate_public_key(cls, value: object) -> str:
        return _canonical_b64u(value, exact_size=32)

    @model_validator(mode="after")
    def validate_contract(self) -> "AttestationRotationStageV1":
        if self.target_generation != self.expected_generation + 1:
            raise ValueError("target generation must advance exactly one")
        _validate_window(self.issued_at, self.expires_at)
        return self


class AttestationRotationActivationV1(_StrictRotationModel):
    version: Literal["attestation-rotation-activation-v1"] = "attestation-rotation-activation-v1"
    rotation_id: str
    host_id: str
    new_attestation_key_id: str
    target_generation: StrictInt = Field(ge=2)
    activation_nonce_b64u: str
    issued_at: StrictInt = Field(gt=0)
    expires_at: StrictInt = Field(gt=0)

    @field_validator("rotation_id", "host_id", mode="before")
    @classmethod
    def validate_uuid(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("new_attestation_key_id", mode="before")
    @classmethod
    def validate_key_id(cls, value: object) -> str:
        return _key_id(value)

    @field_validator("activation_nonce_b64u", mode="before")
    @classmethod
    def validate_nonce(cls, value: object) -> str:
        return _canonical_b64u(value, exact_size=32)

    @model_validator(mode="after")
    def validate_contract(self) -> "AttestationRotationActivationV1":
        _validate_window(self.issued_at, self.expires_at)
        return self


class AttestationRotationAbortV1(_StrictRotationModel):
    version: Literal["attestation-rotation-abort-v1"] = "attestation-rotation-abort-v1"
    rotation_id: str
    host_id: str
    token_digest: str
    current_attestation_key_id: str
    expected_generation: StrictInt = Field(ge=1)
    target_generation: StrictInt = Field(ge=2)
    issued_at: StrictInt = Field(gt=0)
    expires_at: StrictInt = Field(gt=0)

    @field_validator("rotation_id", "host_id", mode="before")
    @classmethod
    def validate_uuid(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("token_digest", mode="before")
    @classmethod
    def validate_digest(cls, value: object) -> str:
        return _digest(value)

    @field_validator("current_attestation_key_id", mode="before")
    @classmethod
    def validate_key_id(cls, value: object) -> str:
        return _key_id(value)

    @model_validator(mode="after")
    def validate_contract(self) -> "AttestationRotationAbortV1":
        if self.target_generation != self.expected_generation + 1:
            raise ValueError("target generation must advance exactly one")
        _validate_window(self.issued_at, self.expires_at)
        return self


class AttestationRotationStatusProofV1(_StrictRotationModel):
    version: Literal["attestation-rotation-status-v1"] = "attestation-rotation-status-v1"
    rotation_id: str
    host_id: str
    attestation_key_id: str
    target_generation: StrictInt = Field(ge=2)
    client_nonce_b64u: str
    issued_at: StrictInt = Field(gt=0)
    expires_at: StrictInt = Field(gt=0)

    @field_validator("rotation_id", "host_id", mode="before")
    @classmethod
    def validate_uuid(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("attestation_key_id", mode="before")
    @classmethod
    def validate_key_id(cls, value: object) -> str:
        return _key_id(value)

    @field_validator("client_nonce_b64u", mode="before")
    @classmethod
    def validate_nonce(cls, value: object) -> str:
        return _canonical_b64u(value, exact_size=32)

    @model_validator(mode="after")
    def validate_contract(self) -> "AttestationRotationStatusProofV1":
        _validate_window(self.issued_at, self.expires_at)
        return self


def encode_rotation_token(rotation_id: str, secret: str) -> str:
    canonical_rotation_id = _canonical_uuid(rotation_id)
    canonical_secret = _canonical_b64u(secret)
    return f"atr1.{canonical_rotation_id}.{canonical_secret}"


def parse_rotation_token(token: str) -> tuple[str, str]:
    if not isinstance(token, str):
        raise ValueError("rotation token must be a string")
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != "atr1":
        raise ValueError("invalid rotation token")
    rotation_id = _canonical_uuid(parts[1])
    secret = _canonical_b64u(parts[2])
    canonical = f"atr1.{rotation_id}.{secret}"
    if token != canonical:
        raise ValueError("rotation token must be canonical")
    return rotation_id, secret


def rotation_token_digest(token: str) -> str:
    parse_rotation_token(token)
    return hashlib.sha256(token.encode("ascii")).hexdigest()



class AuthorityRotationRequestV1(_StrictRotationModel):
    version: Literal["authority-rotation-request-v1"] = "authority-rotation-request-v1"
    rotation_id: str
    host_id: str
    token_digest: str
    current_authority_key_id: str
    expected_generation: StrictInt = Field(ge=1)
    target_generation: StrictInt = Field(ge=2)
    issued_at: StrictInt = Field(gt=0)
    expires_at: StrictInt = Field(gt=0)

    @field_validator("rotation_id", "host_id", mode="before")
    @classmethod
    def validate_uuid(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("token_digest", mode="before")
    @classmethod
    def validate_digest(cls, value: object) -> str:
        return _digest(value)

    @field_validator("current_authority_key_id", mode="before")
    @classmethod
    def validate_key_id(cls, value: object) -> str:
        return _key_id(value)

    @model_validator(mode="after")
    def validate_contract(self) -> "AuthorityRotationRequestV1":
        if self.target_generation != self.expected_generation + 1:
            raise ValueError("target generation must advance exactly one")
        _validate_window(self.issued_at, self.expires_at)
        return self


class AuthorityRotationAuthorizationV1(_StrictRotationModel):
    version: Literal["authority-rotation-authorization-v1"] = "authority-rotation-authorization-v1"
    rotation_id: str
    host_id: str
    old_authority_key_id: str
    new_authority_key_id: str
    new_authority_public_key_b64u: str
    expected_generation: StrictInt = Field(ge=1)
    target_generation: StrictInt = Field(ge=2)
    authorization_nonce_b64u: str
    issued_at: StrictInt = Field(gt=0)
    expires_at: StrictInt = Field(gt=0)

    @field_validator("rotation_id", "host_id", mode="before")
    @classmethod
    def validate_uuid(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("old_authority_key_id", "new_authority_key_id", mode="before")
    @classmethod
    def validate_key_id(cls, value: object) -> str:
        return _key_id(value)

    @field_validator("new_authority_public_key_b64u", mode="before")
    @classmethod
    def validate_public_key(cls, value: object) -> str:
        return _canonical_b64u(value, exact_size=32)

    @field_validator("authorization_nonce_b64u", mode="before")
    @classmethod
    def validate_nonce(cls, value: object) -> str:
        return _canonical_b64u(value, exact_size=32)

    @model_validator(mode="after")
    def validate_contract(self) -> "AuthorityRotationAuthorizationV1":
        if self.target_generation != self.expected_generation + 1:
            raise ValueError("target generation must advance exactly one")
        _validate_window(self.issued_at, self.expires_at)
        return self


class AuthorityRotationActivationV1(_StrictRotationModel):
    version: Literal["authority-rotation-activation-v1"] = "authority-rotation-activation-v1"
    rotation_id: str
    host_id: str
    new_authority_key_id: str
    target_generation: StrictInt = Field(ge=2)
    authorization_nonce_b64u: str
    issued_at: StrictInt = Field(gt=0)
    expires_at: StrictInt = Field(gt=0)

    @field_validator("rotation_id", "host_id", mode="before")
    @classmethod
    def validate_uuid(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("new_authority_key_id", mode="before")
    @classmethod
    def validate_key_id(cls, value: object) -> str:
        return _key_id(value)

    @field_validator("authorization_nonce_b64u", mode="before")
    @classmethod
    def validate_nonce(cls, value: object) -> str:
        return _canonical_b64u(value, exact_size=32)

    @model_validator(mode="after")
    def validate_contract(self) -> "AuthorityRotationActivationV1":
        _validate_window(self.issued_at, self.expires_at)
        return self


class AuthorityRotationAbortV1(_StrictRotationModel):
    version: Literal["authority-rotation-abort-v1"] = "authority-rotation-abort-v1"
    rotation_id: str
    host_id: str
    token_digest: str
    current_authority_key_id: str
    expected_generation: StrictInt = Field(ge=1)
    target_generation: StrictInt = Field(ge=2)
    issued_at: StrictInt = Field(gt=0)
    expires_at: StrictInt = Field(gt=0)

    @field_validator("rotation_id", "host_id", mode="before")
    @classmethod
    def validate_uuid(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("token_digest", mode="before")
    @classmethod
    def validate_digest(cls, value: object) -> str:
        return _digest(value)

    @field_validator("current_authority_key_id", mode="before")
    @classmethod
    def validate_key_id(cls, value: object) -> str:
        return _key_id(value)

    @model_validator(mode="after")
    def validate_contract(self) -> "AuthorityRotationAbortV1":
        if self.target_generation != self.expected_generation + 1:
            raise ValueError("target generation must advance exactly one")
        _validate_window(self.issued_at, self.expires_at)
        return self


class AuthorityRotationStatusProofV1(_StrictRotationModel):
    version: Literal["authority-rotation-status-v1"] = "authority-rotation-status-v1"
    rotation_id: str
    host_id: str
    attestation_key_id: str
    target_generation: StrictInt = Field(ge=2)
    client_nonce_b64u: str
    issued_at: StrictInt = Field(gt=0)
    expires_at: StrictInt = Field(gt=0)

    @field_validator("rotation_id", "host_id", mode="before")
    @classmethod
    def validate_uuid(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("attestation_key_id", mode="before")
    @classmethod
    def validate_key_id(cls, value: object) -> str:
        return _key_id(value)

    @field_validator("client_nonce_b64u", mode="before")
    @classmethod
    def validate_nonce(cls, value: object) -> str:
        return _canonical_b64u(value, exact_size=32)

    @model_validator(mode="after")
    def validate_contract(self) -> "AuthorityRotationStatusProofV1":
        _validate_window(self.issued_at, self.expires_at)
        return self


class AuthorityRotationAcceptanceV1(_StrictRotationModel):
    version: Literal["authority-rotation-acceptance-v1"] = "authority-rotation-acceptance-v1"
    rotation_id: str
    host_id: str
    authority_key_id: str
    authority_generation: StrictInt = Field(ge=2)
    client_nonce_b64u: str
    config_digest: str
    issued_at: StrictInt = Field(gt=0)
    expires_at: StrictInt = Field(gt=0)

    @field_validator("rotation_id", "host_id", mode="before")
    @classmethod
    def validate_uuid(cls, value: object) -> str:
        return _canonical_uuid(value)

    @field_validator("authority_key_id", mode="before")
    @classmethod
    def validate_key_id(cls, value: object) -> str:
        return _key_id(value)

    @field_validator("client_nonce_b64u", mode="before")
    @classmethod
    def validate_nonce(cls, value: object) -> str:
        return _canonical_b64u(value, exact_size=32)

    @field_validator("config_digest", mode="before")
    @classmethod
    def validate_digest(cls, value: object) -> str:
        return _digest(value)

    @model_validator(mode="after")
    def validate_contract(self) -> "AuthorityRotationAcceptanceV1":
        _validate_window(self.issued_at, self.expires_at)
        return self


def encode_authority_rotation_token(rotation_id: str, secret: str) -> str:
    canonical_rotation_id = _canonical_uuid(rotation_id)
    canonical_secret = _canonical_b64u(secret)
    return f"aur1.{canonical_rotation_id}.{canonical_secret}"


def parse_authority_rotation_token(token: str) -> tuple[str, str]:
    if not isinstance(token, str):
        raise ValueError("authority rotation token must be a string")
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != "aur1":
        raise ValueError("invalid authority rotation token")
    rotation_id = _canonical_uuid(parts[1])
    secret = _canonical_b64u(parts[2])
    canonical = f"aur1.{rotation_id}.{secret}"
    if token != canonical:
        raise ValueError("authority rotation token must be canonical")
    return rotation_id, secret


def authority_rotation_token_digest(token: str) -> str:
    parse_authority_rotation_token(token)
    return hashlib.sha256(token.encode("ascii")).hexdigest()
