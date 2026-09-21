from importlib import import_module

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError


PRIVATE_SEED = bytes(range(32))


def test_ed25519_policy_signature_roundtrip_and_tamper_rejection() -> None:
    policy_crypto = import_module("sentinel_bs_shared.policy_crypto")

    private_key = Ed25519PrivateKey.from_private_bytes(PRIVATE_SEED)
    key_id = policy_crypto.key_id_for_public_key(private_key.public_key())
    assert key_id == (
        "ed25519-sha256:"
        "56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c"
    )

    binding = policy_crypto.PolicyConfirmationBindingV1(
        review_id="00000000-0000-0000-0000-000000000001",
        host_id="00000000-0000-0000-0000-000000000002",
        operator_subject="owner-sub",
        expected_config_digest="11" * 32,
        desired_config_digest="22" * 32,
        risk_class="expands_access",
        expires_at=2_000_000_000,
    )
    envelope = policy_crypto.sign_model(private_key, binding, key_id=key_id)

    verified = policy_crypto.verify_signed_model(
        private_key.public_key(),
        envelope,
        policy_crypto.PolicyConfirmationBindingV1,
    )
    assert verified == binding

    last = "A" if envelope.payload_b64u[-1] != "A" else "B"
    tampered = envelope.model_copy(
        update={"payload_b64u": envelope.payload_b64u[:-1] + last}
    )
    with pytest.raises(policy_crypto.SignatureValidationError):
        policy_crypto.verify_signed_model(
            private_key.public_key(),
            tampered,
            policy_crypto.PolicyConfirmationBindingV1,
        )


def test_state_attestation_signed_model_is_exact_and_signable() -> None:
    policy_crypto = import_module("sentinel_bs_shared.policy_crypto")
    policy_control = import_module("sentinel_bs_shared.policy_control")

    config = policy_control.AgentConfigV1.model_validate(
        {"agent": {"label": "os2"}, "features": {"heartbeat": True}}
    )
    policy = policy_control.PolicyDocumentV1.model_validate(
        {
            "allowed_commands": config.allowed_commands,
            "file_ops": config.file_ops,
            "services": config.services,
            "features": config.features,
            "limits": config.limits,
        }
    )
    private_key = Ed25519PrivateKey.from_private_bytes(PRIVATE_SEED)
    key_id = policy_crypto.key_id_for_public_key(private_key.public_key())

    attestation = policy_crypto.PolicyStateAttestationSignedV1(
        host_id="00000000-0000-0000-0000-000000000002",
        challenge_id="00000000-0000-0000-0000-000000000003",
        nonce_b64u="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        attestation_key_id=key_id,
        config_digest=policy_control.sha256_digest(config),
        policy_digest=policy_control.sha256_digest(policy),
        config_document=config,
        issued_at=2_000_000_000,
    )
    envelope = policy_crypto.sign_model(private_key, attestation, key_id=key_id)
    verified = policy_crypto.verify_signed_model(
        private_key.public_key(), envelope, policy_crypto.PolicyStateAttestationSignedV1
    )
    assert verified == attestation

    with pytest.raises(ValidationError):
        policy_crypto.PolicyStateAttestationSignedV1.model_validate(
            {**attestation.model_dump(), "extra": True}
        )


def test_apply_authorization_enforces_confirmation_and_short_expiry() -> None:
    policy_crypto = import_module("sentinel_bs_shared.policy_crypto")
    policy_control = import_module("sentinel_bs_shared.policy_control")
    desired = policy_control.PolicyDocumentV1.model_validate({})
    common = {
        "request_id": "00000000-0000-0000-0000-000000000010",
        "review_id": "00000000-0000-0000-0000-000000000011",
        "host_id": "00000000-0000-0000-0000-000000000012",
        "authority_key_id": "ed25519-sha256:" + "aa" * 32,
        "expected_config_digest": "11" * 32,
        "desired_config_digest": "22" * 32,
        "desired_policy_document": desired,
        "base_attestation_digest": "33" * 32,
        "issued_at": 2_000_000_000,
        "expires_at": 2_000_000_060,
        "operator_subject": "owner-sub",
    }

    restrictive = policy_crypto.PolicyApplyAuthorizationV1(
        **common, risk_class="no_expansion", confirmation_digest=None
    )
    assert restrictive.confirmation_digest is None

    expanded = policy_crypto.PolicyApplyAuthorizationV1(
        **common, risk_class="expands_access", confirmation_digest="44" * 32
    )
    assert expanded.confirmation_digest == "44" * 32

    with pytest.raises(ValidationError):
        policy_crypto.PolicyApplyAuthorizationV1(
            **common, risk_class="expands_access", confirmation_digest=None
        )
    with pytest.raises(ValidationError):
        policy_crypto.PolicyApplyAuthorizationV1(
            **{**common, "expires_at": 2_000_000_061},
            risk_class="no_expansion",
            confirmation_digest=None,
        )
    with pytest.raises(ValidationError):
        policy_crypto.PolicyApplyAuthorizationV1(
            **common, risk_class="no_expansion", confirmation_digest="44" * 32
        )


def test_signature_fixture_is_byte_for_byte_stable() -> None:
    policy_crypto = import_module("sentinel_bs_shared.policy_crypto")
    private_key = Ed25519PrivateKey.from_private_bytes(PRIVATE_SEED)
    key_id = policy_crypto.key_id_for_public_key(private_key.public_key())
    binding = policy_crypto.PolicyConfirmationBindingV1(
        review_id="00000000-0000-0000-0000-000000000001",
        host_id="00000000-0000-0000-0000-000000000002",
        operator_subject="owner-sub",
        expected_config_digest="11" * 32,
        desired_config_digest="22" * 32,
        risk_class="expands_access",
        expires_at=2_000_000_000,
    )
    envelope = policy_crypto.sign_model(private_key, binding, key_id=key_id)

    assert envelope.payload_b64u == (
        "eyJkZXNpcmVkX2NvbmZpZ19kaWdlc3QiOiIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyIiwiZXhwZWN0ZWRfY29uZmlnX2RpZ2VzdCI6IjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJleHBpcmVzX2F0IjoyMDAwMDAwMDAwLCJob3N0X2lkIjoiMDAwMDAwMDAtMDAwMC0wMDAwLTAwMDAtMDAwMDAwMDAwMDAyIiwib3BlcmF0b3Jfc3ViamVjdCI6Im93bmVyLXN1YiIsInJldmlld19pZCI6IjAwMDAwMDAwLTAwMDAtMDAwMC0wMDAwLTAwMDAwMDAwMDAwMSIsInJpc2tfY2xhc3MiOiJleHBhbmRzX2FjY2VzcyIsInZlcnNpb24iOiJwb2xpY3ktY29uZmlybWF0aW9uLWJpbmRpbmctdjEifQ"
    )
    assert envelope.signature_b64u == (
        "2COWgAAA9aZQUSqrSxiDWOftgbsO1D3MRsWkJ0evLHQkJ3h2-FgCiRwU6VA2yAuqZbWSPNHTSexCIc9490P-Dw"
    )


def test_verify_rejects_noncanonical_base64url_alias() -> None:
    policy_crypto = import_module("sentinel_bs_shared.policy_crypto")
    private_key = Ed25519PrivateKey.from_private_bytes(PRIVATE_SEED)
    key_id = policy_crypto.key_id_for_public_key(private_key.public_key())
    binding = policy_crypto.PolicyConfirmationBindingV1(
        review_id="00000000-0000-0000-0000-000000000001",
        host_id="00000000-0000-0000-0000-000000000002",
        operator_subject="owner-sub",
        expected_config_digest="11" * 32,
        desired_config_digest="22" * 32,
        risk_class="expands_access",
        expires_at=2_000_000_000,
    )
    envelope = policy_crypto.sign_model(private_key, binding, key_id=key_id)
    assert envelope.payload_b64u.endswith("Q")

    alias = envelope.model_copy(
        update={"payload_b64u": envelope.payload_b64u[:-1] + "R"}
    )
    with pytest.raises(policy_crypto.SignatureValidationError):
        policy_crypto.verify_signed_model(
            private_key.public_key(),
            alias,
            policy_crypto.PolicyConfirmationBindingV1,
        )


def test_signature_envelope_rejects_non_64_byte_signature() -> None:
    policy_crypto = import_module("sentinel_bs_shared.policy_crypto")
    with pytest.raises(ValidationError):
        policy_crypto.SignatureEnvelopeV1(
            key_id="ed25519-sha256:" + "aa" * 32,
            payload_b64u="AA",
            signature_b64u="AA",
        )


def test_apply_authorization_v2_binds_full_desired_config() -> None:
    policy_crypto = import_module("sentinel_bs_shared.policy_crypto")
    policy_control = import_module("sentinel_bs_shared.policy_control")
    desired = policy_control.AgentConfigV1.model_validate(
        {
            "agent": {"label": "os2"},
            "allowed_commands": ["hostname"],
            "features": {"exec": True, "heartbeat": True},
            "playbooks": {
                "health": {
                    "description": "Inspect host health.",
                    "when": "Health is requested.",
                    "steps": ["Run hostname."],
                }
            },
            "security": {"trusted_fetch_hosts": ["github.com"]},
        }
    )
    model = policy_crypto.PolicyApplyAuthorizationV2(
        request_id="00000000-0000-0000-0000-000000000020",
        review_id="00000000-0000-0000-0000-000000000021",
        host_id="00000000-0000-0000-0000-000000000022",
        authority_key_id="ed25519-sha256:" + "aa" * 32,
        expected_config_digest="11" * 32,
        desired_config_digest=policy_control.sha256_digest(desired),
        desired_config_document=desired,
        base_attestation_digest="33" * 32,
        issued_at=2_000_000_000,
        expires_at=2_000_000_060,
        operator_subject="owner-sub",
        risk_class="no_expansion",
    )

    assert model.version == "policy-apply-authorization-v2"
    assert model.desired_config_document == desired
    assert model.desired_config_document.playbooks["health"].steps == ("Run hostname.",)
    assert model.desired_config_document.security.trusted_fetch_hosts == ("github.com",)


_ROTATION_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
_ROTATION_HOST_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
_ROTATION_NONCE = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"


def _rotation_key_id(byte: int) -> str:
    key = Ed25519PrivateKey.from_private_bytes(bytes([byte]) * 32)
    policy_crypto = import_module("sentinel_bs_shared.policy_crypto")
    return policy_crypto.key_id_for_public_key(key.public_key())


def _rotation_public_b64u(byte: int) -> str:
    import base64
    from cryptography.hazmat.primitives import serialization

    key = Ed25519PrivateKey.from_private_bytes(bytes([byte]) * 32)
    raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _valid_attestation_rotation_stage(rotation: object) -> object:
    return rotation.AttestationRotationStageV1(
        rotation_id=_ROTATION_ID,
        host_id=_ROTATION_HOST_ID,
        token_digest="11" * 32,
        current_attestation_key_id=_rotation_key_id(1),
        new_attestation_key_id=_rotation_key_id(2),
        new_attestation_public_key_b64u=_rotation_public_b64u(2),
        expected_generation=1,
        target_generation=2,
        issued_at=2_000_000_000,
        expires_at=2_000_000_060,
    )


def test_attestation_rotation_models_are_strict_signable_and_canonical() -> None:
    rotation = import_module("sentinel_bs_shared.trust_rotation")
    policy_crypto = import_module("sentinel_bs_shared.policy_crypto")

    current = Ed25519PrivateKey.from_private_bytes(bytes([1]) * 32)
    new = Ed25519PrivateKey.from_private_bytes(bytes([2]) * 32)
    current_id = policy_crypto.key_id_for_public_key(current.public_key())
    new_id = policy_crypto.key_id_for_public_key(new.public_key())

    stage = _valid_attestation_rotation_stage(rotation)
    assert policy_crypto.verify_signed_model(
        current.public_key(),
        policy_crypto.sign_model(current, stage, key_id=current_id),
        rotation.AttestationRotationStageV1,
    ) == stage

    activation = rotation.AttestationRotationActivationV1(
        rotation_id=_ROTATION_ID,
        host_id=_ROTATION_HOST_ID,
        new_attestation_key_id=new_id,
        target_generation=2,
        activation_nonce_b64u=_ROTATION_NONCE,
        issued_at=2_000_000_000,
        expires_at=2_000_000_060,
    )
    assert policy_crypto.verify_signed_model(
        new.public_key(),
        policy_crypto.sign_model(new, activation, key_id=new_id),
        rotation.AttestationRotationActivationV1,
    ) == activation

    abort = rotation.AttestationRotationAbortV1(
        rotation_id=_ROTATION_ID,
        host_id=_ROTATION_HOST_ID,
        token_digest="11" * 32,
        current_attestation_key_id=current_id,
        expected_generation=1,
        target_generation=2,
        issued_at=2_000_000_000,
        expires_at=2_000_000_060,
    )
    assert policy_crypto.verify_signed_model(
        current.public_key(),
        policy_crypto.sign_model(current, abort, key_id=current_id),
        rotation.AttestationRotationAbortV1,
    ) == abort

    status = rotation.AttestationRotationStatusProofV1(
        rotation_id=_ROTATION_ID,
        host_id=_ROTATION_HOST_ID,
        attestation_key_id=new_id,
        target_generation=2,
        client_nonce_b64u=_ROTATION_NONCE,
        issued_at=2_000_000_000,
        expires_at=2_000_000_060,
    )
    assert policy_crypto.verify_signed_model(
        new.public_key(),
        policy_crypto.sign_model(new, status, key_id=new_id),
        rotation.AttestationRotationStatusProofV1,
    ) == status


@pytest.mark.parametrize(
    "update",
    [
        {"rotation_id": "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"},
        {"host_id": "BBBBBBBB-BBBB-4BBB-8BBB-BBBBBBBBBBBB"},
        {"token_digest": "AA" * 32},
        {"current_attestation_key_id": "ed25519-sha256:" + "AA" * 32},
        {"new_attestation_key_id": "not-a-key-id"},
        {"new_attestation_public_key_b64u": "AA"},
        {"new_attestation_public_key_b64u": _ROTATION_NONCE[:-1] + "B"},
        {"expected_generation": True},
        {"target_generation": True},
        {"target_generation": 3},
        {"expires_at": 2_000_000_000},
        {"expires_at": 2_000_000_061},
    ],
)
def test_attestation_rotation_stage_rejects_noncanonical_or_invalid_fields(
    update: dict[str, object],
) -> None:
    rotation = import_module("sentinel_bs_shared.trust_rotation")
    valid = _valid_attestation_rotation_stage(rotation).model_dump()
    with pytest.raises(ValidationError):
        rotation.AttestationRotationStageV1.model_validate({**valid, **update})

    with pytest.raises(ValidationError):
        rotation.AttestationRotationStageV1.model_validate({**valid, "extra": True})


@pytest.mark.parametrize(
    "model_name,payload_update",
    [
        ("AttestationRotationActivationV1", {"activation_nonce_b64u": "AA"}),
        ("AttestationRotationActivationV1", {"target_generation": True}),
        ("AttestationRotationAbortV1", {"expected_generation": 2, "target_generation": 2}),
        ("AttestationRotationAbortV1", {"expires_at": 2_000_000_061}),
        ("AttestationRotationStatusProofV1", {"client_nonce_b64u": "AA"}),
        ("AttestationRotationStatusProofV1", {"target_generation": True}),
    ],
)
def test_attestation_rotation_secondary_models_reject_invalid_contracts(
    model_name: str,
    payload_update: dict[str, object],
) -> None:
    rotation = import_module("sentinel_bs_shared.trust_rotation")
    current_id = _rotation_key_id(1)
    new_id = _rotation_key_id(2)
    payloads = {
        "AttestationRotationActivationV1": {
            "rotation_id": _ROTATION_ID,
            "host_id": _ROTATION_HOST_ID,
            "new_attestation_key_id": new_id,
            "target_generation": 2,
            "activation_nonce_b64u": _ROTATION_NONCE,
            "issued_at": 2_000_000_000,
            "expires_at": 2_000_000_060,
        },
        "AttestationRotationAbortV1": {
            "rotation_id": _ROTATION_ID,
            "host_id": _ROTATION_HOST_ID,
            "token_digest": "11" * 32,
            "current_attestation_key_id": current_id,
            "expected_generation": 1,
            "target_generation": 2,
            "issued_at": 2_000_000_000,
            "expires_at": 2_000_000_060,
        },
        "AttestationRotationStatusProofV1": {
            "rotation_id": _ROTATION_ID,
            "host_id": _ROTATION_HOST_ID,
            "attestation_key_id": new_id,
            "target_generation": 2,
            "client_nonce_b64u": _ROTATION_NONCE,
            "issued_at": 2_000_000_000,
            "expires_at": 2_000_000_060,
        },
    }
    with pytest.raises(ValidationError):
        getattr(rotation, model_name).model_validate(
            {**payloads[model_name], **payload_update}
        )


def test_attestation_rotation_signed_payload_rejects_duplicate_json_keys() -> None:
    import base64

    rotation = import_module("sentinel_bs_shared.trust_rotation")
    policy_control = import_module("sentinel_bs_shared.policy_control")
    policy_crypto = import_module("sentinel_bs_shared.policy_crypto")
    current = Ed25519PrivateKey.from_private_bytes(bytes([1]) * 32)
    current_id = policy_crypto.key_id_for_public_key(current.public_key())
    stage = _valid_attestation_rotation_stage(rotation)
    canonical = policy_control.canonical_bytes(stage)
    duplicated = (
        b'{"host_id":"' + _ROTATION_HOST_ID.encode("ascii") + b'",' + canonical[1:]
    )
    envelope = policy_crypto.SignatureEnvelopeV1(
        key_id=current_id,
        payload_b64u=base64.urlsafe_b64encode(duplicated).rstrip(b"=").decode("ascii"),
        signature_b64u=base64.urlsafe_b64encode(current.sign(duplicated))
        .rstrip(b"=")
        .decode("ascii"),
    )
    with pytest.raises(policy_crypto.SignatureValidationError):
        policy_crypto.verify_signed_model(
            current.public_key(), envelope, rotation.AttestationRotationStageV1
        )


def test_attestation_rotation_token_roundtrip_digest_and_rejection() -> None:
    import hashlib

    rotation = import_module("sentinel_bs_shared.trust_rotation")
    secret = "c2VjcmV0"
    token = rotation.encode_rotation_token(_ROTATION_ID, secret)
    assert token == f"atr1.{_ROTATION_ID}.{secret}"
    assert rotation.parse_rotation_token(token) == (_ROTATION_ID, secret)
    assert rotation.rotation_token_digest(token) == hashlib.sha256(
        token.encode("ascii")
    ).hexdigest()

    invalid_tokens = [
        f"atr2.{_ROTATION_ID}.{secret}",
        "atr1.not-a-uuid.c2VjcmV0",
        "atr1.AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA.c2VjcmV0",
        f"atr1.{_ROTATION_ID}.",
        f"atr1.{_ROTATION_ID}.c2VjcmV0=",
        f"atr1.{_ROTATION_ID}.A",
        f"atr1.{_ROTATION_ID}.abc.def",
    ]
    for invalid in invalid_tokens:
        with pytest.raises(ValueError):
            rotation.parse_rotation_token(invalid)
        with pytest.raises(ValueError):
            rotation.rotation_token_digest(invalid)

    with pytest.raises(ValueError):
        rotation.encode_rotation_token("not-a-uuid", secret)
    with pytest.raises(ValueError):
        rotation.encode_rotation_token(_ROTATION_ID, "A")



def _valid_authority_rotation_request(rotation: object) -> object:
    return rotation.AuthorityRotationRequestV1(
        rotation_id=_ROTATION_ID,
        host_id=_ROTATION_HOST_ID,
        token_digest="22" * 32,
        current_authority_key_id=_rotation_key_id(1),
        expected_generation=1,
        target_generation=2,
        issued_at=2_000_000_000,
        expires_at=2_000_000_060,
    )


def test_authority_rotation_models_are_strict_signable_and_canonical() -> None:
    rotation = import_module("sentinel_bs_shared.trust_rotation")
    policy_crypto = import_module("sentinel_bs_shared.policy_crypto")

    old = Ed25519PrivateKey.from_private_bytes(bytes([1]) * 32)
    host = Ed25519PrivateKey.from_private_bytes(bytes([3]) * 32)
    old_id = policy_crypto.key_id_for_public_key(old.public_key())
    host_id = policy_crypto.key_id_for_public_key(host.public_key())
    new_id = _rotation_key_id(2)

    request = _valid_authority_rotation_request(rotation)
    assert policy_crypto.verify_signed_model(
        host.public_key(),
        policy_crypto.sign_model(host, request, key_id=host_id),
        rotation.AuthorityRotationRequestV1,
    ) == request

    authorization = rotation.AuthorityRotationAuthorizationV1(
        rotation_id=_ROTATION_ID,
        host_id=_ROTATION_HOST_ID,
        old_authority_key_id=old_id,
        new_authority_key_id=new_id,
        new_authority_public_key_b64u=_rotation_public_b64u(2),
        expected_generation=1,
        target_generation=2,
        authorization_nonce_b64u=_ROTATION_NONCE,
        issued_at=2_000_000_000,
        expires_at=2_000_000_060,
    )
    assert policy_crypto.verify_signed_model(
        old.public_key(),
        policy_crypto.sign_model(old, authorization, key_id=old_id),
        rotation.AuthorityRotationAuthorizationV1,
    ) == authorization

    activation = rotation.AuthorityRotationActivationV1(
        rotation_id=_ROTATION_ID,
        host_id=_ROTATION_HOST_ID,
        new_authority_key_id=new_id,
        target_generation=2,
        authorization_nonce_b64u=_ROTATION_NONCE,
        issued_at=2_000_000_000,
        expires_at=2_000_000_060,
    )
    abort = rotation.AuthorityRotationAbortV1(
        rotation_id=_ROTATION_ID,
        host_id=_ROTATION_HOST_ID,
        token_digest="22" * 32,
        current_authority_key_id=old_id,
        expected_generation=1,
        target_generation=2,
        issued_at=2_000_000_000,
        expires_at=2_000_000_060,
    )
    status = rotation.AuthorityRotationStatusProofV1(
        rotation_id=_ROTATION_ID,
        host_id=_ROTATION_HOST_ID,
        attestation_key_id=host_id,
        target_generation=2,
        client_nonce_b64u=_ROTATION_NONCE,
        issued_at=2_000_000_000,
        expires_at=2_000_000_060,
    )
    acceptance = rotation.AuthorityRotationAcceptanceV1(
        rotation_id=_ROTATION_ID,
        host_id=_ROTATION_HOST_ID,
        authority_key_id=new_id,
        authority_generation=2,
        client_nonce_b64u=_ROTATION_NONCE,
        config_digest="44" * 32,
        issued_at=2_000_000_000,
        expires_at=2_000_000_060,
    )
    assert activation.target_generation == 2
    assert abort.target_generation == 2
    assert status.target_generation == 2
    assert acceptance.authority_generation == 2


@pytest.mark.parametrize(
    "model_name,payload,update",
    [
        (
            "AuthorityRotationRequestV1",
            {
                "rotation_id": _ROTATION_ID,
                "host_id": _ROTATION_HOST_ID,
                "token_digest": "22" * 32,
                "current_authority_key_id": _rotation_key_id(1),
                "expected_generation": 1,
                "target_generation": 2,
                "issued_at": 2_000_000_000,
                "expires_at": 2_000_000_060,
            },
            {"target_generation": 3},
        ),
        (
            "AuthorityRotationAuthorizationV1",
            {
                "rotation_id": _ROTATION_ID,
                "host_id": _ROTATION_HOST_ID,
                "old_authority_key_id": _rotation_key_id(1),
                "new_authority_key_id": _rotation_key_id(2),
                "new_authority_public_key_b64u": _rotation_public_b64u(2),
                "expected_generation": 1,
                "target_generation": 2,
                "authorization_nonce_b64u": _ROTATION_NONCE,
                "issued_at": 2_000_000_000,
                "expires_at": 2_000_000_060,
            },
            {"new_authority_public_key_b64u": "AA"},
        ),
        (
            "AuthorityRotationActivationV1",
            {
                "rotation_id": _ROTATION_ID,
                "host_id": _ROTATION_HOST_ID,
                "new_authority_key_id": _rotation_key_id(2),
                "target_generation": 2,
                "authorization_nonce_b64u": _ROTATION_NONCE,
                "issued_at": 2_000_000_000,
                "expires_at": 2_000_000_060,
            },
            {"target_generation": True},
        ),
        (
            "AuthorityRotationAbortV1",
            {
                "rotation_id": _ROTATION_ID,
                "host_id": _ROTATION_HOST_ID,
                "token_digest": "22" * 32,
                "current_authority_key_id": _rotation_key_id(1),
                "expected_generation": 1,
                "target_generation": 2,
                "issued_at": 2_000_000_000,
                "expires_at": 2_000_000_060,
            },
            {"expected_generation": True},
        ),
        (
            "AuthorityRotationStatusProofV1",
            {
                "rotation_id": _ROTATION_ID,
                "host_id": _ROTATION_HOST_ID,
                "attestation_key_id": _rotation_key_id(3),
                "target_generation": 2,
                "client_nonce_b64u": _ROTATION_NONCE,
                "issued_at": 2_000_000_000,
                "expires_at": 2_000_000_060,
            },
            {"client_nonce_b64u": "AA"},
        ),
        (
            "AuthorityRotationAcceptanceV1",
            {
                "rotation_id": _ROTATION_ID,
                "host_id": _ROTATION_HOST_ID,
                "authority_key_id": _rotation_key_id(2),
                "authority_generation": 2,
                "client_nonce_b64u": _ROTATION_NONCE,
                "config_digest": "44" * 32,
                "issued_at": 2_000_000_000,
                "expires_at": 2_000_000_060,
            },
            {"config_digest": "AA" * 32},
        ),
    ],
)
def test_authority_rotation_models_reject_invalid_contracts(
    model_name: str, payload: dict[str, object], update: dict[str, object]
) -> None:
    rotation = import_module("sentinel_bs_shared.trust_rotation")
    model = getattr(rotation, model_name)
    with pytest.raises(ValidationError):
        model.model_validate({**payload, **update})
    with pytest.raises(ValidationError):
        model.model_validate({**payload, "extra": True})


def test_authority_rotation_signed_payload_rejects_duplicate_json_keys() -> None:
    import base64

    rotation = import_module("sentinel_bs_shared.trust_rotation")
    policy_control = import_module("sentinel_bs_shared.policy_control")
    policy_crypto = import_module("sentinel_bs_shared.policy_crypto")
    host = Ed25519PrivateKey.from_private_bytes(bytes([3]) * 32)
    host_key_id = policy_crypto.key_id_for_public_key(host.public_key())
    request = _valid_authority_rotation_request(rotation)
    canonical = policy_control.canonical_bytes(request)
    duplicated = b'{"host_id":"' + _ROTATION_HOST_ID.encode("ascii") + b'",' + canonical[1:]
    envelope = policy_crypto.SignatureEnvelopeV1(
        key_id=host_key_id,
        payload_b64u=base64.urlsafe_b64encode(duplicated).rstrip(b"=").decode("ascii"),
        signature_b64u=base64.urlsafe_b64encode(host.sign(duplicated)).rstrip(b"=").decode("ascii"),
    )
    with pytest.raises(policy_crypto.SignatureValidationError):
        policy_crypto.verify_signed_model(
            host.public_key(), envelope, rotation.AuthorityRotationRequestV1
        )


def test_authority_rotation_token_roundtrip_digest_and_cross_kind_rejection() -> None:
    import hashlib

    rotation = import_module("sentinel_bs_shared.trust_rotation")
    secret = "c2VjcmV0"
    token = rotation.encode_authority_rotation_token(_ROTATION_ID, secret)
    assert token == f"aur1.{_ROTATION_ID}.{secret}"
    assert rotation.parse_authority_rotation_token(token) == (_ROTATION_ID, secret)
    assert rotation.authority_rotation_token_digest(token) == hashlib.sha256(
        token.encode("ascii")
    ).hexdigest()

    with pytest.raises(ValueError):
        rotation.parse_rotation_token(token)
    with pytest.raises(ValueError):
        rotation.parse_authority_rotation_token(
            rotation.encode_rotation_token(_ROTATION_ID, secret)
        )

    for invalid in (
        f"aur2.{_ROTATION_ID}.{secret}",
        "aur1.not-a-uuid.c2VjcmV0",
        f"aur1.{_ROTATION_ID}.",
        f"aur1.{_ROTATION_ID}.c2VjcmV0=",
        f"aur1.{_ROTATION_ID}.A",
    ):
        with pytest.raises(ValueError):
            rotation.parse_authority_rotation_token(invalid)
