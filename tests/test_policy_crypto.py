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
