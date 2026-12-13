from datetime import timedelta

import pytest
from pydantic import ValidationError

from sentinel_bs_shared.protocol import Envelope, HelloPayload, MessageType, PROTOCOL_VERSION


def test_hello_envelope_roundtrip() -> None:
    hello = HelloPayload(
        hostname="os1.blackserv.eu",
        agent_version="0.1.0",
        capabilities=["ping"],
        capabilities_hash="abc",
        config_revision=1,
    )
    msg = Envelope.new(MessageType.HELLO, host_id="host-test", payload=hello.model_dump())
    decoded = Envelope.model_validate_json(msg.model_dump_json())

    assert decoded.protocol_version == PROTOCOL_VERSION
    assert decoded.host_id == "host-test"
    assert decoded.message_type is MessageType.HELLO
    assert decoded.timestamp.utcoffset() == timedelta(0)
    assert decoded.message_id


def test_protocol_version_zero_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Envelope(
            protocol_version=0,
            message_id="message-1",
            message_type=MessageType.PING,
            host_id="host-test",
            payload={},
        )


@pytest.mark.parametrize("field", ["host_id", "message_id"])
def test_blank_identifiers_are_rejected(field: str) -> None:
    values = {
        "protocol_version": PROTOCOL_VERSION,
        "message_id": "message-1",
        "message_type": MessageType.PING,
        "host_id": "host-test",
        "payload": {},
    }
    values[field] = "   "

    with pytest.raises(ValidationError):
        Envelope(**values)


def test_hello_control_feature_is_backward_compatible_and_exact_ack_is_strict() -> None:
    import sentinel_bs_shared.protocol as protocol

    legacy = protocol.HelloPayload(
        hostname="os1.blackserv.eu",
        agent_version="0.1.0",
        capabilities=["ping"],
        capabilities_hash="abc",
        config_revision=1,
    )
    assert legacy.control_features == []

    modern = protocol.HelloPayload(
        hostname="os1.blackserv.eu",
        agent_version="0.1.0",
        capabilities=["ping"],
        capabilities_hash="abc",
        config_revision=1,
        control_features=["policy_manager_v1"],
    )
    assert modern.control_features == ["policy_manager_v1"]

    ack = protocol.HelloAckPayloadV1(
        version="policy-manager-hello-v1",
        control_features=["policy_manager_v1"],
    )
    assert ack.control_features == ["policy_manager_v1"]
    with pytest.raises(ValidationError):
        protocol.HelloAckPayloadV1(
            version="policy-manager-hello-v1",
            control_features=[],
        )
    with pytest.raises(ValidationError):
        protocol.HelloAckPayloadV1.model_validate(
            {
                "version": "policy-manager-hello-v1",
                "control_features": ["policy_manager_v1"],
                "extra": True,
            }
        )


def test_policy_control_message_types_are_exact() -> None:
    import sentinel_bs_shared.protocol as protocol

    assert protocol.MessageType.POLICY_STATE_CHALLENGE.value == "policy_state_challenge"
    assert protocol.MessageType.POLICY_STATE_ATTESTATION.value == "policy_state_attestation"
    assert protocol.MessageType.POLICY_APPLY.value == "policy_apply"
    assert protocol.MessageType.POLICY_APPLY_RESULT.value == "policy_apply_result"
    assert protocol.MessageType.RUNTIME_CONFIG_READ.value == "runtime_config_read"
    assert protocol.MessageType.RUNTIME_CONFIG.value == "runtime_config"


def test_runtime_config_read_hello_extension_keeps_policy_ack_compatible() -> None:
    import sentinel_bs_shared.protocol as protocol

    hello = protocol.HelloPayload(
        hostname="os1.blackserv.eu",
        agent_version="0.1.0",
        capabilities=["ping"],
        capabilities_hash="abc",
        config_revision=1,
        control_features=["policy_manager_v1"],
        runtime_config_read=True,
    )
    assert hello.runtime_config_read is True
    # The acknowledgement deliberately remains unchanged for older agents/hubs.
    assert protocol.HelloAckPayloadV1(
        control_features=["policy_manager_v1"]
    ).control_features == ["policy_manager_v1"]


def test_policy_state_challenge_is_strict_and_nonce_is_exact_32_bytes() -> None:
    import sentinel_bs_shared.protocol as protocol

    challenge = protocol.PolicyStateChallengePayloadV1(
        challenge_id="00000000-0000-0000-0000-000000000020",
        nonce_b64u="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        expires_at=2_000_000_000,
    )
    assert challenge.version == "policy-state-challenge-v1"

    with pytest.raises(ValidationError):
        protocol.PolicyStateChallengePayloadV1(
            challenge_id="00000000-0000-0000-0000-000000000020",
            nonce_b64u="AA",
            expires_at=2_000_000_000,
        )
    with pytest.raises(ValidationError):
        protocol.PolicyStateChallengePayloadV1.model_validate(
            {
                **challenge.model_dump(),
                "unexpected": 1,
            }
        )


def test_policy_apply_result_never_accepts_authoritative_applied_status() -> None:
    import sentinel_bs_shared.protocol as protocol

    result = protocol.PolicyApplyResultPayloadV1(
        request_id="00000000-0000-0000-0000-000000000021",
        status="helper_success",
        observed_config_digest="11" * 32,
        runtime_config_revision=2,
        safe_error_code=None,
    )
    assert result.status == "helper_success"

    with pytest.raises(ValidationError):
        protocol.PolicyApplyResultPayloadV1(
            request_id="00000000-0000-0000-0000-000000000021",
            status="applied",
            observed_config_digest="11" * 32,
            runtime_config_revision=2,
            safe_error_code=None,
        )
    with pytest.raises(ValidationError):
        protocol.PolicyApplyResultPayloadV1(
            request_id="00000000-0000-0000-0000-000000000021",
            status="failed",
            observed_config_digest=None,
            runtime_config_revision=True,
            safe_error_code="policy_write_failed",
        )


def test_policy_envelope_payloads_embed_strict_signature_envelope() -> None:
    import sentinel_bs_shared.protocol as protocol
    from sentinel_bs_shared.policy_crypto import SignatureEnvelopeV1

    envelope = SignatureEnvelopeV1(
        key_id="ed25519-sha256:" + "aa" * 32,
        payload_b64u="AA",
        signature_b64u="A" * 86,
    )
    state = protocol.PolicyStateAttestationPayloadV1(
        challenge_id="00000000-0000-0000-0000-000000000022",
        attestation=envelope,
    )
    apply = protocol.PolicyApplyPayloadV1(
        request_id="00000000-0000-0000-0000-000000000023",
        authorization=envelope,
    )
    assert state.attestation == envelope
    assert apply.request_id == "00000000-0000-0000-0000-000000000023"
    assert apply.authorization == envelope


def test_host_telemetry_payload_is_strict_and_bounded() -> None:
    import sentinel_bs_shared.protocol as protocol

    assert hasattr(protocol, "HostTelemetryPayload")
    telemetry_type = protocol.HostTelemetryPayload
    telemetry = telemetry_type(
        os_name="Debian GNU/Linux",
        os_version="12",
        kernel_release="6.8.12-amd64",
        architecture="x86_64",
        cpu_count=8,
        memory_total_bytes=8 * 1024**3,
        memory_available_bytes=3 * 1024**3,
        storage_total_bytes=100 * 1024**3,
        storage_free_bytes=40 * 1024**3,
        uptime_seconds=12345,
    )
    assert telemetry.cpu_count == 8
    with pytest.raises(ValidationError):
        telemetry_type.model_validate({**telemetry.model_dump(), "PATH": "/secret"})
    with pytest.raises(ValidationError):
        telemetry_type.model_validate({**telemetry.model_dump(), "os_name": "x" * 129})
    with pytest.raises(ValidationError):
        telemetry_type.model_validate(
            {**telemetry.model_dump(), "memory_total_bytes": 2**63}
        )


def test_hello_and_heartbeat_accept_optional_bounded_telemetry() -> None:
    import sentinel_bs_shared.protocol as protocol

    payload = {
        "os_name": "Debian GNU/Linux",
        "os_version": "12",
        "kernel_release": "6.8.12-amd64",
        "architecture": "x86_64",
        "cpu_count": 8,
        "memory_total_bytes": 8 * 1024**3,
        "memory_available_bytes": 3 * 1024**3,
        "storage_total_bytes": 100 * 1024**3,
        "storage_free_bytes": 40 * 1024**3,
        "uptime_seconds": 12345,
    }
    hello = protocol.HelloPayload(
        hostname="os1.blackserv.eu",
        agent_version="0.1.0",
        capabilities=["ping"],
        capabilities_hash="abc",
        config_revision=1,
        telemetry=payload,
    )
    heartbeat = protocol.HeartbeatPayload(status="ok", telemetry=payload)
    assert hello.telemetry is not None
    assert heartbeat.telemetry is not None
    assert heartbeat.telemetry.storage_free_bytes == 40 * 1024**3


def test_typed_windows_runtime_config_validation():
    from uuid import uuid4
    from sentinel_bs_shared.protocol import RuntimeConfigPayloadV1, RuntimeConfigSavePayloadV1, WindowsManagedRuntimeConfigV1
    from sentinel_bs_shared.windows_config import WindowsManagedConfigV1
    document = WindowsManagedRuntimeConfigV1(config=WindowsManagedConfigV1())
    reply = dict(request_id=str(uuid4()), config=document,
                 observed_config_digest='a' * 64, runtime_config_revision=1)
    parsed = RuntimeConfigPayloadV1(**reply)
    assert RuntimeConfigPayloadV1.model_validate_json(parsed.model_dump_json()) == parsed
    for changes in ({'observed_config_digest': None}, {'observed_config_digest': 'bad'},
                    {'runtime_config_revision': None}, {'runtime_config_revision': True}):
        with pytest.raises(ValidationError):
            RuntimeConfigPayloadV1(**(reply | changes))
    save = RuntimeConfigSavePayloadV1(request_id=reply['request_id'], expected_config_digest='a' * 64, config=document)
    assert isinstance(RuntimeConfigSavePayloadV1.model_validate_json(save.model_dump_json()).config, WindowsManagedRuntimeConfigV1)
    for config in ({'features': {'exec': 'true'}}, {'unknown': True}, {'limits': {'max_parallel_jobs': 0}}):
        with pytest.raises(ValidationError):
            WindowsManagedRuntimeConfigV1(config=config)
