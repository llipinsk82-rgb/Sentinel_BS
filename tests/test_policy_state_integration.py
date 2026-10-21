import asyncio
import base64
from uuid import uuid4

import pytest

from sentinel_bs_hub.sessions import AgentSessionRegistry, SessionUnavailable
from sentinel_bs_shared.policy_crypto import SignatureEnvelopeV1
from sentinel_bs_shared.protocol import (
    Envelope, MessageType, PolicyStateAttestationPayloadV1, PolicyStateChallengePayloadV1,
    PolicyApplyPayloadV1, PolicyApplyResultPayloadV1,
    RuntimeConfigPayloadV1,
    RuntimeConfigSaveResultPayloadV1,
)
from sentinel_bs_shared.policy_control import AgentConfigV1

class WS:
    def __init__(self): self.sent=[]
    async def send_text(self, value): self.sent.append(Envelope.model_validate_json(value))

def challenge():
    return PolicyStateChallengePayloadV1(challenge_id=str(uuid4()), nonce_b64u=base64.urlsafe_b64encode(b"n"*32).rstrip(b"=").decode(), expires_at=2_000_000_000)

def attestation(challenge_id):
    return PolicyStateAttestationPayloadV1(challenge_id=challenge_id, attestation=SignatureEnvelopeV1(key_id="ed25519-sha256:" + "11"*32, payload_b64u="e30", signature_b64u=base64.urlsafe_b64encode(b"s"*64).rstrip(b"=").decode()))

@pytest.mark.asyncio
async def test_policy_state_challenge_requires_negotiated_current_generation():
    sessions=AgentSessionRegistry(); ws=WS(); handle=sessions.connect("h", ws)
    with pytest.raises(SessionUnavailable): await sessions.request_policy_state("h", challenge(), timeout=0.01)
    sessions.disconnect("h", handle); ws2=WS(); handle2=sessions.connect("h", ws2, control_features=frozenset({"policy_manager_v1"}))
    c=challenge(); task=asyncio.create_task(sessions.request_policy_state("h", c, timeout=1)); await asyncio.sleep(0)
    assert ws2.sent[-1].message_type is MessageType.POLICY_STATE_CHALLENGE
    assert sessions.resolve_policy_state("h", handle2, attestation(c.challenge_id)) is True
    assert await task == attestation(c.challenge_id)

@pytest.mark.asyncio
async def test_stale_generation_cannot_satisfy_current_policy_challenge():
    sessions=AgentSessionRegistry(); ws=WS(); old=sessions.connect("h", ws, control_features=frozenset({"policy_manager_v1"})); sessions.disconnect("h", old)
    ws2=WS(); current=sessions.connect("h", ws2, control_features=frozenset({"policy_manager_v1"})); c=challenge(); task=asyncio.create_task(sessions.request_policy_state("h", c, timeout=1)); await asyncio.sleep(0)
    assert sessions.resolve_policy_state("h", old, attestation(c.challenge_id)) is False
    assert sessions.resolve_policy_state("h", current, attestation(c.challenge_id)) is True
    await task


@pytest.mark.asyncio
async def test_policy_apply_waiter_is_generation_bound_and_result_is_transport_only():
    sessions=AgentSessionRegistry(); ws=WS(); handle=sessions.connect("h",ws,control_features=frozenset({"policy_manager_v1"}))
    rid=str(uuid4())
    signed=SignatureEnvelopeV1(key_id="ed25519-sha256:"+"11"*32,payload_b64u="e30",signature_b64u=base64.urlsafe_b64encode(b"s"*64).rstrip(b"=").decode())
    payload=PolicyApplyPayloadV1(request_id=rid, authorization=signed)
    task=asyncio.create_task(sessions.request_policy_apply("h",rid,payload,timeout=1)); await asyncio.sleep(0)
    assert ws.sent[-1].message_type is MessageType.POLICY_APPLY
    result=PolicyApplyResultPayloadV1(request_id=rid,status="helper_success",observed_config_digest="a"*64,runtime_config_revision=2)
    assert sessions.resolve_policy_apply("h",handle,result) is True
    assert (await task).status == "helper_success"
    # No state transition to authoritative Applied exists here; this registry only transports the hint.

@pytest.mark.asyncio
async def test_stale_session_cannot_resolve_policy_apply():
    sessions=AgentSessionRegistry(); ws=WS(); old=sessions.connect("h",ws,control_features=frozenset({"policy_manager_v1"})); sessions.disconnect("h",old)
    ws2=WS(); current=sessions.connect("h",ws2,control_features=frozenset({"policy_manager_v1"})); rid=str(uuid4())
    signed=SignatureEnvelopeV1(key_id="ed25519-sha256:"+"11"*32,payload_b64u="e30",signature_b64u=base64.urlsafe_b64encode(b"s"*64).rstrip(b"=").decode())
    task=asyncio.create_task(
        sessions.request_policy_apply(
            "h",
            rid,
            PolicyApplyPayloadV1(request_id=rid, authorization=signed),
            timeout=1,
        )
    ); await asyncio.sleep(0)
    result=PolicyApplyResultPayloadV1(request_id=rid,status="conflict",observed_config_digest="b"*64)
    assert sessions.resolve_policy_apply("h",old,result) is False
    assert sessions.resolve_policy_apply("h",current,result) is True
    await task


@pytest.mark.asyncio
async def test_runtime_config_read_is_request_id_and_generation_bound():
    sessions = AgentSessionRegistry()
    ws = WS()
    old = sessions.connect("h", ws, control_features=frozenset({"runtime_config_read_v1"}))
    task = asyncio.create_task(sessions.request_runtime_config("h", timeout=1))
    await asyncio.sleep(0)
    request_id = ws.sent[-1].payload["request_id"]
    assert ws.sent[-1].message_type is MessageType.RUNTIME_CONFIG_READ
    config = AgentConfigV1.model_validate({})
    reply = RuntimeConfigPayloadV1(request_id=request_id, config=config)
    assert sessions.disconnect("h", old) is True
    with pytest.raises(SessionUnavailable):
        await task
    current = sessions.connect("h", WS(), control_features=frozenset({"runtime_config_read_v1"}))
    assert sessions.resolve_runtime_config("h", old, reply) is False
    assert sessions.resolve_runtime_config("h", current, reply) is False


@pytest.mark.asyncio
async def test_runtime_config_save_is_request_id_and_generation_bound():
    sessions = AgentSessionRegistry(); ws = WS()
    handle = sessions.connect("h", ws, control_features=frozenset({"runtime_config_save_v1"}))
    config = AgentConfigV1.model_validate({})
    task = asyncio.create_task(sessions.save_runtime_config("h", expected_config_digest="a" * 64, config=config, timeout=1))
    await asyncio.sleep(0)
    request_id = ws.sent[-1].payload["request_id"]
    assert ws.sent[-1].message_type is MessageType.RUNTIME_CONFIG_SAVE
    reply = RuntimeConfigSaveResultPayloadV1(request_id=request_id, status="saved", observed_config_digest="b" * 64, runtime_config_revision=2)
    assert sessions.resolve_runtime_config_save("h", handle, reply)
    assert (await task).status == "saved"
