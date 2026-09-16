import asyncio
import base64
from uuid import uuid4

import pytest

from sentinel_bs_hub.sessions import AgentSessionRegistry, SessionUnavailable
from sentinel_bs_shared.policy_crypto import SignatureEnvelopeV1
from sentinel_bs_shared.protocol import (
    Envelope, MessageType, PolicyStateAttestationPayloadV1, PolicyStateChallengePayloadV1,
)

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
