from __future__ import annotations
import json
import os
from pathlib import Path
from uuid import uuid4
import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sentinel_bs_agent.policy_trust import (
    PolicyApplyStateUnknownError,
    PolicyTrustError,
    apply_signed_policy,
)
from sentinel_bs_shared.policy_control import AgentConfigV1, PolicyDocumentV1, sha256_digest
from sentinel_bs_shared.policy_crypto import PolicyApplyAuthorizationV1, key_id_for_public_key, sign_model

HOST_ID="00000000-0000-0000-0000-0000000000aa"
NOW=2_000_000_000

def raw_pub(k):
    return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
def raw_priv(k):
    return k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())

def setup(tmp_path):
    root=tmp_path/'etc-sentinel'; root.mkdir(); root.chmod(0o755)
    authority=Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    attest=Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    (root/'policy-authority.pub').write_bytes(raw_pub(authority)); (root/'policy-authority.pub').chmod(0o644)
    (root/'attestation.key').write_bytes(raw_priv(attest)); (root/'attestation.key').chmod(0o600)
    (root/'host-id').write_text(HOST_ID+'\n'); (root/'host-id').chmod(0o644)
    config=root/'config.yaml'
    config.write_text('agent:\n  label: os2\nallowed_commands:\n  - hostname\nfeatures:\n  exec: true\n'); config.chmod(0o640)
    current=AgentConfigV1.model_validate(yaml.safe_load(config.read_text()))
    desired_policy=PolicyDocumentV1.model_validate({**current.policy_document().model_dump(), 'allowed_commands':['hostname','uptime']})
    desired=AgentConfigV1.model_validate({**desired_policy.model_dump(mode='json'), 'agent':current.agent.model_dump(mode='json')})
    return root, config, authority, current, desired_policy, desired

def auth(authority,current,desired_policy,desired, **overrides):
    data=dict(request_id=str(uuid4()),review_id=str(uuid4()),host_id=HOST_ID,
      authority_key_id=key_id_for_public_key(authority.public_key()), expected_config_digest=sha256_digest(current),
      desired_config_digest=sha256_digest(desired), desired_policy_document=desired_policy,
      base_attestation_digest='a'*64,issued_at=NOW-1,expires_at=NOW+30,operator_subject='owner',risk_class='no_expansion')
    data.update(overrides)
    model=PolicyApplyAuthorizationV1(**data)
    return sign_model(authority,model,key_id=key_id_for_public_key(authority.public_key())), model

def call(env,root,config,now=NOW):
    return apply_signed_policy(env,config_path=config,trust_dir=root,now=now,expected_uid=os.geteuid(),expected_gid=os.getegid())

def test_signed_apply_is_atomic_and_preserves_agent_section(tmp_path):
    root,config,key,current,policy,desired=setup(tmp_path); env,_=auth(key,current,policy,desired)
    status,digest=call(env,root,config)
    assert status=='helper_success' and digest==sha256_digest(desired)
    assert AgentConfigV1.model_validate(yaml.safe_load(config.read_text()))==desired
    assert (root/'.policy-apply-replay.json').stat().st_mode & 0o777 == 0o600

def test_rejects_bad_signature_wrong_host_expiry_and_desired_digest(tmp_path):
    root,config,key,current,policy,desired=setup(tmp_path)
    env,_=auth(key,current,policy,desired); other=Ed25519PrivateKey.generate()
    # same key id with signature bytes from another key is rejected
    bad=env.model_copy(update={'signature_b64u': sign_model(other, PolicyApplyAuthorizationV1(**{**auth(key,current,policy,desired)[1].model_dump(), 'authority_key_id':key_id_for_public_key(other.public_key())}), key_id=key_id_for_public_key(other.public_key())).signature_b64u})
    with pytest.raises(PolicyTrustError): call(bad,root,config)
    env,_=auth(key,current,policy,desired,host_id='00000000-0000-0000-0000-0000000000bb')
    with pytest.raises(PolicyTrustError,match='host'): call(env,root,config)
    env,_=auth(key,current,policy,desired,issued_at=NOW-40,expires_at=NOW-1)
    with pytest.raises(PolicyTrustError,match='expired'): call(env,root,config)
    env,_=auth(key,current,policy,desired,desired_config_digest='b'*64)
    with pytest.raises(PolicyTrustError,match='desired'): call(env,root,config)

def test_cas_conflict_preserves_bytes(tmp_path):
    root,config,key,current,policy,desired=setup(tmp_path); before=config.read_bytes()
    env,_=auth(key,current,policy,desired,expected_config_digest='c'*64)
    status,digest=call(env,root,config)
    assert status=='conflict'; assert config.read_bytes()==before; assert digest==sha256_digest(current)

def test_replay_survives_second_call(tmp_path):
    root,config,key,current,policy,desired=setup(tmp_path); env,_=auth(key,current,policy,desired)
    assert call(env,root,config)[0]=='helper_success'
    with pytest.raises(PolicyTrustError,match='replay'): call(env,root,config)

def test_symlink_config_and_ledger_fail_closed(tmp_path):
    root,config,key,current,policy,desired=setup(tmp_path); env,_=auth(key,current,policy,desired)
    real=root/'real.yaml'; config.rename(real); config.symlink_to(real)
    with pytest.raises(PolicyTrustError): call(env,root,config)
    config.unlink(); real.rename(config)
    outside=tmp_path/'ledger'; outside.write_text('[]\n'); outside.chmod(0o600)
    (root/'.policy-apply-replay.json').symlink_to(outside)
    with pytest.raises(PolicyTrustError): call(env,root,config)


def test_atomic_write_failure_preserves_previous_config(tmp_path, monkeypatch):
    import sentinel_bs_agent.policy_trust as pt
    root,config,key,current,policy,desired=setup(tmp_path); env,_=auth(key,current,policy,desired); before=config.read_bytes()
    real=pt._atomic_write_at
    def fail_config(dir_fd,name,content,**kwargs):
        if name=='config.yaml': raise PolicyTrustError('atomic policy write failed')
        return real(dir_fd,name,content,**kwargs)
    monkeypatch.setattr(pt,'_atomic_write_at',fail_config)
    with pytest.raises(PolicyTrustError): call(env,root,config)
    assert config.read_bytes()==before
    assert not (root/'.policy-apply-replay.json').exists()


def test_concurrent_same_base_serializes_to_one_success(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    root,config,key,current,policy,desired=setup(tmp_path)
    env1,_=auth(key,current,policy,desired); env2,_=auth(key,current,policy,desired)
    def run(env):
        try: return call(env,root,config)[0]
        except PolicyTrustError as exc: return str(exc)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(run,[env1,env2]))
    assert results.count('helper_success')==1
    assert results.count('conflict')==1


def test_signed_apply_renders_unrestricted_nonprivileged_commands_in_legacy_string_form(tmp_path):
    root, config, key, current, policy, desired = setup(tmp_path)
    env, _ = auth(key, current, policy, desired)

    status, digest = call(env, root, config)

    assert status == "helper_success"
    assert digest == sha256_digest(desired)
    rendered = yaml.safe_load(config.read_text(encoding="utf-8"))
    assert rendered["allowed_commands"] == ["hostname", "uptime"]
    assert AgentConfigV1.model_validate(rendered) == desired


def test_signed_apply_writes_minimal_yaml_without_changing_digest(tmp_path):
    from sentinel_bs_shared.policy_crypto import PolicyApplyAuthorizationV2

    root, config, authority, current, _, _ = setup(tmp_path)
    desired = AgentConfigV1.model_validate(
        {
            "agent": {"label": "os2"},
            "allowed_commands": ["hostname", "sudo cp"],
            "file_ops": {"paths": [{"path": "/opt", "access": "rw"}]},
            "services": {
                "sentinel-agent": {
                    "unit": "sentinel-bs-agent.service",
                    "actions": ["status"],
                    "privileged": True,
                }
            },
            "playbooks": {
                "health": {
                    "description": "Inspect health.",
                    "when": "Health is requested.",
                    "steps": ["Run hostname."],
                }
            },
        }
    )
    authorization = PolicyApplyAuthorizationV2(
        request_id=str(uuid4()),
        review_id=str(uuid4()),
        host_id=HOST_ID,
        authority_key_id=key_id_for_public_key(authority.public_key()),
        expected_config_digest=sha256_digest(current),
        desired_config_digest=sha256_digest(desired),
        desired_config_document=desired,
        base_attestation_digest="a" * 64,
        issued_at=NOW - 1,
        expires_at=NOW + 30,
        operator_subject="owner",
        risk_class="high_risk",
        confirmation_digest="44" * 32,
    )
    envelope = sign_model(
        authority,
        authorization,
        key_id=key_id_for_public_key(authority.public_key()),
    )

    status, digest = call(envelope, root, config)

    assert status == "helper_success"
    assert digest == sha256_digest(desired)
    raw = yaml.safe_load(config.read_text(encoding="utf-8"))
    assert raw["allowed_commands"] == ["hostname", "sudo cp"]
    assert "limits" not in raw
    assert "security" not in raw
    assert "features" not in raw
    reloaded = AgentConfigV1.model_validate(raw)
    assert reloaded == desired
    assert sha256_digest(reloaded) == sha256_digest(desired)


def test_replay_ledger_write_failure_after_config_commit_is_unknown(tmp_path, monkeypatch):
    import sentinel_bs_agent.policy_trust as pt

    root, config, key, current, policy, desired = setup(tmp_path)
    env, _ = auth(key, current, policy, desired)
    real = pt._atomic_write_at

    def fail_ledger(dir_fd, name, content, **kwargs):
        if name == ".policy-apply-replay.json":
            raise PolicyTrustError("atomic policy write failed")
        return real(dir_fd, name, content, **kwargs)

    monkeypatch.setattr(pt, "_atomic_write_at", fail_ledger)

    with pytest.raises(PolicyApplyStateUnknownError):
        call(env, root, config)

    rendered = AgentConfigV1.model_validate(yaml.safe_load(config.read_text()))
    assert rendered == desired
    assert not (root / ".policy-apply-replay.json").exists()


def test_directory_fsync_failure_after_config_rename_is_unknown(tmp_path, monkeypatch):
    import sentinel_bs_agent.policy_trust as pt

    root, config, key, current, policy, desired = setup(tmp_path)
    env, _ = auth(key, current, policy, desired)
    real_rename = pt.os.rename
    real_fsync = pt.os.fsync
    renamed = False

    def tracking_rename(*args, **kwargs):
        nonlocal renamed
        result = real_rename(*args, **kwargs)
        renamed = True
        return result

    def fail_directory_fsync(fd):
        if renamed:
            raise OSError("directory fsync failed after rename")
        return real_fsync(fd)

    monkeypatch.setattr(pt.os, "rename", tracking_rename)
    monkeypatch.setattr(pt.os, "fsync", fail_directory_fsync)

    with pytest.raises(PolicyApplyStateUnknownError):
        call(env, root, config)

    rendered = AgentConfigV1.model_validate(yaml.safe_load(config.read_text()))
    assert rendered == desired
    assert not (root / ".policy-apply-replay.json").exists()


def test_apply_accepts_authorization_issued_30_seconds_in_future(tmp_path) -> None:
    root, config, key, current, policy, desired = setup(tmp_path)
    env, _ = auth(
        key,
        current,
        policy,
        desired,
        issued_at=NOW + 30,
        expires_at=NOW + 60,
    )

    status, digest = call(env, root, config, now=NOW)
    assert status == "helper_success"
    assert digest == sha256_digest(desired)


def test_apply_rejects_authorization_beyond_30_second_future_skew(tmp_path) -> None:
    root, config, key, current, policy, desired = setup(tmp_path)
    env, _ = auth(
        key,
        current,
        policy,
        desired,
        issued_at=NOW + 31,
        expires_at=NOW + 61,
    )

    with pytest.raises(PolicyTrustError, match="expired"):
        call(env, root, config, now=NOW)


def test_replay_ledger_prunes_stale_entries_before_hard_limit(tmp_path) -> None:
    root, config, key, current, policy, desired = setup(tmp_path)
    env, _ = auth(key, current, policy, desired)

    ledger_path = root / ".policy-apply-replay.json"
    ledger_path.write_text(
        json.dumps([str(uuid4()) for _ in range(10_000)]) + "\n",
        encoding="ascii",
    )
    ledger_path.chmod(0o600)
    os.utime(ledger_path, (NOW - 600, NOW - 600))

    assert call(env, root, config, now=NOW)[0] == "helper_success"

    updated = AgentConfigV1.model_validate(yaml.safe_load(config.read_text(encoding="utf-8")))
    next_policy = PolicyDocumentV1.model_validate(
        {
            **updated.policy_document().model_dump(),
            "allowed_commands": ["date", "hostname", "uptime"],
        }
    )
    next_desired = AgentConfigV1.model_validate(
        {
            **next_policy.model_dump(mode="json"),
            "agent": updated.agent.model_dump(mode="json"),
        }
    )
    next_env, _ = auth(key, updated, next_policy, next_desired)

    assert call(next_env, root, config, now=NOW)[0] == "helper_success"


def test_signed_apply_v2_preserves_full_operator_config_metadata(tmp_path):
    from sentinel_bs_shared.policy_crypto import PolicyApplyAuthorizationV2

    root, config, authority, current, _, _ = setup(tmp_path)
    desired = AgentConfigV1.model_validate(
        {
            **current.model_dump(mode="json"),
            "playbooks": {
                "health": {
                    "description": "Inspect host health.",
                    "when": "Health is requested.",
                    "steps": ["Run hostname."],
                }
            },
            "security": {
                "trusted_fetch_hosts": ["github.com"],
                "file_url_timeout_seconds": 15,
            },
        }
    )
    authorization = PolicyApplyAuthorizationV2(
        request_id=str(uuid4()),
        review_id=str(uuid4()),
        host_id=HOST_ID,
        authority_key_id=key_id_for_public_key(authority.public_key()),
        expected_config_digest=sha256_digest(current),
        desired_config_digest=sha256_digest(desired),
        desired_config_document=desired,
        base_attestation_digest="a" * 64,
        issued_at=NOW - 1,
        expires_at=NOW + 30,
        operator_subject="owner",
        risk_class="no_expansion",
    )
    envelope = sign_model(
        authority,
        authorization,
        key_id=key_id_for_public_key(authority.public_key()),
    )

    status, digest = call(envelope, root, config)

    assert status == "helper_success"
    assert digest == sha256_digest(desired)
    written = AgentConfigV1.model_validate(yaml.safe_load(config.read_text(encoding="utf-8")))
    assert written == desired
    assert written.playbooks["health"].steps == ("Run hostname.",)
    assert written.security.trusted_fetch_hosts == ("github.com",)

    from sentinel_bs_agent.config import ConfigManager

    loaded = ConfigManager(config).load()
    assert loaded.policy_manager_compatible is True
    assert loaded.managed_config == desired
    assert loaded.config_digest == sha256_digest(desired)
