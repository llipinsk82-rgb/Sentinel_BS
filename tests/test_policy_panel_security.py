from __future__ import annotations
import os
import time
from pathlib import Path
import pytest
from sentinel_bs_hub.panel.policy_security import PolicyManagerSecuritySettings, PolicySecurityError, issue_csrf_token, verify_csrf_request

def _files(tmp_path: Path):
    owners=tmp_path/'owners.json'; owners.write_text('{"version":1,"subjects":["owner-sub"]}'); owners.chmod(0o640)
    csrf=tmp_path/'csrf.key'; csrf.write_bytes(b'c'*32); csrf.chmod(0o640)
    signing=tmp_path/'signing.key'; signing.write_bytes(b's'*32); signing.chmod(0o640)
    return owners,csrf,signing

def _settings(tmp_path):
    owners,csrf,signing=_files(tmp_path)
    return PolicyManagerSecuritySettings.from_values(mode='enabled',panel_auth_mode='cloudflare-access',public_origin='https://hub.example',owner_subjects_file=owners,csrf_secret_file=csrf,signing_key_file=signing,enforce_root_owner=False,expected_group_gid=os.getgid())

def test_enabled_requires_access_and_exact_origin(tmp_path):
    owners,csrf,signing=_files(tmp_path); common=dict(mode='enabled',owner_subjects_file=owners,csrf_secret_file=csrf,signing_key_file=signing,enforce_root_owner=False,expected_group_gid=os.getgid())
    with pytest.raises(ValueError): PolicyManagerSecuritySettings.from_values(panel_auth_mode='off',public_origin='https://hub.example',**common)
    for origin in ('http://hub.example','https://hub.example/path','https://hub.example:443','https://u@hub.example'):
        with pytest.raises(ValueError): PolicyManagerSecuritySettings.from_values(panel_auth_mode='cloudflare-access',public_origin=origin,**common)

def test_owner_membership_fail_closed(tmp_path):
    s=_settings(tmp_path); assert s.require_owner('owner-sub')=='cf-access:owner-sub'
    with pytest.raises(PolicySecurityError): s.require_owner('other-sub')


def test_owner_membership_is_available_while_policy_mutations_are_off(tmp_path):
    owners, _csrf, signing = _files(tmp_path)
    settings = PolicyManagerSecuritySettings.from_values(
        mode="off",
        owner_subjects_file=owners,
        signing_key_file=signing,
        enforce_root_owner=False,
        expected_group_gid=os.getgid(),
    )
    assert settings.require_owner("owner-sub") == "cf-access:owner-sub"
    with pytest.raises(PolicySecurityError):
        issue_csrf_token(settings, "owner-sub")


def test_csrf_exact_origin_and_subject_binding(tmp_path):
    s=_settings(tmp_path); now=int(time.time()); token=issue_csrf_token(s,'owner-sub',now=now)
    verify_csrf_request(s,subject='owner-sub',origins=[b'https://hub.example'],tokens=[token],now=now+1)
    cases=(([],[token],'owner-sub',now+1),([b'https://hub.example',b'https://hub.example'],[token],'owner-sub',now+1),([b'https://evil.example'],[token],'owner-sub',now+1),([b'https://hub.example'],[token,token],'owner-sub',now+1),([b'https://hub.example'],[token],'other-sub',now+1),([b'https://hub.example'],[token],'owner-sub',now+901))
    for origins,tokens,subject,when in cases:
        with pytest.raises(PolicySecurityError): verify_csrf_request(s,subject=subject,origins=origins,tokens=tokens,now=when)


def test_security_files_fail_closed_on_wrong_group(tmp_path):
    import os

    owners, csrf, signing = _files(tmp_path)
    with pytest.raises(ValueError, match="group"):
        PolicyManagerSecuritySettings.from_values(
            mode="enabled",
            panel_auth_mode="cloudflare-access",
            public_origin="https://hub.example",
            owner_subjects_file=owners,
            csrf_secret_file=csrf,
            signing_key_file=signing,
            enforce_root_owner=False,
            expected_group_gid=os.getgid() + 10000,
        )


def test_security_files_fail_closed_on_group_writable_parent(tmp_path):
    import os

    owners, csrf, signing = _files(tmp_path)
    tmp_path.chmod(0o770)
    with pytest.raises(ValueError, match="parent"):
        PolicyManagerSecuritySettings.from_values(
            mode="enabled",
            panel_auth_mode="cloudflare-access",
            public_origin="https://hub.example",
            owner_subjects_file=owners,
            csrf_secret_file=csrf,
            signing_key_file=signing,
            enforce_root_owner=False,
            expected_group_gid=os.getgid(),
        )


@pytest.mark.parametrize("origin", [
    "https://HUB.example",
    "HTTPS://hub.example",
    "https://hub.\texample.com",
    "https://hub.\rexample.com",
    "https://hub.\nexample.com",
    "https://bücher.example",
    "https://127.1",
    "https://0x7f000001",
    "https://0x7f.1",
    r"https://example.com\foo",
    "https://2130706433",
    "https://[0:0:0:0:0:0:0:1]",
    "https://[::ffff:127.0.0.1]",
    "https://127.000.0.1",
    "https://%68ub.example",
    "https://exa mple.com",
    "https://exa<mple.com",
    "https://exa>mple.com",
    "https://exa^mple.com",
    "https://exa|mple.com",
    "https://127.0.0x0.1",
    "https://example.127",
    "https://127.0.0x1.",
    "https://example.127.",
    "https://127.0.0.1.",
    "https://hub.example?",
    "https://hub.example#",
    "https://hub.example/?",
    "https://hub.example/#",
])
def test_policy_security_rejects_noncanonical_browser_origin(tmp_path, origin) -> None:
    owners, csrf, signing = _files(tmp_path)
    with pytest.raises(ValueError, match="public origin"):
        PolicyManagerSecuritySettings.from_values(
            mode="enabled", panel_auth_mode="cloudflare-access", public_origin=origin,
            owner_subjects_file=owners, csrf_secret_file=csrf, signing_key_file=signing,
            enforce_root_owner=False, expected_group_gid=os.getgid(),
        )
