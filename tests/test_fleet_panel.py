from dataclasses import replace
import html
import re
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.audit import AuditLog
from sentinel_bs_hub.fleet_config import FleetConfigService
from sentinel_bs_hub.models import HostRecord
from sentinel_bs_hub.panel.config_editor import render_annotated_config
from sentinel_bs_hub.panel.routes import build_panel_app
from sentinel_bs_hub.panel.policy_security import issue_csrf_token
from sentinel_bs_hub.policy_control import PolicyControlUnavailable
from sentinel_bs_hub.storage import SQLiteStorage
from test_policy_panel_routes import (
    HOST_ID, _Backend, _Jobs, _Registry, _SubjectMiddleware, _csrf, _security,
)


def setup_panel(tmp_path, *, windows=False, os_name=None, enabled=True, subject='owner-sub', engine=True, label=None):
    storage = SQLiteStorage(tmp_path / 'fleet.db')
    storage.initialize()
    storage.create_host(HostRecord(HOST_ID, 'test.invalid', None, 'test', 'hash'))
    audit = AuditLog(storage)
    audit.initialize()
    backend = _Backend()
    policy = SimpleNamespace(review_config=AsyncMock(return_value=backend.review_value), attest=AsyncMock())
    fleet = FleetConfigService(storage, policy if engine else None)
    hosts = _Registry().public_hosts()
    if label is not None:
        hosts[0]['label'] = label
    hosts[0]['telemetry'] = {'os_name': os_name if os_name is not None else ('Windows' if windows else 'Linux')}
    app = build_panel_app(registry=SimpleNamespace(public_hosts=lambda: hosts), jobs=_Jobs(),
        audit=audit, storage=storage, policy_security=_security(tmp_path, enabled=enabled),
        policy_backend=backend if engine else None, fleet_config_service=fleet)
    client = TestClient(_SubjectMiddleware(app, subject))
    return client, fleet, backend, audit


def _api_csrf(client):
    return issue_csrf_token(client.app.app.state.policy_security, 'owner-sub')


def assign(client, **fields):
    return client.post(f'/hosts/{HOST_ID}/config/fleet', data={
        'csrf_token': _api_csrf(client), 'profile': 'admin', 'overrides_yaml': '', **fields,
    }, headers={'Origin': 'https://hub.example'}, follow_redirects=False)


def test_assignment_context_and_safe_audit_without_policy_engine(tmp_path):
    client, fleet, _, audit = setup_panel(tmp_path, engine=False)
    assert assign(client, platform='windows', overrides_yaml='agent: {label: secret-label}').status_code == 303
    state = fleet.get_state(HOST_ID)
    assert state.platform == 'linux' and state.desired_revision == 1
    for path in ('', '/edit'):
        page = client.get(f'/hosts/{HOST_ID}/config{path}')
        assert 'Fleet desired state' in page.text and state.desired_digest in page.text
        assert 'pending' in page.text and 'secret-label' in page.text
    event = audit.recent(host_id=HOST_ID)[0]
    assert event.actor == 'cf-access:owner-sub'
    assert event.args_summary == dict(profile='admin', platform='linux', desired_revision=1,
        desired_digest=state.desired_digest, status='pending', semantic_config_changed=True)
    assert 'secret-label' not in str(event)
    assert assign(client, profile='super-admin', overrides_yaml='agent: {label: secret-label}').status_code == 303
    assert audit.recent(host_id=HOST_ID)[0].args_summary['semantic_config_changed'] is False


@pytest.mark.parametrize('fields', [dict(profile='unknown'), dict(overrides_yaml='[]'),
    dict(overrides_yaml='false'), dict(overrides_yaml='unknown: private-secret'),
    dict(overrides_yaml='agent: ['), dict(overrides_yaml='limits: {max_parallel_jobs: 999}')])
def test_invalid_assignment_safe(tmp_path, fields):
    client, fleet, _, audit = setup_panel(tmp_path)
    response = assign(client, **fields)
    assert response.status_code == 422 and 'private-secret' not in response.text
    assert fleet.get_state(HOST_ID).profile is None and not audit.recent()


@pytest.mark.asyncio
async def test_windows_assignment_and_review_fail_closed(tmp_path):
    from httpx import ASGITransport, AsyncClient

    sync_client, fleet, _, _ = setup_panel(tmp_path, windows=True)
    async with AsyncClient(transport=ASGITransport(app=sync_client.app), base_url='https://hub.example') as client:
        async def windows_assign(**fields):
            page = await client.get(f'/hosts/{HOST_ID}/config/edit')
            return await client.post(f'/hosts/{HOST_ID}/config/fleet', data={
                'csrf_token': _api_csrf(sync_client), 'profile': 'admin', 'overrides_yaml': '', **fields,
            }, headers={'Origin': 'https://hub.example'}, follow_redirects=False)

        assert (await windows_assign(platform='linux')).status_code == 303
        assert fleet.get_state(HOST_ID).platform == 'windows'
        overrides = ('agent: {label: windows-owner}\nfeatures: {ping: true}\n'
                     'allowed_commands: [hostname.exe]\nservices: {}\n'
                     'file_ops: {paths: []}\nlimits: {max_parallel_jobs: 3}')
        assert (await windows_assign(overrides_yaml=overrides)).status_code == 303
        state = fleet.get_state(HOST_ID)
        assert state.desired_config.agent.label == 'windows-owner'
        assert state.desired_config.allowed_commands == ('hostname.exe',)
        assert not state.desired_config.features.exec
        for section in ('playbooks', 'security'):
            assert (await windows_assign(overrides_yaml=f'{section}: {{}}')).status_code == 422
        assert (await windows_assign(profile='proxmox-admin')).status_code == 422
        page = await client.get(f'/hosts/{HOST_ID}/config/edit')
        response = await client.post(f'/hosts/{HOST_ID}/config/fleet/review', data={
            'csrf_token': _csrf(page.text),
        }, headers={'Origin': 'https://hub.example'})
        assert response.status_code == 409 and 'runtime fleet apply' in response.text
        fleet.policy_control.review_config.assert_not_awaited()


def test_linux_review_uses_desired_and_keeps_current_editor(tmp_path):
    client, fleet, backend, _ = setup_panel(tmp_path)
    assert assign(client, overrides_yaml='agent: {label: fleet-label}').status_code == 303
    page = client.get(f'/hosts/{HOST_ID}/config/edit')
    editor = re.search(r'<textarea id="config-yaml"[^>]*>(.*?)</textarea>', page.text, re.S)
    assert html.unescape(editor.group(1)) == render_annotated_config(backend.snapshot_value.config)
    response = client.post(f'/hosts/{HOST_ID}/config/fleet/review', data={'csrf_token': _api_csrf(client)},
        headers={'Origin': 'https://hub.example'})
    assert response.status_code == 200 and f'/policy/{HOST_ID}/apply' in response.text
    fleet.policy_control.review_config.assert_awaited_once_with(HOST_ID, fleet.get_state(HOST_ID).desired_config, 'cf-access:owner-sub')
    assert backend.review_config_calls == []


@pytest.mark.parametrize('fails', [False, True])
@pytest.mark.parametrize('status,message', [('applied', 'Fresh root attestation'), ('conflict', 'Policy changed since review'), ('unknown', 'Apply outcome is unknown'), ('failed', 'Apply failed')])
def test_existing_manual_apply_reconciles_without_changing_response(tmp_path, fails, status, message):
    client, fleet, backend, _ = setup_panel(tmp_path)
    assign(client)
    fleet.policy_control.attest.return_value = SimpleNamespace(host_id=HOST_ID, config_digest='c'*64, attestation_digest='d'*64)
    if fails:
        fleet.reconcile = AsyncMock(side_effect=RuntimeError('private-secret'))
    backend.review_value = replace(backend.review_value, risk='no_expansion')
    backend.apply_value = replace(backend.apply_value, status=status)
    page = client.get(f'/hosts/{HOST_ID}/config/edit')
    response = client.post(f'/policy/{HOST_ID}/apply', data={'csrf_token': _csrf(page.text),
        'review_id': backend.review_value.review_id}, headers={'Origin': 'https://hub.example'})
    assert response.status_code == 200 and message in response.text
    if fails:
        fleet.reconcile.assert_awaited_once_with(HOST_ID)
    else:
        assert fleet.get_state(HOST_ID).status == 'drifted'


@pytest.mark.parametrize('enabled,subject', [(False, 'owner-sub'), (True, 'not-owner')])
def test_read_only_fleet_visible_and_mutation_forbidden(tmp_path, enabled, subject):
    client, fleet, _, _ = setup_panel(tmp_path, enabled=enabled, subject=subject)
    state = fleet.assign(HOST_ID, 'admin', 'linux')
    page = client.get(f'/hosts/{HOST_ID}/config/edit')
    assert state.desired_digest in page.text and 'name="overrides_yaml"' not in page.text
    response = client.post(f'/hosts/{HOST_ID}/config/fleet', data={'profile': 'admin', 'csrf_token': 'bad'}, headers={'Origin': 'https://hub.example'})
    assert response.status_code == 403


def test_assignment_requires_csrf(tmp_path):
    client, fleet, _, _ = setup_panel(tmp_path)
    assert assign(client, csrf_token='bad').status_code == 403
    assert fleet.get_state(HOST_ID).profile is None


async def test_no_engine_fails_closed(tmp_path):
    _, fleet, _, _ = setup_panel(tmp_path, engine=False)
    fleet.assign(HOST_ID, 'admin', 'linux')
    for operation in (fleet.review(HOST_ID, 'owner'), fleet.apply(HOST_ID, 'review', 'owner'), fleet.reconcile(HOST_ID)):
        with pytest.raises(PolicyControlUnavailable):
            await operation


@pytest.mark.parametrize('with_engine', [False, True])
def test_app_wires_one_fleet_service(tmp_path, with_engine):
    storage = SQLiteStorage(tmp_path / 'app.db')
    storage.initialize()
    security = replace(_security(tmp_path), mode="off") if with_engine else None
    app = create_app(storage=storage, policy_security=security)
    fleet = app.state.fleet_config_service
    assert (fleet.policy_control is not None) is with_engine
    assert fleet.storage is storage and fleet.policy_control is app.state.policy_service
    assert fleet.sessions is app.state.sessions
    panel = next(route.app for route in app.routes if getattr(route, 'path', None) == '/panel')
    assert panel.state.fleet_config_service is fleet


def test_fleet_review_respects_existing_read_only_policy_state(tmp_path):
    client, fleet, backend, _ = setup_panel(tmp_path)
    assign(client)
    backend.snapshot_value = replace(backend.snapshot_value, editable=False)
    page = client.get(f'/hosts/{HOST_ID}/config/edit')
    response = client.post(f'/hosts/{HOST_ID}/config/fleet/review', data={'csrf_token': _api_csrf(client)},
        headers={'Origin': 'https://hub.example'})
    assert response.status_code == 409
    fleet.policy_control.review_config.assert_not_awaited()


def test_fleet_review_unavailable_without_engine(tmp_path):
    client, fleet, _, _ = setup_panel(tmp_path, engine=False)
    assign(client)
    page = client.get(f'/hosts/{HOST_ID}/config/edit')
    response = client.post(f'/hosts/{HOST_ID}/config/fleet/review', data={'csrf_token': _api_csrf(client)},
        headers={'Origin': 'https://hub.example'})
    assert response.status_code == 503

def test_unknown_platform_is_visible_but_assignment_fails_closed(tmp_path):
    client, fleet, _, _ = setup_panel(tmp_path, os_name='Plan9')
    page = client.get(f'/hosts/{HOST_ID}/config/edit')
    assert page.status_code == 200
    assert 'Fleet desired state' in page.text
    assert 'unknown' in page.text
    assert 'Save desired state' not in page.text
    response = assign(client)
    assert response.status_code == 409
    assert fleet.get_state(HOST_ID).profile is None


@pytest.mark.parametrize('outcome,code', [('desired', 303), ('mismatch', 409), ('unavailable', 503)])
def test_windows_fleet_apply_route_and_button(tmp_path, outcome, code):
    from sentinel_bs_shared.protocol import WindowsManagedRuntimeConfigV1
    client, fleet, _, audit = setup_panel(tmp_path, windows=True)
    assert assign(client, overrides_yaml='agent: {label: private-label}').status_code == 303
    desired = fleet.get_state(HOST_ID)
    fleet.sessions = SimpleNamespace(supports=lambda host, feature: outcome != 'unavailable',
        request_runtime_config=AsyncMock(return_value=SimpleNamespace(
            config=WindowsManagedRuntimeConfigV1(config=desired.desired_config, writable=True),
            observed_config_digest=desired.desired_digest if outcome == 'desired' else 'a'*64)),
        save_runtime_config=AsyncMock(return_value=SimpleNamespace(status='conflict', observed_config_digest='b'*64)))
    page = client.get(f'/hosts/{HOST_ID}/config/edit')
    assert 'Apply saved desired state' not in page.text
    assert 'name="overrides_yaml"' not in page.text
    assert page.text.count('name="desired_config_yaml"') == 1
    response = client.post(f'/hosts/{HOST_ID}/config/fleet/apply',
        data={'csrf_token': _csrf(page.text)}, headers={'Origin': 'https://hub.example'}, follow_redirects=False)
    assert response.status_code == code
    event = audit.recent(host_id=HOST_ID)[0]
    assert event.operation == 'fleet_config_windows_apply'
    assert event.actor == 'cf-access:owner-sub'
    assert 'private-label' not in str(event)


@pytest.mark.parametrize('enabled,subject,csrf', [(False, 'owner-sub', True), (True, 'not-owner', True), (True, 'owner-sub', False)])
def test_windows_apply_requires_owner_and_csrf(tmp_path, enabled, subject, csrf):
    client, fleet, _, audit = setup_panel(tmp_path, windows=True, enabled=enabled, subject=subject)
    fleet.assign(HOST_ID, 'admin', 'windows')
    fleet.apply_windows = AsyncMock()
    page = client.get(f'/hosts/{HOST_ID}/config/edit')
    response = client.post(f'/hosts/{HOST_ID}/config/fleet/apply',
        data={'csrf_token': _csrf(page.text) if csrf and enabled and subject == 'owner-sub' else 'bad'},
        headers={'Origin': 'https://hub.example'})
    assert response.status_code == 403
    fleet.apply_windows.assert_not_awaited()
    assert not audit.recent()

@pytest.mark.parametrize("label,expect_proxmox", [("os2", False), ("proxmox", True)])
def test_editor_chooses_host_specific_template_without_extra_options(tmp_path, label, expect_proxmox):
    import yaml
    client, fleet, backend, _ = setup_panel(tmp_path, label=label)
    page = client.get(f'/hosts/{HOST_ID}/config/edit')
    select = re.search(r'<select id="editor-profile"[^>]*>(.*?)</select>', page.text, re.S).group(1)
    assert re.findall(r'<option value="([^"]+)"', select) == ["custom", "admin", "superadmin"]
    admin = yaml.safe_load(html.unescape(re.search(r'<option value="admin" data-editor-yaml="([^"]*)"', select, re.S).group(1)))
    commands = {x if isinstance(x, str) else x['command'] for x in admin['allowed_commands']}
    assert ("qm" in commands and "pct" in commands) == expect_proxmox
    assert "bash" not in commands
    assert fleet.get_state(HOST_ID).profile is None
