from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import yaml
from pydantic import ValidationError

from sentinel_bs_hub.fleet_config import FleetConfigService, HostOverrides, WindowsHostOverrides, compile_config
from sentinel_bs_hub.models import HostRecord
from sentinel_bs_hub.policy_control import PolicyControlUnavailable
from sentinel_bs_hub.storage import SQLiteStorage
from sentinel_bs_shared.policy_control import AgentConfigV1, PathRuleV1, sha256_digest
from sentinel_bs_shared.windows_config import WindowsManagedConfigV1, parse_windows_config_yaml, windows_config_digest


@pytest.mark.parametrize('profile,platform,example', [
    ('admin', 'linux', 'linux-admin'), ('super-admin', 'linux', 'linux-admin'),
    ('admin', 'windows', 'windows-admin'), ('super-admin', 'windows', 'windows-admin'),
    ('proxmox-admin', 'linux', 'proxmox'),
])
def test_builtin_parity(profile, platform, example):
    path = Path(__file__).parents[1] / 'config' / 'examples' / f'{example}.yaml'
    raw = yaml.safe_load(path.read_text())
    expected = (WindowsManagedConfigV1 if platform == 'windows' else AgentConfigV1).model_validate(raw)
    assert compile_config(profile, platform) == expected


def test_proxmox_super_admin_composes_administrator_semantics():
    bounded = compile_config('proxmox-admin', 'linux')
    assert all(rule.allowed_subcommands for rule in bounded.allowed_commands)
    assert all(rule.access == 'r' for rule in bounded.file_ops.paths)
    elevated = compile_config('proxmox-super-admin', 'linux')
    admin = compile_config('admin', 'linux')
    assert set(elevated.allowed_commands) == set(admin.allowed_commands + bounded.allowed_commands)
    assert elevated.file_ops == admin.file_ops
    assert elevated.features == admin.features


def test_overrides_replace_sections_and_canonicalize():
    a = compile_config('admin', 'linux', HostOverrides(allowed_commands=['uptime', 'hostname']))
    b = compile_config('admin', 'linux', HostOverrides(allowed_commands=['hostname', 'uptime']))
    assert sha256_digest(a) == sha256_digest(b)
    assert len(a.allowed_commands) == 2
    cleared = compile_config('admin', 'linux', HostOverrides(allowed_commands=[]))
    assert cleared.allowed_commands == ()
    assert cleared.features == compile_config('admin', 'linux').features


@pytest.mark.parametrize('payload', [
    {'unknown': True}, {'limits': {'max_parallel_jobs': 65}},
    {'features': {'exec': 1}}, {'file_ops': {'paths': [{'path': '../x', 'access': 'rw'}]}},
])
def test_bad_overrides(payload):
    with pytest.raises(ValidationError):
        HostOverrides.model_validate(payload)


def test_bad_profiles_and_duplicate_commands():
    for profile, platform in [('missing', 'linux'), ('admin', 'other'), ('proxmox-admin', 'windows')]:
        with pytest.raises(ValueError):
            compile_config(profile, platform)
    with pytest.raises(ValidationError):
        compile_config('admin', 'linux', HostOverrides(allowed_commands=['id', 'id']))


@pytest.fixture
def fleet(tmp_path):
    storage = SQLiteStorage(tmp_path / 'hub.db')
    storage.initialize()
    storage.create_host(HostRecord('h', 'test.invalid', None, 'test', 'test-hash', config_revision=999))
    policy = SimpleNamespace(attest=AsyncMock(), review_config=AsyncMock(), apply=AsyncMock())
    return FleetConfigService(storage, policy)


def test_revision_normalization_and_restart(fleet):
    assert fleet.get_state('h').status == 'unassigned'
    first = fleet.assign('h', 'admin', 'linux')
    assert first.desired_revision == 1
    assert first.effective_revision is None
    assert fleet.assign('h', 'super-admin', 'linux').desired_revision == 1
    explicit = HostOverrides(features=first.desired_config.features)
    assert fleet.assign('h', 'admin', 'linux', explicit).overrides == HostOverrides()
    changed = fleet.assign('h', 'admin', 'linux', HostOverrides(agent={'label': ' node '}))
    assert changed.desired_revision == 2
    assert changed.overrides.agent.label == 'node'
    assert fleet.assign('h', 'admin', 'linux').desired_revision == 3
    fleet.storage.initialize()
    restarted = FleetConfigService(SQLiteStorage(fleet.storage.path), fleet.policy_control)
    assert restarted.get_state('h') == fleet.get_state('h')
    assert AgentConfigV1.model_validate(yaml.safe_load(changed.desired_yaml())) == changed.desired_config
    with pytest.raises(ValueError):
        fleet.assign('missing', 'admin', 'linux')


@pytest.mark.asyncio
async def test_authoritative_only_effective_and_drift(fleet):
    state = fleet.assign('h', 'admin', 'linux')
    fleet.policy_control.attest.side_effect = PolicyControlUnavailable('offline')
    unknown = await fleet.reconcile('h')
    assert unknown.status == 'apply_unknown'
    assert unknown.effective_revision is None
    fleet.policy_control.attest.side_effect = None
    fleet.policy_control.attest.return_value = SimpleNamespace(
        host_id='h', config_digest=state.desired_digest, attestation_digest='verified-evidence')
    synced = await fleet.reconcile('h')
    assert synced.status == 'in_sync'
    assert synced.effective_revision == 1
    assert synced.effective_digest == state.desired_digest
    fleet.assign('h', 'proxmox-admin', 'linux')
    drifted = await fleet.reconcile('h')
    assert drifted.status == 'drifted'
    assert drifted.effective_revision == 1
    fleet.policy_control.attest.side_effect = PolicyControlUnavailable('offline')
    assert (await fleet.reconcile('h')).effective_revision == 1
    fleet.storage.initialize()
    assert fleet.get_state('h').effective_digest == state.desired_digest


@pytest.mark.asyncio
async def test_review_delegates_and_stale_review_rejected(fleet):
    state = fleet.assign('h', 'admin', 'linux')
    await fleet.review('h', 'owner')
    fleet.policy_control.review_config.assert_awaited_once_with('h', state.desired_config, 'owner')
    with pytest.raises(ValueError):
        await fleet.apply('h', 'missing', 'owner')
    fleet.policy_control.apply.assert_not_awaited()


@pytest.mark.asyncio
async def test_concurrent_assignment_does_not_consume_old_observation(fleet):
    original = fleet.assign('h', 'admin', 'linux')
    async def attest(host_id):
        fleet.assign('h', 'proxmox-admin', 'linux')
        return SimpleNamespace(host_id=host_id, config_digest=original.desired_digest,
                               attestation_digest='verified')
    fleet.policy_control.attest.side_effect = attest
    state = await fleet.reconcile('h')
    assert state.desired_revision == 2
    assert state.status == 'pending'
    assert state.effective_revision is None


@pytest.mark.parametrize('path', ['C:\\', 'C:\\Windows\\System32', 'C:/Windows', r'\\server\share', 'C:relative', 'C:\\..\\escape', 'C:\\file:stream', 'C:\\trailing.'])
def test_windows_path_rejection(path):
    with pytest.raises(ValidationError):
        PathRuleV1(path=path, access='r')


@pytest.mark.asyncio
async def test_apply_delegates_but_dispatch_never_advances_effective(fleet, monkeypatch):
    state = fleet.assign('h', 'admin', 'linux')
    monkeypatch.setattr(fleet.storage, 'get_policy_review', lambda _: SimpleNamespace(
        host_id='h', desired_config_digest=state.desired_digest))
    fleet.policy_control.apply.return_value = SimpleNamespace(status='applied')
    fleet.policy_control.attest.side_effect = PolicyControlUnavailable('unverified')
    result = await fleet.apply('h', 'review', 'owner', confirmation_token='confirmation')
    assert result.status == 'applied'
    fleet.policy_control.apply.assert_awaited_once_with(
        'h', 'review', 'owner', confirmation_token='confirmation')
    assert fleet.get_state('h').effective_revision is None
    assert fleet.get_state('h').status == 'apply_unknown'
    fleet.assign('h', 'proxmox-admin', 'linux')
    with pytest.raises(ValueError):
        await fleet.apply('h', 'review', 'owner')


@pytest.mark.asyncio
async def test_windows_without_sessions_fails_closed(fleet):
    state = fleet.assign('h', 'admin', 'windows')
    assert state.desired_revision == 1
    assert state.status == 'pending'
    assert state.desired_config.file_ops.paths[0].path == 'C:\\'
    assert parse_windows_config_yaml(state.desired_yaml()) == state.desired_config
    assert state.desired_digest == windows_config_digest(state.desired_yaml())
    assert fleet.assign('h', 'super-admin', 'windows').desired_revision == 1
    fleet.storage.initialize()
    restarted = FleetConfigService(SQLiteStorage(fleet.storage.path), fleet.policy_control)
    assert restarted.get_state('h') == fleet.get_state('h')
    fleet.policy_control.attest.return_value = SimpleNamespace(
        host_id='h', config_digest=state.desired_digest, attestation_digest='fake')
    for operation in (fleet.review('h', 'owner'), fleet.apply('h', 'review', 'owner'),
                      fleet.reconcile('h')):
        with pytest.raises(PolicyControlUnavailable, match='Windows'):
            await operation
    fleet.policy_control.attest.assert_not_awaited()
    fleet.policy_control.review_config.assert_not_awaited()
    fleet.policy_control.apply.assert_not_awaited()
    assert fleet.get_state('h').effective_revision is None
    assert fleet.get_state('h').status == 'apply_unknown'


@pytest.mark.parametrize('section', ['playbooks', 'security', 'unknown'])
def test_windows_unknown_overrides(section):
    with pytest.raises(ValidationError):
        WindowsHostOverrides.model_validate({section: {}})
    with pytest.raises(ValueError, match='WindowsHostOverrides'):
        compile_config('admin', 'windows', HostOverrides())


def test_windows_section_replacement_and_stability(fleet):
    first = fleet.assign('h', 'admin', 'windows')
    explicit = WindowsHostOverrides.model_validate(first.desired_config.model_dump())
    same = fleet.assign('h', 'super-admin', 'windows', explicit)
    assert same.desired_revision == 1
    assert same.overrides == WindowsHostOverrides()
    overrides = WindowsHostOverrides(features={'ping': True}, allowed_commands=['whoami.exe', 'hostname.exe'],
        services={}, file_ops={'paths': []}, agent={'label': 'żółć'}, limits={'max_parallel_jobs': 3})
    changed = fleet.assign('h', 'admin', 'windows', overrides)
    assert changed.desired_revision == 2
    assert not changed.desired_config.features.exec
    assert changed.desired_config.services == {}
    assert changed.desired_config.file_ops.paths == ()
    assert changed.desired_digest == windows_config_digest(changed.desired_yaml())
    reordered = overrides.model_copy(update={'allowed_commands': tuple(reversed(overrides.allowed_commands))})
    assert fleet.assign('h', 'admin', 'windows', reordered).desired_revision == 2
    assert fleet.get_state('h').desired_config == changed.desired_config


def test_services_and_playbooks_replace_sections():
    config = compile_config('admin', 'linux', HostOverrides(
        services={'custom': {'unit': 'custom.service', 'actions': ['status']}},
        playbooks={'inspect': {'description': 'Inspect', 'when': 'Requested',
                              'steps': ['hostname']}},
    ))
    assert set(config.services) == {'custom'}
    assert set(config.playbooks) == {'inspect'}
    assert compile_config('admin', 'linux', HostOverrides(services={})).services == {}


@pytest.mark.asyncio
@pytest.mark.parametrize('profile', ['admin', 'proxmox-admin', 'proxmox-super-admin'])
async def test_linux_profiles_review_and_reconcile(fleet, profile):
    state = fleet.assign('h', profile, 'linux')
    await fleet.review('h', 'owner')
    fleet.policy_control.review_config.assert_awaited_once_with('h', state.desired_config, 'owner')
    fleet.policy_control.attest.return_value = SimpleNamespace(
        host_id='h', config_digest=state.desired_digest, attestation_digest='verified')
    assert (await fleet.reconcile('h')).status == 'in_sync'


def test_fleet_host_delete_cascades(fleet):
    fleet.assign('h', 'admin', 'windows')
    with fleet.storage.connect() as connection:
        connection.execute('DELETE FROM hosts WHERE host_id=?', ('h',))
    assert fleet.storage.get_fleet_config('h') is None


@pytest.mark.asyncio
async def test_platform_change_clears_previous_platform_evidence(fleet):
    state = fleet.assign('h', 'admin', 'linux')
    fleet.policy_control.attest.return_value = SimpleNamespace(
        host_id='h', config_digest=state.desired_digest, attestation_digest='verified')
    await fleet.reconcile('h')
    windows = fleet.assign('h', 'admin', 'windows')
    assert windows.desired_revision == 2
    assert windows.effective_revision is None
    assert windows.effective_digest is None
    assert windows.observed_digest is None
    assert windows.attestation_digest is None
    fleet.storage.reconcile_fleet_config('h', 1, state.desired_digest, 'stale')
    assert fleet.get_state('h').status == 'pending'


@pytest.fixture
def windows_fleet(fleet):
    from sentinel_bs_shared.protocol import WindowsManagedRuntimeConfigV1
    state = fleet.assign('h', 'admin', 'windows')
    fleet.sessions = SimpleNamespace(
        supports=lambda host, feature: True,
        request_runtime_config=AsyncMock(return_value=SimpleNamespace(
            config=WindowsManagedRuntimeConfigV1(config=state.desired_config, writable=True),
            observed_config_digest=state.desired_digest, runtime_config_revision=999)),
        save_runtime_config=AsyncMock(),
    )
    return fleet


async def test_windows_already_desired_no_write(windows_fleet):
    fleet = windows_fleet
    state = await fleet.apply_windows('h')
    assert state.status == 'in_sync' and state.effective_revision == 1
    assert state.attestation_digest is None
    fleet.sessions.save_runtime_config.assert_not_awaited()
    fleet.policy_control.attest.assert_not_awaited()


@pytest.mark.parametrize('status,digest,expected', [
    ('saved', 'desired', 'in_sync'), ('saved', 'other', 'drifted'),
    ('saved', None, 'apply_unknown'), ('conflict', 'other', 'drifted'),
    ('conflict', 'desired', 'apply_unknown'), ('failed', 'desired', 'apply_unknown'),
])
async def test_windows_cas_apply(windows_fleet, status, digest, expected):
    from sentinel_bs_shared.protocol import WindowsManagedRuntimeConfigV1
    fleet = windows_fleet
    desired = fleet.get_state('h')
    fleet.sessions.request_runtime_config.return_value.observed_config_digest = 'a' * 64
    fleet.sessions.save_runtime_config.return_value = SimpleNamespace(
        status=status, observed_config_digest=desired.desired_digest if digest == 'desired' else ('b'*64 if digest else None),
        runtime_config_revision=999)
    state = await fleet.apply_windows('h')
    fleet.sessions.save_runtime_config.assert_awaited_once_with('h', expected_config_digest='a'*64,
        config=WindowsManagedRuntimeConfigV1(config=desired.desired_config))
    assert state.status == expected
    assert state.effective_revision == (1 if expected == 'in_sync' else None)


@pytest.mark.parametrize('missing', ['windows_managed_config_v1', 'runtime_config_save_v1'])
async def test_windows_legacy_unavailable(windows_fleet, missing):
    fleet = windows_fleet
    fleet.sessions.supports = lambda host, feature: feature != missing
    for operation in (fleet.apply_windows('h'), fleet.reconcile('h')):
        with pytest.raises(PolicyControlUnavailable):
            await operation
    assert fleet.get_state('h').status == 'apply_unknown'
    fleet.sessions.request_runtime_config.assert_not_awaited()
    fleet.sessions.save_runtime_config.assert_not_awaited()


async def test_windows_reconcile_mismatch_and_revision_guard(windows_fleet):
    fleet = windows_fleet
    await fleet.reconcile('h')
    fleet.sessions.request_runtime_config.return_value.observed_config_digest = 'b'*64
    state = await fleet.reconcile('h')
    assert state.status == 'drifted' and state.effective_revision == 1
    fleet.sessions.save_runtime_config.assert_not_awaited()
    async def read(host_id):
        fleet.assign('h', 'admin', 'windows', WindowsHostOverrides(agent={'label': 'new'}))
        return fleet.sessions.request_runtime_config.return_value
    fleet.sessions.request_runtime_config.side_effect = read
    assert (await fleet.reconcile('h')).status == 'pending'


@pytest.mark.parametrize('failure', ['untyped', 'timeout', 'read_only'])
async def test_windows_unverified_or_read_only_never_writes(windows_fleet, failure):
    fleet = windows_fleet
    reply = fleet.sessions.request_runtime_config.return_value
    if failure == 'untyped':
        reply.config = compile_config('admin', 'linux')
    elif failure == 'timeout':
        fleet.sessions.request_runtime_config.side_effect = TimeoutError
    else:
        reply.config = reply.config.model_copy(update={'writable': False})
        reply.observed_config_digest = 'a'*64
    with pytest.raises(PolicyControlUnavailable):
        await fleet.apply_windows('h')
    assert fleet.get_state('h').status == 'apply_unknown'
    assert fleet.get_state('h').effective_revision is None
    fleet.sessions.save_runtime_config.assert_not_awaited()
