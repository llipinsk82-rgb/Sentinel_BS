import hashlib

import pytest
from pydantic import ValidationError

from sentinel_bs_shared.windows_config import (
    WindowsManagedConfigV1, WindowsLimitsV1, parse_windows_config_yaml,
    render_windows_config_yaml, windows_config_digest,
)
from sentinel_bs_agent.windows.policy import PolicyLimits


def test_defaults_and_frozen_models():
    config = WindowsManagedConfigV1()
    assert config.limits.model_dump() == PolicyLimits().canonical()
    assert not any(config.features.model_dump().values())
    with pytest.raises(ValidationError):
        config.agent.label = 'new'


@pytest.mark.parametrize('payload', [
    {'unknown': {}}, {'playbooks': {}}, {'security': {}},
    {'agent': {'label': ''}}, {'agent': {'label': 'a\x00'}}, {'agent': {'other': 1}},
    {'features': {'unknown': False}}, {'features': {'exec': 1}},
    {'limits': {'max_timeout_seconds': True}}, {'limits': {'job_cache_size': 0}},
    {'limits': {'other': 1}}, {'file_ops': {'other': []}},
    {'services': {'x': {'unit': 'x', 'actions': ['is-enabled']}}},
    {'services': {'x': {'unit': 'x', 'actions': []}}},
    {'services': {'x': {'unit': '', 'actions': ['status']}}},
    {'services': {'x': {'unit': 'x', 'actions': ['status'], 'privileged': 1}}},
    {'services': {'x': {'unit': 'x', 'actions': ['status'], 'extra': 1}}},
])
def test_invalid_schema(payload):
    with pytest.raises(ValidationError):
        WindowsManagedConfigV1.model_validate(payload)


@pytest.mark.parametrize('path', ['/tmp', 'relative', 'C:relative', '\\root', r'\\server\share',
    r'\\?\C:\x', 'C:\\..\\x', 'C:\\x:stream', 'C:\\trailing.', 'C:\\x\x00', 'C:\\a*'])
def test_invalid_paths(path):
    with pytest.raises(ValidationError):
        WindowsManagedConfigV1(file_ops={'paths': [{'path': path, 'access': 'rw'}]})


@pytest.mark.parametrize('commands', [
    [''], ['a\x00'], ['x.exe', 'X.EXE'], ['x', 'x.exe'],
    [r'C:\Tools\x.exe', 'c:/tools/x.EXE'], ['.\\x.exe'], ['x.ps1'],
    [{'command': 'x'}], [{'command': 'x', 'privileged': True}],
    [{'command': 'x', 'allowed_argv': []}],
    [{'command': 'x', 'allowed_subcommands': []}],
    [{'command': 'x', 'allowed_argv': [[]], 'allowed_subcommands': ['a']}],
    [{'command': 'x', 'allowed_argv': [['a\x00']]}],
    [{'command': 'x', 'allowed_subcommands': [' ']}],
    [{'command': 'x', 'allowed_argv': [[' ']]}],
    [{'command': 'x', 'allowed_argv': [[]], 'privileged': 1}],
    [{'command': 'x', 'allowed_argv': [[]], 'extra': 1}],
])
def test_invalid_commands(commands):
    with pytest.raises(ValidationError):
        WindowsManagedConfigV1(allowed_commands=commands)


@pytest.mark.parametrize('text', [
    'agent: {}\nagent: {}', 'agent: {label: a, label: b}',
    'services: {x: {unit: x, actions: [status], unit: y}}',
    'allowed_commands: [{command: x, command: y, allowed_argv: [[]]}]',
    'limits: {max_parallel_jobs: 1, max_parallel_jobs: 2}',
])
def test_duplicate_yaml_keys(text):
    with pytest.raises(ValueError, match='duplicate'):
        parse_windows_config_yaml(text)


def test_preserved_strings_and_deterministic_roundtrip():
    path = r'C:\Not Installed\żółć'
    command = r'C:\Not Installed\Tool.EXE'
    raw = dict(agent={'label': 'żółć'}, features={'ping': True, 'git': True},
        allowed_commands=[{'command': command, 'allowed_argv': [[], ['--Name', 'Value']], 'privileged': True},
                          {'command': 'sc.exe', 'allowed_subcommands': ['query', 'start']}],
        file_ops={'paths': [{'path': path, 'access': 'r'}]},
        services={'svc': {'unit': 'Service', 'actions': ['reload', 'status', 'start', 'stop', 'restart', 'is-active']}})
    config = WindowsManagedConfigV1.model_validate(raw)
    text = render_windows_config_yaml(config)
    assert text.endswith('\n') and not text.endswith('\n\n')
    assert parse_windows_config_yaml(text) == config
    assert config.file_ops.paths[0].path == path
    assert config.allowed_commands[0].command == command
    assert render_windows_config_yaml(WindowsManagedConfigV1.model_validate(dict(reversed(list(raw.items()))))) == text
    assert windows_config_digest(text) == hashlib.sha256(text.encode('utf-8')).hexdigest()
    assert windows_config_digest(text + '\n') != windows_config_digest(text)


@pytest.mark.parametrize('name', WindowsLimitsV1.model_fields)
@pytest.mark.parametrize('value', [0, -1, True, 1.5, '2'])
def test_all_limits_require_positive_integers(name, value):
    with pytest.raises(ValidationError):
        WindowsLimitsV1.model_validate({name: value})


@pytest.mark.parametrize('rule', [
    {'path': 'C:\\', 'access': 'write'},
    {'path': 'C:\\', 'access': 'r', 'extra': True},
])
def test_file_rule_schema(rule):
    with pytest.raises(ValidationError):
        WindowsManagedConfigV1(file_ops={'paths': [rule]})


def test_renderer_matches_agent_schema_without_local_file_rules():
    from sentinel_bs_agent.windows.config import ConfigManager

    config = WindowsManagedConfigV1(
        allowed_commands=['hostname.exe', {'command': 'sc.exe', 'allowed_argv': [[], ['query']]}],
        services={'svc': {'unit': 'Service', 'actions': ['reload', 'status']}},
        features={'ping': True},
    )
    import yaml
    _, capabilities, policy = ConfigManager._validate(yaml.safe_load(render_windows_config_yaml(config)))
    assert capabilities == ['ping']
    assert policy.limits.canonical() == config.limits.model_dump()
