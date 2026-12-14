"""Hub-owned desired configuration; PolicyControlService owns all signed actions.

Overrides replace only the named, complete sections below. None inherits the
profile, empty command/path tuples clear grants, and section defaults are those
of the shared V1 models. There is no recursive merge or command append syntax.
Legacy admin and super-admin retain their original grants for compatibility.
The simplified editor uses routine-admin and the corresponding platform variant.
Windows desired state uses structural models and exact YAML digests. Windows
apply/reconciliation uses authenticated typed runtime observations.

Status is the last reconciliation result: unassigned has no desired config;
pending has a changed desired digest without verification; in_sync and drifted
mean a fresh verified digest matched or differed; apply_unknown means verification
was unavailable. Effective fields retain the last verified desired revision even
while drifted or unknown. Call reconcile to refresh observations, including after
manual Policy Manager edits. No heartbeat/local revision is used here.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict

from sentinel_bs_shared.policy_control import (
    AgentConfigV1, AgentSectionV1, CommandRuleV1, FeatureSetV1, FileOpsV1,
    LimitsV1, SecurityV1, ServiceRuleV1, PlaybookV1, canonical_bytes,
)
from sentinel_bs_shared.protocol import RuntimeConfigPayloadV1, WindowsManagedRuntimeConfigV1
from sentinel_bs_shared.windows_config import (
    WindowsManagedConfigV1, WindowsAgentSectionV1, WindowsFeaturesV1,
    WindowsCommandRuleV1, Command, WindowsFileOpsV1, WindowsServiceRuleV1,
    WindowsLimitsV1, Text, render_windows_config_yaml, windows_config_digest,
)
from .fleet_profiles import _BUILTINS
from .policy_control import (
    PolicyApplyOutcome, PolicyControlService, PolicyControlUnavailable, PolicyReviewResult,
)
from .storage import SQLiteStorage
from .sessions import AgentSessionRegistry, SessionUnavailable

Profile = Literal['admin', 'super-admin', 'proxmox-admin', 'proxmox-super-admin',
                  'routine-admin', 'proxmox-routine-admin', 'custom']
Platform = Literal['linux', 'windows']
DriftStatus = Literal['unassigned', 'pending', 'in_sync', 'drifted', 'apply_unknown']


class HostOverrides(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)
    agent: AgentSectionV1 | None = None
    allowed_commands: tuple[CommandRuleV1, ...] | None = None
    file_ops: FileOpsV1 | None = None
    services: dict[str, ServiceRuleV1] | None = None
    playbooks: dict[str, PlaybookV1] | None = None
    features: FeatureSetV1 | None = None
    limits: LimitsV1 | None = None
    security: SecurityV1 | None = None


class WindowsHostOverrides(BaseModel):
    """Complete section replacements using only the Windows agent schema."""
    model_config = ConfigDict(extra='forbid', frozen=True)
    agent: WindowsAgentSectionV1 | None = None
    features: WindowsFeaturesV1 | None = None
    allowed_commands: tuple[Command | WindowsCommandRuleV1, ...] | None = None
    file_ops: WindowsFileOpsV1 | None = None
    services: dict[Text, WindowsServiceRuleV1] | None = None
    limits: WindowsLimitsV1 | None = None


def compile_config(profile: Profile, platform: Platform,
                   overrides: HostOverrides | WindowsHostOverrides | None = None) -> AgentConfigV1 | WindowsManagedConfigV1:
    if profile not in {'admin', 'super-admin', 'proxmox-admin', 'proxmox-super-admin',
                       'routine-admin', 'proxmox-routine-admin', 'custom'}:
        raise ValueError('unknown fleet profile')
    if platform not in {'linux', 'windows'}:
        raise ValueError('unknown fleet platform')
    if profile.startswith('proxmox-') and platform != 'linux':
        raise ValueError('Proxmox profiles require Linux')
    if platform == 'windows':
        if overrides is not None and not isinstance(overrides, WindowsHostOverrides):
            raise ValueError('Windows requires WindowsHostOverrides')
        if profile == 'custom':
            base = WindowsManagedConfigV1()
        elif profile == 'routine-admin':
            base = WindowsManagedConfigV1.model_validate({
                **_BUILTINS['windows'],
                'allowed_commands': [
                    'hostname.exe', 'whoami.exe', 'systeminfo.exe', 'tasklist.exe',
                    'driverquery.exe', 'netstat.exe',
                    {'command': 'ipconfig.exe', 'allowed_argv': [[], ['/all']]},
                ],
                'file_ops': {'paths': [
                    {'path': 'C:\\', 'access': 'r'},
                    {'path': 'C:\\ProgramData\\SentinelBS\\workspace', 'access': 'rw'},
                ]},
                'features': {**_BUILTINS['windows']['features'], 'git': False, 'script_run': False},
            })
        else:
            base = WindowsManagedConfigV1.model_validate(_BUILTINS['windows'])
        payload = base.model_dump(mode='json')
        if overrides is not None:
            payload.update(overrides.model_dump(mode='json', exclude_none=True))
        return WindowsManagedConfigV1.model_validate(payload)
    if isinstance(overrides, WindowsHostOverrides):
        raise ValueError('Linux requires HostOverrides')
    if profile == 'custom':
        base = AgentConfigV1()
    elif profile in ('routine-admin', 'proxmox-routine-admin'):
        bounded = {
            **_BUILTINS['linux'],
            'allowed_commands': ['hostname', 'uptime', 'free', 'df', 'id', 'ls',
                                 'stat', 'ps', 'uname', 'whoami',
                                 {'command': 'ip', 'allowed_subcommands': ['address show', 'route show', 'link show']},
                                 {'command': 'journalctl', 'allowed_subcommands': ['--no-pager']}],
            'file_ops': {'paths': [
                {'path': '/var/log', 'access': 'r'},
                {'path': '/etc/sentinel-bs/config.yaml', 'access': 'r'},
                {'path': '/srv', 'access': 'rw'},
            ]},
        }
        if profile == 'proxmox-routine-admin':
            bounded['agent'] = _BUILTINS['proxmox']['agent']
            bounded['allowed_commands'] += _BUILTINS['proxmox']['allowed_commands']
            bounded['file_ops']['paths'] += [{'path': '/etc/pve', 'access': 'r'}]
        base = AgentConfigV1.model_validate(bounded)
    else:
        base = AgentConfigV1.model_validate(
            _BUILTINS['proxmox' if profile == 'proxmox-admin' else platform]
        )
    payload = base.model_dump(mode='json')
    if profile == 'proxmox-super-admin':
        proxmox = AgentConfigV1.model_validate(_BUILTINS['proxmox'])
        payload['agent'] = proxmox.agent.model_dump(mode='json')
        payload['allowed_commands'] += [r.model_dump(mode='json') for r in proxmox.allowed_commands]
    if overrides is not None:
        payload.update(overrides.model_dump(mode='json', exclude_none=True))
    return AgentConfigV1.model_validate(payload)


@dataclass(frozen=True, slots=True)
class FleetConfigState:
    host_id: str
    profile: Profile | None = None
    platform: Platform | None = None
    overrides: HostOverrides | WindowsHostOverrides = field(default_factory=HostOverrides)
    desired_revision: int = 0
    desired_config_json: str | None = None
    desired_digest: str | None = None
    effective_revision: int | None = None
    effective_digest: str | None = None
    observed_digest: str | None = None
    attestation_digest: str | None = None
    status: DriftStatus = 'unassigned'

    @property
    def desired_config(self) -> AgentConfigV1 | WindowsManagedConfigV1 | None:
        # Return a fresh model so mutable V1 service/playbook maps cannot alter state.
        if self.desired_config_json is None:
            return None
        if self.platform == 'windows':
            return WindowsManagedConfigV1.model_validate_json(self.desired_config_json)
        return AgentConfigV1.model_validate_json(self.desired_config_json)

    def desired_yaml(self) -> str:
        config = self.desired_config
        if config is None:
            raise ValueError('host has no fleet assignment')
        if isinstance(config, WindowsManagedConfigV1):
            return render_windows_config_yaml(config)
        return yaml.safe_dump(config.model_dump(mode='json'), sort_keys=True)


class FleetConfigService:
    def __init__(self, storage: SQLiteStorage, policy_control: PolicyControlService | None = None,
                 sessions: AgentSessionRegistry | None = None):
        self.storage = storage
        self.policy_control = policy_control
        self.sessions = sessions

    def get_state(self, host_id: str) -> FleetConfigState:
        if self.storage.get_host(host_id) is None:
            raise ValueError('unknown host')
        row = self.storage.get_fleet_config(host_id)
        if row is None:
            return FleetConfigState(host_id=host_id)
        override_type = WindowsHostOverrides if row['platform'] == 'windows' else HostOverrides
        row['overrides'] = override_type.model_validate_json(row.pop('overrides_json'))
        return FleetConfigState(**row)

    def assign(self, host_id: str, profile: Profile, platform: Platform,
               overrides: HostOverrides | WindowsHostOverrides | None = None) -> FleetConfigState:
        self.get_state(host_id)
        override_type = WindowsHostOverrides if platform == 'windows' else HostOverrides
        overrides = overrides or override_type()
        compiled = compile_config(profile, platform, overrides)
        base = compile_config(profile, platform)
        # Drop explicit defaults and canonicalize command order/normalization.
        normalized = override_type.model_validate({
            name: compiled.model_dump(mode='json')[name]
            for name in override_type.model_fields
            if getattr(overrides, name) is not None
            and getattr(compiled, name) != getattr(base, name)
        })
        document = canonical_bytes(compiled)
        digest = (windows_config_digest(render_windows_config_yaml(compiled))
                  if isinstance(compiled, WindowsManagedConfigV1)
                  else hashlib.sha256(document).hexdigest())
        self.storage.assign_fleet_config(
            host_id, profile, platform, normalized.model_dump_json(),
            document.decode(), digest,
        )
        return self.get_state(host_id)

    def _require_policy_control(self, state: FleetConfigState) -> None:
        if state.platform == 'windows':
            raise PolicyControlUnavailable(
                'Windows uses runtime fleet apply, not signed policy review'
            )

        if self.policy_control is None:
            raise PolicyControlUnavailable("Policy engine unavailable")

    async def review(self, host_id: str, actor_subject: str) -> PolicyReviewResult:
        state = self.get_state(host_id)
        self._require_policy_control(state)
        config = state.desired_config
        if config is None:
            raise ValueError('host has no fleet assignment')
        return await self.policy_control.review_config(host_id, config, actor_subject)

    async def apply(self, host_id: str, review_id: str, actor_subject: str,
                    *, confirmation_token: str | None = None) -> PolicyApplyOutcome:
        state = self.get_state(host_id)
        self._require_policy_control(state)
        review = self.storage.get_policy_review(review_id)
        if (state.desired_digest is None or review is None
                or review.host_id != host_id
                or review.desired_config_digest != state.desired_digest):
            raise ValueError('review does not match fleet desired config')
        try:
            return await self.policy_control.apply(
                host_id, review_id, actor_subject, confirmation_token=confirmation_token,
            )
        finally:
            await self.reconcile(host_id)

    def _require_windows_sessions(self, host_id: str) -> AgentSessionRegistry:
        if self.sessions is None or not all(self.sessions.supports(host_id, feature) for feature in (
            'windows_managed_config_v1', 'runtime_config_save_v1', 'runtime_config_read_v1',
        )):
            raise PolicyControlUnavailable('Windows managed runtime configuration unavailable')
        return self.sessions

    async def _read_windows(self, host_id: str) -> RuntimeConfigPayloadV1:
        reply = await self._require_windows_sessions(host_id).request_runtime_config(host_id)
        if not isinstance(reply.config, WindowsManagedRuntimeConfigV1) or reply.observed_config_digest is None:
            raise PolicyControlUnavailable('Typed Windows runtime observation unavailable')
        return reply

    async def apply_windows(self, host_id: str) -> FleetConfigState:
        state = self.get_state(host_id)
        if state.platform != 'windows' or state.desired_config is None:
            raise ValueError('host has no Windows fleet assignment')
        try:
            current = await self._read_windows(host_id)
            observed = current.observed_config_digest
            if observed != state.desired_digest:
                if not current.config.writable:
                    raise PolicyControlUnavailable('Windows runtime configuration is read-only')
                result = await self._require_windows_sessions(host_id).save_runtime_config(
                    host_id, expected_config_digest=observed,
                    config=WindowsManagedRuntimeConfigV1(config=state.desired_config),
                )
                observed = result.observed_config_digest
                # Conflict/failed replies cannot establish successful apply.
                if result.status != 'saved' and observed == state.desired_digest:
                    observed = None
            self.storage.reconcile_fleet_config(host_id, state.desired_revision, observed, None)
        except (PolicyControlUnavailable, SessionUnavailable, TimeoutError):
            self.storage.reconcile_fleet_config(host_id, state.desired_revision, None, None)
            raise PolicyControlUnavailable('Windows fleet apply unavailable') from None
        return self.get_state(host_id)

    async def reconcile(self, host_id: str) -> FleetConfigState:
        state = self.get_state(host_id)
        if state.profile is None:
            return state
        if state.platform == 'windows':
            try:
                reply = await self._read_windows(host_id)
            except (PolicyControlUnavailable, SessionUnavailable, TimeoutError):
                self.storage.reconcile_fleet_config(host_id, state.desired_revision, None, None)
                raise PolicyControlUnavailable('Windows fleet reconciliation unavailable') from None
            self.storage.reconcile_fleet_config(
                host_id, state.desired_revision, reply.observed_config_digest, None,
            )
            return self.get_state(host_id)
        self._require_policy_control(state)
        try:
            verified = await self.policy_control.attest(host_id)
        except (PolicyControlUnavailable, TimeoutError):
            self.storage.reconcile_fleet_config(host_id, state.desired_revision, None, None)
        else:
            # Never accept heartbeat config_revision, dispatch results, or a caller
            # supplied digest. Only the existing Policy Manager verifies evidence.
            if verified.host_id != host_id:
                raise ValueError('attested host mismatch')
            self.storage.reconcile_fleet_config(
                host_id, state.desired_revision,
                verified.config_digest, verified.attestation_digest,
            )
        return self.get_state(host_id)
