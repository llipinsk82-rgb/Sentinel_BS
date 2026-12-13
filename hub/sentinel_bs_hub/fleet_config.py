"""Hub-owned desired configuration; PolicyControlService owns all signed actions.

Overrides replace only the named, complete sections below. None inherits the
profile, empty command/path tuples clear grants, and section defaults are those
of the shared V1 models. There is no recursive merge or command append syntax.
Admin and super-admin deliberately share the existing full-administrator grants.
Windows built-ins are plain desired documents; Windows overrides and signed
operations are deferred until S3. Document digests identify Hub desired state,
not Windows LocalPolicy attestations.

Status is the last reconciliation result: unassigned has no desired config;
pending has a changed desired digest without verification; in_sync and drifted
mean a fresh verified digest matched or differed; apply_unknown means verification
was unavailable. Effective fields retain the last verified desired revision even
while drifted or unknown. Call reconcile to refresh observations, including after
manual Policy Manager edits. No heartbeat/local revision is used here.
"""
from __future__ import annotations

import json
import hashlib
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict

from sentinel_bs_shared.policy_control import (
    AgentConfigV1, AgentSectionV1, CommandRuleV1, FeatureSetV1, FileOpsV1,
    LimitsV1, SecurityV1, ServiceRuleV1, PlaybookV1, canonical_bytes,
)
from .fleet_profiles import _BUILTINS
from .policy_control import (
    PolicyApplyOutcome, PolicyControlService, PolicyControlUnavailable, PolicyReviewResult,
)
from .storage import SQLiteStorage

Profile = Literal['admin', 'super-admin', 'proxmox-admin', 'proxmox-super-admin']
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
    """Windows overrides, including Linux-only fields, are deferred until S3."""
    model_config = ConfigDict(extra='forbid', frozen=True)


def compile_config(profile: Profile, platform: Platform,
                   overrides: HostOverrides | WindowsHostOverrides | None = None) -> AgentConfigV1 | dict:
    if profile not in {'admin', 'super-admin', 'proxmox-admin', 'proxmox-super-admin'}:
        raise ValueError('unknown fleet profile')
    if platform not in {'linux', 'windows'}:
        raise ValueError('unknown fleet platform')
    if profile.startswith('proxmox-') and platform != 'linux':
        raise ValueError('Proxmox profiles require Linux')
    if platform == 'windows':
        if overrides is not None and overrides.model_dump(exclude_none=True):
            raise ValueError('Windows overrides are deferred until S3')
        return deepcopy(_BUILTINS['windows'])
    if isinstance(overrides, WindowsHostOverrides):
        raise ValueError('Linux requires HostOverrides')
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
    def desired_config(self) -> AgentConfigV1 | dict | None:
        # Return a fresh model so mutable V1 service/playbook maps cannot alter state.
        if self.desired_config_json is None:
            return None
        if self.platform == 'windows':
            return json.loads(self.desired_config_json)
        return AgentConfigV1.model_validate_json(self.desired_config_json)

    def desired_yaml(self) -> str:
        config = self.desired_config
        if config is None:
            raise ValueError('host has no fleet assignment')
        return yaml.safe_dump(config if isinstance(config, dict) else config.model_dump(mode='json'), sort_keys=True)


class FleetConfigService:
    def __init__(self, storage: SQLiteStorage, policy_control: PolicyControlService | None = None):
        self.storage = storage
        self.policy_control = policy_control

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
        overrides = overrides or HostOverrides()
        compiled = compile_config(profile, platform, overrides)
        base = compile_config(profile, platform)
        # Drop explicit defaults and canonicalize command order/normalization.
        normalized = WindowsHostOverrides() if platform == 'windows' else HostOverrides.model_validate({
            name: compiled.model_dump(mode='json')[name]
            for name in HostOverrides.model_fields
            if getattr(overrides, name) is not None
            and getattr(compiled, name) != getattr(base, name)
        })
        document = (json.dumps(compiled, sort_keys=True, separators=(',', ':'),
                               ensure_ascii=False).encode('utf-8')
                    if isinstance(compiled, dict) else canonical_bytes(compiled))
        self.storage.assign_fleet_config(
            host_id, profile, platform, normalized.model_dump_json(),
            document.decode(), hashlib.sha256(document).hexdigest(),
        )
        return self.get_state(host_id)

    def _require_policy_control(self, state: FleetConfigState) -> None:
        if state.platform == 'windows':
            raise PolicyControlUnavailable(
                'Windows signed policy review/apply/reconciliation is unavailable until S3'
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

    async def reconcile(self, host_id: str) -> FleetConfigState:
        state = self.get_state(host_id)
        if state.profile is None:
            return state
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
