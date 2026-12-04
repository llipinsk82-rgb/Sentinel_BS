from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from sentinel_bs_shared.policy_control import AgentConfigV1, PolicyDocumentV1
from sentinel_bs_shared.protocol import WindowsRuntimeConfigV1

PolicyDomain = Literal[
    "commands",
    "paths",
    "services",
    "capabilities",
    "limits",
    "playbooks",
    "security",
    "advanced",
]
POLICY_DOMAINS: tuple[PolicyDomain, ...] = (
    "commands",
    "paths",
    "services",
    "capabilities",
    "limits",
    "playbooks",
    "security",
    "advanced",
)


@dataclass(frozen=True, slots=True)
class PolicyPanelSnapshot:
    host_id: str
    display_name: str
    policy: PolicyDocumentV1 | None
    config_digest: str | None
    config_revision: int | None
    editable: bool
    read_only_reason: str | None
    state: str = "ready"
    active_apply_id: str | None = None
    config: AgentConfigV1 | WindowsRuntimeConfigV1 | None = None
    runtime_config_unattested: bool = False
    rollback_source_review_id: str | None = None

    @property
    def version_label(self) -> str:
        if self.config_digest is None:
            return "unavailable"
        return self.config_digest[:8]


@dataclass(frozen=True, slots=True)
class PolicyDiffRow:
    domain: str
    action: str
    key: str
    before: str
    after: str


@dataclass(frozen=True, slots=True)
class PolicyReviewView:
    review_id: str
    host_id: str
    base_config_digest: str
    desired_config_digest: str
    risk: Literal["no_expansion", "expands_access", "high_risk"]
    diff: tuple[PolicyDiffRow, ...]
    confirmation_token: str | None = None
    rollback_available: bool = False


@dataclass(frozen=True, slots=True)
class PolicyApplyView:
    status: str
    observed_config_digest: str | None
