from __future__ import annotations

import asyncio
import hashlib

from sentinel_bs_shared.protocol import WindowsRuntimeConfigV1, WindowsManagedRuntimeConfigV1
from sentinel_bs_shared.windows_config import render_windows_config_yaml

from sentinel_bs_shared.policy_control import AgentConfigV1, PolicyDocumentV1, sha256_digest

from ..policy_control import (
    PolicyControlService,
    PolicyControlUnavailable,
)
from ..sessions import SessionUnavailable
from .policy_views import (
    PolicyApplyView,
    PolicyDiffRow,
    PolicyPanelSnapshot,
    PolicyReviewView,
)


class HubPolicyPanelBackend:
    def __init__(self, service: PolicyControlService, registry) -> None:
        self.service = service
        self.registry = registry

    def _host(self, host_id: str) -> dict[str, object] | None:
        return next(
            (host for host in self.registry.public_hosts() if host.get("host_id") == host_id),
            None,
        )

    async def snapshot(
        self, host_id: str, *, allow_runtime_config: bool = False
    ) -> PolicyPanelSnapshot:
        host = self._host(host_id)
        display_name = (
            str(host.get("label") or host.get("hostname") or host_id)
            if host is not None
            else host_id
        )
        config_revision = (
            int(host.get("config_revision") or 0) or None if host is not None else None
        )
        active_apply = self.service.storage.get_active_policy_apply_for_host(host_id)
        active_reason = (
            f"Active policy apply is unresolved ({active_apply.status})"
            if active_apply is not None
            else None
        )
        try:
            state = await self.service.attest(host_id)
        except PolicyControlUnavailable:
            runtime_config = None
            if allow_runtime_config:
                sessions = getattr(self.service, "sessions", None)
                if sessions is not None:
                    try:
                        reply = await sessions.request_runtime_config(host_id)
                        runtime_config = reply.config
                    except (SessionUnavailable, TimeoutError, asyncio.TimeoutError):
                        # The regular unavailable state below deliberately reveals neither
                        # config nor session details when the authenticated exchange fails.
                        runtime_config = None
            typed = isinstance(runtime_config, WindowsManagedRuntimeConfigV1)
            if typed:
                # Manual YAML editor presentation only; transport remains typed.
                runtime_config = WindowsRuntimeConfigV1(
                    yaml_text=render_windows_config_yaml(runtime_config.config), writable=runtime_config.writable)
                config_revision = reply.runtime_config_revision
            if isinstance(runtime_config, WindowsRuntimeConfigV1):
                can_save = runtime_config.writable and active_apply is None and sessions.supports(host_id, "runtime_config_save_v1")
                return PolicyPanelSnapshot(
                    host_id=host_id, display_name=display_name, policy=None,
                    config_digest=reply.observed_config_digest if typed else hashlib.sha256(runtime_config.yaml_text.encode("utf-8")).hexdigest(),
                    config_revision=config_revision, editable=can_save,
                    read_only_reason=None if can_save else (active_reason or "Windows configuration is read only for this service account"),
                    config=runtime_config, runtime_config_unattested=True,
                )
            return PolicyPanelSnapshot(
                host_id=host_id,
                display_name=display_name,
                policy=None,
                config_digest=sha256_digest(runtime_config) if runtime_config is not None else None,
                config_revision=config_revision,
                editable=runtime_config is not None and active_apply is None,
                read_only_reason=active_reason or (None if runtime_config is not None else "Root-attested policy state is unavailable"),
                state=active_apply.status if active_apply is not None else "read_only",
                active_apply_id=getattr(active_apply, "apply_id", None),
                config=runtime_config,
                runtime_config_unattested=runtime_config is not None,
            )
        rollback_source_review_id = None
        latest_applied_lookup = getattr(
            self.service.storage, "get_latest_applied_v2_review_for_host", None
        )
        if active_apply is None and latest_applied_lookup is not None:
            latest_applied = latest_applied_lookup(host_id)
            if (
                latest_applied is not None
                and latest_applied.desired_config_digest == state.config_digest
            ):
                rollback_source_review_id = latest_applied.review_id
        return PolicyPanelSnapshot(
            host_id=host_id,
            display_name=display_name,
            policy=state.policy_document,
            config_digest=state.config_digest,
            config_revision=config_revision,
            editable=active_apply is None,
            read_only_reason=active_reason,
            state=active_apply.status if active_apply is not None else "ready",
            active_apply_id=getattr(active_apply, "apply_id", None),
            config=getattr(state, "config_document", None),
            rollback_source_review_id=rollback_source_review_id,
        )

    @staticmethod
    def _review_view(result, *, rollback_available: bool = False) -> PolicyReviewView:
        return PolicyReviewView(
            review_id=result.review_id,
            host_id=result.host_id,
            base_config_digest=result.base_config_digest,
            desired_config_digest=result.desired_config_digest,
            risk=result.risk,
            diff=tuple(
                PolicyDiffRow(
                    domain=row.domain,
                    action=row.action,
                    key=row.key,
                    before=row.before,
                    after=row.after,
                )
                for row in result.diff
            ),
            confirmation_token=result.confirmation_token,
            rollback_available=rollback_available,
        )

    async def review(
        self,
        host_id: str,
        desired: PolicyDocumentV1,
        actor: str,
    ) -> PolicyReviewView:
        result = await self.service.review(host_id, desired, actor)
        return self._review_view(result)

    async def review_config(
        self,
        host_id: str,
        desired: AgentConfigV1,
        actor: str,
    ) -> PolicyReviewView:
        result = await self.service.review_config(host_id, desired, actor)
        return self._review_view(result, rollback_available=True)

    async def review_rollback(
        self,
        host_id: str,
        source_review_id: str,
        actor: str,
    ) -> PolicyReviewView:
        result = await self.service.review_rollback(host_id, source_review_id, actor)
        return self._review_view(result, rollback_available=True)

    async def get_review(self, review_id: str) -> PolicyReviewView | None:
        result = self.service.get_review(review_id)
        if result is None:
            return None
        record = self.service.storage.get_policy_review(review_id)
        return self._review_view(
            result,
            rollback_available=(
                record is not None and getattr(record, "base_config_json", None) is not None
            ),
        )

    async def apply(
        self,
        host_id: str,
        review_id: str,
        actor: str,
        *,
        confirmation_token: str | None = None,
    ) -> PolicyApplyView:
        try:
            outcome = await self.service.apply(
                host_id,
                review_id,
                actor,
                confirmation_token=confirmation_token,
            )
        except PolicyControlUnavailable:
            return PolicyApplyView(status="failed", observed_config_digest=None)
        return PolicyApplyView(
            status=outcome.status,
            observed_config_digest=outcome.observed_config_digest,
        )


    async def acknowledge(self, host_id: str, apply_id: str, actor: str) -> bool:
        return self.service.acknowledge_reconciled_apply(host_id, apply_id, actor)
