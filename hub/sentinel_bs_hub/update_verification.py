"""An installer result is not evidence of a healthy reconnected agent."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
import re
from typing import Mapping

from .jobs import JobRecord, JobStatus, FINAL_JOB_STATUSES

RECONNECT_GRACE = timedelta(seconds=120)
TELEMETRY_FRESHNESS = timedelta(seconds=60)


@dataclass(frozen=True, slots=True)
class UpdateVerification:
    state: str
    detail: str
    target: str | None


def verify_update(host: Mapping[str, object], job: JobRecord | None, *,
                  now: datetime) -> UpdateVerification:
    if job is None:
        return UpdateVerification("none", "No recorded lifecycle update", None)
    if job.host_id != host.get("host_id") or job.operation != "lifecycle_update":
        return UpdateVerification("unknown", "Update record does not match host", None)
    target = job.args_summary.get("release_id")
    if not isinstance(target, str) or re.fullmatch(r"[0-9a-f]{40}", target) is None:
        return UpdateVerification("unknown", "Target release unavailable", None)
    if job.status not in FINAL_JOB_STATUSES:
        return UpdateVerification("pending", "Update in progress", target)
    if job.status != JobStatus.SUCCESS:
        return UpdateVerification("failed", "Update did not report success", target)
    telemetry = host.get("telemetry")
    updated = host.get("telemetry_updated_at")
    observed = telemetry.get("release_id") if isinstance(telemetry, dict) else None
    confirmed = (
        telemetry.get("_lifecycle_confirmed_release_id")
        if isinstance(telemetry, dict)
        else None
    )
    local_confirmation_required = (
        job.args_summary.get("verification_mode") == "local-v1"
    )
    # Hub timestamps, not the agent clock. Ignore pre-install telemetry.
    post_install = isinstance(updated, datetime) and job.updated_at < updated <= now
    current = post_install and now - updated < TELEMETRY_FRESHNESS
    if post_install and observed == target:
        locally_confirmed = (
            not local_confirmation_required or confirmed == target
        )
        if (
            locally_confirmed
            and current
            and host.get("status") == "online"
        ):
            detail = (
                "Target release and local rollback guard confirmed by fresh telemetry"
                if local_confirmation_required
                else "Target release confirmed by fresh telemetry"
            )
            return UpdateVerification("verified", detail, target)
        if locally_confirmed:
            return UpdateVerification(
                "not_current",
                "Target release was observed; host health is not current",
                target,
            )
        if now - job.updated_at < RECONNECT_GRACE:
            return UpdateVerification(
                "awaiting",
                "Target release observed; awaiting local rollback-guard confirmation",
                target,
            )
        return UpdateVerification(
            "unconfirmed",
            "Target release observed without local rollback-guard confirmation",
            target,
        )
    if now - job.updated_at < RECONNECT_GRACE:
        return UpdateVerification("awaiting", "Installer succeeded; awaiting target release telemetry", target)
    if current and host.get("status") == "online" and isinstance(observed, str):
        return UpdateVerification("mismatch", "Agent reports a different release after update", target)
    return UpdateVerification("unconfirmed", "Installer succeeded; target release not confirmed", target)
