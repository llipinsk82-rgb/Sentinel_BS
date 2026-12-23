"""Opt-in canary campaigns over the existing policy-gated Agent OTA."""
from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

from .audit import AuditEvent
from .fleet_update import FleetUpdateError, FleetUpdateItem
from .host_update import package_download
from .panel.agent_downloads import (
    trusted_publication_path,
    load_packages,
    staged_linux_archive_sha256,
    staged_windows_bundle_sha256,
)
from .update_verification import TELEMETRY_FRESHNESS, verify_update

_LOG = logging.getLogger(__name__)
_ACTOR = "hub:fleet-auto"
_RECOVERY_GRACE = timedelta(minutes=10)
_CANARY_SOAK = timedelta(seconds=15)


@dataclass(frozen=True)
class AutoFleetSettings:
    release_id: str
    canary_host_id: str
    authorized_hosts: frozenset[str]
    excluded_hosts: frozenset[str] = frozenset()

    def __post_init__(self):
        if not re.fullmatch(r"[a-f0-9]{40}", self.release_id):
            raise ValueError("automatic OTA requires the approved full release SHA")
        ids = self.authorized_hosts | self.excluded_hosts | {self.canary_host_id}
        if any(str(UUID(value)) != value for value in ids):
            raise ValueError("automatic OTA host IDs must be canonical UUIDs")
        if self.canary_host_id not in self.authorized_hosts - self.excluded_hosts:
            raise ValueError("automatic OTA canary must be authorized and cannot be excluded")


def load_auto_fleet_settings(path: Path) -> AutoFleetSettings | None:
    """Read an atomic, administrator-owned campaign approval. Absence disables OTA."""
    try:
        if not trusted_publication_path(path) or not path.is_file() or path.stat().st_size > 8192:
            return None
        raw = json.loads(path.read_text(encoding="utf-8"))
        keys = {"release_id", "canary_host_id", "authorized_hosts", "excluded_hosts"}
        if not isinstance(raw, dict) or set(raw) != keys:
            return None
        if not isinstance(raw["release_id"], str) or not isinstance(raw["canary_host_id"], str):
            return None
        ids = [raw["authorized_hosts"], raw["excluded_hosts"]]
        if any(not isinstance(group, list) or any(not isinstance(host, str) for host in group)
               for group in ids):
            return None
        return AutoFleetSettings(
            raw["release_id"], raw["canary_host_id"],
            frozenset(raw["authorized_hosts"]), frozenset(raw["excluded_hosts"]),
        )
    except (OSError, ValueError):
        return None


class AutomaticFleetUpdate:
    def __init__(self, settings, coordinator, registry, audit, tickets, root: Path, *,
                 now_fn=None, is_authorized=None):
        self.settings = settings
        self.coordinator = coordinator
        self.registry = registry
        self.audit = audit
        self.tickets = tickets
        self.root = root
        self._now = now_fn or (lambda: datetime.now(UTC))
        self._is_authorized = is_authorized or (lambda: True)
        self._verified_packages = None
        self._inner_digests: dict[str, str] = {}

    def _record(self, host_id, result, *, job_id="", **details):
        self.audit.append(AuditEvent(
            timestamp=self._now().isoformat(),
            actor=_ACTOR,
            host_id=host_id,
            operation="fleet_auto_update",
            args_summary={"release_id": self.settings.release_id, **details},
            job_id=job_id,
            result=result,
            duration_ms=0,
            correlation_id=str(uuid4()),
        ))

    def _exclude(self, host_id, reason, previous):
        if previous is None or (
            previous.result == "excluded" and previous.args_summary.get("reason") != reason
        ):
            self._record(host_id, "excluded", reason=reason)

    def _fresh_heartbeat(self, host, release):
        telemetry = host["telemetry"] or {}
        updated = host["telemetry_updated_at"]
        return (
            host["status"] == "online"
            and release is not None
            and telemetry.get("release_id") == release
            and telemetry.get("_lifecycle_confirmed_release_id") == release
            and isinstance(updated, datetime)
            and timedelta(0) <= self._now() - updated < TELEMETRY_FRESHNESS
        )

    def _canary_healthy(self, host, verified):
        return (
            host is not None
            and self._fresh_heartbeat(host, self.settings.release_id)
            and host["telemetry_updated_at"] >= datetime.fromisoformat(verified.timestamp) + _CANARY_SOAK
        )

    def _eligibility(self, host, packages):
        host_id = host["host_id"]
        telemetry = host["telemetry"] or {}
        current = telemetry.get("release_id")
        if host["status"] == "revoked":
            return "revoked", None
        if host_id in self.settings.excluded_hosts:
            return "operator_excluded", None
        if host_id not in self.settings.authorized_hosts:
            return "outside_campaign", None
        if host["status"] != "online":
            return host["status"], None
        if current == self.settings.release_id:
            return "current", None
        if "lifecycle_update" not in host["capabilities"]:
            return "ota_capability_missing", None
        if not self.coordinator.lifecycle.supports_download(host_id):
            return "verified_download_unavailable", None
        if (self.coordinator.jobs.host_has_active_jobs(host_id)
                or self.coordinator.storage.get_active_policy_apply_for_host(host_id)):
            return "busy", None
        if not self._fresh_heartbeat(host, current):
            return "heartbeat_unconfirmed", None
        os_name = str(telemetry.get("os_name") or "").casefold()
        platform = "windows" if os_name.startswith("windows") else "linux" if "linux" in os_name else None
        if platform is None or str(telemetry.get("architecture") or "").casefold() not in {"amd64", "x86_64"}:
            return "unsupported_platform", None
        package = packages.get(platform)
        if package is None:
            return "published_release_unavailable", None
        if current not in package.upgrade_from:
            return "unapproved_source_release", None
        return None, package

    async def _verified_digests(self, packages):
        if packages != self._verified_packages:
            digests = await asyncio.gather(
                asyncio.to_thread(staged_linux_archive_sha256, packages["linux"]),
                asyncio.to_thread(staged_windows_bundle_sha256, packages["windows"]),
            )
            if load_packages(self.root) != packages:
                raise ValueError("catalog changed during verification")
            self._inner_digests = dict(zip(("linux", "windows"), digests, strict=True))
            self._verified_packages = packages
        return self._inner_digests

    def _reconcile(self, attempt, host):
        """Recover an interrupted wait only from the same authorized job."""
        latest = self.coordinator.jobs.latest_lifecycle_update(attempt.host_id)
        started = datetime.fromisoformat(attempt.timestamp)
        same_attempt = (
            latest is not None and latest.actor == _ACTOR and latest.created_at >= started
            and latest.args_summary.get("release_id") == self.settings.release_id
            and latest.args_summary.get("archive_sha256") == attempt.args_summary["archive_sha256"]
            and latest.args_summary.get("verification_mode") == "local-v1"
        )
        if host is not None and same_attempt:
            verification = verify_update(host, latest, now=self._now())
            if verification.state == "verified":
                details = {key: attempt.args_summary[key] for key in
                           ("previous_release_id", "package_hashes")}
                self._record(attempt.host_id, "verified", job_id=latest.job_id, **details)
                return "progress"
        if self._now() < started + _RECOVERY_GRACE:
            return "wait"
        self._record(attempt.host_id, "failed", reason="interrupted_or_unverified",
                     job_id=latest.job_id if same_attempt else "",
                     previous_release_id=attempt.args_summary["previous_release_id"])
        return "wait"

    async def step(self):
        if self.coordinator.running:
            return "wait"
        target = self.settings.release_id
        canary = self.settings.canary_host_id
        states = self.audit.fleet_update_states(target)
        hosts = {host["host_id"]: host for host in self.registry.verification_hosts()}
        for host_id, prior in states.items():
            if prior.result == "failed":
                host = hosts.get(host_id)
                old = prior.args_summary.get("previous_release_id")
                failed_at = datetime.fromisoformat(prior.timestamp)
                if old is None or prior.args_summary.get("previous_release_healthy"):
                    return "stopped"
                if host and self._fresh_heartbeat(host, old) and host["telemetry_updated_at"] > failed_at:
                    details = {key: value for key, value in prior.args_summary.items()
                               if key != "release_id"}
                    self._record(host_id, "failed", job_id=prior.job_id,
                                 previous_release_healthy=True, **details)
                    return "stopped"
                return "stopped" if self._now() >= failed_at + _RECOVERY_GRACE else "wait"
            if prior.result == "started":
                return self._reconcile(prior, hosts.get(host_id))

        packages = load_packages(self.root)
        if not packages or any(package.release_id != target for package in packages.values()):
            self._exclude("", "approved_catalog_unavailable", states.get(""))
            return "wait"
        candidates = []
        canary_verified = canary in states and states[canary].result == "verified"
        package_hashes = {platform: package.sha256 for platform, package in packages.items()}
        if canary_verified and states[canary].args_summary["package_hashes"] != package_hashes:
            self._record("", "failed", reason="catalog_changed_after_canary")
            return "stopped"
        for host_id, host in hosts.items():
            prior = states.get(host_id)
            if prior and prior.result == "verified":
                # A verified release that later disappears is a campaign failure.
                observed = (host["telemetry"] or {}).get("release_id")
                if observed != target and self._fresh_heartbeat(host, observed):
                    self._record(host_id, "failed", reason="verified_release_lost",
                                 previous_release_id=prior.args_summary.get("previous_release_id"))
                    return "wait"
                continue
            reason, package = self._eligibility(host, packages)
            if reason == "current" and host_id != canary:
                continue
            if reason is not None:
                self._exclude(host_id, reason if reason != "current" else "canary_already_current", prior)
            elif host_id == canary or canary_verified:
                candidates.append((host_id, package))
        if canary not in hosts:
            self._exclude(canary, "canary_not_enrolled", states.get(canary))
        if not candidates or (
            canary_verified and not self._canary_healthy(hosts.get(canary), states[canary])
        ):
            return "wait"
        host_id, package = min(candidates, key=lambda candidate: candidate[0])
        try:
            digests = await self._verified_digests(packages)
        except (ValueError, OSError):
            self._record(canary, "failed", reason="published_release_integrity_failure")
            return "wait"

        item = FleetUpdateItem(host_id, target, digests[package.platform])
        previous = None

        def admit(_item):
            nonlocal previous
            current_hosts = {h["host_id"]: h for h in self.registry.verification_hosts()}
            live = current_hosts.get(host_id)
            if live is None or not self._is_authorized() or load_packages(self.root) != packages:
                return False
            reason, current_package = self._eligibility(live, packages)
            if reason or current_package != package:
                return False
            previous = live["telemetry"]["release_id"]
            if canary_verified and not self._canary_healthy(current_hosts.get(canary), states[canary]):
                return False
            self._record(host_id, "started", previous_release_id=previous,
                         archive_sha256=item.archive_sha256, package_hashes=package_hashes)
            return True

        try:
            result = await self.coordinator.rollout(
                (item,), actor=_ACTOR, poll_seconds=5, verification_timeout_seconds=570,
                admit=admit, download_provider=lambda _: package_download(package, self.tickets),
            )
        except FleetUpdateError as exc:
            latest = self.coordinator.jobs.latest_lifecycle_update(host_id)
            self._record(host_id, "failed", reason=exc.code, previous_release_id=previous,
                         job_id=latest.job_id if latest and latest.actor == _ACTOR else "")
            return "wait"
        if host_id in result.updated:
            latest = self.coordinator.jobs.latest_lifecycle_update(host_id)
            self._record(host_id, "verified", previous_release_id=previous, job_id=latest.job_id,
                         package_hashes=package_hashes)
            return "progress"
        return "wait"

async def run_automatic_fleet_updates(path, coordinator, registry, audit, tickets, root):
    # Wait for the first authenticated Agent heartbeats after startup.
    await asyncio.sleep(30)
    active_settings = None
    worker = None
    while True:
        settings = load_auto_fleet_settings(path)
        if settings != active_settings:
            active_settings = settings
            worker = None if settings is None else AutomaticFleetUpdate(
                settings, coordinator, registry, audit, tickets, root,
                is_authorized=lambda expected=settings: load_auto_fleet_settings(path) == expected,
            )
        progress = "wait"
        if worker is not None:
            try:
                progress = await worker.step()
            except Exception:
                _LOG.exception("Automatic Agent rollout paused")
                progress = "stopped"
            if progress == "stopped":
                worker = None
        await asyncio.sleep(5 if progress == "progress" else 30)
