from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from sentinel_bs_shared.protocol import CapabilitiesUpdatePayload, HeartbeatPayload, HelloPayload

from .models import HostRecord, HostStatus
from .storage import SQLiteStorage


_TERMINAL_HOST_STATUSES = frozenset({HostStatus.DISABLED, HostStatus.REVOKED})


class HostRegistry:
    def __init__(
        self,
        storage: SQLiteStorage,
        reconnect_grace_seconds: int = 10,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self.storage = storage
        self.reconnect_grace_seconds = reconnect_grace_seconds
        self._now = now_fn or (lambda: datetime.now(UTC))
        self._reconnect_deadlines: dict[str, datetime] = {}
        self._reset_transient_statuses()

    def _reset_transient_statuses(self) -> None:
        for host in self.storage.list_hosts():
            if host.status in {HostStatus.ONLINE, HostStatus.RECONNECTING}:
                self.storage.set_host_status(host.host_id, HostStatus.OFFLINE)

    def mark_online(self, host_id: str, hello: HelloPayload) -> None:
        host = self.storage.get_host(host_id)
        if host is None:
            raise KeyError(host_id)
        if host.status in _TERMINAL_HOST_STATUSES:
            raise PermissionError("host lifecycle state denies connection")
        now = self._now()
        self.storage.update_host_runtime(
            host_id,
            hostname=hello.hostname,
            label=host.label,
            agent_version=hello.agent_version,
            last_seen_at=now,
            capabilities=hello.capabilities,
            capabilities_hash=hello.capabilities_hash,
            config_revision=hello.config_revision,
        )
        if hello.telemetry is not None:
            self.storage.update_host_telemetry(
                host_id,
                telemetry=hello.telemetry.model_dump(mode="json"),
                updated_at=now,
            )
        elif host.telemetry_updated_at is not None and "_lifecycle_confirmed_release_id" in (host.telemetry or {}):
            # Heartbeat evidence from a previous connection must not qualify
            # this session for unattended OTA.
            telemetry = dict(host.telemetry)
            telemetry.pop("_lifecycle_confirmed_release_id")
            self.storage.update_host_telemetry(
                host_id, telemetry=telemetry, updated_at=host.telemetry_updated_at,
            )
        self.storage.set_host_status(host_id, HostStatus.ONLINE)
        self._reconnect_deadlines.pop(host_id, None)

    def heartbeat(self, host_id: str, payload: HeartbeatPayload | None = None) -> None:
        host = self.storage.get_host(host_id)
        if host is None:
            raise KeyError(host_id)
        if host.status in _TERMINAL_HOST_STATUSES:
            raise PermissionError("host lifecycle state denies heartbeat")
        now = self._now()
        self.storage.touch_host(host_id, now)
        if payload is not None and payload.telemetry is not None:
            telemetry = payload.telemetry.model_dump(mode="json")
            release_id = telemetry.get("release_id")
            if isinstance(release_id, str):
                # Internal Hub evidence: new OTA Agents release the local rollback
                # guard before their maintenance loop can emit this heartbeat.
                # HELLO telemetry never receives this marker.
                telemetry["_lifecycle_confirmed_release_id"] = release_id
            self.storage.update_host_telemetry(
                host_id,
                telemetry=telemetry,
                updated_at=now,
            )

    def update_capabilities(
        self, host_id: str, update: CapabilitiesUpdatePayload
    ) -> None:
        host = self.storage.get_host(host_id)
        if host is None:
            raise KeyError(host_id)
        if host.status in _TERMINAL_HOST_STATUSES:
            raise PermissionError("host lifecycle state denies capabilities update")
        self.storage.update_host_capabilities(
            host_id,
            label=update.label,
            capabilities=update.capabilities,
            capabilities_hash=update.capabilities_hash,
            config_revision=update.config_revision,
            last_seen_at=self._now(),
        )

    def mark_reconnecting(self, host_id: str) -> None:
        host = self.storage.get_host(host_id)
        if host is None:
            return
        if host.status in _TERMINAL_HOST_STATUSES:
            self._reconnect_deadlines.pop(host_id, None)
            return
        self.storage.set_host_status(host_id, HostStatus.RECONNECTING)
        self._reconnect_deadlines[host_id] = self._now() + timedelta(
            seconds=self.reconnect_grace_seconds
        )

    def expire_reconnecting(self) -> None:
        now = self._now()
        for host_id, deadline in list(self._reconnect_deadlines.items()):
            if now < deadline:
                continue
            host = self.storage.get_host(host_id)
            if host is not None and host.status is HostStatus.RECONNECTING:
                self.storage.set_host_status(host_id, HostStatus.OFFLINE)
            self._reconnect_deadlines.pop(host_id, None)

    def public_hosts(self) -> list[dict[str, object]]:
        self.expire_reconnecting()
        return [self._public_host(host) for host in self.storage.list_hosts()]

    def verification_hosts(self) -> list[dict[str, object]]:
        self.expire_reconnecting()
        return [self._verification_host(host) for host in self.storage.list_hosts()]

    @staticmethod
    def _verification_host(host: HostRecord) -> dict[str, object]:
        return {
            "host_id": host.host_id,
            "hostname": host.hostname,
            "label": host.label,
            "agent_version": host.agent_version,
            "status": host.status.value,
            "last_seen_at": host.last_seen_at,
            "capabilities": host.capabilities,
            "capabilities_hash": host.capabilities_hash,
            "config_revision": host.config_revision,
            "telemetry": host.telemetry,
            "telemetry_updated_at": host.telemetry_updated_at,
        }

    @classmethod
    def _public_host(cls, host: HostRecord) -> dict[str, object]:
        public = cls._verification_host(host)
        telemetry = public.get("telemetry")
        if isinstance(telemetry, dict):
            public["telemetry"] = {
                key: value
                for key, value in telemetry.items()
                if not key.startswith("_")
            }
        return public
