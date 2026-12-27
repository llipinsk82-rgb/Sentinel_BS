"""Shared panel/MCP preparation for the existing lifecycle updater."""
from __future__ import annotations

import asyncio

from sentinel_bs_shared.lifecycle import LifecycleDownloadV1

from .panel.agent_downloads import staged_linux_archive_sha256, staged_windows_bundle_sha256


class HostUpdateError(ValueError):
    pass


def reported_host_platform(host: dict[str, object]) -> str | None:
    """Identify a supported platform from the Agent's reported OS name."""
    telemetry = host.get("telemetry")
    if not isinstance(telemetry, dict):
        return None
    os_name = telemetry.get("os_name")
    if not isinstance(os_name, str):
        return None
    normalized = os_name.strip().casefold()
    if normalized.startswith("windows"):
        return "windows"
    if normalized == "ubuntu" or "linux" in normalized:
        return "linux"
    return None


def host_platform(host) -> str:
    telemetry = host.get("telemetry") or {}
    return "windows" if str(telemetry.get("os_name") or "").casefold() == "windows" else "linux"


async def prepare_host_update(
    host, *, lifecycle, jobs, package_reader, tickets, source="download",
    expected_release_id=None,
):
    """Resolve and verify Hub-owned artifacts; only the panel may opt into staging."""
    if host is None:
        raise HostUpdateError("unknown_host")
    host_id = host["host_id"]
    if host.get("status") != "online":
        raise HostUpdateError("host_offline")
    if "lifecycle_update" not in (host.get("capabilities") or []):
        raise HostUpdateError("lifecycle_update_unsupported")
    platform = host_platform(host)
    package = package_reader().get(platform)
    if package is None:
        raise HostUpdateError("published_release_unavailable")
    release_id = package.release_id
    if expected_release_id is not None and release_id != expected_release_id:
        raise HostUpdateError("release_changed")
    if (host.get("telemetry") or {}).get("release_id") == release_id:
        raise HostUpdateError("host_already_current")
    if getattr(jobs, "host_has_active_jobs", lambda _: False)(host_id):
        raise HostUpdateError("host_busy")
    can_download = bool(getattr(lifecycle, "supports_download", lambda _: False)(host_id))
    if source is None:
        source = "download" if can_download else "staged"
    if source not in {"download", "staged"}:
        raise HostUpdateError("invalid_update_source")
    if (source == "download" and not can_download) or (platform == "windows" and source != "download"):
        raise HostUpdateError("host_download_unavailable")
    reader = staged_windows_bundle_sha256 if platform == "windows" else staged_linux_archive_sha256
    try:
        digest = await asyncio.to_thread(reader, package)
    except (ValueError, OSError) as exc:
        raise HostUpdateError("published_release_integrity_failure") from exc
    if package_reader().get(platform) != package:
        raise HostUpdateError("release_changed")
    kwargs = {"release_id": release_id, "archive_sha256": digest}
    if source == "download":
        kwargs["download"] = package_download(package, tickets)
    return kwargs


def package_download(package, tickets) -> LifecycleDownloadV1:
    return LifecycleDownloadV1(
        origin=package.origin, package_sha256=package.sha256, ticket=tickets.issue(package),
    )
