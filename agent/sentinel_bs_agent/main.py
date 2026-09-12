from __future__ import annotations

import asyncio
import os
import socket
from pathlib import Path

from . import __version__
from .config import ConfigManager
from .runtime import AgentRuntime, ensure_identity


async def _run() -> None:
    hostname = socket.getfqdn()
    identity_path = Path(
        os.environ.get("SENTINEL_BS_IDENTITY_PATH", "/etc/sentinel-bs/identity.json")
    )
    config_path = Path(
        os.environ.get("SENTINEL_BS_CONFIG_PATH", "/etc/sentinel-bs/config.yaml")
    )
    hub_http_url = os.environ.get(
        "SENTINEL_BS_HUB_HTTP_URL", "http://127.0.0.1:8780"
    )
    hub_ws_url = os.environ.get(
        "SENTINEL_BS_HUB_WS_URL", "ws://127.0.0.1:8780/agent/ws"
    )
    enrollment_token = os.environ.get("SENTINEL_BS_ENROLLMENT_TOKEN")

    identity = await ensure_identity(
        identity_path,
        hub_http_url=hub_http_url,
        enrollment_token=enrollment_token,
        hostname=hostname,
        agent_version=__version__,
    )
    runtime = AgentRuntime(
        identity=identity,
        hostname=hostname,
        hub_ws_url=hub_ws_url,
        config_manager=ConfigManager(config_path),
    )
    await runtime.run(asyncio.Event())


def main() -> None:
    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
