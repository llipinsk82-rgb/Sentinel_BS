from __future__ import annotations

import asyncio
import os
import socket

from .client import AgentClient, AgentIdentity


def main() -> None:
    host_id = os.environ.get("SENTINEL_BS_HOST_ID")
    if not host_id:
        raise SystemExit("SENTINEL_BS_HOST_ID is required")

    hub_ws_url = os.environ.get(
        "SENTINEL_BS_HUB_WS_URL",
        "ws://127.0.0.1:8780/agent/ws",
    )
    identity = AgentIdentity(host_id=host_id, hostname=socket.getfqdn())
    reply = asyncio.run(AgentClient(identity, hub_ws_url).run_once())
    print(reply.model_dump_json())


if __name__ == "__main__":
    main()
