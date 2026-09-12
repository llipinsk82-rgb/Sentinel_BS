from __future__ import annotations

import os

import uvicorn


def main() -> None:
    host = os.environ.get("SENTINEL_BS_HUB_HOST", "127.0.0.1")
    port = int(os.environ.get("SENTINEL_BS_HUB_PORT", "8780"))
    uvicorn.run("sentinel_bs_hub.app:create_app", factory=True, host=host, port=port)


if __name__ == "__main__":
    main()
