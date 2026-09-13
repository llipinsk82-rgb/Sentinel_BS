from __future__ import annotations

import argparse
import os
from pathlib import Path
from typing import Sequence

import uvicorn

from .app import create_app
from .enrollment import EnrollmentService
from .mcp_server import DEFAULT_MCP_ALLOWED_HOSTS, DEFAULT_MCP_ALLOWED_ORIGINS
from .storage import SQLiteStorage


def _default_db_path() -> str:
    return os.environ.get("SENTINEL_BS_DB_PATH", "/var/lib/sentinel-bs/hub.db")



def _csv_env(name: str, default: list[str]) -> list[str]:
    raw = os.environ.get(name)
    if raw is None:
        return list(default)
    return [item.strip() for item in raw.split(",") if item.strip()]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel-bs-hub")
    subparsers = parser.add_subparsers(dest="command")

    serve = subparsers.add_parser("serve", help="uruchom Hub")
    serve.add_argument(
        "--host", default=os.environ.get("SENTINEL_BS_HUB_HOST", "127.0.0.1")
    )
    serve.add_argument(
        "--port", type=int, default=int(os.environ.get("SENTINEL_BS_HUB_PORT", "8780"))
    )
    serve.add_argument("--db", default=_default_db_path())

    token = subparsers.add_parser("token", help="zarządzaj tokenami enrollment")
    token_subparsers = token.add_subparsers(dest="token_command", required=True)
    token_create = token_subparsers.add_parser("create", help="utwórz token jednorazowy")
    token_create.add_argument("--db", default=_default_db_path())
    token_create.add_argument("--ttl", type=int, default=600)

    return parser


def main(argv: Sequence[str] | None = None) -> None:
    args = build_parser().parse_args(argv)

    if args.command == "token" and args.token_command == "create":
        if args.ttl <= 0:
            raise SystemExit("--ttl must be greater than zero")
        storage = SQLiteStorage(Path(args.db))
        storage.initialize()
        token = EnrollmentService(storage).create_token(ttl_seconds=args.ttl)
        print(token)
        return

    if args.command not in {None, "serve"}:
        raise SystemExit("unsupported command")

    host = getattr(args, "host", os.environ.get("SENTINEL_BS_HUB_HOST", "127.0.0.1"))
    port = getattr(args, "port", int(os.environ.get("SENTINEL_BS_HUB_PORT", "8780")))
    db_path = Path(getattr(args, "db", _default_db_path()))
    storage = SQLiteStorage(db_path)
    storage.initialize()
    mcp_allowed_hosts = _csv_env(
        "SENTINEL_BS_MCP_ALLOWED_HOSTS", DEFAULT_MCP_ALLOWED_HOSTS
    )
    mcp_allowed_origins = _csv_env(
        "SENTINEL_BS_MCP_ALLOWED_ORIGINS", DEFAULT_MCP_ALLOWED_ORIGINS
    )
    uvicorn.run(
        create_app(
            storage=storage,
            mcp_allowed_hosts=mcp_allowed_hosts,
            mcp_allowed_origins=mcp_allowed_origins,
        ),
        host=host,
        port=port,
    )


if __name__ == "__main__":
    main()
