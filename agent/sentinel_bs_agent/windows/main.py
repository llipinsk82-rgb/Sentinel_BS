from __future__ import annotations

import argparse
import getpass
import asyncio
import os
import socket
import sys
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import BinaryIO

from .. import __version__
from .config import ConfigManager
from .identity import AgentIdentityFile, load_identity, save_identity
from .runtime import AgentRuntime, enroll_once

EnrollCallable = Callable[..., Awaitable[AgentIdentityFile]]


def resolve_run_identity(identity_path: str | Path) -> AgentIdentityFile:
    identity = load_identity(identity_path)
    if identity is None:
        raise RuntimeError("agent identity missing; enroll before run")
    return identity


async def enroll_identity(
    *,
    identity_path: str | Path,
    hub_http_url: str,
    token: str,
    hostname: str,
    enroll_func: EnrollCallable = enroll_once,
) -> AgentIdentityFile:
    path = Path(identity_path)
    if load_identity(path) is not None:
        raise RuntimeError("identity already exists; rebind is a separate operation")
    if not token.strip():
        raise RuntimeError("enrollment value must not be blank")
    identity = await enroll_func(
        hub_http_url,
        token,
        hostname,
        __version__,
    )
    save_identity(path, identity)
    return identity


def _default_identity_path() -> str:
    return os.environ.get("SENTINEL_BS_IDENTITY_PATH", "/etc/sentinel-bs/identity.json")


def _default_config_path() -> str:
    return os.environ.get("SENTINEL_BS_CONFIG_PATH", "/etc/sentinel-bs/config.yaml")


def _default_hub_ws_url() -> str:
    return os.environ.get("SENTINEL_BS_HUB_WS_URL", "ws://127.0.0.1:8780/agent/ws")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel-bs-agent")
    subparsers = parser.add_subparsers(dest="command")

    run = subparsers.add_parser("run", help="uruchom enrolled agent")
    run.add_argument("--identity-path", type=Path, default=Path(_default_identity_path()))
    run.add_argument("--config-path", type=Path, default=Path(_default_config_path()))
    run.add_argument("--hub-ws-url", default=_default_hub_ws_url())

    enroll = subparsers.add_parser("enroll", help="wykonaj jednorazowy enrollment hosta")
    enroll.add_argument("--identity-path", type=Path, default=Path(_default_identity_path()))
    enroll.add_argument("--hub-http-url", required=True)
    enroll.add_argument("--hostname", default=None)
    token_group = enroll.add_mutually_exclusive_group(required=True)
    token_group.add_argument("--token-prompt", action="store_true")
    token_group.add_argument("--token", default=None)
    token_group.add_argument(
        "--token-stdin",
        action="store_true",
        help="odczytaj enrollment value z jednej linii stdin",
    )

    return parser


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    values = list(sys.argv[1:] if argv is None else argv)
    if not values:
        values = ["run"]
    return build_parser().parse_args(values)


async def _run_agent(args: argparse.Namespace) -> None:
    identity = resolve_run_identity(args.identity_path)
    runtime = AgentRuntime(
        identity=identity,
        hostname=socket.getfqdn(),
        hub_ws_url=args.hub_ws_url,
        config_manager=ConfigManager(args.config_path),
    )
    await runtime.run(asyncio.Event())


def read_enrollment_input(stream: BinaryIO) -> str:
    """Read one bounded ASCII enrollment value from a Windows stdin pipe."""
    raw = stream.readline(4097)
    if len(raw) > 4096:
        raise RuntimeError("Enrollment input exceeds maximum size")
    try:
        value = raw.decode("utf-8-sig").rstrip("\r\n")
    except UnicodeError:
        raise RuntimeError("Invalid enrollment input encoding") from None
    if not value or not value.isascii() or any(not c.isprintable() or c.isspace() for c in value):
        raise RuntimeError("Invalid enrollment input")
    return value


async def _run_enrollment(args: argparse.Namespace) -> None:
    if args.token_stdin:
        token = read_enrollment_input(sys.stdin.buffer)
    elif args.token_prompt:
        if not sys.stdin.isatty():
            raise RuntimeError("Interactive enrollment requires a console")
        token = getpass.getpass("Enrollment token: ")
    else:
        token = args.token or ""
    identity = await enroll_identity(
        identity_path=args.identity_path,
        hub_http_url=args.hub_http_url,
        token=token,
        hostname=args.hostname or socket.getfqdn(),
    )
    print(f"enrolled host_id={identity.host_id}")


def main(argv: Sequence[str] | None = None) -> None:
    args = parse_args(argv)
    try:
        if args.command == "enroll":
            asyncio.run(_run_enrollment(args))
        else:
            asyncio.run(_run_agent(args))
    except KeyboardInterrupt:
        pass
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from exc


if __name__ == "__main__":
    main()
