from __future__ import annotations

import argparse
import asyncio
import os
import socket
import sys
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path

from . import __version__
from .config import ConfigManager
from .identity import AgentIdentityFile, load_identity, save_identity
from .policy_trust import (
    clear_pending_trusted_enrollment,
    finalize_root_trust,
    load_pending_trusted_enrollment,
    prepare_host_attestation_key,
    save_pending_trusted_enrollment,
)
from .runtime import (
    AgentRuntime,
    TrustedEnrollmentResult,
    TrustMigrationResult,
    enroll_once,
    enroll_root_trusted_once,
    migrate_root_trust_once,
)

EnrollCallable = Callable[..., Awaitable[AgentIdentityFile]]
TrustedEnrollCallable = Callable[..., Awaitable[TrustedEnrollmentResult]]
TrustMigrationCallable = Callable[..., Awaitable[TrustMigrationResult]]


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
    policy_trust_dir: str | Path | None = None,
    trusted_enroll_func: TrustedEnrollCallable = enroll_root_trusted_once,
) -> AgentIdentityFile:
    path = Path(identity_path)
    if load_identity(path) is not None:
        raise RuntimeError("identity already exists; rebind is a separate operation")
    if not token.strip():
        raise RuntimeError("enrollment value must not be blank")

    if policy_trust_dir is None:
        identity = await enroll_func(
            hub_http_url,
            token,
            hostname,
            __version__,
        )
        save_identity(path, identity)
        return identity

    if os.geteuid() != 0:
        raise RuntimeError("policy trust bootstrap requires root")
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("policy trust bootstrap requires verified HTTPS")
    trust_dir = Path(policy_trust_dir)
    attestation_public_key, attestation_key_id = prepare_host_attestation_key(
        trust_dir,
        expected_uid=0,
        expected_gid=0,
    )
    pending = load_pending_trusted_enrollment(
        trust_dir,
        expected_uid=0,
        expected_gid=0,
    )
    if pending is not None:
        identity = AgentIdentityFile(pending.host_id, pending.credential)
        finalize_root_trust(
            trust_dir,
            host_id=pending.host_id,
            authority_public_key=pending.authority_public_key,
            expected_uid=0,
            expected_gid=0,
        )
        save_identity(path, identity)
        clear_pending_trusted_enrollment(trust_dir, expected_uid=0)
        return identity

    trusted = await trusted_enroll_func(
        hub_http_url,
        token,
        hostname,
        __version__,
        attestation_public_key=attestation_public_key,
        attestation_key_id=attestation_key_id,
    )
    save_pending_trusted_enrollment(
        trust_dir,
        host_id=trusted.identity.host_id,
        credential=trusted.identity.credential,
        authority_public_key=trusted.authority_public_key,
        attestation_key_id=attestation_key_id,
        expected_uid=0,
        expected_gid=0,
    )
    finalize_root_trust(
        trust_dir,
        host_id=trusted.identity.host_id,
        authority_public_key=trusted.authority_public_key,
        expected_uid=0,
        expected_gid=0,
    )
    save_identity(path, trusted.identity)
    clear_pending_trusted_enrollment(trust_dir, expected_uid=0)
    return trusted.identity


async def migrate_root_trust(
    *,
    hub_http_url: str,
    token: str,
    host_id: str,
    policy_trust_dir: str | Path,
    migrate_func: TrustMigrationCallable = migrate_root_trust_once,
) -> None:
    if os.geteuid() != 0:
        raise RuntimeError("policy trust migration requires root")
    if not token.strip():
        raise RuntimeError("migration token must not be blank")
    if not hub_http_url.startswith("https://"):
        raise RuntimeError("policy trust migration requires verified HTTPS")
    trust_dir = Path(policy_trust_dir)
    attestation_public_key, attestation_key_id = prepare_host_attestation_key(
        trust_dir,
        expected_uid=0,
        expected_gid=0,
    )
    migrated = await migrate_func(
        hub_http_url,
        token,
        host_id,
        attestation_public_key=attestation_public_key,
        attestation_key_id=attestation_key_id,
    )
    finalize_root_trust(
        trust_dir,
        host_id=host_id,
        authority_public_key=migrated.authority_public_key,
        expected_uid=0,
        expected_gid=0,
    )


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
    enroll.add_argument(
        "--policy-trust-dir",
        type=Path,
        default=None,
        help="root-only explicit Policy Manager trust bootstrap directory",
    )
    token_group = enroll.add_mutually_exclusive_group(required=True)
    token_group.add_argument("--token", default=None)
    token_group.add_argument(
        "--token-stdin",
        action="store_true",
        help="odczytaj enrollment value z jednej linii stdin",
    )

    trust_migrate = subparsers.add_parser(
        "trust-migrate",
        help="root-only bootstrap Policy Manager trust for an existing host",
    )
    trust_migrate.add_argument("--hub-http-url", required=True)
    trust_migrate.add_argument("--host-id", required=True)
    trust_migrate.add_argument(
        "--policy-trust-dir",
        type=Path,
        default=Path("/etc/sentinel-bs"),
    )
    migration_token = trust_migrate.add_mutually_exclusive_group(required=True)
    migration_token.add_argument("--token", default=None)
    migration_token.add_argument("--token-stdin", action="store_true")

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


async def _run_enrollment(args: argparse.Namespace) -> None:
    if args.token_stdin:
        token = sys.stdin.readline().rstrip("\r\n")
    else:
        token = args.token or ""
    identity = await enroll_identity(
        identity_path=args.identity_path,
        hub_http_url=args.hub_http_url,
        token=token,
        hostname=args.hostname or socket.getfqdn(),
        policy_trust_dir=args.policy_trust_dir,
    )
    print(f"enrolled host_id={identity.host_id}")


async def _run_trust_migration(args: argparse.Namespace) -> None:
    if args.token_stdin:
        token = sys.stdin.readline().rstrip("\r\n")
    else:
        token = args.token or ""
    await migrate_root_trust(
        hub_http_url=args.hub_http_url,
        token=token,
        host_id=args.host_id,
        policy_trust_dir=args.policy_trust_dir,
    )
    print(f"trust migrated host_id={args.host_id}")


def main(argv: Sequence[str] | None = None) -> None:
    args = parse_args(argv)
    try:
        if args.command == "enroll":
            asyncio.run(_run_enrollment(args))
        elif args.command == "trust-migrate":
            asyncio.run(_run_trust_migration(args))
        else:
            asyncio.run(_run_agent(args))
    except KeyboardInterrupt:
        pass
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from exc


if __name__ == "__main__":
    main()
