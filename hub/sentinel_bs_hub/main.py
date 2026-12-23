from __future__ import annotations

import argparse
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Sequence
from uuid import uuid4

import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .app import create_app
from .audit import AuditEvent, AuditLog, safe_args_summary
from .authority_keys import AuthorityKeyError, PolicyAuthorityKeyStore
from .authority_rotation import AuthorityRotationError, AuthorityRotationService
from .auto_fleet_update import AutoFleetSettings
from .bms_telemetry import BmsFleetSettings, BmsTelemetrySettings
from .cloudflare_access import CloudflareAccessVerifier
from .enrollment import EnrollmentError, EnrollmentService
from .mcp_server import DEFAULT_MCP_ALLOWED_HOSTS, DEFAULT_MCP_ALLOWED_ORIGINS
from .mcp_oauth import JWTBearerVerifier
from .panel.auth import PanelAuthSettings
from .panel.policy_security import PolicyManagerSecuritySettings
from .public_auth import DEFAULT_INTERNAL_CIDRS, PublicAuthSettings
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
    serve.add_argument(
        "--enable-local-inventory", action="store_true",
        help="enable diagnostic inventory for direct loopback requests",
    )

    token = subparsers.add_parser("token", help="zarządzaj tokenami enrollment")
    token_subparsers = token.add_subparsers(dest="token_command", required=True)
    token_create = token_subparsers.add_parser("create", help="utwórz token jednorazowy")
    token_create.add_argument("--db", default=_default_db_path())
    token_create.add_argument("--ttl", type=int, default=600)

    trust_migrate = token_subparsers.add_parser(
        "trust-migrate",
        help="utwórz host-scoped token migracji zaufania",
    )
    trust_migrate.add_argument("--db", default=_default_db_path())
    trust_migrate.add_argument("--host-id", required=True)
    trust_migrate.add_argument("--ttl", type=int, default=600)
    trust_migrate.add_argument(
        "--signing-key-file",
        default=os.environ.get(
            "SENTINEL_BS_POLICY_SIGNING_KEY_FILE",
            "/etc/sentinel-bs/policy-signing.seed",
        ),
    )

    credential_recover = token_subparsers.add_parser(
        "credential-recover",
        help="utwórz host-scoped token odzyskania credentialu",
    )
    credential_recover.add_argument("--db", default=_default_db_path())
    credential_recover.add_argument("--host-id", required=True)
    credential_recover.add_argument("--ttl", type=int, default=600)

    attestation_rotate = token_subparsers.add_parser(
        "attestation-rotate",
        help="utwórz host-scoped token rotacji klucza attestation",
    )
    attestation_rotate.add_argument("--db", default=_default_db_path())
    attestation_rotate.add_argument("--host-id", required=True)
    attestation_rotate.add_argument("--ttl", type=int, default=600)

    authority_rotate = token_subparsers.add_parser(
        "authority-rotate",
        help="utwórz host-scoped token rotacji policy authority",
    )
    authority_rotate.add_argument("--db", default=_default_db_path())
    authority_rotate.add_argument("--host-id", required=True)
    authority_rotate.add_argument("--ttl", type=int, default=600)
    authority_rotate.add_argument(
        "--signing-key-file",
        default=os.environ.get(
            "SENTINEL_BS_POLICY_SIGNING_KEY_FILE",
            "/etc/sentinel-bs/policy-signing.seed",
        ),
    )

    authority_campaign = subparsers.add_parser(
        "authority-campaign",
        help="zarządzaj staged policy-authority campaign",
    )
    authority_campaign_subparsers = authority_campaign.add_subparsers(
        dest="authority_campaign_command",
        required=True,
    )
    for command_name in ("stage", "promote"):
        command = authority_campaign_subparsers.add_parser(command_name)
        command.add_argument("--db", default=_default_db_path())
        command.add_argument(
            "--signing-key-file",
            default=os.environ.get(
                "SENTINEL_BS_POLICY_SIGNING_KEY_FILE",
                "/etc/sentinel-bs/policy-signing.seed",
            ),
        )
    retire_previous = authority_campaign_subparsers.add_parser("retire-previous")
    retire_previous.add_argument("--db", default=_default_db_path())
    retire_previous.add_argument(
        "--signing-key-file",
        default=os.environ.get(
            "SENTINEL_BS_POLICY_SIGNING_KEY_FILE",
            "/etc/sentinel-bs/policy-signing.seed",
        ),
    )
    retire_previous.add_argument("--previous-key-id", required=True)

    return parser


def _require_authority_root() -> None:
    if os.geteuid() != 0:
        raise SystemExit("authority trust operations require root")


def _print_json(value: dict[str, object]) -> None:
    print(json.dumps(value, sort_keys=True, separators=(",", ":")))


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

    if args.command == "token" and args.token_command == "trust-migrate":
        storage = SQLiteStorage(Path(args.db))
        storage.initialize()
        seed = Path(args.signing_key_file).read_bytes()
        authority_private_key = Ed25519PrivateKey.from_private_bytes(seed)
        authority_public_key = authority_private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        token = EnrollmentService(
            storage,
            authority_public_key=authority_public_key,
        ).create_trust_migration_token(args.host_id, ttl_seconds=args.ttl)
        print(token)
        return

    if args.command == "token" and args.token_command == "credential-recover":
        storage = SQLiteStorage(Path(args.db))
        storage.initialize()
        try:
            token = EnrollmentService(storage).create_credential_recovery_token(
                args.host_id,
                ttl_seconds=args.ttl,
            )
        except EnrollmentError as exc:
            raise SystemExit(str(exc)) from exc
        print(token)
        return

    if args.command == "token" and args.token_command == "attestation-rotate":
        storage = SQLiteStorage(Path(args.db))
        storage.initialize()
        try:
            token = EnrollmentService(storage).create_attestation_rotation_token(
                args.host_id,
                ttl_seconds=args.ttl,
            )
        except EnrollmentError as exc:
            raise SystemExit(str(exc)) from exc
        print(token)
        return

    if args.command == "token" and args.token_command == "authority-rotate":
        _require_authority_root()
        storage = SQLiteStorage(Path(args.db))
        storage.initialize()
        key_store = PolicyAuthorityKeyStore(Path(args.signing_key_file))
        try:
            _current_public, current_key_id = key_store.current_public_binding()
            if storage.get_authority_campaign_state() is None:
                storage.ensure_authority_state(current_key_id)
            service = AuthorityRotationService(
                storage,
                authority_keyring_provider=lambda: key_store.load(storage),
            )
            token = service.create_token(args.host_id, ttl_seconds=args.ttl)
        except (AuthorityKeyError, AuthorityRotationError, ValueError) as exc:
            raise SystemExit(str(exc)) from exc
        print(token)
        return

    if args.command == "authority-campaign":
        _require_authority_root()
        storage = SQLiteStorage(Path(args.db))
        storage.initialize()
        key_store = PolicyAuthorityKeyStore(Path(args.signing_key_file))
        try:
            if args.authority_campaign_command == "stage":
                _current_public, current_key_id = key_store.current_public_binding()
                state = storage.get_authority_campaign_state()
                if state is None:
                    state = storage.ensure_authority_state(current_key_id)
                if state.campaign_id is None:
                    if state.canonical_key_id != current_key_id:
                        raise AuthorityKeyError(
                            "authority files require promotion normalization"
                        )
                    target_public, target_key_id = key_store.stage_or_adopt_next_seed()
                    state = storage.stage_authority_campaign(
                        str(uuid4()),
                        target_key_id,
                        target_public,
                        state.canonical_generation + 1,
                        datetime.now(UTC),
                    )
                else:
                    if state.canonical_key_id != current_key_id:
                        raise AuthorityKeyError("authority keyring does not match campaign")
                    key_store.load(storage)
                assert state.campaign_id is not None
                assert state.target_key_id is not None
                assert state.target_generation is not None
                _print_json(
                    {
                        "campaign_id": state.campaign_id,
                        "current_key_id": state.canonical_key_id,
                        "current_generation": state.canonical_generation,
                        "target_key_id": state.target_key_id,
                        "target_generation": state.target_generation,
                    }
                )
                return

            if args.authority_campaign_command == "promote":
                state = storage.get_authority_campaign_state()
                if state is None:
                    _current_public, current_key_id = key_store.current_public_binding()
                    state = storage.ensure_authority_state(current_key_id)
                old_key_id: str | None = None
                if state.campaign_id is not None:
                    old_key_id = state.canonical_key_id
                    old_generation = state.canonical_generation
                    campaign_id = state.campaign_id
                    audit = AuditLog(storage)
                    audit.initialize()

                    def audit_promotion(connection, promoted_state) -> None:
                        audit.append_in_transaction(
                            connection,
                            AuditEvent(
                                timestamp=datetime.now(UTC).isoformat(),
                                actor="hub-root-cli",
                                host_id="*",
                                operation="trust_rotate_authority_promote",
                                args_summary=safe_args_summary(
                                    "trust_rotate_authority_promote",
                                    {
                                        "rotation_id": campaign_id,
                                        "expected_generation": old_generation,
                                        "target_generation": promoted_state.canonical_generation,
                                        "old_key_id": old_key_id,
                                        "new_key_id": promoted_state.canonical_key_id,
                                    },
                                ),
                                job_id=f"lifecycle-{uuid4()}",
                                result="success",
                                duration_ms=0,
                                correlation_id=campaign_id,
                            ),
                        )

                    promoted = storage.promote_authority_campaign(
                        campaign_id,
                        datetime.now(UTC),
                        audit_callback=audit_promotion,
                    )
                    if promoted is None:
                        raise AuthorityKeyError("authority campaign promotion blocked")
                    state = promoted
                else:
                    current_binding = key_store.current_public_binding()
                    previous_binding = key_store.previous_public_binding()
                    if current_binding[1] != state.canonical_key_id:
                        old_key_id = current_binding[1]
                    elif previous_binding is not None:
                        old_key_id = previous_binding[1]

                key_store.finalize_promoted_files(state.canonical_key_id)
                previous_binding = key_store.previous_public_binding()
                if old_key_id is None and previous_binding is not None:
                    old_key_id = previous_binding[1]
                if old_key_id is None:
                    raise AuthorityKeyError("authority previous key unavailable")
                _print_json(
                    {
                        "current_key_id": state.canonical_key_id,
                        "current_generation": state.canonical_generation,
                        "previous_key_id": old_key_id,
                    }
                )
                return

            if args.authority_campaign_command == "retire-previous":
                key_store.retire_previous(storage, args.previous_key_id)
                _print_json({"retired_previous_key_id": args.previous_key_id})
                return
        except (AuthorityKeyError, ValueError) as exc:
            raise SystemExit(str(exc)) from exc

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
    public_auth_settings = PublicAuthSettings.from_values(
        mode=os.environ.get("SENTINEL_BS_MCP_PUBLIC_AUTH", "off"),
        trusted_internal_cidrs=os.environ.get(
            "SENTINEL_BS_MCP_TRUSTED_INTERNAL_CIDRS", DEFAULT_INTERNAL_CIDRS
        ),
        trusted_proxy_cidrs=os.environ.get(
            "SENTINEL_BS_MCP_TRUSTED_PROXY_CIDRS", ""
        ),
        team_domain=os.environ.get("SENTINEL_BS_CF_ACCESS_TEAM_DOMAIN"),
        audience=os.environ.get("SENTINEL_BS_CF_ACCESS_AUD"),
        oauth_issuer_url=os.environ.get("SENTINEL_BS_MCP_OAUTH_ISSUER"),
        oauth_resource_url=os.environ.get("SENTINEL_BS_MCP_OAUTH_RESOURCE_URL"),
        oauth_jwks_uri=os.environ.get("SENTINEL_BS_MCP_OAUTH_JWKS_URI"),
        oauth_scopes=os.environ.get("SENTINEL_BS_MCP_OAUTH_SCOPES", ""),
    )
    access_verifier = None
    oauth_verifier = None
    if public_auth_settings.mode == "cloudflare-access":
        assert public_auth_settings.team_domain is not None
        assert public_auth_settings.audience is not None
        access_verifier = CloudflareAccessVerifier(
            team_domain=public_auth_settings.team_domain,
            audience=public_auth_settings.audience,
        )
    elif public_auth_settings.mode == "oauth":
        assert public_auth_settings.oauth_issuer_url is not None
        assert public_auth_settings.oauth_resource_url is not None
        assert public_auth_settings.oauth_jwks_uri is not None
        oauth_verifier = JWTBearerVerifier(
            issuer_url=public_auth_settings.oauth_issuer_url,
            audience=public_auth_settings.oauth_resource_url,
            jwks_uri=public_auth_settings.oauth_jwks_uri,
        )

    panel_auth_settings = PanelAuthSettings.from_values(
        mode=os.environ.get("SENTINEL_BS_PANEL_AUTH_MODE", "off"),
        trusted_proxy_cidrs=os.environ.get("SENTINEL_BS_PANEL_TRUSTED_PROXY_CIDRS", ""),
        team_domain=os.environ.get("SENTINEL_BS_PANEL_CF_TEAM_DOMAIN"),
        audience=os.environ.get("SENTINEL_BS_PANEL_CF_ACCESS_AUD"),
    )
    if (
        public_auth_settings.mode == "cloudflare-access"
        and panel_auth_settings.mode == "cloudflare-access"
        and public_auth_settings.audience == panel_auth_settings.audience
    ):
        raise ValueError("MCP and panel Cloudflare Access audience values must differ")

    panel_access_verifier = None
    if panel_auth_settings.mode == "cloudflare-access":
        assert panel_auth_settings.team_domain is not None
        assert panel_auth_settings.audience is not None
        panel_access_verifier = CloudflareAccessVerifier(
            team_domain=panel_auth_settings.team_domain,
            audience=panel_auth_settings.audience,
        )

    policy_security = PolicyManagerSecuritySettings.from_values(
        mode=os.environ.get("SENTINEL_BS_POLICY_MANAGER_MODE", "off"),
        panel_auth_mode=panel_auth_settings.mode,
        public_origin=os.environ.get("SENTINEL_BS_PANEL_PUBLIC_ORIGIN"),
        owner_subjects_file=os.environ.get("SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE"),
        csrf_secret_file=os.environ.get("SENTINEL_BS_PANEL_CSRF_SECRET_FILE"),
        signing_key_file=os.environ.get("SENTINEL_BS_POLICY_SIGNING_KEY_FILE"),
    )

    auto_release = os.environ.get("SENTINEL_BS_AUTO_OTA_RELEASE", "")
    auto_canary = os.environ.get("SENTINEL_BS_AUTO_OTA_CANARY", "")
    auto_exclusions = _csv_env("SENTINEL_BS_AUTO_OTA_EXCLUDE", [])

    uvicorn.run(
        create_app(
            auto_fleet_settings=(
                AutoFleetSettings(auto_release, auto_canary, frozenset(auto_exclusions))
                if auto_release or auto_canary or auto_exclusions else None
            ),
            storage=storage,
            bms_telemetry_settings=BmsTelemetrySettings.from_values(
                os.environ.get("SENTINEL_BS_BMS_TELEMETRY_TOKEN_SHA256", ""),
                os.environ.get("SENTINEL_BS_BMS_TELEMETRY_HOST_IDS", ""),
            ),
            bms_fleet_settings=BmsFleetSettings.from_value(
                os.environ.get("SENTINEL_BS_BMS_FLEET_TOKEN_SHA256", ""),
            ),
            enable_local_inventory=getattr(args, "enable_local_inventory", False),
            mcp_allowed_hosts=mcp_allowed_hosts,
            mcp_allowed_origins=mcp_allowed_origins,
            public_auth_settings=public_auth_settings,
            access_verifier=access_verifier,
            oauth_verifier=oauth_verifier,
            panel_auth_settings=panel_auth_settings,
            panel_access_verifier=panel_access_verifier,
            policy_security=policy_security,
            project_memory_retention_days=int(os.environ.get("SENTINEL_BS_PROJECT_MEMORY_RETENTION_DAYS", "90")),
            project_runner_sync=True,
        ),
        host=host,
        port=port,
        proxy_headers=False,
        ws_ping_interval=20.0,
        ws_ping_timeout=20.0,
    )


if __name__ == "__main__":
    main()
