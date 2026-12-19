import os
import shutil
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

from tools.install import (
    InstallError,
    build_parser,
    configure_hub,
    install_release,
    rollback_release,
    upgrade_release,
)
from sentinel_bs_agent.identity import AgentIdentityFile, load_identity, save_identity
from tools.sentinel_bs_release import verify_manifest, write_manifest

ROOT = Path(__file__).resolve().parents[1]


def _release(tmp_path: Path, release_id: str) -> Path:
    source = tmp_path / f"source-{release_id[:6]}"
    (source / "runtime/bin").mkdir(parents=True)
    (source / "wheelhouse").mkdir()
    (source / "systemd").mkdir()
    runtime = source / "runtime/bin/python3.12"
    runtime.write_text("fixture-runtime", encoding="utf-8")
    runtime.chmod(0o755)
    (source / "wheelhouse/sentinel_bs.whl").write_bytes(b"fixture-wheel")
    shutil.copy2(ROOT / "tools/install.py", source / "install.py")
    shutil.copy2(ROOT / "tools/sentinel_bs_release.py", source / "sentinel_bs_release.py")
    shutil.copy2(ROOT / "tools/sentinel_bs_breakglass.py", source / "sentinel_bs_breakglass.py")
    (source / "sentinel_bs_breakglass.py").chmod(0o750)
    for unit in (ROOT / "deploy/systemd").iterdir():
        if unit.is_file():
            shutil.copy2(unit, source / "systemd" / unit.name)
    write_manifest(source, release_id=release_id)
    return source


def _fake_venv_builder(release_dir: Path) -> None:
    bindir = release_dir / "venv/bin"
    bindir.mkdir(parents=True)
    python = bindir / "python"
    python.write_text(f"#!/bin/sh\nexec {sys.executable} \"$@\"\n", encoding="utf-8")
    python.chmod(0o755)
    for name in ("sentinel-bs-hub", "sentinel-bs-agent", "sentinel-bs-privileged"):
        path = bindir / name
        path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        path.chmod(0o755)


def _fake_enrollment_runner(release_dir: Path, identity_path: Path, hub_http_url: str, value: str) -> None:
    assert release_dir.is_dir()
    assert hub_http_url == "http://192.168.9.10:8780"
    assert value == "fixture-value"
    save_identity(identity_path, AgentIdentityFile("host-test", "local-value"))


def test_fresh_release_store_is_traversable_under_private_umask(tmp_path) -> None:
    source = _release(tmp_path, "a" * 40)
    root = tmp_path / "root"
    root.mkdir()
    before = os.umask(0o077)
    try:
        install_release(
            source, target_root=root, role="hub", no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )
    finally:
        os.umask(before)
    for path in ("opt", "opt/sentinel-bs", "opt/sentinel-bs/releases"):
        assert (root / path).stat().st_mode & 0o777 == 0o755
    assert (root / "etc/sentinel-bs").stat().st_mode & 0o777 == 0o750
    assert (root / "var/lib/sentinel-bs").stat().st_mode & 0o777 == 0o750


def test_install_repairs_only_legacy_private_umask_directory_modes(tmp_path) -> None:
    source = _release(tmp_path, "ab" * 20)
    expected_modes = {
        path.relative_to(source): path.stat().st_mode & 0o777
        for path in source.rglob("*")
        if path.is_dir()
    }
    source.chmod(0o700)
    for path in source.rglob("*"):
        if path.is_dir():
            path.chmod((path.stat().st_mode & 0o777) & ~0o077)

    root = tmp_path / "root-legacy-umask"
    installed = install_release(
        source,
        target_root=root,
        role="hub",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    assert installed.name == "ab" * 20
    assert source.stat().st_mode & 0o777 == 0o755
    for relative, mode in expected_modes.items():
        assert (source / relative).stat().st_mode & 0o777 == mode


def test_install_does_not_repair_unrelated_directory_mode_mismatch(tmp_path) -> None:
    source = _release(tmp_path, "ac" * 20)
    runtime = source / "runtime"
    runtime.chmod(0o711)

    with pytest.raises(InstallError, match="release verification failed"):
        install_release(
            source,
            target_root=tmp_path / "root-bad-mode",
            role="hub",
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )

    assert runtime.stat().st_mode & 0o777 == 0o711


def test_legacy_mode_repair_never_chmods_through_symlink_parent(tmp_path) -> None:
    source = _release(tmp_path, "ad" * 20)
    outside = tmp_path / "outside"
    outside.mkdir()
    outside.chmod(0o700)
    runtime = source / "runtime"
    shutil.rmtree(runtime)
    runtime.symlink_to(outside, target_is_directory=True)

    with pytest.raises(InstallError, match="release verification failed"):
        install_release(
            source,
            target_root=tmp_path / "root-symlink-parent",
            role="hub",
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )

    assert outside.stat().st_mode & 0o777 == 0o700


def test_agent_staging_layout_is_non_root_and_persists_no_enrollment_input(tmp_path) -> None:
    release_id = "a" * 40
    source = _release(tmp_path, release_id)
    root = tmp_path / "root"
    config = tmp_path / "agent.yaml"
    config.write_text("agent:\n  label: os1\nfeatures:\n  heartbeat: true\n", encoding="utf-8")

    release_dir = install_release(
        source,
        target_root=root,
        role="agent",
        config_source=config,
        hub_ws_url="ws://192.168.9.10:8780/agent/ws",
        hub_http_url="http://192.168.9.10:8780",
        enrollment_value="fixture-value",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
        enrollment_runner=_fake_enrollment_runner,
    )

    current = root / "opt/sentinel-bs/current"
    assert current.is_symlink()
    assert current.resolve() == release_dir.resolve()
    installed_config = root / "etc/sentinel-bs/config.yaml"
    assert installed_config.read_text() == config.read_text()
    assert installed_config.stat().st_mode & 0o777 == 0o640
    env = root / "etc/sentinel-bs/agent.env"
    env_text = env.read_text()
    assert "SENTINEL_BS_HUB_WS_URL=ws://192.168.9.10:8780/agent/ws" in env_text
    assert "TOKEN" not in env_text.upper()
    assert "ENROLL" not in env_text.upper()
    identity = root / "etc/sentinel-bs/identity.json"
    assert identity.is_file()
    assert identity.stat().st_mode & 0o777 == 0o600

    agent_unit = (root / "etc/systemd/system/sentinel-bs-agent.service").read_text()
    helper_unit = (root / "etc/systemd/system/sentinel-bs-privileged.service").read_text()
    socket_unit = (root / "etc/systemd/system/sentinel-bs-privileged.socket").read_text()
    assert "User=sentinel-bs-agent" in agent_unit
    assert "NoNewPrivileges=yes" in agent_unit
    # host_edit goes through a root helper: two PrivateTmp namespaces create
    # false-success writes invisible to host_read, host_exec, and the host.
    assert "PrivateTmp=no" in agent_unit
    assert "PrivateTmp=yes" not in agent_unit
    assert "PrivateTmp=no" in helper_unit
    assert "PrivateTmp=yes" not in helper_unit
    assert "ProtectHome=read-only" in agent_unit
    assert "Environment=PYTHONDONTWRITEBYTECODE=1" in agent_unit
    assert "User=root" not in agent_unit
    assert "User=root" in helper_unit
    assert "Environment=PYTHONDONTWRITEBYTECODE=1" in helper_unit
    assert "ProtectHome=no" in helper_unit
    assert "ReadWritePaths=" not in helper_unit
    assert "ListenStream=/run/sentinel-bs/privileged.sock" in socket_unit
    assert "SocketMode=0660" in socket_unit
    assert "SocketGroup=sentinel-bs-agent" in socket_unit


def test_hub_staging_layout_uses_dedicated_user_and_local_bind(tmp_path) -> None:
    source = _release(tmp_path, "b" * 40)
    root = tmp_path / "root"

    install_release(
        source,
        target_root=root,
        role="hub",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    unit = (root / "etc/systemd/system/sentinel-bs-hub.service").read_text()
    assert "User=sentinel-bs-hub" in unit
    assert "EnvironmentFile=-/etc/sentinel-bs/hub.env" in unit
    assert "--host" not in unit
    assert "--port" not in unit
    assert "Environment=PYTHONDONTWRITEBYTECODE=1" in unit
    hub_env = (root / "etc/sentinel-bs/hub.env").read_text()
    assert "SENTINEL_BS_HUB_HOST=127.0.0.1" in hub_env
    assert "SENTINEL_BS_HUB_PORT=8780" in hub_env
    assert (root / "etc/sentinel-bs/hub.env").stat().st_mode & 0o777 == 0o640
    assert (root / "var/lib/sentinel-bs").is_dir()


def test_hub_staging_layout_accepts_private_bind_override(tmp_path) -> None:
    source = _release(tmp_path, "9" * 40)
    root = tmp_path / "root"

    install_release(
        source,
        target_root=root,
        role="hub",
        hub_bind_host="0.0.0.0",
        hub_bind_port=8780,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    hub_env = (root / "etc/sentinel-bs/hub.env").read_text()
    assert "SENTINEL_BS_HUB_HOST=0.0.0.0" in hub_env
    assert "SENTINEL_BS_HUB_PORT=8780" in hub_env
    assert "SENTINEL_BS_MCP_ALLOWED_HOSTS=127.0.0.1:*,localhost:*,[::1]:*" in hub_env
    assert "SENTINEL_BS_MCP_ALLOWED_ORIGINS=http://127.0.0.1:*,http://localhost:*,http://[::1]:*" in hub_env


def test_install_refuses_tampered_release_before_switching_current(tmp_path) -> None:
    source = _release(tmp_path, "c" * 40)
    (source / "wheelhouse/sentinel_bs.whl").write_bytes(b"tampered")
    root = tmp_path / "root"

    with pytest.raises(InstallError, match="verification"):
        install_release(
            source,
            target_root=root,
            role="hub",
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )

    assert not (root / "opt/sentinel-bs/current").exists()


def test_rollback_switches_only_to_verified_existing_release(tmp_path) -> None:
    root = tmp_path / "root"
    first = _release(tmp_path, "d" * 40)
    second = _release(tmp_path, "e" * 40)
    install_release(first, target_root=root, role="hub", no_systemctl=True, venv_builder=_fake_venv_builder)
    install_release(second, target_root=root, role="hub", no_systemctl=True, venv_builder=_fake_venv_builder)

    rollback_release(root, "d" * 40, role="hub", no_systemctl=True)
    current = root / "opt/sentinel-bs/current"
    assert current.resolve().name == "d" * 40

    with pytest.raises(InstallError, match="release"):
        rollback_release(root, "f" * 40, role="hub", no_systemctl=True)


def test_first_agent_install_requires_enrollment_input(tmp_path) -> None:
    source = _release(tmp_path, "1" * 40)
    root = tmp_path / "root"
    config = tmp_path / "agent.yaml"
    config.write_text("features:\n  heartbeat: true\n", encoding="utf-8")
    with pytest.raises(InstallError, match="enrollment"):
        install_release(
            source,
            target_root=root,
            role="agent",
            config_source=config,
            hub_ws_url="ws://127.0.0.1:8780/agent/ws",
            hub_http_url="http://127.0.0.1:8780",
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
            enrollment_runner=_fake_enrollment_runner,
        )


def test_venv_is_built_only_after_release_has_final_sha_path(tmp_path) -> None:
    release_id = "3" * 40
    source = _release(tmp_path, release_id)
    root = tmp_path / "root"
    seen: list[Path] = []

    def record_builder(release_dir: Path) -> None:
        seen.append(release_dir)
        _fake_venv_builder(release_dir)

    installed = install_release(
        source,
        target_root=root,
        role="hub",
        no_systemctl=True,
        venv_builder=record_builder,
    )

    assert seen == [installed]
    assert installed.name == release_id
    assert ".staging-" not in str(installed)


def test_agent_install_can_defer_enrollment_without_identity(tmp_path) -> None:
    source = _release(tmp_path, "8" * 40)
    root = tmp_path / "root"
    config = tmp_path / "agent.yaml"
    config.write_text("agent:\n  label: os1\nfeatures:\n  exec: true\n  heartbeat: true\n", encoding="utf-8")

    installed = install_release(
        source,
        target_root=root,
        role="agent",
        config_source=config,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    assert installed.is_dir()
    assert not (root / "etc/sentinel-bs/identity.json").exists()
    assert (root / "etc/sentinel-bs/config.yaml").is_file()
    assert (root / "etc/sentinel-bs/agent.env").read_text() == "SENTINEL_BS_HUB_WS_URL=ws://192.168.1.200:8780/agent/ws\n"
    assert (root / "opt/sentinel-bs/current").resolve() == installed.resolve()


def test_hub_staging_layout_persists_mcp_transport_allowlists(tmp_path) -> None:
    source = _release(tmp_path, "7" * 40)
    root = tmp_path / "root"

    install_release(
        source,
        target_root=root,
        role="hub",
        hub_bind_host="0.0.0.0",
        hub_bind_port=8780,
        mcp_allowed_hosts="192.168.1.200:8780,localhost:*",
        mcp_allowed_origins="http://localhost:*",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    hub_env = (root / "etc/sentinel-bs/hub.env").read_text()
    assert "SENTINEL_BS_MCP_ALLOWED_HOSTS=192.168.1.200:8780,localhost:*" in hub_env
    assert "SENTINEL_BS_MCP_ALLOWED_ORIGINS=http://localhost:*" in hub_env


def test_hub_staging_layout_persists_public_auth_configuration(tmp_path) -> None:
    source = _release(tmp_path, "6" * 40)
    root = tmp_path / "root"

    install_release(
        source,
        target_root=root,
        role="hub",
        hub_bind_host="0.0.0.0",
        hub_bind_port=8780,
        mcp_allowed_hosts="192.168.1.200:8780,mcp.blackserv.eu,localhost:*",
        mcp_allowed_origins="https://mcp.blackserv.eu",
        mcp_public_auth="cloudflare-access",
        mcp_trusted_internal_cidrs="127.0.0.0/8,::1/128,192.168.1.254/32",
        mcp_trusted_proxy_cidrs="192.168.1.100/32",
        cf_access_team_domain="https://long-star-c310.cloudflareaccess.com",
        cf_access_aud="fixture-aud",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    env = root / "etc/sentinel-bs/hub.env"
    assert env.stat().st_mode & 0o777 == 0o640
    assert env.read_text() == (
        "SENTINEL_BS_HUB_HOST=0.0.0.0\n"
        "SENTINEL_BS_HUB_PORT=8780\n"
        "SENTINEL_BS_MCP_ALLOWED_HOSTS=192.168.1.200:8780,mcp.blackserv.eu,localhost:*\n"
        "SENTINEL_BS_MCP_ALLOWED_ORIGINS=https://mcp.blackserv.eu\n"
        "SENTINEL_BS_MCP_PUBLIC_AUTH=cloudflare-access\n"
        "SENTINEL_BS_MCP_TRUSTED_INTERNAL_CIDRS=127.0.0.0/8,::1/128,192.168.1.254/32\n"
        "SENTINEL_BS_MCP_TRUSTED_PROXY_CIDRS=192.168.1.100/32\n"
        "SENTINEL_BS_CF_ACCESS_TEAM_DOMAIN=https://long-star-c310.cloudflareaccess.com\n"
        "SENTINEL_BS_CF_ACCESS_AUD=fixture-aud\n"
        "SENTINEL_BS_PANEL_AUTH_MODE=off\n"
        "SENTINEL_BS_PANEL_TRUSTED_PROXY_CIDRS=\n"
        "SENTINEL_BS_PANEL_CF_TEAM_DOMAIN=\n"
        "SENTINEL_BS_PANEL_CF_ACCESS_AUD=\n"
        "SENTINEL_BS_POLICY_MANAGER_MODE=off\n"
        "SENTINEL_BS_PANEL_PUBLIC_ORIGIN=\n"
        "SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE=/etc/sentinel-bs/panel-owner-subjects.json\n"
        "SENTINEL_BS_PANEL_CSRF_SECRET_FILE=/etc/sentinel-bs/panel-csrf.secret\n"
        "SENTINEL_BS_POLICY_SIGNING_KEY_FILE=/etc/sentinel-bs/policy-signing.seed\n"
    )


def test_hub_staging_layout_defaults_public_auth_off(tmp_path) -> None:
    source = _release(tmp_path, "5" * 40)
    root = tmp_path / "root"

    install_release(
        source,
        target_root=root,
        role="hub",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    hub_env = (root / "etc/sentinel-bs/hub.env").read_text()
    assert "SENTINEL_BS_MCP_PUBLIC_AUTH=off\n" in hub_env
    assert "SENTINEL_BS_MCP_TRUSTED_INTERNAL_CIDRS=127.0.0.0/8,::1/128\n" in hub_env
    assert "SENTINEL_BS_MCP_TRUSTED_PROXY_CIDRS=\n" in hub_env
    assert "SENTINEL_BS_CF_ACCESS_TEAM_DOMAIN=\n" in hub_env
    assert "SENTINEL_BS_CF_ACCESS_AUD=\n" in hub_env


def test_hub_staging_layout_defaults_panel_auth_off(tmp_path) -> None:
    source = _release(tmp_path, "8" * 40)
    root = tmp_path / "root"

    install_release(
        source,
        target_root=root,
        role="hub",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    env = root / "etc/sentinel-bs/hub.env"
    assert env.stat().st_mode & 0o777 == 0o640
    hub_env = env.read_text()
    assert "SENTINEL_BS_PANEL_AUTH_MODE=off\n" in hub_env
    assert "SENTINEL_BS_PANEL_TRUSTED_PROXY_CIDRS=\n" in hub_env
    assert "SENTINEL_BS_PANEL_CF_TEAM_DOMAIN=\n" in hub_env
    assert "SENTINEL_BS_PANEL_CF_ACCESS_AUD=\n" in hub_env


def test_hub_staging_layout_persists_panel_auth_separately_from_mcp(tmp_path) -> None:
    source = _release(tmp_path, "9" * 40)
    root = tmp_path / "root"

    install_release(
        source,
        target_root=root,
        role="hub",
        mcp_public_auth="cloudflare-access",
        mcp_trusted_internal_cidrs="127.0.0.0/8,::1/128,192.168.1.254/32",
        mcp_trusted_proxy_cidrs="192.168.1.100/32",
        cf_access_team_domain="https://long-star-c310.cloudflareaccess.com",
        cf_access_aud="mcp-aud",
        panel_auth_mode="cloudflare-access",
        panel_trusted_proxy_cidrs="192.168.1.100/32",
        panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
        panel_cf_access_aud="panel-aud",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    env = root / "etc/sentinel-bs/hub.env"
    assert env.stat().st_mode & 0o777 == 0o640
    hub_env = env.read_text()
    assert "SENTINEL_BS_CF_ACCESS_AUD=mcp-aud\n" in hub_env
    assert "SENTINEL_BS_PANEL_AUTH_MODE=cloudflare-access\n" in hub_env
    assert "SENTINEL_BS_PANEL_TRUSTED_PROXY_CIDRS=192.168.1.100/32\n" in hub_env
    assert "SENTINEL_BS_PANEL_CF_TEAM_DOMAIN=https://long-star-c310.cloudflareaccess.com\n" in hub_env
    assert "SENTINEL_BS_PANEL_CF_ACCESS_AUD=panel-aud\n" in hub_env
    assert "SENTINEL_BS_PANEL_CF_ACCESS_AUD=mcp-aud" not in hub_env


def test_hub_staging_layout_rejects_reused_panel_and_mcp_audience(tmp_path) -> None:
    source = _release(tmp_path, "a" * 40)
    root = tmp_path / "root"

    with pytest.raises(InstallError, match="must differ"):
        install_release(
            source,
            target_root=root,
            role="hub",
            mcp_public_auth="cloudflare-access",
            mcp_trusted_internal_cidrs="127.0.0.0/8,::1/128",
            mcp_trusted_proxy_cidrs="192.168.1.100/32",
            cf_access_team_domain="https://long-star-c310.cloudflareaccess.com",
            cf_access_aud="shared-aud",
            panel_auth_mode="cloudflare-access",
            panel_trusted_proxy_cidrs="192.168.1.100/32",
            panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
            panel_cf_access_aud="shared-aud",
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )


def test_agent_upgrade_preserves_existing_config_byte_for_byte(tmp_path) -> None:
    root = tmp_path / "root"
    first = _release(tmp_path, "4" * 40)
    second = _release(tmp_path, "5" * 40)
    config = tmp_path / "agent.yaml"
    config.write_bytes(
        b"agent:\n  label: os2\nfeatures:\n  exec: true\n  files: true\n  heartbeat: true\n"
    )

    install_release(
        first,
        target_root=root,
        role="agent",
        config_source=config,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    installed_config = root / "etc/sentinel-bs/config.yaml"
    before = installed_config.read_bytes()

    install_release(
        second,
        target_root=root,
        role="agent",
        config_source=None,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    assert installed_config.read_bytes() == before
    assert (root / "opt/sentinel-bs/current").resolve().name == "5" * 40


def test_agent_upgrade_rejects_unsolicited_replacement_config(tmp_path) -> None:
    root = tmp_path / "root"
    first = _release(tmp_path, "6" * 40)
    second = _release(tmp_path, "7" * 40)
    original = tmp_path / "original.yaml"
    original.write_text("features:\n  heartbeat: true\n", encoding="utf-8")
    replacement = tmp_path / "replacement.yaml"
    replacement.write_text("features:\n  heartbeat: false\n", encoding="utf-8")

    install_release(
        first,
        target_root=root,
        role="agent",
        config_source=original,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    with pytest.raises(InstallError, match="upgrade.*config"):
        install_release(
            second,
            target_root=root,
            role="agent",
            config_source=replacement,
            hub_ws_url="ws://192.168.1.200:8780/agent/ws",
            defer_enrollment=True,
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )

    assert (root / "etc/sentinel-bs/config.yaml").read_bytes() == original.read_bytes()
    assert (root / "opt/sentinel-bs/current").resolve().name == "6" * 40


def test_agent_first_install_can_use_explicit_root_policy_trust_bootstrap(tmp_path) -> None:
    source = _release(tmp_path, "a1" * 20)
    root = tmp_path / "root"
    config = tmp_path / "agent.yaml"
    config.write_text("features:\n  heartbeat: true\n", encoding="utf-8")
    calls: list[tuple[Path, Path, str, str, Path]] = []

    def legacy_runner(*args, **kwargs):
        raise AssertionError("legacy enrollment runner used during trust bootstrap")

    def trusted_runner(
        release_dir: Path,
        identity_path: Path,
        hub_http_url: str,
        value: str,
        trust_dir: Path,
    ) -> None:
        calls.append((release_dir, identity_path, hub_http_url, value, trust_dir))
        save_identity(identity_path, AgentIdentityFile("host-trusted", "credential-trusted"))
        trust_dir.mkdir(parents=True, exist_ok=True)
        (trust_dir / "attestation.key").write_bytes(b"a" * 32)
        (trust_dir / "attestation.key").chmod(0o600)
        (trust_dir / "policy-authority.pub").write_bytes(b"b" * 32)
        (trust_dir / "policy-authority.pub").chmod(0o644)
        (trust_dir / "host-id").write_text("00000000-0000-0000-0000-0000000000aa\n")
        (trust_dir / "host-id").chmod(0o644)

    install_release(
        source,
        target_root=root,
        role="agent",
        config_source=config,
        hub_ws_url="wss://hub.example/agent/ws",
        hub_http_url="https://hub.example",
        enrollment_value="one-time-value",
        policy_trust_bootstrap=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
        enrollment_runner=legacy_runner,
        trusted_enrollment_runner=trusted_runner,
    )

    assert len(calls) == 1
    _, identity_path, hub_url, value, trust_dir = calls[0]
    assert identity_path == root / "etc/sentinel-bs/identity.json"
    assert hub_url == "https://hub.example"
    assert value == "one-time-value"
    assert trust_dir == root / "etc/sentinel-bs"
    assert load_identity(identity_path) == AgentIdentityFile("host-trusted", "credential-trusted")


def test_policy_trust_bootstrap_rejects_plain_http_before_runner(tmp_path) -> None:
    source = _release(tmp_path, "b1" * 20)
    root = tmp_path / "root"
    config = tmp_path / "agent.yaml"
    config.write_text("features:\n  heartbeat: true\n", encoding="utf-8")

    def must_not_run(*args, **kwargs):
        raise AssertionError("trusted enrollment runner used over plain HTTP")

    with pytest.raises(InstallError, match="HTTPS"):
        install_release(
            source,
            target_root=root,
            role="agent",
            config_source=config,
            hub_ws_url="wss://hub.example/agent/ws",
            hub_http_url="http://hub.example",
            enrollment_value="one-time-value",
            policy_trust_bootstrap=True,
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
            trusted_enrollment_runner=must_not_run,
        )


def test_hub_policy_manager_bootstrap_is_explicit_and_preserved(tmp_path) -> None:
    source1 = _release(tmp_path, "b" * 40)
    root = tmp_path / "root"
    owner = tmp_path / "owners.json"
    owner.write_text('{"version":1,"subjects":["owner-sub"]}\n', encoding="utf-8")

    install_release(
        source1,
        target_root=root,
        role="hub",
        panel_auth_mode="cloudflare-access",
        panel_trusted_proxy_cidrs="192.168.1.100/32",
        panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
        panel_cf_access_aud="panel-aud",
        policy_manager_mode="enabled",
        panel_public_origin="https://hub.blackserv.eu",
        panel_owner_subjects_source=owner,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    etc = root / "etc/sentinel-bs"
    env = (etc / "hub.env").read_text(encoding="utf-8")
    assert "SENTINEL_BS_POLICY_MANAGER_MODE=enabled\n" in env
    assert "SENTINEL_BS_PANEL_PUBLIC_ORIGIN=https://hub.blackserv.eu\n" in env
    assert "SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE=/etc/sentinel-bs/panel-owner-subjects.json\n" in env
    assert "SENTINEL_BS_PANEL_CSRF_SECRET_FILE=/etc/sentinel-bs/panel-csrf.secret\n" in env
    assert "SENTINEL_BS_POLICY_SIGNING_KEY_FILE=/etc/sentinel-bs/policy-signing.seed\n" in env
    paths = [etc / "panel-owner-subjects.json", etc / "panel-csrf.secret", etc / "policy-signing.seed"]
    before = [p.read_bytes() for p in paths]
    assert before[0] == b'{"subjects":["owner-sub"],"version":1}\n'
    assert len(before[1]) == len(before[2]) == 32
    assert all((p.stat().st_mode & 0o777) == 0o640 for p in paths)

    source2 = _release(tmp_path, "c" * 40)
    install_release(
        source2,
        target_root=root,
        role="hub",
        panel_auth_mode="cloudflare-access",
        panel_trusted_proxy_cidrs="192.168.1.100/32",
        panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
        panel_cf_access_aud="panel-aud",
        policy_manager_mode="enabled",
        panel_public_origin="https://hub.blackserv.eu",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    assert [p.read_bytes() for p in paths] == before


@pytest.mark.parametrize("origin", ["https://HUB.blackserv.eu", "HTTPS://hub.blackserv.eu", "https://hub.\tblackserv.eu", "https://hub.\rblackserv.eu", "https://hub.\nblackserv.eu", "https://bücher.example", "https://127.1", "https://2130706433", "https://127.000.0.1", "https://%68ub.blackserv.eu", "https://[0:0:0:0:0:0:0:1]", "https://[::ffff:127.0.0.1]", "https://0x7f000001", "https://0x7f.1", r"https://example.com\foo", "https://exa mple.com", "https://exa<mple.com", "https://exa>mple.com", "https://exa^mple.com", "https://exa|mple.com", "https://127.0.0x0.1", "https://example.127", "https://127.0.0x1.", "https://example.127.", "https://127.0.0.1.", "https://hub.blackserv.eu?", "https://hub.blackserv.eu#", "https://hub.blackserv.eu/?", "https://hub.blackserv.eu/#"])
def test_hub_policy_manager_rejects_noncanonical_public_origin(tmp_path, origin) -> None:
    source = _release(tmp_path, "0f" * 20)
    owner = tmp_path / "owners-noncanonical-origin.json"
    owner.write_text('{"version":1,"subjects":["owner-sub"]}\n', encoding="utf-8")
    with pytest.raises(InstallError, match="public origin"):
        install_release(source, target_root=tmp_path / "root-noncanonical-origin", role="hub", panel_auth_mode="cloudflare-access", panel_trusted_proxy_cidrs="192.168.1.100/32", panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com", panel_cf_access_aud="panel-aud", policy_manager_mode="enabled", panel_public_origin=origin, panel_owner_subjects_source=owner, no_systemctl=True, venv_builder=_fake_venv_builder)


@pytest.mark.parametrize("invalid_origin", ["https://hub.blackserv.eu:443", "https://hub.blackserv.eu:"])
def test_hub_policy_manager_rejects_invalid_public_origin_before_persistent_config_change(tmp_path, invalid_origin) -> None:
    first = _release(tmp_path, "d1" * 20)
    second = _release(tmp_path, "d2" * 20)
    root = tmp_path / "root-invalid-public-origin"
    owner = tmp_path / "owners-origin.json"
    owner.write_text('{"version":1,"subjects":["owner-sub"]}\n', encoding="utf-8")

    install_release(
        first, target_root=root, role="hub",
        panel_auth_mode="cloudflare-access",
        panel_trusted_proxy_cidrs="192.168.1.100/32",
        panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
        panel_cf_access_aud="panel-aud",
        policy_manager_mode="enabled",
        panel_public_origin="https://hub.blackserv.eu",
        panel_owner_subjects_source=owner,
        no_systemctl=True, venv_builder=_fake_venv_builder,
    )
    current = root / "opt/sentinel-bs/current"
    hub_env = root / "etc/sentinel-bs/hub.env"
    before_current = current.resolve()
    before_env = hub_env.read_bytes()

    with pytest.raises(InstallError, match="public origin"):
        install_release(
            second, target_root=root, role="hub",
            panel_auth_mode="cloudflare-access",
            panel_trusted_proxy_cidrs="192.168.1.100/32",
            panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
            panel_cf_access_aud="panel-aud",
            policy_manager_mode="enabled",
            panel_public_origin=invalid_origin,
            no_systemctl=True, venv_builder=_fake_venv_builder,
        )

    assert current.resolve() == before_current
    assert hub_env.read_bytes() == before_env


@pytest.mark.parametrize("invalid_case", ["owner_mode", "csrf_size", "signing_symlink"])
def test_hub_policy_manager_rejects_invalid_existing_security_material_before_upgrade(
    tmp_path, invalid_case
) -> None:
    first = _release(tmp_path, "e1" * 20)
    second = _release(tmp_path, "e2" * 20)
    root = tmp_path / f"root-invalid-security-{invalid_case}"
    owner_source = tmp_path / "owners-security.json"
    owner_source.write_text('{"version":1,"subjects":["owner-sub"]}\n', encoding="utf-8")

    install_release(
        first, target_root=root, role="hub",
        panel_auth_mode="cloudflare-access",
        panel_trusted_proxy_cidrs="192.168.1.100/32",
        panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
        panel_cf_access_aud="panel-aud",
        policy_manager_mode="enabled",
        panel_public_origin="https://hub.blackserv.eu",
        panel_owner_subjects_source=owner_source,
        no_systemctl=True, venv_builder=_fake_venv_builder,
    )
    current = root / "opt/sentinel-bs/current"
    etc = root / "etc/sentinel-bs"
    hub_env = etc / "hub.env"
    before_current = current.resolve()
    before_env = hub_env.read_bytes()

    if invalid_case == "owner_mode":
        (etc / "panel-owner-subjects.json").chmod(0o600)
    elif invalid_case == "csrf_size":
        csrf = etc / "panel-csrf.secret"
        csrf.write_bytes(b"x" * 31)
        csrf.chmod(0o640)
    else:
        signing = etc / "policy-signing.seed"
        signing.unlink()
        target = tmp_path / "signing-target"
        target.write_bytes(b"x" * 32)
        target.chmod(0o640)
        signing.symlink_to(target)

    with pytest.raises(InstallError, match="policy security"):
        install_release(
            second, target_root=root, role="hub",
            panel_auth_mode="cloudflare-access",
            panel_trusted_proxy_cidrs="192.168.1.100/32",
            panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
            panel_cf_access_aud="panel-aud",
            policy_manager_mode="enabled",
            panel_public_origin="https://hub.blackserv.eu",
            no_systemctl=True, venv_builder=_fake_venv_builder,
        )

    assert current.resolve() == before_current
    assert hub_env.read_bytes() == before_env


def test_hub_policy_manager_defaults_off_without_security_material(tmp_path) -> None:
    source = _release(tmp_path, "d" * 40)
    root = tmp_path / "root"
    install_release(source, target_root=root, role="hub", no_systemctl=True, venv_builder=_fake_venv_builder)
    etc = root / "etc/sentinel-bs"
    assert "SENTINEL_BS_POLICY_MANAGER_MODE=off\n" in (etc / "hub.env").read_text(encoding="utf-8")
    assert not (etc / "panel-owner-subjects.json").exists()
    assert not (etc / "panel-csrf.secret").exists()
    assert not (etc / "policy-signing.seed").exists()



def test_agent_first_install_rejects_config_outside_managed_schema(tmp_path) -> None:
    source = _release(tmp_path, "8" * 40)
    root = tmp_path / "root-invalid-first"
    config = tmp_path / "invalid-first.yaml"
    config.write_text(
        "agent:\n  label: os1\nfeatures:\n  heartbeat: true\n  mystery_feature: true\n",
        encoding="utf-8",
    )

    with pytest.raises(InstallError, match="invalid agent config"):
        install_release(
            source,
            target_root=root,
            role="agent",
            config_source=config,
            hub_ws_url="ws://192.168.1.200:8780/agent/ws",
            defer_enrollment=True,
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )

    assert not (root / "opt/sentinel-bs/current").exists()


def test_agent_upgrade_preserves_runtime_valid_legacy_existing_config(tmp_path) -> None:
    root = tmp_path / "root-legacy-upgrade"
    first = _release(tmp_path, "9" * 40)
    second = _release(tmp_path, "a" * 40)
    config = tmp_path / "valid-first.yaml"
    config.write_text(
        "agent:\n  label: os1\nfeatures:\n  heartbeat: true\n",
        encoding="utf-8",
    )

    install_release(
        first,
        target_root=root,
        role="agent",
        config_source=config,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    installed = root / "etc/sentinel-bs/config.yaml"
    legacy = (
        "agent:\n  label: os1\nfeatures:\n  heartbeat: true\n  mystery_feature: true\n"
    )
    installed.write_text(legacy, encoding="utf-8")

    install_release(
        second,
        target_root=root,
        role="agent",
        config_source=None,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    assert (root / "opt/sentinel-bs/current").resolve().name == "a" * 40
    assert installed.read_text(encoding="utf-8") == legacy


def test_live_hub_policy_manager_security_files_are_owned_by_hub_group(tmp_path, monkeypatch) -> None:
    import types
    import tools.install as install_module

    source = _release(tmp_path, "e" * 40)
    root = tmp_path / "root-live-contract"
    # Model a traversable installation root, not pytest\'s private 0700 directory.
    root.mkdir(mode=0o755)
    root.chmod(0o755)
    (root / "etc").mkdir(mode=0o755)
    (root / "etc").chmod(0o755)
    owner = tmp_path / "owners-live.json"
    owner.write_text("{\"version\":1,\"subjects\":[\"owner-sub\"]}\n", encoding="utf-8")
    chowns: list[tuple[Path, str, str]] = []

    monkeypatch.setattr(install_module, "_live_root", lambda _root: True)
    monkeypatch.setattr(install_module, "_ensure_system_user", lambda _name: None)
    monkeypatch.setattr(
        install_module,
        "_chown",
        lambda path, user, group: chowns.append((Path(path), user, group)),
    )
    monkeypatch.setattr(install_module.pwd, "getpwnam", lambda _name: types.SimpleNamespace(pw_uid=0))
    monkeypatch.setattr(install_module.grp, "getgrnam", lambda _name: types.SimpleNamespace(gr_gid=os.getgid()))
    monkeypatch.setattr(install_module.os, "chown", lambda *_args, **_kwargs: None)

    install_release(
        source,
        target_root=root,
        role="hub",
        panel_auth_mode="cloudflare-access",
        panel_trusted_proxy_cidrs="192.168.1.100/32",
        panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
        panel_cf_access_aud="panel-aud",
        policy_manager_mode="enabled",
        panel_public_origin="https://hub.blackserv.eu",
        panel_owner_subjects_source=owner,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    etc = root / "etc/sentinel-bs"
    expected = {
        (etc / "panel-owner-subjects.json", "root", "sentinel-bs-hub"),
        (etc / "panel-csrf.secret", "root", "sentinel-bs-hub"),
        (etc / "policy-signing.seed", "root", "sentinel-bs-hub"),
    }
    assert expected <= set(chowns)


def test_agent_first_install_rejects_config_invalid_under_runtime_config_manager(tmp_path) -> None:
    source = _release(tmp_path, "b" * 40)
    root = tmp_path / "root-runtime-invalid-first"
    config = tmp_path / "runtime-invalid-first.yaml"
    config.write_text(
        "agent:\n  label: os1\n"
        "file_ops:\n  paths:\n    - path: \"/tmp/\\0bad\"\n      access: r\n"
        "features:\n  heartbeat: true\n",
        encoding="utf-8",
    )

    with pytest.raises(InstallError, match="invalid agent config"):
        install_release(
            source,
            target_root=root,
            role="agent",
            config_source=config,
            hub_ws_url="ws://192.168.1.200:8780/agent/ws",
            defer_enrollment=True,
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )

    assert not (root / "opt/sentinel-bs/current").exists()


def test_agent_upgrade_rejects_runtime_invalid_existing_config_before_switch(tmp_path) -> None:
    root = tmp_path / "root-runtime-invalid-upgrade"
    first = _release(tmp_path, "c" * 40)
    second = _release(tmp_path, "d" * 40)
    config = tmp_path / "runtime-valid-first.yaml"
    config.write_text(
        "agent:\n  label: os1\nfeatures:\n  heartbeat: true\n",
        encoding="utf-8",
    )

    install_release(
        first,
        target_root=root,
        role="agent",
        config_source=config,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    installed = root / "etc/sentinel-bs/config.yaml"
    installed.write_text(
        "agent:\n  label: os1\n"
        "file_ops:\n  paths:\n    - path: \"/tmp/\\0bad\"\n      access: r\n"
        "features:\n  heartbeat: true\n",
        encoding="utf-8",
    )

    with pytest.raises(InstallError, match="invalid existing agent config"):
        install_release(
            second,
            target_root=root,
            role="agent",
            config_source=None,
            hub_ws_url="ws://192.168.1.200:8780/agent/ws",
            defer_enrollment=True,
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )

    assert (root / "opt/sentinel-bs/current").resolve().name == "c" * 40


def test_agent_rollback_rejects_file_rule_symlink_that_old_runtime_would_widen(tmp_path) -> None:
    root = tmp_path / "root-rollback-symlink"
    first = _release(tmp_path, "1" * 40)
    second = _release(tmp_path, "2" * 40)
    outside = tmp_path / "outside-rollback"
    outside.mkdir()
    alias = tmp_path / "rollback-alias"
    alias.symlink_to(outside, target_is_directory=True)
    config = tmp_path / "rollback-agent.yaml"
    config.write_text(
        "features:\n  files: true\n"
        "file_ops:\n  paths:\n"
        f"    - path: {alias}\n"
        "      access: rw\n",
        encoding="utf-8",
    )

    install_release(
        first,
        target_root=root,
        role="agent",
        config_source=config,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    install_release(
        second,
        target_root=root,
        role="agent",
        config_source=None,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    with pytest.raises(InstallError, match="file path authorization"):
        rollback_release(root, "1" * 40, role="agent", no_systemctl=True)

    assert (root / "opt/sentinel-bs/current").resolve().name == "2" * 40


def test_agent_rollback_rejects_file_rule_under_replaceable_parent(tmp_path) -> None:
    root = tmp_path / "root-rollback-mutable-parent"
    first = _release(tmp_path, "3" * 40)
    second = _release(tmp_path, "4" * 40)
    mutable_parent = tmp_path / "agent-owned"
    mutable_parent.mkdir()
    mutable_parent.chmod(0o777)
    managed = mutable_parent / "managed"
    managed.mkdir()
    config = tmp_path / "rollback-mutable-agent.yaml"
    config.write_text(
        "features:\n  files: true\n"
        "file_ops:\n  paths:\n"
        f"    - path: {managed}\n"
        "      access: rw\n",
        encoding="utf-8",
    )

    install_release(
        first, target_root=root, role="agent", config_source=config,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws", defer_enrollment=True,
        no_systemctl=True, venv_builder=_fake_venv_builder,
    )
    install_release(
        second, target_root=root, role="agent", config_source=None,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws", defer_enrollment=True,
        no_systemctl=True, venv_builder=_fake_venv_builder,
    )

    with pytest.raises(InstallError, match="file path authorization"):
        rollback_release(root, "3" * 40, role="agent", no_systemctl=True)

    assert (root / "opt/sentinel-bs/current").resolve().name == "4" * 40


def test_agent_rollback_rejects_agent_owned_rule_root_under_root_sticky_parent(tmp_path) -> None:
    if os.geteuid() != 0:
        pytest.skip("requires root to model /tmp-style sticky ownership semantics")

    root = tmp_path / "root-rollback-sticky-root"
    first = _release(tmp_path, "5" * 40)
    second = _release(tmp_path, "6" * 40)
    sticky_parent = tmp_path / "sticky-parent"
    sticky_parent.mkdir()
    os.chown(sticky_parent, 0, 0)
    sticky_parent.chmod(0o1777)
    managed = sticky_parent / "managed"
    managed.mkdir()
    os.chown(managed, 65534, 65534)
    config = tmp_path / "rollback-sticky-agent.yaml"
    config.write_text(
        "features:\n  files: true\n"
        "file_ops:\n  paths:\n"
        f"    - path: {managed}\n"
        "      access: rw\n",
        encoding="utf-8",
    )

    install_release(
        first, target_root=root, role="agent", config_source=config,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws", defer_enrollment=True,
        no_systemctl=True, venv_builder=_fake_venv_builder,
    )
    install_release(
        second, target_root=root, role="agent", config_source=None,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws", defer_enrollment=True,
        no_systemctl=True, venv_builder=_fake_venv_builder,
    )

    with pytest.raises(InstallError, match="file path authorization"):
        rollback_release(root, "5" * 40, role="agent", no_systemctl=True)

    assert (root / "opt/sentinel-bs/current").resolve().name == "6" * 40


def test_agent_rollback_validates_complete_config_with_target_runtime(tmp_path) -> None:
    root = tmp_path / "root-rollback-target-config"
    first = _release(tmp_path, "7" * 40)
    second = _release(tmp_path, "8" * 40)
    config = tmp_path / "rollback-target-agent.yaml"
    config.write_text(
        "features:\n  exec: true\n"
        "allowed_commands:\n"
        "  - command: python3\n"
        "    privileged: true\n"
        "    allowed_subcommands: null\n",
        encoding="utf-8",
    )

    installed_first = install_release(
        first, target_root=root, role="agent", config_source=config,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws", defer_enrollment=True,
        no_systemctl=True, venv_builder=_fake_venv_builder,
    )
    install_release(
        second, target_root=root, role="agent", config_source=None,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws", defer_enrollment=True,
        no_systemctl=True, venv_builder=_fake_venv_builder,
    )

    target_python = installed_first / "venv/bin/python"
    target_python.write_text(
        "#!/bin/sh\n"
        "for last; do :; done\n"
        "if grep -q 'privileged: true' \"$last\" && grep -q 'allowed_subcommands: null' \"$last\"; then\n"
        "  exit 42\n"
        "fi\n"
        f"exec {sys.executable} \"$@\"\n",
        encoding="utf-8",
    )
    target_python.chmod(0o755)

    with pytest.raises(InstallError, match="rollback target"):
        rollback_release(root, "7" * 40, role="agent", no_systemctl=True)

    assert (root / "opt/sentinel-bs/current").resolve().name == "8" * 40


def test_agent_rollback_holds_policy_transaction_lock_through_activation(tmp_path, monkeypatch) -> None:
    import tools.install as install_module
    from sentinel_bs_agent.policy_trust import policy_transaction_lock

    root = tmp_path / "root-rollback-policy-lock"
    first = _release(tmp_path, "9" * 40)
    second = _release(tmp_path, "a" * 40)
    config = tmp_path / "rollback-lock-agent.yaml"
    config.write_text("features:\n  heartbeat: true\n", encoding="utf-8")

    install_release(
        first, target_root=root, role="agent", config_source=config,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws", defer_enrollment=True,
        no_systemctl=True, venv_builder=_fake_venv_builder,
    )
    install_release(
        second, target_root=root, role="agent", config_source=None,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws", defer_enrollment=True,
        no_systemctl=True, venv_builder=_fake_venv_builder,
    )

    current = root / "opt/sentinel-bs/current"
    trust_dir = root / "etc/sentinel-bs"
    result: list[object] = []
    validation_called = threading.Event()
    original_validate = install_module._validate_agent_rollback_file_paths

    def record_validation(current_release, config_path) -> None:
        validation_called.set()
        original_validate(current_release, config_path)

    monkeypatch.setattr(install_module, "_validate_agent_rollback_file_paths", record_validation)

    def run_rollback() -> None:
        try:
            result.append(rollback_release(root, "9" * 40, role="agent", no_systemctl=True))
        except BaseException as exc:  # pragma: no cover - surfaced below
            result.append(exc)

    with policy_transaction_lock(trust_dir, expected_uid=os.geteuid()):
        worker = threading.Thread(target=run_rollback, daemon=True)
        worker.start()
        assert not validation_called.wait(timeout=1.0), "rollback validation bypassed the policy transaction lock"
        assert worker.is_alive()
        assert current.resolve().name == "a" * 40

    worker.join(timeout=5)
    assert not worker.is_alive()
    assert result and not isinstance(result[0], BaseException)
    assert current.resolve().name == "9" * 40


def test_agent_activation_restarts_privileged_helper_before_agent(monkeypatch) -> None:
    import tools.install as install_module

    calls: list[list[str]] = []
    monkeypatch.setattr(install_module, "_run", lambda argv: calls.append(list(argv)))

    install_module._activate_services("agent", identity_ready=True)

    assert calls == [
        ["systemctl", "daemon-reload"],
        ["systemctl", "enable", "--now", "sentinel-bs-privileged.socket"],
        ["systemctl", "stop", "sentinel-bs-privileged.service"],
        ["systemctl", "enable", "sentinel-bs-agent.service"],
        ["systemctl", "restart", "sentinel-bs-agent.service"],
    ]


def test_agent_rollback_holds_policy_lock_through_service_handoff(tmp_path, monkeypatch) -> None:
    import tools.install as install_module
    from sentinel_bs_agent.policy_trust import policy_transaction_lock

    root = tmp_path / "root-rollback-handoff-lock"
    first = _release(tmp_path, "b" * 40)
    second = _release(tmp_path, "c" * 40)
    config = tmp_path / "rollback-handoff-agent.yaml"
    config.write_text("features:\n  heartbeat: true\n", encoding="utf-8")
    install_release(first, target_root=root, role="agent", config_source=config, hub_ws_url="ws://192.168.1.200:8780/agent/ws", defer_enrollment=True, no_systemctl=True, venv_builder=_fake_venv_builder)
    install_release(second, target_root=root, role="agent", config_source=None, hub_ws_url="ws://192.168.1.200:8780/agent/ws", defer_enrollment=True, no_systemctl=True, venv_builder=_fake_venv_builder)
    marker = root / "etc/sentinel-bs/.lifecycle-handoff.pending"
    marker.write_text("c" * 40 + "\n", encoding="ascii")

    handoff_entered = threading.Event()
    release_handoff = threading.Event()
    monkeypatch.setattr(install_module, "_live_root", lambda _root: True)
    monkeypatch.setattr(install_module, "_agent_policy_transaction_lock", lambda _root: policy_transaction_lock(root / "etc/sentinel-bs", expected_uid=os.geteuid()))
    def blocking_run(argv):
        if argv == ["systemctl", "try-restart", "sentinel-bs-agent.service"]:
            assert (root / "opt/sentinel-bs/current").resolve().name == "b" * 40
            assert not marker.exists()
            handoff_entered.set()
            assert release_handoff.wait(timeout=5)
    monkeypatch.setattr(install_module, "_run", blocking_run)

    result = []
    worker = threading.Thread(target=lambda: result.append(rollback_release(root, "b" * 40, role="agent", no_systemctl=False)), daemon=True)
    worker.start()
    assert handoff_entered.wait(timeout=5)

    acquired = threading.Event()
    def competing_policy_mutation():
        with policy_transaction_lock(root / "etc/sentinel-bs", expected_uid=os.geteuid()):
            acquired.set()
    competitor = threading.Thread(target=competing_policy_mutation, daemon=True)
    competitor.start()
    assert not acquired.wait(timeout=0.25), "policy lock released before service handoff completed"
    release_handoff.set()
    worker.join(timeout=5); competitor.join(timeout=5)
    assert not worker.is_alive() and not competitor.is_alive()
    assert acquired.is_set()


def test_installer_parser_accepts_repeatable_panel_owner_subject() -> None:
    from tools.install import build_parser
    args = build_parser().parse_args([
        "install", "--role", "hub",
        "--panel-owner-subject", "owner-b",
        "--panel-owner-subject", "owner-a",
    ])
    assert args.panel_owner_subject == ["owner-b", "owner-a"]


def test_hub_policy_manager_renders_canonical_owner_subjects_from_flags(tmp_path) -> None:
    source = _release(tmp_path, "1" * 40)
    root = tmp_path / "root-owner-flags"
    install_release(
        source, target_root=root, role="hub",
        panel_auth_mode="cloudflare-access",
        panel_trusted_proxy_cidrs="192.168.1.100/32",
        panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
        panel_cf_access_aud="panel-aud",
        policy_manager_mode="enabled",
        panel_public_origin="https://hub.blackserv.eu",
        panel_owner_subjects=["owner-b", "owner-a"],
        no_systemctl=True, venv_builder=_fake_venv_builder,
    )
    assert (root / "etc/sentinel-bs/panel-owner-subjects.json").read_text() == '{"subjects":["owner-a","owner-b"],"version":1}\n'


def test_hub_policy_manager_rejects_duplicate_owner_subject_flags(tmp_path) -> None:
    source = _release(tmp_path, "2" * 40)
    with pytest.raises(InstallError, match="invalid panel owner subjects"):
        install_release(
            source, target_root=tmp_path / "root-owner-duplicate", role="hub",
            panel_auth_mode="cloudflare-access",
            panel_trusted_proxy_cidrs="192.168.1.100/32",
            panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
            panel_cf_access_aud="panel-aud", policy_manager_mode="enabled",
            panel_public_origin="https://hub.blackserv.eu",
            panel_owner_subjects=["owner-a", "owner-a"],
            no_systemctl=True, venv_builder=_fake_venv_builder,
        )



def test_hub_staging_layout_persists_oauth_public_auth_configuration(tmp_path) -> None:
    source = _release(tmp_path, "4" * 40)
    root = tmp_path / "root-oauth"

    install_release(
        source,
        target_root=root,
        role="hub",
        mcp_public_auth="oauth",
        mcp_trusted_internal_cidrs="127.0.0.0/8,::1/128",
        mcp_trusted_proxy_cidrs="192.168.1.100/32",
        oauth_issuer_url="https://auth.example.test/",
        oauth_resource_url="https://mcp.blackserv.eu/mcp",
        oauth_jwks_uri="https://auth.example.test/.well-known/jwks.json",
        oauth_scopes="sentinel:read,sentinel:write",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    hub_env = (root / "etc/sentinel-bs/hub.env").read_text()
    assert "SENTINEL_BS_MCP_PUBLIC_AUTH=oauth\n" in hub_env
    assert "SENTINEL_BS_MCP_OAUTH_ISSUER=https://auth.example.test/\n" in hub_env
    assert "SENTINEL_BS_MCP_OAUTH_RESOURCE_URL=https://mcp.blackserv.eu/mcp\n" in hub_env
    assert "SENTINEL_BS_MCP_OAUTH_JWKS_URI=https://auth.example.test/.well-known/jwks.json\n" in hub_env
    assert "SENTINEL_BS_MCP_OAUTH_SCOPES=sentinel:read,sentinel:write\n" in hub_env


def test_installer_parser_accepts_oauth_public_auth_configuration() -> None:
    from tools.install import build_parser

    args = build_parser().parse_args([
        "install", "--role", "hub",
        "--mcp-public-auth", "oauth",
        "--mcp-oauth-issuer", "https://auth.example.test/",
        "--mcp-oauth-resource-url", "https://mcp.blackserv.eu/mcp",
        "--mcp-oauth-jwks-uri", "https://auth.example.test/.well-known/jwks.json",
        "--mcp-oauth-scopes", "sentinel:read,sentinel:write",
    ])

    assert args.mcp_public_auth == "oauth"
    assert args.mcp_oauth_issuer == "https://auth.example.test/"
    assert args.mcp_oauth_resource_url == "https://mcp.blackserv.eu/mcp"
    assert args.mcp_oauth_jwks_uri == "https://auth.example.test/.well-known/jwks.json"
    assert args.mcp_oauth_scopes == "sentinel:read,sentinel:write"



def test_hub_oauth_public_auth_rejects_incomplete_configuration(tmp_path) -> None:
    source = _release(tmp_path, "3" * 40)
    with pytest.raises(InstallError, match="OAuth configuration is incomplete"):
        install_release(
            source,
            target_root=tmp_path / "root-oauth-incomplete",
            role="hub",
            mcp_public_auth="oauth",
            oauth_issuer_url="https://auth.example.test/",
            oauth_resource_url="https://mcp.blackserv.eu/mcp",
            oauth_jwks_uri="",
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )


@pytest.mark.parametrize("oauth_scopes", ["", "sentinel:read", "sentinel:write", "sentinel:reed,sentinel:write"])
def test_hub_oauth_public_auth_requires_read_and_write_scopes(tmp_path, oauth_scopes: str) -> None:
    source = _release(tmp_path, "35" * 20)
    with pytest.raises(InstallError, match="OAuth scopes must include sentinel:read and sentinel:write"):
        install_release(
            source,
            target_root=tmp_path / ("root-oauth-scopes-" + (oauth_scopes or "empty").replace(":", "-").replace(",", "-")),
            role="hub",
            mcp_public_auth="oauth",
            oauth_issuer_url="https://auth.example.test/",
            oauth_resource_url="https://mcp.blackserv.eu/mcp",
            oauth_jwks_uri="https://auth.example.test/.well-known/jwks.json",
            oauth_scopes=oauth_scopes,
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )


def test_hub_oauth_public_auth_rejects_non_https_urls(tmp_path) -> None:
    source = _release(tmp_path, "2" * 40)
    with pytest.raises(InstallError, match="OAuth issuer must be a valid HTTPS URL"):
        install_release(
            source,
            target_root=tmp_path / "root-oauth-http",
            role="hub",
            mcp_public_auth="oauth",
            oauth_issuer_url="http://auth.example.test/",
            oauth_resource_url="https://mcp.blackserv.eu/mcp",
            oauth_jwks_uri="https://auth.example.test/.well-known/jwks.json",
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )


def test_configure_hub_enables_policy_manager_on_current_release_without_reinstall(tmp_path) -> None:
    source = _release(tmp_path, "f1" * 20)
    root = tmp_path / "root-configure-hub"
    install_release(
        source,
        target_root=root,
        role="hub",
        panel_auth_mode="cloudflare-access",
        panel_trusted_proxy_cidrs="192.168.1.100/32",
        panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
        panel_cf_access_aud="panel-aud",
        mcp_allowed_hosts="hub.blackserv.eu",
        policy_manager_mode="off",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    current = (root / "opt/sentinel-bs/current").resolve()
    hub_env = root / "etc/sentinel-bs/hub.env"
    with hub_env.open("a", encoding="utf-8") as handle:
        handle.write("\nSENTINEL_BS_MCP_RESPONSE_PROFILE=compact\n")
    signing = root / "etc/sentinel-bs/policy-signing.seed"
    signing.write_bytes(b"s" * 32)
    signing.chmod(0o640)
    owner = tmp_path / "owners-configure-hub.json"
    owner.write_text('{"version":1,"subjects":["owner-sub"]}\n', encoding="utf-8")

    before_current = current
    before_signing = signing.read_bytes()

    configure_hub(
        target_root=root,
        policy_manager_mode="enabled",
        panel_public_origin="https://hub.blackserv.eu",
        panel_owner_subjects_source=owner,
        no_systemctl=True,
    )

    assert (root / "opt/sentinel-bs/current").resolve() == before_current
    env = hub_env.read_text(encoding="utf-8")
    assert "SENTINEL_BS_POLICY_MANAGER_MODE=enabled\n" in env
    assert "SENTINEL_BS_PANEL_PUBLIC_ORIGIN=https://hub.blackserv.eu\n" in env
    assert "SENTINEL_BS_MCP_ALLOWED_HOSTS=hub.blackserv.eu\n" in env
    assert "SENTINEL_BS_MCP_RESPONSE_PROFILE=compact\n" in env
    assert (root / "etc/sentinel-bs/panel-owner-subjects.json").read_text(encoding="utf-8") == '{"subjects":["owner-sub"],"version":1}\n'
    assert len((root / "etc/sentinel-bs/panel-csrf.secret").read_bytes()) == 32
    assert signing.read_bytes() == before_signing


def test_configure_hub_rejects_missing_current_release(tmp_path) -> None:
    with pytest.raises(InstallError, match="current hub release"):
        configure_hub(
            target_root=tmp_path / "missing-current",
            policy_manager_mode="enabled",
            panel_public_origin="https://hub.blackserv.eu",
            panel_owner_subjects=["owner-sub"],
            no_systemctl=True,
        )


def test_configure_hub_cli_parses_explicit_bootstrap() -> None:
    args = build_parser().parse_args([
        "configure-hub",
        "--root", "/tmp/sentinel-bs-root",
        "--policy-manager-mode", "enabled",
        "--panel-public-origin", "https://hub.blackserv.eu",
        "--panel-owner-subject", "owner-sub",
        "--no-systemctl",
    ])
    assert args.command == "configure-hub"
    assert args.policy_manager_mode == "enabled"
    assert args.panel_public_origin == "https://hub.blackserv.eu"
    assert args.panel_owner_subject == ["owner-sub"]
    assert args.no_systemctl is True


def test_configure_hub_rejects_tampered_current_release_before_config_change(tmp_path) -> None:
    source = _release(tmp_path, "f2" * 20)
    root = tmp_path / "root-configure-hub-tampered"
    install_release(
        source,
        target_root=root,
        role="hub",
        panel_auth_mode="cloudflare-access",
        panel_trusted_proxy_cidrs="192.168.1.100/32",
        panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
        panel_cf_access_aud="panel-aud",
        policy_manager_mode="off",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    hub_env = root / "etc/sentinel-bs/hub.env"
    before_env = hub_env.read_bytes()
    current = (root / "opt/sentinel-bs/current").resolve()
    with (current / "install.py").open("a", encoding="utf-8") as handle:
        handle.write("# tampered\n")

    with pytest.raises(InstallError, match="verification failed"):
        configure_hub(
            target_root=root,
            policy_manager_mode="enabled",
            panel_public_origin="https://hub.blackserv.eu",
            panel_owner_subjects=["owner-sub"],
            no_systemctl=True,
        )

    assert hub_env.read_bytes() == before_env
    assert not (root / "etc/sentinel-bs/panel-owner-subjects.json").exists()
    assert not (root / "etc/sentinel-bs/panel-csrf.secret").exists()
    assert not (root / "etc/sentinel-bs/policy-signing.seed").exists()


def test_configure_hub_rejects_malformed_env_before_security_bootstrap(tmp_path) -> None:
    source = _release(tmp_path, "f3" * 20)
    root = tmp_path / "root-configure-hub-bad-env"
    install_release(
        source,
        target_root=root,
        role="hub",
        panel_auth_mode="cloudflare-access",
        panel_trusted_proxy_cidrs="192.168.1.100/32",
        panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
        panel_cf_access_aud="panel-aud",
        policy_manager_mode="off",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    hub_env = root / "etc/sentinel-bs/hub.env"
    hub_env.write_text(
        hub_env.read_text(encoding="utf-8").replace(
            "SENTINEL_BS_PANEL_CF_ACCESS_AUD=panel-aud\n", ""
        ),
        encoding="utf-8",
    )

    with pytest.raises(InstallError, match="current hub environment"):
        configure_hub(
            target_root=root,
            policy_manager_mode="enabled",
            panel_public_origin="https://hub.blackserv.eu",
            panel_owner_subjects=["owner-sub"],
            no_systemctl=True,
        )

    assert not (root / "etc/sentinel-bs/panel-owner-subjects.json").exists()
    assert not (root / "etc/sentinel-bs/panel-csrf.secret").exists()
    assert not (root / "etc/sentinel-bs/policy-signing.seed").exists()


def test_configure_hub_validates_retained_panel_env_before_creating_security_material(tmp_path) -> None:
    source = _release(tmp_path, "f4" * 20)
    root = tmp_path / "root-configure-hub-invalid-retained-env"
    install_release(
        source,
        target_root=root,
        role="hub",
        panel_auth_mode="cloudflare-access",
        panel_trusted_proxy_cidrs="192.168.1.100/32",
        panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
        panel_cf_access_aud="panel-aud",
        policy_manager_mode="off",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    etc = root / "etc/sentinel-bs"
    hub_env = etc / "hub.env"
    hub_env.write_text(
        hub_env.read_text(encoding="utf-8").replace(
            "SENTINEL_BS_PANEL_TRUSTED_PROXY_CIDRS=192.168.1.100/32\n",
            "SENTINEL_BS_PANEL_TRUSTED_PROXY_CIDRS=\n",
        ),
        encoding="utf-8",
    )

    with pytest.raises(InstallError, match="panel Cloudflare Access configuration is incomplete"):
        configure_hub(
            target_root=root,
            policy_manager_mode="enabled",
            panel_public_origin="https://hub.blackserv.eu",
            panel_owner_subjects=["owner-sub"],
            no_systemctl=True,
        )

    assert not (etc / "panel-owner-subjects.json").exists()
    assert not (etc / "panel-csrf.secret").exists()
    assert not (etc / "policy-signing.seed").exists()


def test_configure_hub_preserves_custom_policy_security_paths(tmp_path) -> None:
    source = _release(tmp_path, "f5" * 20)
    root = tmp_path / "root-configure-hub-custom-security-paths"
    install_release(
        source,
        target_root=root,
        role="hub",
        panel_auth_mode="cloudflare-access",
        panel_trusted_proxy_cidrs="192.168.1.100/32",
        panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
        panel_cf_access_aud="panel-aud",
        policy_manager_mode="off",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    etc = root / "etc/sentinel-bs"
    custom = etc / "custom-policy-security"
    custom.mkdir(mode=0o750)
    owner_path = "/etc/sentinel-bs/custom-policy-security/owners.json"
    csrf_path = "/etc/sentinel-bs/custom-policy-security/csrf.key"
    signing_path = "/etc/sentinel-bs/custom-policy-security/signing.seed"
    signing = root / signing_path.lstrip("/")
    signing.write_bytes(b"z" * 32)
    signing.chmod(0o640)
    before_signing = signing.read_bytes()

    hub_env = etc / "hub.env"
    env = hub_env.read_text(encoding="utf-8")
    env = env.replace(
        "SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE=/etc/sentinel-bs/panel-owner-subjects.json\n",
        f"SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE={owner_path}\n",
    ).replace(
        "SENTINEL_BS_PANEL_CSRF_SECRET_FILE=/etc/sentinel-bs/panel-csrf.secret\n",
        f"SENTINEL_BS_PANEL_CSRF_SECRET_FILE={csrf_path}\n",
    ).replace(
        "SENTINEL_BS_POLICY_SIGNING_KEY_FILE=/etc/sentinel-bs/policy-signing.seed\n",
        f"SENTINEL_BS_POLICY_SIGNING_KEY_FILE={signing_path}\n",
    )
    hub_env.write_text(env, encoding="utf-8")

    configure_hub(
        target_root=root,
        policy_manager_mode="enabled",
        panel_public_origin="https://hub.blackserv.eu",
        panel_owner_subjects=["owner-sub"],
        no_systemctl=True,
    )

    after_env = hub_env.read_text(encoding="utf-8")
    assert f"SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE={owner_path}\n" in after_env
    assert f"SENTINEL_BS_PANEL_CSRF_SECRET_FILE={csrf_path}\n" in after_env
    assert f"SENTINEL_BS_POLICY_SIGNING_KEY_FILE={signing_path}\n" in after_env
    assert (root / owner_path.lstrip("/")).read_text(encoding="utf-8") == '{"subjects":["owner-sub"],"version":1}\n'
    assert len((root / csrf_path.lstrip("/")).read_bytes()) == 32
    assert signing.read_bytes() == before_signing
    assert not (etc / "panel-owner-subjects.json").exists()
    assert not (etc / "panel-csrf.secret").exists()
    assert not (etc / "policy-signing.seed").exists()


def test_configure_hub_rejects_colliding_policy_security_paths_before_bootstrap(tmp_path) -> None:
    source = _release(tmp_path, "f6" * 20)
    root = tmp_path / "root-configure-hub-colliding-security-paths"
    install_release(
        source,
        target_root=root,
        role="hub",
        panel_auth_mode="cloudflare-access",
        panel_trusted_proxy_cidrs="192.168.1.100/32",
        panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
        panel_cf_access_aud="panel-aud",
        policy_manager_mode="off",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    etc = root / "etc/sentinel-bs"
    hub_env = etc / "hub.env"
    shared_path = "/etc/sentinel-bs/custom-policy-security/shared.key"
    custom = etc / "custom-policy-security"
    custom.mkdir(mode=0o750)
    env = hub_env.read_text(encoding="utf-8")
    env = env.replace(
        "SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE=/etc/sentinel-bs/panel-owner-subjects.json\n",
        f"SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE={shared_path}\n",
    ).replace(
        "SENTINEL_BS_PANEL_CSRF_SECRET_FILE=/etc/sentinel-bs/panel-csrf.secret\n",
        f"SENTINEL_BS_PANEL_CSRF_SECRET_FILE={shared_path}\n",
    ).replace(
        "SENTINEL_BS_POLICY_SIGNING_KEY_FILE=/etc/sentinel-bs/policy-signing.seed\n",
        "SENTINEL_BS_POLICY_SIGNING_KEY_FILE=/etc/sentinel-bs/custom-policy-security/signing.seed\n",
    )
    hub_env.write_text(env, encoding="utf-8")

    with pytest.raises(InstallError, match="policy security paths must be distinct"):
        configure_hub(
            target_root=root,
            policy_manager_mode="enabled",
            panel_public_origin="https://hub.blackserv.eu",
            panel_owner_subjects=["owner-sub"],
            no_systemctl=True,
        )

    assert not (root / shared_path.lstrip("/")).exists()
    assert not (custom / "signing.seed").exists()


def test_configure_hub_rejects_custom_security_parent_not_traversable_by_hub(tmp_path, monkeypatch) -> None:
    import types
    import tools.install as install_module

    source = _release(tmp_path, "f7" * 20)
    root = tmp_path / "root-configure-hub-untraversable-security-parent"
    install_release(
        source,
        target_root=root,
        role="hub",
        panel_auth_mode="cloudflare-access",
        panel_trusted_proxy_cidrs="192.168.1.100/32",
        panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
        panel_cf_access_aud="panel-aud",
        policy_manager_mode="off",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    etc = root / "etc/sentinel-bs"
    custom = etc / "custom-policy-security"
    custom.mkdir(mode=0o700)
    owner_path = "/etc/sentinel-bs/custom-policy-security/owners.json"
    csrf_path = "/etc/sentinel-bs/custom-policy-security/csrf.key"
    signing_path = "/etc/sentinel-bs/custom-policy-security/signing.seed"
    signing = root / signing_path.lstrip("/")
    signing.write_bytes(b"z" * 32)
    signing.chmod(0o640)

    hub_env = etc / "hub.env"
    env = hub_env.read_text(encoding="utf-8")
    env = env.replace(
        "SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE=/etc/sentinel-bs/panel-owner-subjects.json\n",
        f"SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE={owner_path}\n",
    ).replace(
        "SENTINEL_BS_PANEL_CSRF_SECRET_FILE=/etc/sentinel-bs/panel-csrf.secret\n",
        f"SENTINEL_BS_PANEL_CSRF_SECRET_FILE={csrf_path}\n",
    ).replace(
        "SENTINEL_BS_POLICY_SIGNING_KEY_FILE=/etc/sentinel-bs/policy-signing.seed\n",
        f"SENTINEL_BS_POLICY_SIGNING_KEY_FILE={signing_path}\n",
    )
    hub_env.write_text(env, encoding="utf-8")

    monkeypatch.setattr(install_module, "_live_root", lambda _root: True)
    monkeypatch.setattr(install_module.pwd, "getpwnam", lambda _name: types.SimpleNamespace(pw_uid=os.getuid()))
    monkeypatch.setattr(install_module.grp, "getgrnam", lambda _name: types.SimpleNamespace(gr_gid=os.getgid()))

    with pytest.raises(InstallError, match="policy security parent not accessible to hub"):
        configure_hub(
            target_root=root,
            policy_manager_mode="enabled",
            panel_public_origin="https://hub.blackserv.eu",
            panel_owner_subjects=["owner-sub"],
            no_systemctl=True,
        )

    assert not (root / owner_path.lstrip("/")).exists()
    assert not (root / csrf_path.lstrip("/")).exists()
    assert signing.read_bytes() == b"z" * 32

@pytest.mark.parametrize(
    "issuer_url",
    [
        "HTTPS://auth.example.test/",
        "https://Auth.example.test/",
        "https://auth.\texample.test/",
        "https://auth.example.test?",
        "https://auth.example.test#",
    ],
)
def test_hub_oauth_public_auth_rejects_noncanonical_url_spellings(tmp_path, issuer_url: str) -> None:
    source = _release(tmp_path, "36" * 20)
    with pytest.raises(InstallError, match="MCP OAuth issuer must be a valid HTTPS URL"):
        install_release(
            source,
            target_root=tmp_path / "root-oauth-noncanonical-url",
            role="hub",
            mcp_public_auth="oauth",
            oauth_issuer_url=issuer_url,
            oauth_resource_url="https://mcp.blackserv.eu/mcp",
            oauth_jwks_uri="https://auth.example.test/.well-known/jwks.json",
            oauth_scopes="sentinel:read,sentinel:write",
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )


@pytest.mark.parametrize(
    "issuer_url",
    [
        "https://127.0.0x1/",
        "https://0177.0.0.1/",
        "https://[0:0::1]/",
    ],
)
def test_hub_oauth_public_auth_rejects_noncanonical_numeric_hosts(tmp_path, issuer_url: str) -> None:
    source = _release(tmp_path, "37" * 20)
    with pytest.raises(InstallError, match="MCP OAuth issuer must be a valid HTTPS URL"):
        install_release(
            source,
            target_root=tmp_path / "root-oauth-numeric-host",
            role="hub",
            mcp_public_auth="oauth",
            oauth_issuer_url=issuer_url,
            oauth_resource_url="https://mcp.blackserv.eu/mcp",
            oauth_jwks_uri="https://auth.example.test/.well-known/jwks.json",
            oauth_scopes="sentinel:read,sentinel:write",
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )


def test_hub_oauth_public_auth_requires_exact_mcp_resource_path(tmp_path) -> None:
    source = _release(tmp_path, "38" * 20)
    with pytest.raises(InstallError, match="MCP OAuth resource URL must use /mcp path"):
        install_release(
            source,
            target_root=tmp_path / "root-oauth-resource-path",
            role="hub",
            mcp_public_auth="oauth",
            oauth_issuer_url="https://auth.example.test/",
            oauth_resource_url="https://mcp.blackserv.eu/api/mcp",
            oauth_jwks_uri="https://auth.example.test/.well-known/jwks.json",
            oauth_scopes="sentinel:read,sentinel:write",
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )


def test_upgrade_release_agent_preserves_runtime_state_byte_for_byte(tmp_path) -> None:
    root = tmp_path / "root-upgrade-agent"
    first = _release(tmp_path, "1" * 40)
    second = _release(tmp_path, "2" * 40)
    config = tmp_path / "agent-upgrade.yaml"
    config.write_text(
        "agent:\n  label: os1\nfeatures:\n  heartbeat: true\n",
        encoding="utf-8",
    )
    install_release(
        first,
        target_root=root,
        role="agent",
        config_source=config,
        hub_ws_url="wss://hub.blackserv.eu/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    etc = root / "etc/sentinel-bs"
    identity = etc / "identity.json"
    save_identity(identity, AgentIdentityFile("host-upgrade", "credential-upgrade"))
    trust_material = {
        "policy-authority.pub": b"A" * 32,
        "policy-authority.next.pub": b"B" * 32,
        "policy-authority.previous.pub": b"C" * 32,
        "authority-rotation.json": b'{"pending":"authority"}\n',
        "trust-generations.json": b'{"version":1,"attestation_generation":2,"authority_generation":3}\n',
        "attestation.key": b"D" * 32,
        "attestation.next.key": b"E" * 32,
        "attestation.previous.key": b"F" * 32,
        "attestation-rotation.json": b'{"pending":"attestation"}\n',
    }
    for name, value in trust_material.items():
        path = etc / name
        path.write_bytes(value)
        path.chmod(0o600 if name.endswith(".key") or name.endswith(".json") else 0o644)
    paths = [
        etc / "config.yaml",
        identity,
        etc / "agent.env",
        *(etc / name for name in trust_material),
    ]
    before = {path.name: path.read_bytes() for path in paths}

    installed = upgrade_release(
        second,
        target_root=root,
        role="agent",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    assert installed.name == "2" * 40
    assert (root / "opt/sentinel-bs/current").resolve() == installed.resolve()
    assert {path.name: path.read_bytes() for path in paths} == before


def test_upgrade_release_hub_preserves_environment_and_security_material(tmp_path) -> None:
    root = tmp_path / "root-upgrade-hub"
    first = _release(tmp_path, "3" * 40)
    second = _release(tmp_path, "4" * 40)
    owners = tmp_path / "owners-upgrade.json"
    owners.write_text('{"version":1,"subjects":["owner-sub"]}\n', encoding="utf-8")
    install_release(
        first,
        target_root=root,
        role="hub",
        hub_bind_host="0.0.0.0",
        mcp_allowed_hosts="hub.blackserv.eu,127.0.0.1:*",
        mcp_allowed_origins="https://hub.blackserv.eu",
        mcp_public_auth="cloudflare-access",
        mcp_trusted_internal_cidrs="127.0.0.0/8,::1/128",
        mcp_trusted_proxy_cidrs="192.168.1.100/32",
        cf_access_team_domain="https://long-star-c310.cloudflareaccess.com",
        cf_access_aud="mcp-aud",
        panel_auth_mode="cloudflare-access",
        panel_trusted_proxy_cidrs="192.168.1.100/32",
        panel_cf_team_domain="https://long-star-c310.cloudflareaccess.com",
        panel_cf_access_aud="panel-aud",
        policy_manager_mode="enabled",
        panel_public_origin="https://hub.blackserv.eu",
        panel_owner_subjects_source=owners,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    etc = root / "etc/sentinel-bs"
    # Simulate a live authority campaign/recovery slot. Upgrade must preserve
    # these bytes exactly and must not normalize current/next/previous.
    (etc / "policy-signing.next.seed").write_bytes(b"N" * 32)
    (etc / "policy-signing.next.seed").chmod(0o640)
    (etc / "policy-signing.previous.seed").write_bytes(b"P" * 32)
    (etc / "policy-signing.previous.seed").chmod(0o600)
    paths = [
        etc / "hub.env",
        etc / "panel-owner-subjects.json",
        etc / "panel-csrf.secret",
        etc / "policy-signing.seed",
        etc / "policy-signing.next.seed",
        etc / "policy-signing.previous.seed",
    ]
    before = {path.name: path.read_bytes() for path in paths}

    installed = upgrade_release(
        second,
        target_root=root,
        role="hub",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    assert installed.name == "4" * 40
    assert (root / "opt/sentinel-bs/current").resolve() == installed.resolve()
    assert {path.name: path.read_bytes() for path in paths} == before


def test_upgrade_release_agent_rejects_malformed_existing_ws_url_before_switch(tmp_path) -> None:
    root = tmp_path / "root-upgrade-agent-bad-env"
    first = _release(tmp_path, "5" * 40)
    second = _release(tmp_path, "6" * 40)
    config = tmp_path / "agent-upgrade-bad-env.yaml"
    config.write_text("features:\n  heartbeat: true\n", encoding="utf-8")
    install_release(
        first,
        target_root=root,
        role="agent",
        config_source=config,
        hub_ws_url="wss://hub.blackserv.eu/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    current = root / "opt/sentinel-bs/current"
    before_current = current.resolve()
    env = root / "etc/sentinel-bs/agent.env"
    env.write_text("SENTINEL_BS_HUB_WS_URL=wss://\n", encoding="utf-8")

    with pytest.raises(InstallError, match="current agent environment"):
        upgrade_release(
            second,
            target_root=root,
            role="agent",
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )

    assert current.resolve() == before_current
    assert not (root / "opt/sentinel-bs/releases" / ("6" * 40)).exists()


def test_upgrade_cli_parses_state_preserving_upgrade() -> None:
    args = build_parser().parse_args([
        "upgrade",
        "--role", "agent",
        "--source", "/var/tmp/release",
        "--no-systemctl",
    ])
    assert args.command == "upgrade"
    assert args.role == "agent"
    assert args.source == Path("/var/tmp/release")
    assert args.no_systemctl is True


def test_agent_breakglass_standalone_recovers_bad_intact_release_without_sentinelx(tmp_path) -> None:
    import importlib.util

    root = tmp_path / "root-agent-breakglass"
    first_id = "e" * 40
    second_id = "f" * 40
    first = _release(tmp_path, first_id)
    second = _release(tmp_path, second_id)
    config = tmp_path / "agent-breakglass.yaml"
    config.write_text("features:\n  heartbeat: true\n", encoding="utf-8")

    installed_first = install_release(
        first,
        target_root=root,
        role="agent",
        config_source=config,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    installed_second = install_release(
        second,
        target_root=root,
        role="agent",
        config_source=None,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    current = root / "opt/sentinel-bs/current"
    assert current.resolve() == installed_second.resolve()
    config_before = (root / "etc/sentinel-bs/config.yaml").read_bytes()

    # Simulate a functionally bad/tampered current release while preserving its
    # validator runtime. Break-glass itself lives outside current under /usr/local.
    (installed_second / "wheelhouse/sentinel_bs.whl").write_bytes(b"bad-release")
    standalone = root / "usr/local/lib/sentinel-bs-breakglass/sentinel_bs_breakglass.py"
    assert standalone.is_file()
    spec = importlib.util.spec_from_file_location(
        "sentinel_bs_breakglass_agent_standalone", standalone
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
        with pytest.raises(module.BreakGlassError, match="verification"):
            module.execute(["check", "--role", "agent"], root=root, euid=0)
        recovered = module.execute(
            ["reinstall-release", "--role", "agent", "--release-id", first_id],
            root=root,
            euid=0,
        )
        assert recovered["ok"] is True
        assert current.resolve() == installed_first.resolve()
        checked = module.execute(["check", "--role", "agent"], root=root, euid=0)
        assert checked["ok"] is True
        assert checked["release_id"] == first_id
        assert (root / "etc/sentinel-bs/config.yaml").read_bytes() == config_before
        assert not any(name.startswith("sentinelx") for name in sys.modules)
    finally:
        sys.modules.pop(spec.name, None)


def test_offline_ab_agent_install_upgrade_rollback_reactivate_is_deterministic(tmp_path) -> None:
    root = tmp_path / "root-offline-ab-agent"
    release_a_id = "a" * 40
    release_b_id = "b" * 40
    release_a = _release(tmp_path, release_a_id)
    release_b = _release(tmp_path, release_b_id)
    config = tmp_path / "offline-ab-agent.yaml"
    config.write_text(
        "agent:\n  label: offline-ab\nfeatures:\n  heartbeat: true\n",
        encoding="utf-8",
    )

    installed_a = install_release(
        release_a,
        target_root=root,
        role="agent",
        config_source=config,
        hub_ws_url="wss://offline.invalid/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    etc = root / "etc/sentinel-bs"
    identity = etc / "identity.json"
    save_identity(identity, AgentIdentityFile("offline-host", "offline-credential"))
    trust_files = {
        "attestation.key": (b"A" * 32, 0o600),
        "policy-authority.pub": (b"B" * 32, 0o644),
        "host-id": (b"00000000-0000-4000-8000-0000000000ab\n", 0o644),
        "trust-generations.json": (
            b'{"version":1,"attestation_generation":1,"authority_generation":1}\n',
            0o600,
        ),
    }
    for name, (payload, mode) in trust_files.items():
        path = etc / name
        path.write_bytes(payload)
        path.chmod(mode)
    persistent = [etc / "config.yaml", etc / "agent.env", identity, *(etc / name for name in trust_files)]
    baseline = {path.name: path.read_bytes() for path in persistent}

    installed_b = upgrade_release(
        release_b,
        target_root=root,
        role="agent",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    current = root / "opt/sentinel-bs/current"
    assert installed_a.name == release_a_id
    assert installed_b.name == release_b_id
    assert current.resolve() == installed_b.resolve()
    assert {path.name: path.read_bytes() for path in persistent} == baseline

    rollback_release(root, release_a_id, role="agent", no_systemctl=True)
    assert current.resolve() == installed_a.resolve()
    assert {path.name: path.read_bytes() for path in persistent} == baseline

    rollback_release(root, release_b_id, role="agent", no_systemctl=True)
    assert current.resolve() == installed_b.resolve()
    assert {path.name: path.read_bytes() for path in persistent} == baseline
    assert sorted(path.name for path in (root / "opt/sentinel-bs/releases").iterdir()) == [
        release_a_id,
        release_b_id,
    ]


def test_offline_ab_hub_install_upgrade_rollback_reactivate_is_deterministic(tmp_path) -> None:
    root = tmp_path / "root-offline-ab-hub"
    release_a_id = "c" * 40
    release_b_id = "d" * 40
    release_a = _release(tmp_path, release_a_id)
    release_b = _release(tmp_path, release_b_id)

    installed_a = install_release(
        release_a,
        target_root=root,
        role="hub",
        hub_bind_host="127.0.0.1",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    etc = root / "etc/sentinel-bs"
    state_db = root / "var/lib/sentinel-bs/hub.db"
    state_db.parent.mkdir(parents=True, exist_ok=True)
    state_db.write_bytes(b"persistent-hub-state")
    persistent = [etc / "hub.env", state_db]
    baseline = {str(path.relative_to(root)): path.read_bytes() for path in persistent}

    installed_b = upgrade_release(
        release_b,
        target_root=root,
        role="hub",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    current = root / "opt/sentinel-bs/current"
    assert installed_a.name == release_a_id
    assert installed_b.name == release_b_id
    assert current.resolve() == installed_b.resolve()
    assert {str(path.relative_to(root)): path.read_bytes() for path in persistent} == baseline

    rollback_release(root, release_a_id, role="hub", no_systemctl=True)
    assert current.resolve() == installed_a.resolve()
    assert {str(path.relative_to(root)): path.read_bytes() for path in persistent} == baseline

    rollback_release(root, release_b_id, role="hub", no_systemctl=True)
    assert current.resolve() == installed_b.resolve()
    assert {str(path.relative_to(root)): path.read_bytes() for path in persistent} == baseline
    assert sorted(path.name for path in (root / "opt/sentinel-bs/releases").iterdir()) == [
        release_a_id,
        release_b_id,
    ]


def test_install_failure_after_release_promotion_removes_unselected_partial_for_retry(
    tmp_path, monkeypatch
) -> None:
    import tools.install as install_module

    release_id = "9" * 40
    source = _release(tmp_path, release_id)
    root = tmp_path / "root-partial-retry"
    original_install_units = install_module._install_units

    def fail_install_units(*_args, **_kwargs) -> None:
        raise InstallError("simulated unit install failure")

    monkeypatch.setattr(install_module, "_install_units", fail_install_units)
    with pytest.raises(InstallError, match="simulated unit install failure"):
        install_release(
            source,
            target_root=root,
            role="hub",
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )

    partial = root / "opt/sentinel-bs/releases" / release_id
    assert not partial.exists()
    assert not (root / "opt/sentinel-bs/current").exists()

    monkeypatch.setattr(install_module, "_install_units", original_install_units)
    installed = install_release(
        source,
        target_root=root,
        role="hub",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    assert installed == partial
    assert (root / "opt/sentinel-bs/current").resolve() == partial.resolve()


def test_agent_upgrade_unit_snapshot_failure_removes_unselected_candidate(tmp_path, monkeypatch) -> None:
    import tools.install as install_module

    root = tmp_path / "root-upgrade-unit-snapshot-failure"
    first = _release(tmp_path, "3" * 40)
    second = _release(tmp_path, "4" * 40)
    config = tmp_path / "upgrade-unit-snapshot-agent.yaml"
    config.write_text("features:\n  heartbeat: true\n", encoding="utf-8")
    install_release(
        first,
        target_root=root,
        role="agent",
        config_source=config,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    def fail_snapshot(*_args, **_kwargs):
        raise InstallError("simulated unit snapshot failure")

    monkeypatch.setattr(install_module, "_snapshot_units", fail_snapshot)
    with pytest.raises(InstallError, match="simulated unit snapshot failure"):
        upgrade_release(
            second,
            target_root=root,
            role="agent",
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )

    assert (root / "opt/sentinel-bs/current").resolve().name == "3" * 40
    assert not (root / "opt/sentinel-bs/releases" / ("4" * 40)).exists()


def test_agent_upgrade_failure_after_unit_install_restores_previous_units(tmp_path, monkeypatch) -> None:
    import tools.install as install_module

    root = tmp_path / "root-upgrade-unit-rollback"
    first = _release(tmp_path, "1" * 40)
    second = _release(tmp_path, "2" * 40)
    config = tmp_path / "upgrade-unit-agent.yaml"
    config.write_text("features:\n  heartbeat: true\n", encoding="utf-8")

    install_release(
        first,
        target_root=root,
        role="agent",
        config_source=config,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    unit = root / "etc/systemd/system/sentinel-bs-privileged.service"
    baseline = unit.read_bytes()

    candidate_unit = second / "systemd/sentinel-bs-privileged.service"
    candidate_unit.write_text(
        candidate_unit.read_text(encoding="utf-8") + "\n# candidate-relaxed-unit\n",
        encoding="utf-8",
    )
    write_manifest(second, release_id="2" * 40)

    original_prepare = install_module._prepare_persistent_layout

    def fail_after_units(*_args, **_kwargs) -> None:
        raise InstallError("simulated post-unit pre-cutover failure")

    monkeypatch.setattr(install_module, "_prepare_persistent_layout", fail_after_units)
    with pytest.raises(InstallError, match="simulated post-unit pre-cutover failure"):
        upgrade_release(
            second,
            target_root=root,
            role="agent",
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )

    assert unit.read_bytes() == baseline
    assert (root / "opt/sentinel-bs/current").resolve().name == "1" * 40
    assert not (root / "opt/sentinel-bs/releases" / ("2" * 40)).exists()

    monkeypatch.setattr(install_module, "_prepare_persistent_layout", original_prepare)


def test_agent_upgrade_holds_policy_lock_through_current_cutover(tmp_path, monkeypatch) -> None:
    import tools.install as install_module
    from sentinel_bs_agent.policy_trust import policy_transaction_lock

    root = tmp_path / "root-upgrade-policy-lock"
    first = _release(tmp_path, "d" * 40)
    second = _release(tmp_path, "e" * 40)
    config = tmp_path / "upgrade-lock-agent.yaml"
    config.write_text("features:\n  heartbeat: true\n", encoding="utf-8")
    install_release(
        first,
        target_root=root,
        role="agent",
        config_source=config,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    cutover_entered = threading.Event()
    release_cutover = threading.Event()
    original_atomic_current = install_module._atomic_current

    def blocking_atomic_current(link, release_dir):
        cutover_entered.set()
        assert release_cutover.wait(timeout=5)
        original_atomic_current(link, release_dir)

    monkeypatch.setattr(install_module, "_atomic_current", blocking_atomic_current)
    result: list[object] = []

    def run_upgrade() -> None:
        try:
            result.append(
                install_release(
                    second,
                    target_root=root,
                    role="agent",
                    config_source=None,
                    hub_ws_url="ws://192.168.1.200:8780/agent/ws",
                    defer_enrollment=True,
                    no_systemctl=True,
                    venv_builder=_fake_venv_builder,
                )
            )
        except BaseException as exc:  # pragma: no cover - surfaced below
            result.append(exc)

    worker = threading.Thread(target=run_upgrade, daemon=True)
    worker.start()
    assert cutover_entered.wait(timeout=5)

    acquired = threading.Event()

    def competing_policy_mutation() -> None:
        with policy_transaction_lock(
            root / "etc/sentinel-bs", expected_uid=os.geteuid()
        ):
            acquired.set()

    competitor = threading.Thread(target=competing_policy_mutation, daemon=True)
    competitor.start()
    assert not acquired.wait(timeout=0.25), "policy lock released before upgrade cutover completed"
    release_cutover.set()
    worker.join(timeout=5)
    competitor.join(timeout=5)
    assert not worker.is_alive() and not competitor.is_alive()
    assert acquired.is_set()
    assert result and not isinstance(result[0], BaseException)
    assert (root / "opt/sentinel-bs/current").resolve().name == "e" * 40


def test_agent_upgrade_lock_acquisition_failure_cleans_unselected_release(tmp_path, monkeypatch) -> None:
    import tools.install as install_module

    root = tmp_path / "root-upgrade-lock-failure"
    first_id = "a" * 40
    second_id = "b" * 40
    first = _release(tmp_path, first_id)
    second = _release(tmp_path, second_id)
    config = tmp_path / "upgrade-lock-failure-agent.yaml"
    config.write_text("features:\n  heartbeat: true\n", encoding="utf-8")
    install_release(
        first,
        target_root=root,
        role="agent",
        config_source=config,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    @contextmanager
    def fail_policy_lock(_root):
        raise InstallError("simulated policy lock failure")
        yield  # pragma: no cover

    monkeypatch.setattr(install_module, "_agent_policy_transaction_lock", fail_policy_lock)
    with pytest.raises(InstallError, match="simulated policy lock failure"):
        install_release(
            second,
            target_root=root,
            role="agent",
            config_source=None,
            hub_ws_url="ws://192.168.1.200:8780/agent/ws",
            defer_enrollment=True,
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )

    assert (root / "opt/sentinel-bs/current").resolve().name == first_id
    assert not (root / "opt/sentinel-bs/releases" / second_id).exists()



def test_agent_rollback_reinstalls_verified_target_release_units(tmp_path) -> None:
    root = tmp_path / "root-rollback-target-units"
    first = _release(tmp_path, "5" * 40)
    second = _release(tmp_path, "6" * 40)
    config = tmp_path / "rollback-target-units-agent.yaml"
    config.write_text("features:\n  heartbeat: true\n", encoding="utf-8")

    target_unit = first / "systemd/sentinel-bs-privileged.service"
    target_unit.write_text(
        target_unit.read_text(encoding="utf-8") + "\n# rollback-target-unit\n",
        encoding="utf-8",
    )
    write_manifest(first, release_id="5" * 40)

    live_unit = second / "systemd/sentinel-bs-privileged.service"
    live_unit.write_text(
        live_unit.read_text(encoding="utf-8") + "\n# current-newer-unit\n",
        encoding="utf-8",
    )
    write_manifest(second, release_id="6" * 40)

    install_release(
        first,
        target_root=root,
        role="agent",
        config_source=config,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    upgrade_release(
        second,
        target_root=root,
        role="agent",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    installed_unit = root / "etc/systemd/system/sentinel-bs-privileged.service"
    assert b"# current-newer-unit" in installed_unit.read_bytes()

    rollback_release(root, "5" * 40, role="agent", no_systemctl=True)

    assert (root / "opt/sentinel-bs/current").resolve().name == "5" * 40
    assert installed_unit.read_bytes() == target_unit.read_bytes()


def test_agent_no_systemctl_upgrade_writes_lifecycle_handoff_marker(tmp_path) -> None:
    root = tmp_path / "root-lifecycle-bootstrap-marker"
    first_id = "a" * 40
    second_id = "b" * 40
    first = _release(tmp_path, first_id)
    second = _release(tmp_path, second_id)
    config = tmp_path / "lifecycle-bootstrap-agent.yaml"
    config.write_text("features:\n  heartbeat: true\n", encoding="utf-8")

    install_release(
        first,
        target_root=root,
        role="agent",
        config_source=config,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    marker = root / "etc/sentinel-bs/.lifecycle-handoff.pending"
    assert not marker.exists()

    upgrade_release(
        second,
        target_root=root,
        role="agent",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    assert (root / "opt/sentinel-bs/current").resolve().name == second_id
    assert marker.read_text(encoding="utf-8") == second_id + "\n"
    assert marker.stat().st_mode & 0o777 == 0o640


def test_agent_upgrade_restores_units_even_if_handoff_marker_cleanup_fails(tmp_path, monkeypatch) -> None:
    import tools.install as install_module

    root = tmp_path / "root-handoff-cleanup-restore"
    first = _release(tmp_path, "1" * 40)
    second = _release(tmp_path, "2" * 40)
    config = tmp_path / "handoff-cleanup-agent.yaml"
    config.write_text("features:\n  heartbeat: true\n", encoding="utf-8")
    install_release(
        first,
        target_root=root,
        role="agent",
        config_source=config,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws",
        defer_enrollment=True,
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    restored = []
    real_restore = install_module._restore_units
    real_atomic_current = install_module._atomic_current

    def fail_second_cutover(current, release_dir):
        if release_dir.name == "2" * 40:
            raise OSError("simulated cutover failure")
        return real_atomic_current(current, release_dir)

    def fail_marker_cleanup(_root, _release_id):
        raise InstallError("simulated marker cleanup failure")

    def record_restore(restore_root, snapshot):
        restored.append(True)
        return real_restore(restore_root, snapshot)

    monkeypatch.setattr(install_module, "_atomic_current", fail_second_cutover)
    monkeypatch.setattr(install_module, "_remove_lifecycle_handoff_marker", fail_marker_cleanup)
    monkeypatch.setattr(install_module, "_restore_units", record_restore)

    with pytest.raises(InstallError, match="failed to restore systemd units after aborted install"):
        upgrade_release(
            second,
            target_root=root,
            role="agent",
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )

    assert restored == [True]


def test_agent_no_systemctl_upgrade_persists_exact_ota_trial(tmp_path) -> None:
    import json as json_module
    root = tmp_path / "root-ota-trial"
    first_id = "d" * 40
    second_id = "e" * 40
    first = _release(tmp_path, first_id)
    second = _release(tmp_path, second_id)
    config = tmp_path / "ota-trial-agent.yaml"
    config.write_text("features:\n  heartbeat: true\n", encoding="utf-8")
    install_release(
        first, target_root=root, role="agent", config_source=config,
        hub_ws_url="ws://192.168.1.200:8780/agent/ws", defer_enrollment=True,
        no_systemctl=True, venv_builder=_fake_venv_builder,
    )
    upgrade_release(
        second, target_root=root, role="agent", no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    state = root / "etc/sentinel-bs/.ota-trial.json"
    document = json_module.loads(state.read_text(encoding="utf-8"))
    assert document["previous"] == first_id
    assert document["target"] == second_id
    assert len(document["trial_id"]) == 32
    assert document["deadline"] > document["started"]
    assert state.stat().st_mode & 0o777 == 0o600
    guard_unit = root / "etc/systemd/system/sentinel-bs-ota-guard.service"
    assert guard_unit.is_file()
    guard_text = guard_unit.read_text(encoding="utf-8")
    assert "Type=exec" in guard_text
    assert "Type=oneshot" not in guard_text


@pytest.mark.parametrize("profile", [None, "legacy", "compact"])
def test_hub_cutover_keeps_cohosted_agent_units_on_selected_release(tmp_path, profile) -> None:
    first_id = "91" * 20
    second_id = "92" * 20
    first = _release(tmp_path, first_id)
    second = _release(tmp_path, second_id)
    first_agent_unit = first / "systemd/sentinel-bs-agent.service"
    second_agent_unit = second / "systemd/sentinel-bs-agent.service"
    first_agent_unit.write_text(
        first_agent_unit.read_text(encoding="utf-8") + "\n# cohost-first\n",
        encoding="utf-8",
    )
    second_agent_unit.write_text(
        second_agent_unit.read_text(encoding="utf-8") + "\n# cohost-second\n",
        encoding="utf-8",
    )
    (first / "runtime/lib/python3.12").mkdir(parents=True)
    write_manifest(first, release_id=first_id)
    write_manifest(second, release_id=second_id)

    root = tmp_path / "root-cohost"
    config = tmp_path / "cohost-agent.yaml"
    config.write_text(
        "agent:\n  label: hub-cohost\nfeatures:\n  heartbeat: true\n",
        encoding="utf-8",
    )
    installed_first = install_release(
        first, target_root=root, role="hub", no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    hub_env = root / "etc/sentinel-bs/hub.env"
    if profile is not None:
        with hub_env.open("a", encoding="utf-8") as handle:
            handle.write(f"\n# MCP settings\nSENTINEL_BS_MCP_RESPONSE_PROFILE={profile}\n")
    env_before = hub_env.read_bytes()
    env_stat = hub_env.stat()
    shutil.copy2(config, root / "etc/sentinel-bs/config.yaml")
    for name in (
        "sentinel-bs-agent.service", "sentinel-bs-privileged.socket",
        "sentinel-bs-privileged.service",
    ):
        shutil.copy2(first / "systemd" / name, root / "etc/systemd/system" / name)
    # A legacy co-host can have its Hub URL in config.yaml and no agent.env.
    identity = root / "etc/sentinel-bs/identity.json"
    save_identity(identity, AgentIdentityFile("host-test", "fixture-value"))
    identity_before = identity.read_bytes()
    installed_config = root / "etc/sentinel-bs/config.yaml"
    config_before = installed_config.read_bytes()
    assert "# cohost-first" in (
        root / "etc/systemd/system/sentinel-bs-agent.service"
    ).read_text(encoding="utf-8")

    upgrade_release(
        second,
        target_root=root,
        role="hub",
        no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    assert (root / "opt/sentinel-bs/current").resolve().name == second_id
    assert installed_config.read_bytes() == config_before
    assert hub_env.read_bytes() == env_before
    assert hub_env.stat().st_ino == env_stat.st_ino
    agent_unit = root / "etc/systemd/system/sentinel-bs-agent.service"
    assert "# cohost-second" in agent_unit.read_text(encoding="utf-8")

    cache = installed_first / "runtime/lib/python3.12/__pycache__"
    cache.mkdir()
    (cache / "site.cpython-312.pyc").write_bytes(b"fixture bytecode")
    rollback_release(root, first_id, role="hub", no_systemctl=True)

    assert (root / "opt/sentinel-bs/current").resolve().name == first_id
    assert not cache.exists()
    assert verify_manifest(installed_first, allowed_extra_prefixes=("venv",))["release_id"] == first_id
    assert hub_env.read_bytes() == env_before
    assert hub_env.stat().st_ino == env_stat.st_ino
    assert installed_config.read_bytes() == config_before
    assert identity.read_bytes() == identity_before
    assert not (root / "etc/sentinel-bs/agent.env").exists()
    assert "# cohost-first" in agent_unit.read_text(encoding="utf-8")
    assert "# cohost-second" not in agent_unit.read_text(encoding="utf-8")



def _install_tree_snapshot(*paths: Path) -> dict:
    snapshot = {}
    for tree in paths:
        for path in (tree, *tree.rglob("*")):
            info = path.lstat()
            if path.is_symlink():
                content = os.readlink(path)
            elif path.is_file():
                content = path.read_bytes()
            else:
                content = None
            snapshot[path] = (
                info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_mtime_ns, info.st_ctime_ns, content,
            )
    return snapshot


@pytest.mark.parametrize("rejection", ["manifest", "installed-candidate", "cohost-config"])
def test_hub_upgrade_rejects_candidate_without_mutating_active_state(
    tmp_path, monkeypatch, rejection
) -> None:
    from tools import install as installer
    from tools.sentinel_bs_release import ReleaseVerificationError

    root = tmp_path / "root"
    source = _release(tmp_path, "a" * 40)
    candidate = _release(tmp_path, "b" * 40)
    options = dict(target_root=root, role="hub", no_systemctl=True)
    prior = install_release(source, **options, venv_builder=_fake_venv_builder)
    (root / "etc/sentinel-bs/config.yaml").write_text("agent: {}\n", encoding="utf-8")
    unit_dir = root / "etc/systemd/system"
    for name in installer._unit_names("agent"):
        shutil.copy2(source / "systemd" / name, unit_dir / name)
    cache = prior / "runtime/__pycache__"
    cache.mkdir()
    (cache / "site.cpython-312.pyc").write_bytes(b"fixture bytecode")
    current = root / "opt/sentinel-bs/current"
    etc = root / "etc/sentinel-bs"
    # This advisory lock is coordination metadata, outside the config snapshot.
    with installer._agent_policy_transaction_lock(root):
        pass
    before = _install_tree_snapshot(prior, etc, unit_dir, current)

    def build_venv(path):
        _fake_venv_builder(path)
        if rejection == "installed-candidate":
            (path / "systemd/sentinel-bs-hub.service").write_bytes(b"changed after staging")

    if rejection == "manifest":
        (candidate / "systemd/sentinel-bs-hub.service").write_bytes(b"changed before staging")
        error, message = InstallError, "release verification failed"
    elif rejection == "installed-candidate":
        error, message = ReleaseVerificationError, "hash mismatch"
    else:
        def reject_config(*args, **kwargs):
            raise InstallError("invalid existing agent config")

        monkeypatch.setattr(installer, "_validate_agent_config", reject_config)
        error, message = InstallError, "invalid existing agent config"

    with pytest.raises(error, match=message):
        upgrade_release(candidate, **options, venv_builder=build_venv)

    assert _install_tree_snapshot(prior, etc, unit_dir, current) == before
    assert list(prior.parent.iterdir()) == [prior]


@pytest.mark.parametrize("extra_line", [
    "SENTINEL_BS_MCP_RESPONSE_PROFILE=unknown",
    "SENTINEL_BS_MCP_RESPONSE_PROFILE=legacy\nSENTINEL_BS_MCP_RESPONSE_PROFILE=compact",
    "UNSUPPORTED_HUB_SETTING=1",
])
def test_hub_upgrade_rejects_invalid_environment_before_switch(tmp_path, extra_line) -> None:
    root = tmp_path / "root"
    options = dict(
        target_root=root, role="hub", no_systemctl=True, venv_builder=_fake_venv_builder
    )
    prior = install_release(_release(tmp_path, "a" * 40), **options)
    candidate = _release(tmp_path, "b" * 40)
    hub_env = root / "etc/sentinel-bs/hub.env"
    with hub_env.open("a", encoding="utf-8") as handle:
        handle.write(f"\n{extra_line}\n")
    env_before = hub_env.read_bytes()

    with pytest.raises(InstallError, match="invalid current hub environment"):
        upgrade_release(candidate, **options)

    assert (root / "opt/sentinel-bs/current").resolve() == prior
    assert hub_env.read_bytes() == env_before


@pytest.mark.parametrize("tamper", [
    "tracked", "unexpected", "loose-bytecode", "symlink", "writable-cache", "venv-link",
    "wrong-id", "active",
])
def test_hub_rollback_rejects_tampered_target_before_switch(tmp_path, tamper) -> None:
    root = tmp_path / "root"
    options = dict(
        target_root=root, role="hub", no_systemctl=True, venv_builder=_fake_venv_builder
    )
    source = _release(tmp_path, "a" * 40)
    (source / "runtime/lib/python3.12").mkdir(parents=True)
    write_manifest(source, release_id="a" * 40)
    prior = install_release(source, **options)
    active = upgrade_release(_release(tmp_path, "b" * 40), **options)
    target = active if tamper == "active" else prior
    runtime = target / "runtime"
    cache = runtime / ("__pycache__" if tamper == "active" else "lib/python3.12/__pycache__")
    cache.mkdir()
    artifact = cache / "site.cpython-312.pyc"
    if tamper == "symlink":
        outside = tmp_path / "outside.pyc"
        outside.write_bytes(b"untouched")
        artifact.symlink_to(outside)
    else:
        artifact.write_bytes(b"generated")
    if tamper == "tracked":
        (runtime / "bin/python3.12").write_text("different runtime", encoding="utf-8")
    elif tamper == "unexpected":
        (cache / "unexpected.txt").write_text("keep", encoding="utf-8")
    elif tamper == "loose-bytecode":
        (runtime / "unexpected.pyc").write_bytes(b"keep")
    elif tamper == "writable-cache":
        artifact.chmod(0o666)
    elif tamper == "venv-link":
        (target / "venv/bin/outside").symlink_to(tmp_path)
    elif tamper == "wrong-id":
        artifact.unlink()
        cache.rmdir()
        write_manifest(target, release_id="c" * 40)

    unit = root / "etc/systemd/system/sentinel-bs-hub.service"
    unit_before = unit.read_bytes()
    with pytest.raises(InstallError, match="release verification failed"):
        rollback_release(root, target.name, role="hub", no_systemctl=True)

    assert (root / "opt/sentinel-bs/current").resolve() == active
    assert unit.read_bytes() == unit_before
    if tamper == "symlink":
        assert artifact.is_symlink() and outside.read_bytes() == b"untouched"
    if tamper not in {"symlink", "wrong-id"}:
        assert artifact.read_bytes() == b"generated"


def test_hub_cutover_rejects_incomplete_cohost_agent_state_before_release_change(tmp_path) -> None:
    release_id = "93" * 20
    source = _release(tmp_path, release_id)
    root = tmp_path / "root-incomplete-cohost"
    etc = root / "etc/sentinel-bs"
    etc.mkdir(parents=True)
    (etc / "config.yaml").write_text(
        "features:\n  heartbeat: true\n",
        encoding="utf-8",
    )

    with pytest.raises(InstallError, match="incomplete cohost agent state"):
        install_release(
            source,
            target_root=root,
            role="hub",
            no_systemctl=True,
            venv_builder=_fake_venv_builder,
        )

    assert not (root / "opt/sentinel-bs/current").exists()


def test_upgrade_prunes_only_superseded_verified_release_directories(tmp_path) -> None:
    root = tmp_path / "root-retention"
    release_a = _release(tmp_path, "a" * 40)
    release_b = _release(tmp_path, "b" * 40)
    release_c = _release(tmp_path, "c" * 40)

    installed_a = install_release(
        release_a, target_root=root, role="hub", hub_bind_host="127.0.0.1",
        no_systemctl=True, venv_builder=_fake_venv_builder,
    )
    installed_b = upgrade_release(
        release_b, target_root=root, role="hub", no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    releases = root / "opt/sentinel-bs/releases"
    unknown = releases / "not-a-release"
    unknown.mkdir()
    outside = tmp_path / "outside-release-like"
    outside.mkdir()
    deceptive = releases / ("d" * 40)
    deceptive.symlink_to(outside, target_is_directory=True)
    malformed = releases / ("1" * 40)
    malformed.mkdir()
    (malformed / "manifest.json").write_bytes(bytes([0xFF]))

    installed_c = upgrade_release(
        release_c, target_root=root, role="hub", no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    assert (root / "opt/sentinel-bs/current").resolve() == installed_c.resolve()
    assert not installed_a.exists()
    assert installed_b.is_dir()
    assert installed_c.is_dir()
    assert unknown.is_dir()
    assert deceptive.is_symlink()
    assert outside.is_dir()
    assert malformed.is_dir()


def test_upgrade_retention_cleanup_failure_does_not_fail_committed_upgrade(
    tmp_path, monkeypatch, capsys
) -> None:
    import tools.install as install_module

    root = tmp_path / "root-retention-failure"
    release_a = _release(tmp_path, "e" * 40)
    release_b = _release(tmp_path, "f" * 40)

    installed_a = install_release(
        release_a, target_root=root, role="hub", hub_bind_host="127.0.0.1",
        no_systemctl=True, venv_builder=_fake_venv_builder,
    )

    def fail_cleanup(_root, _keep):
        raise PermissionError("simulated retention cleanup failure")

    monkeypatch.setattr(install_module, "_prune_superseded_releases", fail_cleanup)
    installed_b = upgrade_release(
        release_b, target_root=root, role="hub", no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    assert (root / "opt/sentinel-bs/current").resolve() == installed_b.resolve()
    assert installed_a.is_dir()
    assert installed_b.is_dir()
    assert "WARNING: release retention cleanup failed: PermissionError" in capsys.readouterr().err


def test_release_store_lock_serializes_concurrent_release_mutations(tmp_path) -> None:
    import tools.install as install_module

    root = tmp_path / "root-release-lock"
    store = root / "opt/sentinel-bs"
    store.mkdir(parents=True)
    store.chmod(0o755)

    started = threading.Event()
    acquired = threading.Event()

    def contender() -> None:
        started.set()
        with install_module._release_store_transaction_lock(root):
            acquired.set()

    with install_module._release_store_transaction_lock(root):
        worker = threading.Thread(target=contender, daemon=True)
        worker.start()
        assert started.wait(timeout=1)
        assert not acquired.wait(timeout=0.1)

    assert acquired.wait(timeout=1)
    worker.join(timeout=1)
    assert not worker.is_alive()


def test_hub_upgrade_retention_preserves_pending_agent_trial_releases(tmp_path) -> None:
    import tools.install as install_module

    root = tmp_path / "root-pending-trial-retention"
    release_a = _release(tmp_path, "2" * 40)
    release_b = _release(tmp_path, "3" * 40)
    release_c = _release(tmp_path, "4" * 40)
    release_d = _release(tmp_path, "5" * 40)

    installed_a = install_release(
        release_a, target_root=root, role="hub", hub_bind_host="127.0.0.1",
        no_systemctl=True, venv_builder=_fake_venv_builder,
    )
    installed_b = upgrade_release(
        release_b, target_root=root, role="hub", no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    install_module._write_lifecycle_trial(root, installed_a.name, installed_b.name)

    installed_c = upgrade_release(
        release_c, target_root=root, role="hub", no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )
    assert installed_a.is_dir()
    assert installed_b.is_dir()
    assert installed_c.is_dir()

    install_module._remove_lifecycle_trial(root, installed_b.name)
    installed_d = upgrade_release(
        release_d, target_root=root, role="hub", no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    assert not installed_a.exists()
    assert not installed_b.exists()
    assert installed_c.is_dir()
    assert installed_d.is_dir()


def test_public_install_and_upgrade_are_serialized_across_release_promotion(tmp_path) -> None:
    root = tmp_path / "root-install-upgrade-race"
    release_a = _release(tmp_path, "6" * 40)
    release_b = _release(tmp_path, "7" * 40)
    release_c = _release(tmp_path, "8" * 40)

    installed_a = install_release(
        release_a, target_root=root, role="hub", hub_bind_host="127.0.0.1",
        no_systemctl=True, venv_builder=_fake_venv_builder,
    )

    promoted = threading.Event()
    allow_install = threading.Event()
    upgrade_started = threading.Event()
    upgrade_done = threading.Event()
    errors: list[BaseException] = []
    results: dict[str, Path] = {}

    def blocking_venv_builder(release_dir: Path) -> None:
        promoted.set()
        assert release_dir.is_dir()
        assert allow_install.wait(timeout=2)
        _fake_venv_builder(release_dir)

    def install_worker() -> None:
        try:
            results["install"] = install_release(
                release_b, target_root=root, role="hub", hub_bind_host="127.0.0.1",
                no_systemctl=True, venv_builder=blocking_venv_builder,
            )
        except BaseException as exc:
            errors.append(exc)

    def upgrade_worker() -> None:
        upgrade_started.set()
        try:
            results["upgrade"] = upgrade_release(
                release_c, target_root=root, role="hub", no_systemctl=True,
                venv_builder=_fake_venv_builder,
            )
        except BaseException as exc:
            errors.append(exc)
        finally:
            upgrade_done.set()

    installer = threading.Thread(target=install_worker, daemon=True)
    installer.start()
    assert promoted.wait(timeout=1)

    upgrader = threading.Thread(target=upgrade_worker, daemon=True)
    upgrader.start()
    assert upgrade_started.wait(timeout=1)
    assert not upgrade_done.wait(timeout=0.1)

    allow_install.set()
    installer.join(timeout=2)
    upgrader.join(timeout=2)

    assert not installer.is_alive()
    assert not upgrader.is_alive()
    assert errors == []
    installed_b = results["install"]
    installed_c = results["upgrade"]
    assert not installed_a.exists()
    assert installed_b.is_dir()
    assert installed_c.is_dir()
    assert (root / "opt/sentinel-bs/current").resolve() == installed_c.resolve()


def test_release_store_lock_refuses_symlinked_opt_parent(tmp_path) -> None:
    import tools.install as install_module

    root = tmp_path / "root-release-parent-symlink"
    root.mkdir()
    outside = tmp_path / "outside-release-parent"
    outside.mkdir()
    (root / "opt").symlink_to(outside, target_is_directory=True)

    with pytest.raises(InstallError, match="release lock parent invalid"):
        with install_module._release_store_transaction_lock(root):
            pass

    assert not (outside / "sentinel-bs").exists()


def test_rollback_waits_for_upgrade_retention_transaction(tmp_path, monkeypatch) -> None:
    import tools.install as install_module

    root = tmp_path / "root-upgrade-rollback-contention"
    release_a = _release(tmp_path, "9" * 40)
    release_b = _release(tmp_path, "a" * 40)
    release_c = _release(tmp_path, "b" * 40)

    install_release(
        release_a, target_root=root, role="hub", hub_bind_host="127.0.0.1",
        no_systemctl=True, venv_builder=_fake_venv_builder,
    )
    installed_b = upgrade_release(
        release_b, target_root=root, role="hub", no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    cleanup_entered = threading.Event()
    allow_cleanup = threading.Event()
    rollback_started = threading.Event()
    rollback_done = threading.Event()
    errors: list[BaseException] = []
    original_prune = install_module._prune_superseded_releases

    def blocking_prune(prune_root, keep):
        cleanup_entered.set()
        assert allow_cleanup.wait(timeout=2)
        return original_prune(prune_root, keep)

    monkeypatch.setattr(install_module, "_prune_superseded_releases", blocking_prune)

    def upgrade_worker() -> None:
        try:
            upgrade_release(
                release_c, target_root=root, role="hub", no_systemctl=True,
                venv_builder=_fake_venv_builder,
            )
        except BaseException as exc:
            errors.append(exc)

    def rollback_worker() -> None:
        rollback_started.set()
        try:
            rollback_release(root, installed_b.name, role="hub", no_systemctl=True)
        except BaseException as exc:
            errors.append(exc)
        finally:
            rollback_done.set()

    upgrader = threading.Thread(target=upgrade_worker, daemon=True)
    upgrader.start()
    assert cleanup_entered.wait(timeout=1)

    rollback = threading.Thread(target=rollback_worker, daemon=True)
    rollback.start()
    assert rollback_started.wait(timeout=1)
    assert not rollback_done.wait(timeout=0.1)

    allow_cleanup.set()
    upgrader.join(timeout=2)
    rollback.join(timeout=2)

    assert not upgrader.is_alive()
    assert not rollback.is_alive()
    assert errors == []
    assert installed_b.is_dir()
    assert (root / "opt/sentinel-bs/current").resolve() == installed_b.resolve()


def test_malformed_pending_trial_aborts_retention_without_failing_upgrade(
    tmp_path, capsys
) -> None:
    root = tmp_path / "root-malformed-trial-retention"
    release_a = _release(tmp_path, "c" * 40)
    release_b = _release(tmp_path, "d" * 40)
    release_c = _release(tmp_path, "e" * 40)

    installed_a = install_release(
        release_a, target_root=root, role="hub", hub_bind_host="127.0.0.1",
        no_systemctl=True, venv_builder=_fake_venv_builder,
    )
    installed_b = upgrade_release(
        release_b, target_root=root, role="hub", no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    trial = root / "etc/sentinel-bs/.ota-trial.json"
    trial.write_text("{not-json", encoding="utf-8")
    trial.chmod(0o600)

    installed_c = upgrade_release(
        release_c, target_root=root, role="hub", no_systemctl=True,
        venv_builder=_fake_venv_builder,
    )

    assert installed_a.is_dir()
    assert installed_b.is_dir()
    assert installed_c.is_dir()
    assert (root / "opt/sentinel-bs/current").resolve() == installed_c.resolve()
    assert "WARNING: release retention cleanup failed: InstallError" in capsys.readouterr().err
