import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_standalone_installer_import_does_not_create_bytecode_next_to_bundle(tmp_path) -> None:
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    shutil.copy2(ROOT / "tools/install.py", bundle / "install.py")
    shutil.copy2(ROOT / "tools/sentinel_bs_release.py", bundle / "sentinel_bs_release.py")

    subprocess.run([sys.executable, str(bundle / "install.py"), "--help"], check=True, capture_output=True)

    assert not (bundle / "__pycache__").exists()


def test_standalone_installer_help_exposes_public_auth_flags(tmp_path) -> None:
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    shutil.copy2(ROOT / "tools/install.py", bundle / "install.py")
    shutil.copy2(ROOT / "tools/sentinel_bs_release.py", bundle / "sentinel_bs_release.py")

    result = subprocess.run(
        [sys.executable, str(bundle / "install.py"), "install", "--help"],
        check=True,
        capture_output=True,
        text=True,
    )

    for flag in (
        "--mcp-public-auth",
        "--mcp-trusted-internal-cidrs",
        "--mcp-trusted-proxy-cidrs",
        "--cf-access-team-domain",
        "--cf-access-aud",
    ):
        assert flag in result.stdout



def test_standalone_installer_help_exposes_oauth_flags(tmp_path) -> None:
    bundle = tmp_path / "bundle-oauth"
    bundle.mkdir()
    shutil.copy2(ROOT / "tools/install.py", bundle / "install.py")
    shutil.copy2(ROOT / "tools/sentinel_bs_release.py", bundle / "sentinel_bs_release.py")

    result = subprocess.run(
        [sys.executable, str(bundle / "install.py"), "install", "--help"],
        check=True,
        capture_output=True,
        text=True,
    )

    for flag in (
        "--mcp-oauth-issuer",
        "--mcp-oauth-resource-url",
        "--mcp-oauth-jwks-uri",
        "--mcp-oauth-scopes",
    ):
        assert flag in result.stdout
