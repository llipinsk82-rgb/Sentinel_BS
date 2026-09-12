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
