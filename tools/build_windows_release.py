"""Build a self-contained Windows x64 ZIP from a clean Git revision."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

from tools.build_release import current_git_sha, ensure_source_matches_release, export_source_snapshot

RUNTIME_VERSION = "3.13.16"
RUNTIME_SHA256 = "97dae5274cc54867065e8d5a3226e48c35017ed332a0fdb0e27d5b5821961297"
RUNTIME_URL = f"https://www.python.org/ftp/python/{RUNTIME_VERSION}/python-{RUNTIME_VERSION}-embed-amd64.zip"


def sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def extract_runtime(archive: Path, target: Path) -> None:
    if sha256(archive) != RUNTIME_SHA256:
        raise ValueError("Python runtime SHA256 mismatch")
    target.mkdir()
    with zipfile.ZipFile(archive) as source:
        for entry in source.infolist():
            name = entry.filename
            if (not name or "/" in name or "\\" in name or ":" in name
                    or name in {".", ".."} or entry.is_dir()
                    or stat.S_ISLNK(entry.external_attr >> 16)):
                raise ValueError("unexpected embeddable runtime archive layout")
        source.extractall(target)
    if not (target / "python.exe").is_file():
        raise ValueError("missing embedded Python executable")
    (target / "python313._pth").write_text(
        "python313.zip\n.\nLib/site-packages\nimport site\n", encoding="ascii"
    )


def build(repo: Path, output: Path, runtime_zip: Path | None = None) -> Path:
    if os.name != "nt" or platform.machine().lower() not in {"amd64", "x86_64"}:
        raise RuntimeError("build requires Windows x64")
    if sys.version_info[:2] != (3, 13):
        raise RuntimeError("build requires Python 3.13 x64")
    release_id = current_git_sha(repo)
    ensure_source_matches_release(repo, release_id)
    output.mkdir(parents=True, exist_ok=True)
    archive = output / f"sentinel-bs-{release_id[:12]}-windows-x86_64.zip"
    if archive.exists():
        raise FileExistsError(archive)
    with tempfile.TemporaryDirectory(prefix="sentinel-bs-win-") as temp:
        work = Path(temp)
        source = work / "source"
        export_source_snapshot(repo, release_id, source)
        root = work / "bundle"
        root.mkdir()
        runtime = root / "runtime"
        if runtime_zip is None:
            runtime_zip = work / "python.zip"
            with urllib.request.urlopen(RUNTIME_URL, timeout=60) as response, runtime_zip.open("wb") as dest:
                shutil.copyfileobj(response, dest)
        extract_runtime(runtime_zip, runtime)
        wheelhouse = work / "wheels"
        wheelhouse.mkdir()
        lock = source / "deploy/windows-release-constraints.txt"
        subprocess.run([sys.executable, "-m", "pip", "wheel", "--only-binary=:all:",
                        "--constraint", str(lock), "--wheel-dir", str(wheelhouse),
                        str(source)], check=True)
        subprocess.run([sys.executable, "-m", "pip", "install", "--no-index",
                        "--find-links", str(wheelhouse), "--constraint", str(lock),
                        "--target", str(runtime / "Lib/site-packages"),
                        "--no-compile", "sentinel-bs"], check=True)
        subprocess.run([str(runtime / "python.exe"), "-I", "-B", "-c",
                        "import sentinel_bs_agent.windows.windows_service_host; import sentinel_bs_agent.windows.executor"],
                       cwd=root, check=True)
        shutil.copy2(source / "config/examples/windows.yaml", root / "config.yaml")
        shutil.copy2(source / "config/examples/windows-admin.yaml", root / "config-admin.yaml")
        shutil.copy2(source / "config/examples/windows-monitoring.yaml", root / "config-monitoring.yaml")
        files = [{"path": path.relative_to(root).as_posix(), "sha256": sha256(path)}
                 for path in sorted(root.rglob("*")) if path.is_file()]
        (root / "release.json").write_text(
            json.dumps({"release_id": release_id, "platform": "windows-x86_64",
                        "python": RUNTIME_VERSION, "files": files}, sort_keys=True) + "\n", encoding="utf-8")
        with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as dest:
            for path in sorted(root.rglob("*")):
                if path.is_file():
                    dest.write(path, path.relative_to(root).as_posix())
    print(f"SHA256 {sha256(archive)}  {archive.name}")
    return archive


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--runtime-zip", type=Path)
    args = parser.parse_args()
    print(build(args.repo.resolve(), args.output.resolve(), args.runtime_zip))


if __name__ == "__main__":
    main()
