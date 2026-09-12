from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from tools.sentinel_bs_release import create_archive, validate_release_id, write_manifest


def current_git_sha(repo_root: Path) -> str:
    value = subprocess.check_output(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"], text=True
    ).strip()
    return validate_release_id(value)


def ensure_source_matches_release(repo_root: Path, release_id: str) -> None:
    validate_release_id(release_id)
    head = current_git_sha(repo_root)
    if head != release_id:
        raise RuntimeError("release id must match Git HEAD")
    status = subprocess.check_output(
        ["git", "-C", str(repo_root), "status", "--porcelain", "--untracked-files=normal"],
        text=True,
    )
    if status.strip():
        raise RuntimeError("release source must be a clean Git worktree")


def validate_runtime(runtime: Path) -> None:
    python = runtime / "bin/python3.12"
    if not python.is_file():
        raise RuntimeError("portable runtime missing bin/python3.12")
    result = subprocess.run(
        [str(python), "--version"],
        check=True,
        capture_output=True,
        text=True,
    )
    version = (result.stdout or result.stderr).strip()
    if not version.startswith("Python 3.12."):
        raise RuntimeError("portable runtime must be Python 3.12")


def build_release(
    *,
    repo_root: Path,
    runtime: Path,
    output_dir: Path,
    release_id: str,
) -> Path:
    ensure_source_matches_release(repo_root, release_id)
    validate_runtime(runtime)
    output_dir.mkdir(parents=True, exist_ok=True)
    short = release_id[:12]
    final_root = output_dir / f"sentinel-bs-{short}-linux-x86_64"
    archive = output_dir / f"sentinel-bs-{short}-linux-x86_64.tar.gz"
    if final_root.exists() or archive.exists():
        raise RuntimeError("release output already exists")

    with tempfile.TemporaryDirectory(prefix="sentinel-bs-build-", dir=output_dir) as temp:
        stage = Path(temp) / final_root.name
        shutil.copytree(runtime, stage / "runtime", symlinks=True)
        wheelhouse = stage / "wheelhouse"
        wheelhouse.mkdir(parents=True)
        subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "wheel",
                "--wheel-dir",
                str(wheelhouse),
                str(repo_root),
            ],
            check=True,
        )
        install_source = repo_root / "tools/install.py"
        systemd_source = repo_root / "deploy/systemd"
        if not install_source.is_file() or not systemd_source.is_dir():
            raise RuntimeError("installer/systemd assets are not ready")
        shutil.copy2(install_source, stage / "install.py")
        shutil.copy2(repo_root / "tools/sentinel_bs_release.py", stage / "sentinel_bs_release.py")
        shutil.copytree(systemd_source, stage / "systemd", symlinks=True)
        write_manifest(stage, release_id=release_id)
        shutil.move(stage, final_root)

    create_archive(final_root, archive)
    return archive


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="build_release.py")
    parser.add_argument("--repo-root", type=Path, default=Path.cwd())
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--release-id", default=None)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    repo_root = args.repo_root.resolve()
    release_id = args.release_id or current_git_sha(repo_root)
    archive = build_release(
        repo_root=repo_root,
        runtime=args.runtime.resolve(),
        output_dir=args.output_dir.resolve(),
        release_id=release_id,
    )
    print(archive)


if __name__ == "__main__":
    main()
