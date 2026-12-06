from __future__ import annotations

import argparse
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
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


_EXACT_CONSTRAINT_RE = re.compile(r"^[A-Za-z0-9_.-]+==[A-Za-z0-9][A-Za-z0-9._+!-]*$")
_PEP503_NORMALIZE_RE = re.compile(r"[-_.]+")


def _canonicalize_distribution_name(name: str) -> str:
    return _PEP503_NORMALIZE_RE.sub("-", name).lower()


def release_constraints_path(repo_root: Path) -> Path:
    path = repo_root / "deploy/release-constraints.txt"
    if not path.is_file():
        raise RuntimeError("release constraints file is required")

    entries: list[str] = []
    seen: set[str] = set()
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not _EXACT_CONSTRAINT_RE.fullmatch(line):
            raise RuntimeError(f"release constraint must use an exact == pin: {line}")
        name = _canonicalize_distribution_name(line.split("==", 1)[0])
        if name in seen:
            raise RuntimeError(f"duplicate release constraint: {name}")
        seen.add(name)
        entries.append(line)
    if not entries:
        raise RuntimeError("release constraints file must contain exact pins")
    return path


def export_source_snapshot(repo_root: Path, release_id: str, destination: Path) -> Path:
    validate_release_id(release_id)
    if destination.exists():
        raise RuntimeError("source snapshot destination already exists")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sentinel-bs-source-") as temporary:
        archive = Path(temporary) / "source.tar"
        subprocess.run(
            [
                "git",
                "-C",
                str(repo_root),
                "archive",
                "--format=tar",
                "--output",
                str(archive),
                release_id,
            ],
            check=True,
        )
        destination.mkdir()
        with tarfile.open(str(archive), "r:") as tar:
            tar.extractall(destination, filter="data")
    return destination


def source_date_epoch(repo_root: Path, revision: str = "HEAD") -> str:
    value = subprocess.check_output(
        ["git", "-C", str(repo_root), "show", "-s", "--format=%ct", revision],
        text=True,
    ).strip()
    if not value.isdigit():
        raise RuntimeError("Git commit timestamp is invalid")
    return value


def wheel_build_command(repo_root: Path, wheelhouse: Path, runtime_python: Path) -> list[str]:
    constraints = release_constraints_path(repo_root)
    return [
        str(runtime_python),
        "-m",
        "pip",
        "wheel",
        "--constraint",
        str(constraints),
        "--wheel-dir",
        str(wheelhouse),
        str(repo_root),
    ]


def strip_runtime_bytecode(runtime: Path) -> None:
    for cache in sorted(runtime.rglob("__pycache__"), key=lambda path: len(path.parts), reverse=True):
        if cache.is_symlink():
            cache.unlink()
        elif cache.is_dir():
            shutil.rmtree(cache)
    for pattern in ("*.pyc", "*.pyo"):
        for bytecode in runtime.rglob(pattern):
            if bytecode.is_file() or bytecode.is_symlink():
                bytecode.unlink()


def normalize_runtime_permissions(runtime: Path) -> None:
    """Make the public portable runtime traversable by non-root service users."""
    for path in (runtime, *runtime.rglob("*")):
        if path.is_symlink():
            continue
        mode = stat.S_IMODE(path.stat().st_mode)
        if path.is_dir():
            desired = 0o755
        elif path.is_file():
            desired = 0o755 if mode & 0o111 else 0o644
        else:
            continue
        if mode != desired:
            path.chmod(desired)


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
        source_root = export_source_snapshot(repo_root, release_id, Path(temp) / "source")
        stage = Path(temp) / final_root.name
        shutil.copytree(runtime, stage / "runtime", symlinks=True)
        strip_runtime_bytecode(stage / "runtime")
        normalize_runtime_permissions(stage / "runtime")
        wheelhouse = stage / "wheelhouse"
        wheelhouse.mkdir(parents=True)
        wheel_env = os.environ.copy()
        wheel_env["SOURCE_DATE_EPOCH"] = source_date_epoch(repo_root, release_id)
        subprocess.run(
            wheel_build_command(source_root, wheelhouse, runtime / "bin/python3.12"),
            check=True,
            env=wheel_env,
        )
        install_source = source_root / "tools/install.py"
        systemd_source = source_root / "deploy/systemd"
        if not install_source.is_file() or not systemd_source.is_dir():
            raise RuntimeError("installer/systemd assets are not ready")
        shutil.copy2(install_source, stage / "install.py")
        shutil.copy2(source_root / "tools/sentinel_bs_release.py", stage / "sentinel_bs_release.py")
        breakglass_source = source_root / "tools/sentinel_bs_breakglass.py"
        if not breakglass_source.is_file():
            raise RuntimeError("break-glass asset is not ready")
        shutil.copy2(breakglass_source, stage / "sentinel_bs_breakglass.py")
        os.chmod(stage / "sentinel_bs_breakglass.py", 0o750)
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
