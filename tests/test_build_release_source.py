import os
import subprocess
import sys
from pathlib import Path

import pytest

import tools.build_release as build_release_module
from tools.build_release import (
    ensure_source_matches_release,
    export_source_snapshot,
    release_constraints_path,
    source_date_epoch,
    wheel_build_command,
)


def _repo(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "test"], check=True)
    (repo / "file.txt").write_text("one\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "file.txt"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-qm", "base"], check=True)
    head = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    return repo, head


def test_release_source_gate_accepts_clean_exact_head(tmp_path) -> None:
    repo, head = _repo(tmp_path)
    ensure_source_matches_release(repo, head)


def test_release_source_gate_rejects_dirty_tree(tmp_path) -> None:
    repo, head = _repo(tmp_path)
    (repo / "file.txt").write_text("changed\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="clean"):
        ensure_source_matches_release(repo, head)


def test_release_source_gate_rejects_mismatched_sha(tmp_path) -> None:
    repo, _ = _repo(tmp_path)
    with pytest.raises(RuntimeError, match="HEAD"):
        ensure_source_matches_release(repo, "f" * 40)


def test_release_builder_requires_exact_constraints_file(tmp_path) -> None:
    repo, _ = _repo(tmp_path)
    deploy = repo / "deploy"
    deploy.mkdir()
    constraints = deploy / "release-constraints.txt"
    constraints.write_text("uvicorn==0.52.4\nfastapi==0.141.1\n", encoding="utf-8")

    assert release_constraints_path(repo) == constraints
    runtime_python = tmp_path / "runtime/bin/python3.12"
    command = wheel_build_command(repo, tmp_path / "wheelhouse", runtime_python)

    assert command[:4] == [str(runtime_python), "-m", "pip", "wheel"]
    assert command[4:6] == ["--constraint", str(constraints)]
    assert command[-1] == str(repo)


def test_release_builder_rejects_missing_or_non_exact_constraints(tmp_path) -> None:
    repo, _ = _repo(tmp_path)
    with pytest.raises(RuntimeError, match="constraints"):
        release_constraints_path(repo)

    deploy = repo / "deploy"
    deploy.mkdir()
    constraints = deploy / "release-constraints.txt"
    constraints.write_text("uvicorn>=0.52\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="exact"):
        release_constraints_path(repo)


def test_source_date_epoch_is_git_commit_timestamp(tmp_path) -> None:
    repo, _ = _repo(tmp_path)
    expected = subprocess.check_output(
        ["git", "-C", str(repo), "show", "-s", "--format=%ct", "HEAD"], text=True
    ).strip()

    assert source_date_epoch(repo) == expected


def test_release_builder_rejects_arbitrary_equality_constraint(tmp_path) -> None:
    repo, _ = _repo(tmp_path)
    deploy = repo / "deploy"
    deploy.mkdir()
    (deploy / "release-constraints.txt").write_text("uvicorn===0.52.4\n", encoding="utf-8")

    with pytest.raises(RuntimeError, match="exact"):
        release_constraints_path(repo)


def test_release_builder_rejects_pep503_equivalent_duplicate_names(tmp_path) -> None:
    repo, _ = _repo(tmp_path)
    deploy = repo / "deploy"
    deploy.mkdir()
    (deploy / "release-constraints.txt").write_text(
        "example.pkg==1.0\nexample-pkg==1.0\n", encoding="utf-8"
    )

    with pytest.raises(RuntimeError, match="duplicate"):
        release_constraints_path(repo)

@pytest.mark.parametrize("constraint", ["example==1.2.*", "example==1,==2"])
def test_release_builder_rejects_non_literal_exact_versions(tmp_path, constraint: str) -> None:
    repo, _ = _repo(tmp_path)
    deploy = repo / "deploy"
    deploy.mkdir()
    (deploy / "release-constraints.txt").write_text(constraint + "\n", encoding="utf-8")

    with pytest.raises(RuntimeError, match="exact"):
        release_constraints_path(repo)


def test_source_snapshot_comes_from_exact_git_object_not_live_worktree(tmp_path) -> None:
    repo, head = _repo(tmp_path)
    (repo / "file.txt").write_text("mutated-after-commit\n", encoding="utf-8")
    snapshot = tmp_path / "snapshot"

    export_source_snapshot(repo, head, snapshot)

    assert (snapshot / "file.txt").read_text(encoding="utf-8") == "one\n"


def test_source_date_epoch_can_target_exact_release_sha(tmp_path) -> None:
    repo, head = _repo(tmp_path)
    expected = subprocess.check_output(
        ["git", "-C", str(repo), "show", "-s", "--format=%ct", head], text=True
    ).strip()

    assert source_date_epoch(repo, head) == expected


def test_release_builder_strips_mutable_runtime_bytecode_before_manifest(tmp_path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    runtime = tmp_path / "runtime"
    (runtime / "bin").mkdir(parents=True)
    (runtime / "bin/python3.12").write_text("fixture-runtime\n", encoding="utf-8")
    cache = runtime / "lib/python3.12/__pycache__"
    cache.mkdir(parents=True)
    (cache / "__future__.cpython-312.pyc").write_bytes(b"mutable-bytecode")
    direct_pyc = runtime / "lib/python3.12/direct.pyc"
    direct_pyc.write_bytes(b"mutable-direct-bytecode")
    runtime_data = runtime / "lib/python3.12/stdlib.txt"
    runtime_data.write_text("public-runtime-data\n", encoding="utf-8")
    if os.name != "nt":
        for directory in (runtime, runtime / "bin", runtime / "lib", runtime / "lib/python3.12"):
            directory.chmod(0o700)
        (runtime / "bin/python3.12").chmod(0o700)
        runtime_data.chmod(0o600)

    source = tmp_path / "source"
    (source / "tools").mkdir(parents=True)
    (source / "deploy/systemd").mkdir(parents=True)
    (source / "tools/install.py").write_text("# installer\n", encoding="utf-8")
    (source / "tools/sentinel_bs_release.py").write_text("# verifier\n", encoding="utf-8")
    (source / "tools/sentinel_bs_breakglass.py").write_text("#!/usr/bin/env python3\n", encoding="utf-8")
    (source / "deploy/systemd/sentinel-bs-hub.service").write_text("[Service]\n", encoding="utf-8")

    release_id = "8" * 40
    monkeypatch.setattr(build_release_module, "ensure_source_matches_release", lambda *_args: None)
    monkeypatch.setattr(build_release_module, "validate_runtime", lambda *_args: None)
    monkeypatch.setattr(build_release_module, "export_source_snapshot", lambda *_args: source)
    monkeypatch.setattr(build_release_module, "wheel_build_command", lambda *_args: [sys.executable, "-c", "pass"])
    monkeypatch.setattr(build_release_module, "source_date_epoch", lambda *_args: "0")
    monkeypatch.setattr(build_release_module, "create_archive", lambda *_args: None)

    output = tmp_path / "out"
    build_release_module.build_release(
        repo_root=repo,
        runtime=runtime,
        output_dir=output,
        release_id=release_id,
    )

    built_runtime = output / f"sentinel-bs-{release_id[:12]}-linux-x86_64/runtime"
    assert not list(built_runtime.rglob("*.pyc"))
    assert not list(built_runtime.rglob("__pycache__"))
    if os.name != "nt":
        assert built_runtime.stat().st_mode & 0o777 == 0o755
        assert (built_runtime / "bin").stat().st_mode & 0o777 == 0o755
        assert (built_runtime / "bin/python3.12").stat().st_mode & 0o777 == 0o755
        assert (built_runtime / "lib/python3.12/stdlib.txt").stat().st_mode & 0o777 == 0o644

    if os.name == "nt":
        return

    from tools.sentinel_bs_release import verify_manifest

    built_root = output / f"sentinel-bs-{release_id[:12]}-linux-x86_64"
    manifest = verify_manifest(built_root)
    assert all(not name.endswith(".pyc") for name in manifest["files"])
    assert all("__pycache__" not in name for name in manifest["files"])
    assert (built_root / "sentinel_bs_breakglass.py").is_file()
    assert (built_root / "sentinel_bs_breakglass.py").stat().st_mode & 0o777 == 0o750
    assert "sentinel_bs_breakglass.py" in manifest["files"]
