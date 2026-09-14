import subprocess
from pathlib import Path

import pytest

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
    command = wheel_build_command(repo, tmp_path / "wheelhouse")

    assert command[:4] == [__import__("sys").executable, "-m", "pip", "wheel"]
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
