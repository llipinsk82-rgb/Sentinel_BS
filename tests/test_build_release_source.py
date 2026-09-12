import subprocess
from pathlib import Path

import pytest

from tools.build_release import ensure_source_matches_release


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
