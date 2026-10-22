"""Linux directory-fd regression tests for execute-only ancestor permissions.

Sentinel_BS normally has --x ACL on project parent directories. Ordinary
O_RDONLY|O_DIRECTORY incorrectly requires listing rights and blocks host_git
add even if a repo itself grants rwx.
"""
import fcntl
import os

import pytest

from sentinel_bs_agent.executor import OperationExecutor
from sentinel_bs_agent.policy import PolicyDenied


@pytest.mark.skipif(not hasattr(os, "O_PATH"), reason="Linux O_PATH required")
def test_parent_dirfd_uses_o_path_through_execute_only_ancestor(tmp_path):
    parent = tmp_path / "execute-only"
    parent.mkdir()
    repo = parent / "repository"
    repo.mkdir()
    target = repo / "test.txt"
    target.write_text("hello", encoding="utf-8")
    parent.chmod(0o111)
    try:
        parent_fd, name = OperationExecutor._open_parent_no_symlinks(target)
        try:
            assert name == "test.txt"
            assert fcntl.fcntl(parent_fd, fcntl.F_GETFL) & os.O_PATH
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
            try:
                assert os.read(fd, 64) == b"hello"
            finally:
                os.close(fd)
        finally:
            os.close(parent_fd)
    finally:
        parent.chmod(0o700)


@pytest.mark.skipif(not hasattr(os, "O_PATH"), reason="Linux O_PATH required")
def test_parent_dirfd_rejects_symlink_component(tmp_path):
    actual = tmp_path / "actual"
    actual.mkdir()
    (actual / "file.txt").write_text("unchanged", encoding="utf-8")
    (tmp_path / "link").symlink_to(actual, target_is_directory=True)
    with pytest.raises(PolicyDenied, match="unsafe write path"):
        OperationExecutor._open_parent_no_symlinks(tmp_path / "link" / "file.txt")
    assert (actual / "file.txt").read_text(encoding="utf-8") == "unchanged"
