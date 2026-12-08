"""Test-only accommodation for developer Python installations."""
import sys
from pathlib import Path

import pytest


@pytest.fixture
def developer_python_acl(monkeypatch):
    """Only exempt the actual test interpreter; enforce all other ACL checks."""
    from sentinel_bs_agent.windows import windows_acl

    interpreter = Path(sys.executable).resolve()
    verify = windows_acl.verify_executable_security

    def check(path):
        if path != interpreter:
            verify(path)

    monkeypatch.setattr(windows_acl, "verify_executable_security", check)
