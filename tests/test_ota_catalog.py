import hashlib
import io
import tarfile

import pytest

from sentinel_bs_hub.panel.agent_downloads import AgentPackage, staged_linux_archive_sha256


def package(tmp_path, entries):
    path = tmp_path / "package.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        for name, data in entries:
            member = tarfile.TarInfo(name)
            if data is None:
                member.type = tarfile.SYMTYPE
                member.linkname = "/etc/passwd"
                tar.addfile(member)
            else:
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
    return AgentPackage("linux", path, hashlib.sha256(path.read_bytes()).hexdigest(),
                        "https://agents.example", "a" * 40)


def test_catalog_raw_digest_is_distinct_from_outer_archive(tmp_path):
    raw = b"raw archive content"
    p = package(tmp_path, [("agent.tar.gz", raw), ("README.txt", b"fixture")])
    assert staged_linux_archive_sha256(p) == hashlib.sha256(raw).hexdigest()
    assert staged_linux_archive_sha256(p) != p.sha256


@pytest.mark.parametrize("entries", [
    [("README.txt", b"no raw archive")],
    [("agent.tar.gz", b"")],
    [("agent.tar.gz", b"first"), ("agent.tar.gz", b"second")],
    [("agent.tar.gz", None)],
    [("agent.tar.gz", b"raw"), ("../../outside", b"bad")],
])
def test_invalid_published_package_layout_rejected(tmp_path, entries):
    with pytest.raises(ValueError):
        staged_linux_archive_sha256(package(tmp_path, entries))
