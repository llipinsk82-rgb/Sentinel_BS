import hashlib
import io
import stat
import zipfile

import pytest

from sentinel_bs_shared.windows_package import read_windows_package


def make_package(tmp_path, names):
    path = tmp_path / "package.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in names:
            archive.writestr(name, data)
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def test_windows_ota_reads_only_fixed_verified_payloads(tmp_path):
    path, sha = make_package(tmp_path, [
        ("agent.zip", b"raw bundle"), ("install_windows.ps1", b"installer fixture"),
        ("README.txt", b"read me"),
    ])
    bundle, script = io.BytesIO(), io.BytesIO()
    assert read_windows_package(path, sha, bundle_sink=bundle, installer_sink=script) == (
        hashlib.sha256(b"raw bundle").hexdigest(), hashlib.sha256(b"installer fixture").hexdigest()
    )
    assert bundle.getvalue() == b"raw bundle" and script.getvalue() == b"installer fixture"
    with pytest.raises(ValueError, match="integrity"):
        read_windows_package(path, "0"*64)


@pytest.mark.parametrize("names", [
    [("agent.zip", b"data")],
    [("agent.zip", b""), ("install_windows.ps1", b"script")],
    [("agent.zip", b"data"), ("install_windows.ps1", b"script"), ("../bad", b"no")],
    [("agent.zip", b"data"), ("install_windows.ps1", b"script"), ("AGENT.ZIP", b"no")],
])
def test_windows_package_rejects_bad_layout(tmp_path, names):
    path, sha = make_package(tmp_path, names)
    with pytest.raises(ValueError):
        read_windows_package(path, sha)


def test_windows_package_refuses_symlink_member(tmp_path):
    path=tmp_path/"link.zip"
    link=zipfile.ZipInfo("agent.zip")
    link.create_system=3
    link.external_attr=(stat.S_IFLNK | 0o777)<<16
    with zipfile.ZipFile(path,"w") as archive:
        archive.writestr(link,"somewhere")
        archive.writestr("install_windows.ps1",b"script")
    with pytest.raises(ValueError,match="entry"):
        read_windows_package(path,hashlib.sha256(path.read_bytes()).hexdigest())


def test_windows_package_refuses_duplicate_payload(tmp_path):
    with pytest.warns(UserWarning,match="Duplicate name"):
        path,sha=make_package(tmp_path,[("agent.zip",b"first"),("agent.zip",b"second"),
                                         ("install_windows.ps1",b"script")])
    with pytest.raises(ValueError,match="layout"):
        read_windows_package(path,sha)
