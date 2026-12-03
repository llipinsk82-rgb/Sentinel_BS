from __future__ import annotations

import asyncio
import hashlib
import io
import os
import tarfile
from pathlib import Path

import httpx
import pytest

from sentinel_bs_shared.lifecycle import LifecycleDownloadV1
from sentinel_bs_agent import lifecycle_download as ota
from sentinel_bs_agent.lifecycle_update import LifecycleUpdateError

RELEASE = "a" * 40
ORIGIN = "https://agents.example"
TICKET = "1234567890." + "b" * 64


def grant(body):
    return LifecycleDownloadV1(origin=ORIGIN,
        package_sha256=hashlib.sha256(body).hexdigest(), ticket=TICKET)


class Body(httpx.AsyncByteStream):
    def __init__(self, data, *, delay=0):
        self.data, self.delay = data, delay

    async def __aiter__(self):
        if self.delay:
            await asyncio.sleep(self.delay)
        yield self.data


def transport(monkeypatch, body, *, status=200, headers=None, delay=0):
    calls = []
    real_client = httpx.AsyncClient

    def handler(request):
        calls.append(request)
        assert str(request.url) == ORIGIN + "/api/agent-download/linux"
        assert request.headers["Authorization"] == "Bearer " + TICKET
        return httpx.Response(status, headers=headers, stream=Body(body, delay=delay))

    def client(**kwargs):
        assert kwargs["verify"] is True and kwargs["trust_env"] is False
        assert kwargs["follow_redirects"] is False
        return real_client(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(ota.httpx, "AsyncClient", client)
    return calls


def test_package_download_hash_and_private_mode(tmp_path, monkeypatch):
    data = b"approved package"
    calls = transport(monkeypatch, data, headers={"Content-Length":str(len(data))})
    dest = tmp_path / "package"
    ota.fetch_package(grant(data), dest)
    assert dest.read_bytes() == data
    assert dest.stat().st_mode & 0o777 == 0o600
    assert len(calls) == 1


@pytest.mark.parametrize("status,headers,body,error", [
    (302, {"Location":"https://other.example/file"}, b"x", "download_failed"),
    (403, {}, b"x", "download_failed"),
    (200, {"Content-Encoding":"gzip"}, b"x", "download_failed"),
    (200, {"Content-Length":"99999999999"}, b"x", "download_size_invalid"),
    (200, {}, b"corrupt", "download_hash_mismatch"),
])
def test_download_rejects_untrusted_response(tmp_path, monkeypatch, status, headers, body, error):
    calls = transport(monkeypatch, body, status=status, headers=headers)
    with pytest.raises(LifecycleUpdateError, match=error) as exc:
        ota.fetch_package(grant(b"expected"), tmp_path / "package")
    assert TICKET not in str(exc.value)
    assert len(calls) == 1


def test_download_deadline(tmp_path, monkeypatch):
    transport(monkeypatch, b"x", delay=0.2)
    monkeypatch.setattr(ota, "_DOWNLOAD_SECONDS", 0.02)
    with pytest.raises(LifecycleUpdateError, match="download_timeout"):
        ota.fetch_package(grant(b"x"), tmp_path / "package")


def test_download_staging_checks_both_hashes_and_cleans_up(tmp_path, monkeypatch):
    raw = b"raw package fixture"
    outer = io.BytesIO()
    with tarfile.open(fileobj=outer, mode="w:gz") as tar:
        member = tarfile.TarInfo("agent.tar.gz")
        member.size = len(raw)
        tar.addfile(member, io.BytesIO(raw))
    data = outer.getvalue()
    digest = hashlib.sha256(raw).hexdigest()
    transport(monkeypatch, data)
    monkeypatch.setattr(ota, "pinned_origin", lambda _: ORIGIN)
    calls = []
    def install(release, sha, *, staging_dir):
        assert release == RELEASE and sha == digest
        assert staging_dir.stat().st_mode & 0o777 == 0o700
        archive = staging_dir / f"sentinel-bs-{release[:12]}-linux-x86_64.tar.gz"
        assert archive.read_bytes() == raw
        assert archive.stat().st_mode & 0o777 == 0o600
        calls.append(staging_dir)
        return release
    monkeypatch.setattr(ota, "apply_staged_agent_update", install)
    assert ota.apply_downloaded_agent_update(RELEASE, digest, grant(data),
        env_path=tmp_path / "agent.env", staging_dir=tmp_path) == RELEASE
    assert len(calls) == 1 and not calls[0].exists()
    with pytest.raises(LifecycleUpdateError, match="archive_hash_mismatch"):
        ota.apply_downloaded_agent_update(RELEASE, "0"*64, grant(data),
            env_path=tmp_path / "agent.env", staging_dir=tmp_path)
    assert len(calls) == 1
    assert not list(tmp_path.iterdir())


def test_mismatched_origin_never_fetches(tmp_path, monkeypatch):
    monkeypatch.setattr(ota, "pinned_origin", lambda _: "https://other.example")
    calls = transport(monkeypatch, b"x")
    with pytest.raises(LifecycleUpdateError, match="download_origin_denied"):
        ota.apply_downloaded_agent_update(RELEASE, "a"*64, grant(b"x"),
            env_path=tmp_path / "agent.env", staging_dir=tmp_path)
    assert not calls and not list(tmp_path.iterdir())


@pytest.mark.parametrize("url", [
    "ws://agents.example/agent/ws", "wss://user@agents.example/agent/ws",
    "wss://agents.example/other", "wss://agents.example/agent/ws?q=1",
    "wss://agents.example/agent/ws#fragment",
])
def test_reject_unsafe_pinned_endpoint(url):
    with pytest.raises(ValueError):
        ota.origin_from_ws(url)


@pytest.mark.skipif(os.geteuid()!=0, reason="real root-owned endpoint fixture")
def test_pinned_origin_requires_root_owned_private_file(tmp_path):
    parent = tmp_path / "managed"
    parent.mkdir(mode=0o750)
    path = parent / "agent.env"
    path.write_text("SENTINEL_BS_HUB_WS_URL=wss://agents.example/agent/ws\n")
    path.chmod(0o640)
    assert ota.pinned_origin(path) == ORIGIN
    path.chmod(0o666)
    with pytest.raises(LifecycleUpdateError, match="download_origin_denied"):
        ota.pinned_origin(path)
    path.chmod(0o640)
    link = parent / "linked.env"
    link.symlink_to(path)
    with pytest.raises(LifecycleUpdateError, match="download_origin_denied"):
        ota.pinned_origin(link)
