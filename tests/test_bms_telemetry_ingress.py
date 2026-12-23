"""Exercise the sample Nginx configuration with the real Hub and fixture TLS."""

import asyncio
import os
import shutil
import socket
import ssl
import subprocess
from pathlib import Path

import httpx
import pytest
import uvicorn

from sentinel_bs_hub.app import create_app
from sentinel_bs_hub.bms_telemetry import BmsFleetSettings, BmsTelemetrySettings
from sentinel_bs_hub.enrollment import secret_hash
from sentinel_bs_hub.storage import SQLiteStorage

CONFIG = Path(__file__).resolve().parents[1] / "deploy/nginx/bms-telemetry.conf.example"


@pytest.mark.skipif(
    os.name == "nt" or not shutil.which("nginx") or not shutil.which("openssl"),
    reason="requires local Linux Nginx and OpenSSL",
)
async def test_bms_telemetry_through_verified_https(tmp_path):
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
            "-keyout", str(key), "-out", str(cert),
        ],
        check=True, capture_output=True,
    )
    token = "bms_" + "Z" * 43  # Synthetic credential.
    storage = SQLiteStorage(tmp_path / "hub.db")
    bootstrap = create_app(storage=storage)
    enrollment = bootstrap.state.enrollment
    host = enrollment.enroll(enrollment.create_token(), "test-guest", "1.0")
    settings = BmsTelemetrySettings.from_values(secret_hash(token), host.host_id)
    fleet_token = "bms_fleet_" + "F" * 43  # Synthetic credential.
    app = create_app(storage=storage, bms_telemetry_settings=settings,
                     bms_fleet_settings=BmsFleetSettings.from_value(secret_hash(fleet_token)))
    path = f"/api/bms/v1/hosts/{host.host_id}/telemetry"

    with socket.socket() as upstream, socket.socket() as port_reservation:
        upstream.bind(("127.0.0.1", 0))
        port_reservation.bind(("127.0.0.1", 0))
        upstream_port = upstream.getsockname()[1]
        tls_port = port_reservation.getsockname()[1]
        port_reservation.close()
        server = uvicorn.Server(uvicorn.Config(
            app, proxy_headers=False, log_level="warning",
        ))
        hub_task = asyncio.create_task(server.serve(sockets=[upstream]))
        fragment = (
            CONFIG.read_text()
            .replace("192.0.2.20:443", f"127.0.0.1:{tls_port}")
            .replace("192.0.2.10/32", "127.0.0.1/32")
            .replace("telemetry.example.invalid", "localhost")
            .replace("/etc/nginx/tls/bms-telemetry.fullchain.pem", str(cert))
            .replace("/etc/nginx/tls/bms-telemetry.key", str(key))
            .replace("127.0.0.1:8780", f"127.0.0.1:{upstream_port}")
        )
        config = tmp_path / "nginx.conf"
        config.write_text(
            f"pid {tmp_path}/nginx.pid;\nerror_log {tmp_path}/error.log;\n"
            "events { worker_connections 128; }\nhttp {\n"
            f"client_body_temp_path {tmp_path}/body; proxy_temp_path {tmp_path}/proxy;\n"
            f"fastcgi_temp_path {tmp_path}/fastcgi; uwsgi_temp_path {tmp_path}/uwsgi; "
            f"scgi_temp_path {tmp_path}/scgi; access_log off;\n"
            + fragment + "\n}\n",
        )
        command = ["nginx", "-p", str(tmp_path), "-c", str(config)]
        nginx_started = False
        try:
            async with asyncio.timeout(5):
                while not server.started:
                    await asyncio.sleep(0.01)
            validated = subprocess.run(command + ["-t"], capture_output=True, text=True)
            assert validated.returncode == 0, validated.stderr
            subprocess.run(command, check=True, capture_output=True)
            nginx_started = True

            url = f"https://localhost:{tls_port}"
            headers = {"Authorization": f"Bearer {token}"}
            trusted = ssl.create_default_context(cafile=str(cert))
            async with httpx.AsyncClient(verify=trusted, trust_env=False) as client:
                response = await client.get(url + path, headers=headers | {
                    "X-Forwarded-Proto": "http",
                })
                assert response.status_code == 200
                assert set(response.json()) == {
                    "memory_total_bytes", "memory_available_bytes", "os_name",
                    "telemetry_updated_at",
                }
                fleet_path = "/api/bms/v1/fleet"
                fleet_headers = {"Authorization": f"Bearer {fleet_token}"}
                fleet = await client.get(url + fleet_path, headers=fleet_headers)
                assert fleet.status_code == 200
                assert fleet.headers["cache-control"] == "no-store"
                assert fleet.json()[0]["host_id"] == host.host_id
                assert set(fleet.json()[0]) == {
                    "host_id", "hostname", "label", "agent_version", "status", "last_seen_at",
                }
                assert (await client.get(url + fleet_path, headers=headers)).status_code == 401
                assert (await client.get(url + path, headers=fleet_headers)).status_code == 401
                assert (await client.post(url + fleet_path, headers=fleet_headers)).status_code == 405
                assert (await client.get(url + fleet_path, params={"extra": "1"}, headers=fleet_headers)).status_code == 400
                assert (await client.get(url + path)).status_code == 401
                assert (await client.get(url + path, headers=[
                    ("Authorization", f"Bearer {token}"),
                    ("Authorization", "Bearer invalid"),
                ])).status_code in {400, 401}
                assert (await client.post(url + path, headers=headers)).status_code == 405
                assert (await client.get(url + path, params={"extra": "value"})).status_code == 400
                assert (await client.get(url + "/mcp", headers=headers)).status_code == 404
                assert (await client.get(url.replace("https:", "http:") + path)).status_code == 400
                raw = f"http://127.0.0.1:{upstream_port}"
                spoof = await client.get(raw + path, headers=headers | {"X-Forwarded-Proto": "https"})
                assert spoof.status_code == 403
                with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
                    await client.get(url.replace("localhost", "127.0.0.1") + path)

            async with httpx.AsyncClient(trust_env=False) as untrusted:
                with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
                    await untrusted.get(url + path)

            transport = httpx.AsyncHTTPTransport(
                local_address="127.0.0.4", verify=trusted, trust_env=False,
            )
            async with httpx.AsyncClient(transport=transport) as disallowed:
                assert (await disallowed.get(url + path, headers=headers)).status_code == 403
        finally:
            if nginx_started:
                subprocess.run(command + ["-s", "stop"], check=True, capture_output=True)
            server.should_exit = True
            await asyncio.wait_for(hub_task, timeout=5)
