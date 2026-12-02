"""Test staged agent edge; fixture-only certificates and local Nginx."""
import http.client
import os
import shutil
import socket
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tools.render_agent_edge import render

def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def options(**kwargs):
    return dict(hostname="agents.example", upstream="192.168.1.200",
                upstream_port=8780, cert="/etc/nginx/server.pem",
                key="/etc/nginx/server.key", origin_pull_ca="/etc/nginx/agent-aop.pem",
                cloudflare_allowlist="/etc/nginx/cloudflare-allow.conf") | kwargs


@pytest.mark.parametrize("override", [
    {"hostname": "hub.blackserv.eu"}, {"hostname": "mcp.blackserv.eu"},
    {"hostname": "bad;name.example"}, {"hostname": "foo..example"},
    {"upstream": "8.8.8.8"}, {"origin_pull_ca": "/etc/nginx/server.pem"},
    {"cloudflare_allowlist": "/etc/nginx/../../bad.conf"},
    {"cert": "/tmp/foo;bar"}, {"test_port": 443},
])
def test_refuse_unsafe_or_conflicting_edge(override):
    with pytest.raises(ValueError):
        render(**options(**override))


def test_edge_has_no_admin_locations_or_new_production_ports():
    config = render(**options())
    assert "listen 443 ssl;" in config
    assert "ssl_verify_client on;" in config
    assert "proxy_pass_request_headers off;" in config
    assert "location = /api/enroll" in config
    assert "location = /agent/ws" in config
    assert "location / { return 404; }" in config
    assert config.count("proxy_pass http://") == 3
    assert "location ~ ^/api/agent-download/(linux|windows)$" in config
    assert "location /panel" not in config
    assert "location /mcp" not in config
    assert "access_log off;" in config


@pytest.mark.skipif(os.name == "nt" or not shutil.which("nginx") or not shutil.which("openssl"),
                    reason="requires local Linux Nginx and OpenSSL")
def test_real_edge_mtls_and_route_isolation(tmp_path):
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append((self.command, self.path, body, dict(self.headers)))
            self.send_response(201)
            self.end_headers()
            self.wfile.write(b"fixture")

        def do_GET(self):
            received.append((self.command, self.path, b"", dict(self.headers)))
            if self.path.startswith("/api/agent-download/"):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"fixture archive")
                return
            self.send_response(101)
            self.send_header("Connection", "Upgrade")
            self.send_header("Upgrade", "websocket")
            self.end_headers()

        def log_message(self, *args):
            pass

    def openssl(*args):
        subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)

    server_cert, server_key = tmp_path / "server.pem", tmp_path / "server.key"
    ca, ca_key = tmp_path / "aop.pem", tmp_path / "aop.key"
    client_cert, client_key = tmp_path / "client.pem", tmp_path / "client.key"
    csr = tmp_path / "client.csr"
    ext = tmp_path / "client.ext"
    ext.write_text("basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n")
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
            "-keyout", server_key, "-out", server_cert)
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=Fixture AOP", "-addext", "basicConstraints=critical,CA:TRUE",
            "-keyout", ca_key, "-out", ca)
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Fixture Edge",
            "-keyout", client_key, "-out", csr)
    openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
            "-CAcreateserial", "-days", "1", "-extfile", ext, "-out", client_cert)
    allowlist = tmp_path / "allow.conf"
    allowlist.write_text("allow 127.0.0.1; deny all;\n")
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(target=upstream.serve_forever, daemon=True)
    worker.start()
    port = free_port()
    fragment = render(**options(hostname="localhost", upstream="127.0.0.1",
                    upstream_port=upstream.server_port, cert=str(server_cert), key=str(server_key),
                    origin_pull_ca=str(ca), cloudflare_allowlist=str(allowlist), test_port=port))
    config = tmp_path / "nginx.conf"
    config.write_text("worker_processes 1;\n" + f"pid {tmp_path}/nginx.pid;\nerror_log {tmp_path}/error.log;\n"
                      + "events { worker_connections 128; }\nhttp {\n"
                      + f"client_body_temp_path {tmp_path}/body; proxy_temp_path {tmp_path}/proxy;\n"
                      + fragment + "\n}\n")
    command = ["nginx", "-p", str(tmp_path), "-c", str(config)]
    running = False
    try:
        subprocess.run(command + ["-t"], check=True, capture_output=True)
        subprocess.run(command, check=True, capture_output=True)
        running = True
        anonymous = ssl.create_default_context(cafile=str(server_cert))
        trusted = ssl.create_default_context(cafile=str(server_cert))
        trusted.load_cert_chain(str(client_cert), str(client_key))

        def request(method, path, body=None, headers=None, context=trusted, source=None):
            conn = http.client.HTTPSConnection("localhost", port, context=context,
                                               timeout=5, source_address=source)
            try:
                conn.request(method, path, body=body, headers=headers or {})
                response = conn.getresponse()
                return (response.status, response.getheader("Cache-Control"),
                        response.read() if response.status != 101 else b"")
            finally:
                conn.close()

        edge_headers = {"CF-Connecting-IP": "203.0.113.8"}
        try:
            assert request("POST", "/api/enroll", b"{}", edge_headers, context=anonymous)[0] in {400, 403}
        except ssl.SSLError:
            pass
        assert request("POST", "/api/enroll", b"{}", edge_headers, source=("127.0.0.2", 0))[0] == 403
        assert request("POST", "/api/enroll", b"{}")[0] == 403
        for path in ("/", "/panel/", "/mcp", "/api/hosts", "/api/trust/migrate", "/api/enroll/", "/agent/ws/"):
            assert request("GET", path, headers=edge_headers)[0] == 404
        assert request("POST", "/api/enroll?bad=1", b"{}", edge_headers)[0] == 400
        assert request("GET", "/api/enroll", headers=edge_headers)[0] == 405
        assert request("POST", "/agent/ws", b"", edge_headers)[0] == 405
        assert request("GET", "/agent/ws", headers=edge_headers)[0] == 400
        assert request("GET", "/agent/ws", headers=edge_headers | {"Upgrade": "websocket"})[0] == 401
        assert not received

        assert request("POST", "/api/enroll", b"{}", edge_headers | {
            "Content-Type": "application/json", "Authorization": "Bearer fixture",
            "Cookie": "fixture", "Cf-Access-Jwt-Assertion": "fixture",
        }) == (201, "no-store", b"fixture")
        method, path, body, headers = received[-1]
        assert (method, path, body) == ("POST", "/api/enroll", b"{}")
        assert "Authorization" not in headers and "Cookie" not in headers
        assert "Cf-Access-Jwt-Assertion" not in headers
        ws_headers = edge_headers | {
            "Upgrade": "websocket", "Connection": "Upgrade", "Authorization": "Bearer fixture",
            "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "fixture",
        }
        assert request("GET", "/agent/ws", headers=ws_headers)[0] == 101
        assert received[-1][3]["Authorization"] == "Bearer fixture"
        download_path = "/api/agent-download/linux"
        assert request("GET", download_path, headers=edge_headers)[0] == 401
        assert request("GET", "/api/agent-download/other", headers=edge_headers)[0] == 404
        download_headers = edge_headers | {"Authorization": "Bearer 2000000600." + "a" * 64,
                                            "Cookie": "fixture", "Cf-Access-Jwt-Assertion": "fixture"}
        assert request("GET", download_path, headers=download_headers) == (200, "no-store", b"fixture archive")
        assert received[-1][1] == download_path
        assert received[-1][3]["Authorization"] == download_headers["Authorization"]
        assert "Cookie" not in received[-1][3]
        assert "Cf-Access-Jwt-Assertion" not in received[-1][3]
        assert received[-1][3]["Sec-WebSocket-Key"] == "fixture"
    finally:
        if running:
            subprocess.run(command + ["-s", "quit"], check=True, capture_output=True)
        upstream.shutdown()
        upstream.server_close()
        worker.join(timeout=3)
