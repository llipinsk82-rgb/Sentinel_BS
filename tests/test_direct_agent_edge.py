"""Fixture-only TLS and routing checks for independent public agent ingress."""
import http.client
import os
import shutil
import socket
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tools.render_direct_agent_edge import render


def options(**kwargs):
    return dict(hostname="agents-direct.blackserv.eu", upstream="192.168.1.200",
                upstream_port=8780, cert="/etc/nginx/server.pem",
                key="/etc/nginx/server.key") | kwargs


@pytest.mark.parametrize("override", [
    {"hostname": "agents.blackserv.eu"}, {"hostname": "hub.blackserv.eu"},
    {"hostname": "mcp.blackserv.eu"}, {"hostname": "rescue-legacy.blackserv.eu"},
    {"upstream": "8.8.8.8"}, {"key": "/etc/nginx/server.pem"},
    {"cert": "/tmp/cert;bad"}, {"test_port": 443},
])
def test_refuse_conflicting_or_invalid_options(override):
    with pytest.raises(ValueError):
        render(**options(**override))


def test_only_machine_routes():
    config = render(**options())
    assert config.count("proxy_pass http://") == 3
    assert "location / { return 404; }" in config
    assert "proxy_pass_request_headers off;" in config
    assert "limit_req_zone $binary_remote_addr" in config
    assert "$http_cf_connecting_ip" not in config
    assert "ssl_protocols TLSv1.2 TLSv1.3;" in config
    assert "access_log off;" in config


@pytest.mark.skipif(os.name == "nt" or not shutil.which("nginx") or not shutil.which("openssl"),
                    reason="requires local Linux nginx and OpenSSL")
def test_real_direct_tls_and_authenticated_routes(tmp_path):
    received = []
    ticket = "2000000600." + "a" * 64

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append((self.command, self.path, body, dict(self.headers)))
            self.send_response(201 if body == b'{"token":"fixture"}' else 403)
            self.end_headers()

        def do_GET(self):
            received.append((self.command, self.path, b"", dict(self.headers)))
            if self.path.startswith("/api/agent-download/"):
                code = 200 if self.headers.get("Authorization") == "Bearer " + ticket else 403
            else:
                code = 101 if self.headers.get("Authorization") == "Bearer fixture" else 403
            self.send_response(code)
            if code == 101:
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
            self.end_headers()
            if code == 200:
                self.wfile.write(b"fixture archive")

        def log_message(self, *args):
            pass

    cert, key = tmp_path/"cert.pem", tmp_path/"key.pem"
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                    "-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost",
                    "-keyout",str(key),"-out",str(cert)],check=True,capture_output=True)
    upstream = ThreadingHTTPServer(("127.0.0.1",0),Handler)
    worker = threading.Thread(target=upstream.serve_forever,daemon=True)
    worker.start()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port = sock.getsockname()[1]
    config = tmp_path/"nginx.conf"
    fragment = render(**options(hostname="localhost",upstream="127.0.0.1",
        upstream_port=upstream.server_port,cert=str(cert),key=str(key),test_port=port))
    config.write_text("worker_processes 1;\n" + f"pid {tmp_path}/nginx.pid;\nerror_log {tmp_path}/error.log;\n"
        + "events { worker_connections 128; }\nhttp {\n"
        + f"client_body_temp_path {tmp_path}/body; proxy_temp_path {tmp_path}/proxy;\n"
        + fragment + "\n}\n")
    command = ["nginx","-p",str(tmp_path),"-c",str(config)]
    running = False
    try:
        subprocess.run(command+["-t"],check=True,capture_output=True)
        subprocess.run(command,check=True,capture_output=True)
        running = True
        context = ssl.create_default_context(cafile=str(cert))

        def request(method,path,body=None,headers=None):
            conn = http.client.HTTPSConnection("localhost",port,context=context,timeout=5)
            try:
                conn.request(method,path,body=body,headers=headers or {})
                response = conn.getresponse()
                return response.status,response.getheader("Cache-Control"),response.read() if response.status != 101 else b""
            finally:
                conn.close()

        for path in ("/","/panel/","/mcp","/healthz","/api/hosts",
                     "/api/enroll/","/agent/ws/","/api/agent-download/other",
                     "/api/%65nroll","/api/agent-download/%6cinux"):
            assert request("GET",path)[0] == 404
        assert request("POST","/api/enroll?bad=1",b"{}")[0] == 400
        assert request("GET","/api/enroll")[0] == 405
        assert request("POST","/agent/ws",b"")[0] == 405
        assert request("GET","/agent/ws")[0] == 400
        assert request("GET","/agent/ws",headers={"Upgrade":"websocket"})[0] == 401
        assert request("GET","/api/agent-download/linux")[0] == 401
        assert not received
        injected = {"Cookie":"fixture","Cf-Access-Jwt-Assertion":"fixture",
                    "X-Forwarded-For":"203.0.113.8","CF-Connecting-IP":"203.0.113.8"}
        assert request("POST","/api/enroll",b"{}",injected)[0] == 403
        assert request("POST","/api/enroll",b'{"token":"fixture"}',
                       injected | {"Content-Type":"application/json","Authorization":"Bearer fixture"})[0] == 201
        assert "Authorization" not in received[-1][3]
        ws = {"Upgrade":"websocket","Connection":"Upgrade","Authorization":"Bearer fixture",
              "Sec-WebSocket-Version":"13","Sec-WebSocket-Key":"fixture"}
        assert request("GET","/agent/ws",headers=ws|injected)[0] == 101
        assert request("GET","/api/agent-download/linux",headers={"Authorization":"Bearer 1.a"})[0] == 403
        for platform in ("linux","windows"):
            assert request("GET","/api/agent-download/"+platform,headers=injected|{"Authorization":"Bearer "+ticket}) == (200,"no-store",b"fixture archive")
        for _,_,_,headers in received:
            for name in injected:
                assert name not in headers
        assert request("GET","/api/agent-download/linux",headers={"Host":"other.example","Authorization":"Bearer "+ticket})[0] == 421
        # The public endpoint must apply limits even to correctly formatted
        # but invalid credentials; spoofed CF IP headers cannot reset them.
        codes = [request("GET","/api/agent-download/linux",headers={
            "Authorization":"Bearer 1.a", "CF-Connecting-IP":f"203.0.113.{i}"
        })[0] for i in range(1,10)]
        assert 429 in codes
        assert all(code in (403,429) for code in codes)
    finally:
        if running:
            subprocess.run(command+["-s","quit"],check=True,capture_output=True)
        upstream.shutdown()
        upstream.server_close()
        worker.join(timeout=3)
