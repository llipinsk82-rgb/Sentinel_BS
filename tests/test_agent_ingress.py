"""Isolated private ingress: real TLS/nginx, never contact production."""
import http.client
import os
import shutil
import socket
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tools.render_agent_ingress import render


def options(**kwargs):
    return dict(hostname='localhost', bind='127.0.0.1', port=18443,
                allowed_cidr='127.0.0.1/32', upstream='127.0.0.1', upstream_port=18780,
                cert='/tmp/cert.pem', key='/tmp/key.pem') | kwargs


@pytest.mark.parametrize('override', [
    {'bind': '0.0.0.0'}, {'allowed_cidr': '0.0.0.0/0'}, {'upstream': '8.8.8.8'},
    {'allowed_cidr': '192.168.1.1/24'}, {'hostname': 'foo; include /etc/passwd;'},
    {'cert': '/tmp/cert;bad'}, {'port': 443}, {'upstream_port': 18443},
])
def test_reject_public_or_invalid_configuration(override):
    with pytest.raises(ValueError):
        render(**options(**override))


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


@pytest.mark.skipif(os.name == 'nt' or not shutil.which('nginx') or not shutil.which('openssl'), reason='requires local Linux nginx and openssl')
def test_real_private_tls_ingress(tmp_path):
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append((self.command, self.path, self.headers.get('Cf-Access-Jwt-Assertion'), self.headers.get('X-Forwarded-For')))
            self.rfile.read(int(self.headers['Content-Length']))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'fixture')

        def do_GET(self):
            received.append((self.command, self.path, self.headers.get('Authorization'), self.headers.get('Upgrade')))
            self.send_response(101)
            self.send_header('Connection', 'Upgrade')
            self.send_header('Upgrade', 'websocket')
            self.end_headers()

        def log_message(self, *args):
            pass

    upstream = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    worker = threading.Thread(target=upstream.serve_forever, daemon=True)
    worker.start()
    cert, key = tmp_path/'cert.pem', tmp_path/'key.pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost',
                    '-addext','subjectAltName=DNS:localhost','-keyout',str(key),'-out',str(cert)], check=True, capture_output=True)
    port = free_port()
    fragment = render(**options(port=port, upstream_port=upstream.server_port, cert=str(cert), key=str(key)))
    config = tmp_path/'nginx.conf'
    config.write_text('worker_processes 1;\n' + f'pid {tmp_path}/nginx.pid;\nerror_log {tmp_path}/error.log;\n'
                      + 'events { worker_connections 64; }\nhttp {\n'
                      + f'client_body_temp_path {tmp_path}/body; proxy_temp_path {tmp_path}/proxy;\n'
                      + fragment + '\n}\n')
    command = ['nginx','-p',str(tmp_path),'-c',str(config)]
    process = None
    try:
        subprocess.run(command+['-t'], check=True, capture_output=True)
        subprocess.run(command, check=True, capture_output=True)
        process = True
        context = ssl.create_default_context(cafile=str(cert))
        def request(method, path, body=None, headers=None, source=None):
            conn = http.client.HTTPSConnection('localhost', port, context=context, timeout=5, source_address=source)
            try:
                conn.request(method,path,body=body,headers=headers or {})
                response = conn.getresponse()
                return response.status, response.read() if response.status != 101 else b''
            finally:
                conn.close()
        for path in ('/','/healthz','/mcp','/panel/','/api/hosts','/api/enroll/','/agent/ws/'):
            assert request('GET',path)[0] == 404
        assert request('GET','/api/enroll')[0] == 403
        assert request('POST','/agent/ws',b'')[0] == 403
        assert request('POST','/api/enroll',b'{}',source=('127.0.0.2',0))[0] == 403
        assert request('GET','/agent/ws',source=('127.0.0.2',0))[0] == 403
        assert not received
        assert request('POST','/api/enroll',b'{}',{'Cf-Access-Jwt-Assertion':'fixture','X-Forwarded-For':'fixture'}) == (200,b'fixture')
        assert received[-1] == ('POST','/api/enroll',None,None)
        assert request('GET','/agent/ws',headers={'Authorization':'Bearer fixture','Upgrade':'websocket','Connection':'Upgrade'})[0] == 101
        assert received[-1] == ('GET','/agent/ws','Bearer fixture','websocket')
    finally:
        if process:
            subprocess.run(command+['-s','quit'], check=True, capture_output=True)
        upstream.shutdown()
        upstream.server_close()
        worker.join(timeout=3)
