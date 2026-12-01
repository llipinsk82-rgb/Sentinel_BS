"""Render a dedicated, private TLS agent ingress (never edit a live vhost)."""
from __future__ import annotations

import argparse
import ipaddress
import re
from pathlib import Path

_PRIVATE = tuple(ipaddress.ip_network(c) for c in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8'))


def _private_net(value: str) -> ipaddress.IPv4Network:
    network = ipaddress.IPv4Network(value, strict=True)
    if not any(network.subnet_of(parent) for parent in _PRIVATE):
        raise ValueError('RFC1918 or loopback IPv4 network required')
    return network


def _private_address(value: str) -> str:
    address = ipaddress.IPv4Address(value)
    _private_net(f'{address}/32')
    return str(address)


def _port(value: int) -> int:
    if type(value) is not int or not 1024 <= value <= 65535:
        raise ValueError('dedicated unprivileged port required (1024..65535)')
    return value


def _certificate_path(value: str) -> str:
    if not re.fullmatch(r'/[A-Za-z0-9_./-]+', value) or '..' in value.split('/'):
        raise ValueError('safe absolute certificate path required')
    return value


def render(*, hostname: str, bind: str, port: int, allowed_cidr: str,
           upstream: str, upstream_port: int, cert: str, key: str) -> str:
    if len(hostname) > 253 or not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?', hostname):
        raise ValueError('invalid DNS hostname')
    bind, upstream = _private_address(bind), _private_address(upstream)
    port, upstream_port = _port(port), _port(upstream_port)
    cidr = _private_net(allowed_cidr)
    cert, key = _certificate_path(cert), _certificate_path(key)
    if (bind, port) == (upstream, upstream_port):
        raise ValueError('listener must not loop back to itself')
    return f"""# Separate private agent ingress. Never expose via public NAT or Cloudflare bypass.
# Include once in the nginx http context. Existing panel/MCP vhosts stay unchanged.
limit_req_zone $binary_remote_addr zone=sb_agent_enroll:1m rate=5r/m;
limit_conn_zone $binary_remote_addr zone=sb_agent_sessions:1m;
server {{
    listen {bind}:{port} ssl;
    server_name {hostname};
    ssl_certificate {cert};
    ssl_certificate_key {key};
    ssl_protocols TLSv1.2 TLSv1.3;
    allow {cidr};
    deny all;
    # Do not log enrollment bodies or Authorization headers.
    access_log off;
    client_max_body_size 16k;
    client_body_timeout 10s;
    proxy_connect_timeout 5s;
    proxy_http_version 1.1;
    proxy_set_header Host {hostname};
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header Cf-Access-Jwt-Assertion "";
    proxy_set_header X-Forwarded-For "";
    proxy_set_header X-Real-IP "";
    proxy_set_header Authorization $http_authorization;
    location = /api/enroll {{
        limit_except POST {{ deny all; }}
        limit_req zone=sb_agent_enroll burst=5 nodelay;
        limit_req_status 429;
        proxy_read_timeout 15s;
        proxy_pass http://{upstream}:{upstream_port};
    }}
    location = /agent/ws {{
        limit_except GET {{ deny all; }}
        limit_conn sb_agent_sessions 20;
        proxy_set_header Host {hostname};
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Cf-Access-Jwt-Assertion "";
        proxy_set_header X-Forwarded-For "";
        proxy_set_header X-Real-IP "";
        proxy_set_header Authorization $http_authorization;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 75s;
        proxy_send_timeout 75s;
        proxy_pass http://{upstream}:{upstream_port};
    }}
    location / {{ return 404; }}
}}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ('hostname', 'bind', 'allowed-cidr', 'upstream', 'cert', 'key'):
        parser.add_argument('--' + field, required=True)
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--upstream-port', type=int, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = vars(parser.parse_args())
    output = args.pop('output')
    config = render(**args)
    with output.open('x', encoding='utf-8') as handle:
        handle.write(config)


if __name__ == '__main__':
    main()
