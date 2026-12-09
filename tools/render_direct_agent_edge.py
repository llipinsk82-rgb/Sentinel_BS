"""Render a separate machine-only DNS-only endpoint. Staging only.

Never install/reload nginx. Existing Cloudflare AOP, Access and private
ingress are independent. A network/security review is required before
opening the new public service.
"""
from __future__ import annotations

import argparse
from pathlib import Path

from tools.render_agent_ingress import _certificate_path, _port, _private_address


def render(*, hostname: str, upstream: str, upstream_port: int,
           cert: str, key: str, test_port: int | None = None) -> str:
    if hostname != ("agents-direct.blackserv.eu" if test_port is None else "localhost"):
        raise ValueError("dedicated direct machine hostname required")
    upstream, upstream_port = _private_address(upstream), _port(upstream_port)
    cert, key = _certificate_path(cert), _certificate_path(key)
    if cert == key:
        raise ValueError("separate certificate and key required")
    if test_port is not None:
        test_port = _port(test_port)
        if upstream != "127.0.0.1" or upstream_port == test_port:
            raise ValueError("isolated loopback fixture required")
    listen = "443" if test_port is None else f"127.0.0.1:{test_port}"
    return f"""# Independent public agent endpoint. Backend authenticates every operation.
# Do not modify or replace the existing AOP/Access vhosts.
limit_req_zone $binary_remote_addr zone=sb_direct_enroll_ip:1m rate=5r/m;
limit_req_zone $server_name zone=sb_direct_enroll_total:1m rate=30r/m;
limit_req_zone $binary_remote_addr zone=sb_direct_ws_ip:1m rate=30r/m;
limit_req_zone $server_name zone=sb_direct_ws_total:1m rate=120r/m;
limit_conn_zone $binary_remote_addr zone=sb_direct_ws_conn_ip:1m;
limit_conn_zone $server_name zone=sb_direct_ws_conn_total:1m;
limit_req_zone $binary_remote_addr zone=sb_direct_download_ip:1m rate=6r/m;
limit_req_zone $server_name zone=sb_direct_download_total:1m rate=30r/m;
limit_conn_zone $binary_remote_addr zone=sb_direct_download_conn_ip:1m;
limit_conn_zone $server_name zone=sb_direct_download_conn_total:1m;
server {{
    listen {listen} ssl;
    server_name {hostname};
    ssl_certificate {cert};
    ssl_certificate_key {key};
    ssl_protocols TLSv1.2 TLSv1.3;
    # Also enforce the negotiated version when a shared default vhost
    # determines the protocol list before SNI is processed.
    if ($ssl_protocol !~ "^TLSv1[.][23]$") {{ return 403; }}
    if ($ssl_server_name != {hostname}) {{ return 421; }}
    if ($host != {hostname}) {{ return 421; }}
    if ($args != "") {{ return 400; }}
    access_log off;
    client_max_body_size 16k;
    client_body_timeout 10s;
    proxy_connect_timeout 5s;
    proxy_http_version 1.1;
    proxy_cache off;
    proxy_hide_header Cache-Control;
    proxy_hide_header Set-Cookie;
    add_header Cache-Control "no-store" always;
    add_header X-Content-Type-Options "nosniff" always;
    proxy_pass_request_headers off;
    limit_req_status 429;
    limit_conn_status 429;
    location = /api/enroll {{
        if ($request_uri != "/api/enroll") {{ return 404; }}
        if ($request_method != POST) {{ return 405; }}
        limit_req zone=sb_direct_enroll_ip burst=10 nodelay;
        limit_req zone=sb_direct_enroll_total burst=20 nodelay;
        proxy_set_header Host {hostname};
        proxy_set_header Content-Type $http_content_type;
        proxy_set_header Connection "";
        proxy_read_timeout 15s;
        proxy_pass http://{upstream}:{upstream_port}/api/enroll;
    }}
    location = /agent/ws {{
        if ($request_uri != "/agent/ws") {{ return 404; }}
        if ($request_method != GET) {{ return 405; }}
        if ($http_upgrade !~* "^websocket$") {{ return 400; }}
        if ($http_authorization !~ "^Bearer [A-Za-z0-9_-]+$") {{ return 401; }}
        limit_req zone=sb_direct_ws_ip burst=30 nodelay;
        limit_req zone=sb_direct_ws_total burst=60 nodelay;
        limit_conn sb_direct_ws_conn_ip 30;
        limit_conn sb_direct_ws_conn_total 100;
        proxy_set_header Host {hostname};
        proxy_set_header Authorization $http_authorization;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Sec-WebSocket-Key $http_sec_websocket_key;
        proxy_set_header Sec-WebSocket-Version $http_sec_websocket_version;
        proxy_set_header Sec-WebSocket-Protocol $http_sec_websocket_protocol;
        proxy_set_header Sec-WebSocket-Extensions $http_sec_websocket_extensions;
        proxy_buffering off;
        proxy_read_timeout 75s;
        proxy_send_timeout 75s;
        proxy_pass http://{upstream}:{upstream_port}/agent/ws;
    }}
    location ~ ^/api/agent-download/(linux|windows)$ {{
        if ($request_uri !~ "^/api/agent-download/(linux|windows)$") {{ return 404; }}
        if ($request_method != GET) {{ return 405; }}
        if ($http_authorization !~ "^Bearer [0-9]+[.][0-9a-f]+$") {{ return 401; }}
        limit_req zone=sb_direct_download_ip burst=4 nodelay;
        limit_req zone=sb_direct_download_total burst=10 nodelay;
        limit_conn sb_direct_download_conn_ip 4;
        limit_conn sb_direct_download_conn_total 20;
        proxy_set_header Host {hostname};
        proxy_set_header Authorization $http_authorization;
        proxy_set_header Connection "";
        proxy_read_timeout 60s;
        proxy_pass http://{upstream}:{upstream_port};
    }}
    location / {{ return 404; }}
}}
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("hostname", "upstream", "cert", "key"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--upstream-port", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = vars(parser.parse_args())
    output = args.pop("output")
    config = render(**args)
    with output.open("x", encoding="utf-8") as handle:
        handle.write(config)


if __name__ == "__main__":
    main()
