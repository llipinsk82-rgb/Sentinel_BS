"""Stage a dedicated authenticated Cloudflare origin vhost for agent traffic.

Never install or reload Nginx here. The existing panel and MCP are untouched.
The network/security administrator must explicitly approve the new agent
origin and configure hostname-specific authenticated origin pulls.
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path

from tools.render_agent_ingress import _certificate_path, _port, _private_address


def render(*, hostname: str, upstream: str, upstream_port: int,
           cert: str, key: str, origin_pull_ca: str, cloudflare_allowlist: str,
           test_port: int | None = None) -> str:
    if len(hostname) > 253 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
        for part in hostname.split(".")
    ):
        raise ValueError("invalid canonical DNS hostname")
    if test_port is None and ("." not in hostname or hostname in {"hub.blackserv.eu", "mcp.blackserv.eu"}):
        raise ValueError("a distinct machine-only hostname is required")
    upstream, upstream_port = _private_address(upstream), _port(upstream_port)
    cert, key, origin_pull_ca, cloudflare_allowlist = map(
        _certificate_path, (cert, key, origin_pull_ca, cloudflare_allowlist)
    )
    if len({cert, key, origin_pull_ca, cloudflare_allowlist}) != 4:
        raise ValueError("certificate, key, origin-pull CA and allowlist must be distinct")
    listen = "443" if test_port is None else f"127.0.0.1:{_port(test_port)}"
    if test_port is not None and upstream == "127.0.0.1" and upstream_port == test_port:
        raise ValueError("listener must not loop back to itself")
    return f"""# Candidate only: dedicated machine origin on existing HTTPS 443.
# Requires account-specific hostname AOP and administrator-reviewed Cloudflare ACL.
# No changes to existing Access applications, no inbound ports on agents.
limit_req_zone $http_cf_connecting_ip zone=sb_edge_enroll_ip:1m rate=10r/m;
limit_req_zone $server_name zone=sb_edge_enroll_total:1m rate=60r/m;
limit_req_zone $http_cf_connecting_ip zone=sb_edge_ws_ip:1m rate=60r/m;
limit_req_zone $server_name zone=sb_edge_ws_total:1m rate=120r/m;
limit_conn_zone $http_cf_connecting_ip zone=sb_edge_sessions_ip:1m;
limit_conn_zone $server_name zone=sb_edge_sessions_total:1m;
limit_req_zone $http_cf_connecting_ip zone=sb_edge_download_ip:1m rate=6r/m;
limit_req_zone $server_name zone=sb_edge_download_total:1m rate=30r/m;
limit_conn_zone $http_cf_connecting_ip zone=sb_edge_download_conn_ip:1m;
limit_conn_zone $server_name zone=sb_edge_download_conn_total:1m;
server {{
    listen {listen} ssl;
    server_name {hostname};
    ssl_certificate {cert};
    ssl_certificate_key {key};
    ssl_client_certificate {origin_pull_ca};
    ssl_verify_client on;
    ssl_protocols TLSv1.2 TLSv1.3;
    include {cloudflare_allowlist};
    # AOP is checked on every request as well as at TLS negotiation.
    if ($ssl_client_verify != SUCCESS) {{ return 403; }}
    if ($ssl_server_name != {hostname}) {{ return 421; }}
    if ($host != {hostname}) {{ return 421; }}
    if ($http_cf_connecting_ip = "") {{ return 403; }}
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
        if ($request_method != POST) {{ return 405; }}
        limit_req zone=sb_edge_enroll_ip burst=20 nodelay;
        limit_req zone=sb_edge_enroll_total burst=50 nodelay;
        proxy_set_header Host {hostname};
        proxy_set_header Content-Type $http_content_type;
        proxy_set_header Connection "";
        proxy_read_timeout 15s;
        proxy_pass http://{upstream}:{upstream_port}/api/enroll;
    }}
    location = /agent/ws {{
        if ($request_method != GET) {{ return 405; }}
        if ($http_upgrade !~* "^websocket$") {{ return 400; }}
        if ($http_authorization !~ "^Bearer [A-Za-z0-9_-]+$") {{ return 401; }}
        limit_req zone=sb_edge_ws_ip burst=50 nodelay;
        limit_req zone=sb_edge_ws_total burst=100 nodelay;
        limit_conn sb_edge_sessions_ip 50;
        limit_conn sb_edge_sessions_total 100;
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
        if ($request_method != GET) {{ return 405; }}
        if ($http_authorization !~ "^Bearer [0-9]+[.][0-9a-f]+$") {{ return 401; }}
        limit_req zone=sb_edge_download_ip burst=4 nodelay;
        limit_req zone=sb_edge_download_total burst=10 nodelay;
        limit_conn sb_edge_download_conn_ip 4;
        limit_conn sb_edge_download_conn_total 20;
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
    for name in ("hostname", "upstream", "cert", "key", "origin-pull-ca", "cloudflare-allowlist"):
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
