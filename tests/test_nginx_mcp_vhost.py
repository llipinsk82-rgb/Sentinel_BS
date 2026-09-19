from pathlib import Path

VHOST = Path("deploy/nginx/mcp.blackserv.eu.conf")


def _text() -> str:
    return VHOST.read_text(encoding="utf-8")


def test_vhost_is_dedicated_and_closed() -> None:
    text = _text()

    assert "server_name mcp.blackserv.eu;" in text
    assert "include /etc/nginx/snippets/cloudflare-mcp-allow.conf;" in text
    assert "ssl_certificate /etc/letsencrypt/live/mcp.blackserv.eu/fullchain.pem;" in text
    assert "ssl_certificate_key /etc/letsencrypt/live/mcp.blackserv.eu/privkey.pem;" in text
    assert "proxy_pass http://192.168.1.200:8780/mcp;" in text
    assert "proxy_set_header Host mcp.blackserv.eu;" in text
    assert "proxy_set_header Cf-Access-Jwt-Assertion $http_cf_access_jwt_assertion;" in text
    assert "proxy_http_version 1.1;" in text
    assert "proxy_buffering off;" in text

    assert "proxy_pass http://192.168.1.200:8780/api" not in text
    assert "proxy_pass http://192.168.1.200:8780/healthz" not in text
    assert "proxy_pass http://192.168.1.200:8780/agent/ws" not in text


def test_https_vhost_proxies_only_exact_mcp_tree_and_denies_everything_else() -> None:
    text = _text()

    assert "location = /mcp" in text
    assert "location ^~ /mcp/" in text
    assert "location / {" in text
    assert "return 404;" in text

    location_root = text.split("location / {", 1)[1].split("}", 1)[0]
    assert "proxy_pass" not in location_root


def test_http_bootstrap_vhost_only_allows_acme_challenge() -> None:
    text = _text()

    assert "listen 80;" in text
    assert "location ^~ /.well-known/acme-challenge/" in text
    assert "root /var/www/letsencrypt;" in text
    assert "return 404;" in text


def test_vhost_has_bounded_streaming_timeouts() -> None:
    text = _text()

    assert "proxy_connect_timeout 5s;" in text
    assert "proxy_read_timeout 300s;" in text
    assert "proxy_send_timeout 300s;" in text



def test_https_vhost_exposes_only_oauth_resource_metadata_well_known_route() -> None:
    text = _text()
    https = text.split("listen 443 ssl;", 1)[1]

    assert "location = /.well-known/oauth-protected-resource/mcp" in https
    assert "proxy_pass http://192.168.1.200:8780/.well-known/oauth-protected-resource/mcp;" in https
    assert "location ^~ /.well-known/" not in https


def test_https_vhost_forwards_oauth_authorization_header_to_mcp() -> None:
    text = _text()

    assert text.count("proxy_set_header Authorization $http_authorization;") >= 2
