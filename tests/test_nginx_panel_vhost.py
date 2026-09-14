from pathlib import Path

VHOST = Path("deploy/nginx/hub.blackserv.eu.conf")


def _text() -> str:
    return VHOST.read_text(encoding="utf-8")


def test_panel_vhost_is_dedicated_cloudflare_only_and_closed() -> None:
    text = _text()

    assert "server_name hub.blackserv.eu;" in text
    assert "include /etc/nginx/snippets/cloudflare-panel-allow.conf;" in text
    assert "ssl_certificate /etc/letsencrypt/live/hub.blackserv.eu/fullchain.pem;" in text
    assert "ssl_certificate_key /etc/letsencrypt/live/hub.blackserv.eu/privkey.pem;" in text
    assert "proxy_set_header Host hub.blackserv.eu;" in text
    assert "proxy_set_header Cf-Access-Jwt-Assertion $http_cf_access_jwt_assertion;" in text
    assert "proxy_pass http://192.168.1.200:8780;" in text

    assert "proxy_pass http://192.168.1.200:8780/mcp" not in text
    assert "proxy_pass http://192.168.1.200:8780/api" not in text
    assert "proxy_pass http://192.168.1.200:8780/healthz" not in text
    assert "proxy_pass http://192.168.1.200:8780/agent/ws" not in text


def test_panel_vhost_exposes_only_panel_tree_and_redirects_root() -> None:
    text = _text()

    assert "location = / {" in text
    assert "return 302 /panel/;" in text
    assert "location = /panel {" in text
    assert "return 308 /panel/;" in text
    assert "location ^~ /panel/ {" in text
    assert "location / {" in text
    assert "return 404;" in text

    root_fallback = text.rsplit("location / {", 1)[1].split("}", 1)[0]
    assert "proxy_pass" not in root_fallback


def test_panel_vhost_has_browser_security_headers() -> None:
    text = _text()

    assert "Content-Security-Policy" in text
    assert "default-src 'self'" in text
    assert "X-Content-Type-Options \"nosniff\"" in text
    assert "Referrer-Policy \"no-referrer\"" in text
    assert "X-Frame-Options \"DENY\"" in text


def test_panel_http_bootstrap_only_allows_acme() -> None:
    text = _text()

    assert "listen 80;" in text
    assert "location ^~ /.well-known/acme-challenge/" in text
    assert "root /var/www/letsencrypt;" in text
