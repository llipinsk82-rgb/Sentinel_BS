"""Authenticated Windows transport; never downgrade remote credentials to HTTP."""
from __future__ import annotations

import inspect
import ipaddress
from urllib.parse import urlsplit

from websockets.asyncio.client import connect


def validate_endpoint(url: str, *, websocket: bool) -> str:
    if not isinstance(url, str) or any(c.isspace() or ord(c) < 32 for c in url):
        raise ValueError("invalid Hub endpoint")
    parsed = urlsplit(url)
    if not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise ValueError("invalid Hub endpoint")
    if parsed.port is not None and not 1 <= parsed.port <= 65535:
        raise ValueError("invalid Hub endpoint port")
    try:
        loopback = ipaddress.ip_address(parsed.hostname).is_loopback
    except ValueError:
        loopback = False
    secure = "wss" if websocket else "https"
    insecure = "ws" if websocket else "http"
    if parsed.scheme != secure and not (loopback and parsed.scheme == insecure):
        raise ValueError("remote Hub requires verified TLS")
    valid_paths = ("/agent/ws",) if websocket and not loopback else (("", "/", "/agent/ws") if websocket else ("", "/"))
    if parsed.path not in valid_paths:
        raise ValueError("invalid Hub endpoint path")
    return url


class DirectConnect(connect):
    def process_redirect(self, exc):
        return exc


def connect_hub(url: str, *, additional_headers=None):
    validate_endpoint(url, websocket=True)
    options = {"additional_headers": additional_headers, "open_timeout": 10, "close_timeout": 5}
    if "proxy" in inspect.signature(connect).parameters:
        options["proxy"] = None
    return DirectConnect(url, **options)
