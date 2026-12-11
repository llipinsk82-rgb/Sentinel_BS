from __future__ import annotations

import json
import re

# Suppress a private key through END or the end of a truncated payload.
# A fragment without a BEGIN marker cannot be identified by this function.
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.DOTALL | re.IGNORECASE,
)
_SECRET_NAME = (
    r"(?:password|passwd|passphrase|token|secret|api[_-]?key|"
    r"access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"credentials?|authorization|proxy[_-]?authorization|"
    r"x[_-]api[_-]key|cookie|set[_-]cookie)"
)
_SECRET_MARKER_RE = re.compile(
    rf"(?i)(?:^|[^\w])(?:[\"']?(?:[\w-]*[_-])?{_SECRET_NAME}[\"']?[ \t]*[:=][ \t]*|"
    rf"--{_SECRET_NAME}(?:[ \t]+|=)|-{_SECRET_NAME}(?:[ \t]+|:))"
)
_URL_USERINFO_RE = re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^\s/@]+@")
_QUOTED_VALUE_RE = re.compile(r'''(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')''')


def _redact_plain(value: str) -> str:
    value = _PRIVATE_KEY_RE.sub("[PRIVATE KEY REDACTED]", value)
    value = _URL_USERINFO_RE.sub(r"\1<redacted>@", value)
    parts: list[str] = []
    for line in value.splitlines(keepends=True):
        markers = list(_SECRET_MARKER_RE.finditer(line))
        if not markers:
            parts.append(line)
            continue
        marker = markers[0]
        body = line.rstrip("\r\n")
        ending = line[len(body):]
        remainder = body[marker.end():].strip()
        parts.append(body[:marker.start()] + " " + " ".join("<redacted>" for _ in markers) + ending)
        # Do not guess where a possibly multiline secret ends. Withhold the
        # remaining payload for incomplete quoted values, blocks or headers.
        if (
            not remainder
            or remainder.startswith(("|", ">", "<<"))
            or remainder.endswith("\\")
            or remainder.casefold() in {"bearer", "basic"}
            or (remainder.startswith(("'", '"')) and not _QUOTED_VALUE_RE.match(remainder))
        ):
            break
    return "".join(parts)

_SECRET_JSON_KEY_RE = re.compile(rf"(?i)(?:[\w-]*[_-])?{_SECRET_NAME}\Z")


def _redact_json(value):
    if isinstance(value, dict):
        return {
            key: "<redacted>" if _SECRET_JSON_KEY_RE.fullmatch(key) else _redact_json(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_json(item) for item in value]
    if isinstance(value, str):
        return _redact_plain(value)
    return value


def redact_text(value: str) -> str:
    """Mask known text/JSON secret forms; arbitrary unclassified data is not safe."""
    if value.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(value)
            safe = _redact_json(parsed)
            if safe == parsed:
                return value
            return json.dumps(safe, ensure_ascii=False, separators=(",", ":"))
        except (ValueError, RecursionError):
            pass
    return _redact_plain(value)
