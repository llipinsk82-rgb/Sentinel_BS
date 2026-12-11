from __future__ import annotations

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


def redact_text(value: str) -> str:
    """Best-effort masking for known textual secret forms, not a DLP guarantee."""
    value = _PRIVATE_KEY_RE.sub("[PRIVATE KEY REDACTED]", value)
    value = _URL_USERINFO_RE.sub(r"\1<redacted>@", value)
    parts: list[str] = []
    for line in value.splitlines(keepends=True):
        marker = _SECRET_MARKER_RE.search(line)
        if marker is None:
            parts.append(line)
            continue
        body = line.rstrip("\r\n")
        ending = line[len(body):]
        remainder = body[marker.end():].strip()
        parts.append(body[:marker.start()] + " [SECRET REDACTED]" + ending)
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
