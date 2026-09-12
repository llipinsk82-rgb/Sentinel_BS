from __future__ import annotations

import re

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_AUTH_RE = re.compile(r"(?i)(authorization\s*:\s*bearer\s+)([^\s]+)")
_SECRET_KV_RE = re.compile(
    r"(?i)(\b(?:password|passwd|token|secret|api[_-]?key)\b\s*[:=]\s*)([^\s,;]+)"
)


def redact_text(value: str) -> str:
    redacted = _PRIVATE_KEY_RE.sub("[PRIVATE KEY REDACTED]", value)
    redacted = _AUTH_RE.sub(r"\1<redacted>", redacted)
    redacted = _SECRET_KV_RE.sub(r"\1<redacted>", redacted)
    return redacted
