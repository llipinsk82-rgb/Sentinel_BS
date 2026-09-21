from __future__ import annotations

import hashlib
from uuid import UUID


_DOMAIN = b"sentinel-bs-credential-recovery-v1\0"


def credential_recovery_message(host_id: str, token: str) -> bytes:
    try:
        canonical_host_id = str(UUID(host_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("invalid host id") from exc
    if canonical_host_id != host_id or not isinstance(token, str) or not token:
        raise ValueError("invalid credential recovery request")
    return _DOMAIN + host_id.encode("ascii") + b"\0" + hashlib.sha256(token.encode("utf-8")).digest()
