"""UTF-8 byte windows for versioned, policy-scoped file reads."""
from __future__ import annotations

def file_version(info) -> str:
    return f"{info.st_dev}:{info.st_ino}:{info.st_mtime_ns}:{info.st_size}"


def range_payload(data: bytes, *, offset: int, total_bytes: int, max_bytes: int,
                  version: str) -> dict[str, object]:
    if offset < total_bytes and data and data[0] & 0xC0 == 0x80:
        raise ValueError("offset_not_utf8_boundary")
    window = data[:max_bytes]
    try:
        text = window.decode("utf-8")
    except UnicodeDecodeError as exc:
        if exc.reason != "unexpected end of data":
            raise ValueError("invalid_utf8_file") from exc
        window = window[:exc.start]
        if not window:
            raise ValueError("max_bytes_too_small_for_character") from exc
        text = window.decode("utf-8")
    next_offset = offset + len(window)
    return {
        "operation": "read", "encoding": "utf-8", "byte_offset": offset,
        "total_bytes": total_bytes, "file_version": version, "content": text,
        "next_offset": next_offset if next_offset < total_bytes else None,
        "truncated": next_offset < total_bytes,
    }
