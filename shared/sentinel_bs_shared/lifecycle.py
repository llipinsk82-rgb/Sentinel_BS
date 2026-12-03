from __future__ import annotations


import re
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator


LIFECYCLE_INSTALL_TIMEOUT_SECONDS = 300.0
LIFECYCLE_UPDATE_TIMEOUT_SECONDS = 420.0


def https_origin(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?", value):
        raise ValueError("invalid HTTPS origin")
    parsed = urlsplit(value)
    if not parsed.hostname or (parsed.port is not None and not 1 <= parsed.port <= 65535):
        raise ValueError("invalid HTTPS origin")
    return value


class LifecycleDownloadV1(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    origin: str
    package_sha256: str
    ticket: str = Field(repr=False)

    @field_validator("origin")
    @classmethod
    def check_origin(cls, value: str) -> str:
        return https_origin(value)

    @field_validator("package_sha256")
    @classmethod
    def check_hash(cls, value: str) -> str:
        if not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ValueError("invalid package digest")
        return value

    @field_validator("ticket")
    @classmethod
    def check_ticket(cls, value: str) -> str:
        if not re.fullmatch(r"[0-9]{1,12}\.[0-9a-f]{64}", value):
            raise ValueError("invalid download ticket")
        return value
