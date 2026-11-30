from __future__ import annotations

import ipaddress
import base64
import hashlib
import hmac
import json
import os
if os.name != 'nt':
    import grp
import stat
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

_FORBIDDEN = "forbidden"

class PolicySecurityError(ValueError):
    pass


def _has_noncanonical_ipv4_candidate(host: str) -> bool:
    if ":" in host:
        return False
    labels = host.split(".")
    if len(labels) > 1 and labels[-1] == "":
        labels = labels[:-1]
    final = labels[-1]
    final_is_number = final.isdigit() or (
        len(final) > 2
        and final.startswith("0x")
        and all(char in "0123456789abcdef" for char in final[2:])
    )
    if not final_is_number:
        return False
    return not (
        len(labels) == 4
        and all(
            label.isdigit()
            and (label == "0" or not label.startswith("0"))
            and int(label) <= 255
            for label in labels
        )
    )


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

def _unb64u(value: str) -> bytes:
    if not value or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in value):
        raise PolicySecurityError(_FORBIDDEN)
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except Exception as exc:
        raise PolicySecurityError(_FORBIDDEN) from exc

def _origin(value: str) -> str:
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ValueError("invalid panel public origin")
    raw=value.strip()
    if "?" in raw or "#" in raw:
        raise ValueError("invalid panel public origin")
    parsed=urlsplit(raw)
    try: port=parsed.port
    except ValueError as exc: raise ValueError("invalid panel public origin") from exc
    if parsed.scheme != "https" or not raw.startswith("https://") or not parsed.hostname or parsed.username is not None or parsed.password is not None or port is not None or parsed.netloc.endswith(":") or parsed.netloc != parsed.netloc.lower() or any(ord(char) > 127 for char in parsed.hostname) or (":" not in parsed.hostname and any(char in " #/:<>?@[\\]^|" for char in parsed.hostname)) or "%" in parsed.netloc or "\\" in raw or parsed.hostname.startswith("0x") or _has_noncanonical_ipv4_candidate(parsed.hostname) or (":" in parsed.hostname and "." in parsed.hostname) or (":" in parsed.hostname and parsed.netloc != f"[{ipaddress.IPv6Address(parsed.hostname).compressed}]") or (parsed.hostname.replace(".", "").isdigit() and (len(parsed.hostname.split(".")) != 4 or any(len(part) > 1 and part.startswith("0") for part in parsed.hostname.split(".")) or any(not part or int(part) > 255 for part in parsed.hostname.split(".")))) or parsed.path not in {"","/"} or parsed.query or parsed.fragment:
        raise ValueError("invalid panel public origin")
    return raw[:-1] if parsed.path == "/" else raw

def _strict_parent(path: Path, *, enforce_root_owner: bool) -> None:
    parent = path.parent
    st = parent.lstat()
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError("invalid policy security parent")
    if enforce_root_owner and st.st_uid != 0:
        raise ValueError("invalid policy security parent owner")
    if stat.S_IMODE(st.st_mode) & (stat.S_IWGRP | stat.S_IWOTH):
        raise ValueError("invalid policy security parent permissions")


def _strict_file(
    path: Path,
    *,
    size: int | None,
    enforce_root_owner: bool,
    expected_group_gid: int,
) -> bytes:
    _strict_parent(path, enforce_root_owner=enforce_root_owner)
    st=path.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o640:
        raise ValueError("invalid policy security file")
    if enforce_root_owner and st.st_uid != 0:
        raise ValueError("invalid policy security file owner")
    if st.st_gid != expected_group_gid:
        raise ValueError("invalid policy security file group")
    data=path.read_bytes()
    if size is not None and len(data) != size: raise ValueError("invalid policy security file size")
    return data


def _load_owner_subjects(
    path: Path,
    *,
    enforce_root_owner: bool,
    expected_group_gid: int,
) -> frozenset[str]:
    raw = _strict_file(
        path,
        size=None,
        enforce_root_owner=enforce_root_owner,
        expected_group_gid=expected_group_gid,
    )
    try:
        doc = json.loads(raw)
    except Exception as exc:
        raise ValueError("invalid owner subjects file") from exc
    if set(doc) != {"version", "subjects"} or doc["version"] != 1 or not isinstance(doc["subjects"], list):
        raise ValueError("invalid owner subjects file")
    subjects: list[str] = []
    for value in doc["subjects"]:
        if not isinstance(value, str):
            raise ValueError("invalid owner subject")
        normalized = unicodedata.normalize("NFC", value)
        if normalized != value or not value or len(value) > 256:
            raise ValueError("invalid owner subject")
        subjects.append(value)
    if not 1 <= len(subjects) <= 32 or len(set(subjects)) != len(subjects):
        raise ValueError("invalid owner subjects file")
    return frozenset(subjects)


@dataclass(frozen=True, slots=True)
class PolicyManagerSecuritySettings:
    mode: str
    public_origin: str|None
    owner_subjects: frozenset[str]
    csrf_secret: bytes
    signing_key_file: Path|None

    @classmethod
    def from_values(cls, *, mode: str="off", panel_auth_mode: str="off", public_origin: str|None=None, owner_subjects_file: Path|str|None=None, csrf_secret_file: Path|str|None=None, signing_key_file: Path|str|None=None, enforce_root_owner: bool=True, expected_group_gid: int|None=None):
        if mode not in {"off","enabled"}: raise ValueError("unsupported policy manager mode")
        if os.name == "nt":
            if mode != "off" or any((owner_subjects_file, csrf_secret_file, signing_key_file)):
                raise ValueError("Windows Hub supports only isolated mode without policy authority")
            return cls("off", None, frozenset(), b"", None)

        if mode == "off":
            subjects = frozenset()
            if owner_subjects_file:
                owner_path = Path(owner_subjects_file)
                if owner_path.exists() or owner_path.is_symlink():
                    if expected_group_gid is None:
                        try:
                            expected_group_gid = grp.getgrnam("sentinel-bs-hub").gr_gid
                        except KeyError as exc:
                            raise ValueError("policy security group unavailable") from exc
                    subjects = _load_owner_subjects(
                        owner_path,
                        enforce_root_owner=enforce_root_owner,
                        expected_group_gid=expected_group_gid,
                    )
            return cls(
                mode,
                None,
                subjects,
                b"",
                Path(signing_key_file) if signing_key_file else None,
            )
        if panel_auth_mode != "cloudflare-access": raise ValueError("policy manager requires Cloudflare Access")
        if not public_origin or not owner_subjects_file or not csrf_secret_file or not signing_key_file: raise ValueError("incomplete policy manager security settings")
        origin=_origin(public_origin)
        if expected_group_gid is None:
            try:
                expected_group_gid = grp.getgrnam("sentinel-bs-hub").gr_gid
            except KeyError as exc:
                raise ValueError("policy security group unavailable") from exc
        subjects = _load_owner_subjects(
            Path(owner_subjects_file),
            enforce_root_owner=enforce_root_owner,
            expected_group_gid=expected_group_gid,
        )
        secret=_strict_file(
            Path(csrf_secret_file),
            size=32,
            enforce_root_owner=enforce_root_owner,
            expected_group_gid=expected_group_gid,
        )
        _strict_file(
            Path(signing_key_file),
            size=32,
            enforce_root_owner=enforce_root_owner,
            expected_group_gid=expected_group_gid,
        )
        return cls(mode,origin,subjects,secret,Path(signing_key_file))

    def require_owner(self, subject: str) -> str:
        if subject not in self.owner_subjects: raise PolicySecurityError(_FORBIDDEN)
        return f"cf-access:{subject}"


def issue_csrf_token(settings: PolicyManagerSecuritySettings, subject: str, *, now: int|None=None) -> str:
    if settings.mode != "enabled": raise PolicySecurityError(_FORBIDDEN)
    settings.require_owner(subject); issued=int(time.time()) if now is None else int(now)
    payload={"expires_at":issued+900,"issued_at":issued,"nonce_b64u":_b64u(os.urandom(16)),"sub":subject,"version":"panel-csrf-v1"}
    raw=json.dumps(payload,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
    return _b64u(raw)+"."+_b64u(hmac.new(settings.csrf_secret,raw,hashlib.sha256).digest())

def verify_origin_request(settings: PolicyManagerSecuritySettings, *, origins: list[bytes]) -> None:
    if settings.mode != "enabled" or len(origins) != 1:
        raise PolicySecurityError(_FORBIDDEN)
    try:
        origin = origins[0].decode("ascii")
    except UnicodeDecodeError as exc:
        raise PolicySecurityError(_FORBIDDEN) from exc
    if not hmac.compare_digest(origin, settings.public_origin or ""):
        raise PolicySecurityError(_FORBIDDEN)


def verify_csrf_request(settings: PolicyManagerSecuritySettings, *, subject: str, origins: list[bytes], tokens: list[str], now: int|None=None) -> None:
    if settings.mode != "enabled": raise PolicySecurityError(_FORBIDDEN)
    settings.require_owner(subject)
    verify_origin_request(settings, origins=origins)
    if len(tokens)!=1: raise PolicySecurityError(_FORBIDDEN)
    parts=tokens[0].split(".")
    if len(parts)!=2: raise PolicySecurityError(_FORBIDDEN)
    raw=_unb64u(parts[0]); sig=_unb64u(parts[1]); expected=hmac.new(settings.csrf_secret,raw,hashlib.sha256).digest()
    if len(sig)!=32 or not hmac.compare_digest(sig,expected): raise PolicySecurityError(_FORBIDDEN)
    try: payload=json.loads(raw)
    except Exception as exc: raise PolicySecurityError(_FORBIDDEN) from exc
    if set(payload)!={"expires_at","issued_at","nonce_b64u","sub","version"} or payload.get("version")!="panel-csrf-v1" or payload.get("sub")!=subject: raise PolicySecurityError(_FORBIDDEN)
    issued=payload.get("issued_at"); expires=payload.get("expires_at"); current=int(time.time()) if now is None else int(now)
    if type(issued) is not int or type(expires) is not int or expires-issued>900 or expires<=issued or current<issued or current>expires: raise PolicySecurityError(_FORBIDDEN)
    if len(_unb64u(payload.get("nonce_b64u", ""))) != 16: raise PolicySecurityError(_FORBIDDEN)
