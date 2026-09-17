from __future__ import annotations

import fcntl
import json
import os
import secrets
import stat
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

import yaml
from pydantic import ValidationError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from sentinel_bs_shared.policy_control import AgentConfigV1, PolicyDocumentV1, sha256_digest
from sentinel_bs_shared.policy_crypto import (
    PolicyStateAttestationSignedV1,
    SignatureEnvelopeV1,
    key_id_for_public_key,
    sign_model,
    verify_signed_model,
    SignatureValidationError,
    PolicyApplyAuthorizationV1,
)
from sentinel_bs_shared.protocol import PolicyStateChallengePayloadV1


DEFAULT_TRUST_DIR = Path("/etc/sentinel-bs")
_LOCK_NAME = ".policy-control.lock"
_POLICY_CLOCK_SKEW_SECONDS = 30
_POLICY_CHALLENGE_TTL_SECONDS = 30
_POLICY_AUTHORIZATION_MAX_TTL_SECONDS = 60
_REPLAY_LEDGER_MAX_ENTRIES = 10_000
_REPLAY_LEDGER_VERSION = 1


class PolicyTrustError(RuntimeError):
    pass


class PolicyApplyStateUnknownError(PolicyTrustError):
    """The config write committed, but policy transaction finalization is uncertain."""


@dataclass(frozen=True, slots=True)
class RootTrustMaterial:
    host_id: str
    authority_public_key: Ed25519PublicKey
    authority_key_id: str
    attestation_private_key: Ed25519PrivateKey
    attestation_key_id: str


@dataclass(frozen=True, slots=True)
class PendingTrustedEnrollment:
    host_id: str
    credential: str
    authority_public_key: bytes
    attestation_key_id: str


def _trusted_dir_fd(path: Path, *, expected_uid: int) -> int:
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise PolicyTrustError("trusted directory unavailable") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise PolicyTrustError("trusted directory type invalid")
    if info.st_uid != expected_uid:
        raise PolicyTrustError("trusted directory owner invalid")
    if stat.S_IMODE(info.st_mode) & 0o022:
        raise PolicyTrustError("trusted directory is writable by group or other")
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        return os.open(path, flags)
    except OSError as exc:
        raise PolicyTrustError("trusted directory unavailable") from exc


def _read_exact_file(
    dir_fd: int,
    name: str,
    *,
    expected_uid: int,
    expected_gid: int,
    mode: int,
    exact_size: int | None = None,
    max_size: int = 8192,
) -> bytes:
    try:
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except OSError as exc:
        raise PolicyTrustError(f"trust file unavailable: {name}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise PolicyTrustError(f"trust file type invalid: {name}")
    if info.st_uid != expected_uid or info.st_gid != expected_gid:
        raise PolicyTrustError(f"trust file owner invalid: {name}")
    if stat.S_IMODE(info.st_mode) != mode:
        raise PolicyTrustError(f"trust file mode invalid: {name}")
    if exact_size is not None and info.st_size != exact_size:
        raise PolicyTrustError(f"trust file size invalid: {name}")

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError as exc:
        raise PolicyTrustError(f"trust file unavailable: {name}") from exc
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode):
            raise PolicyTrustError(f"trust file type invalid: {name}")
        if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise PolicyTrustError(f"trust file changed while opening: {name}")
        data = b""
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            data += chunk
            if len(data) > max_size:
                raise PolicyTrustError(f"trust file too large: {name}")
    finally:
        os.close(fd)
    if exact_size is not None and len(data) != exact_size:
        raise PolicyTrustError(f"trust file size invalid: {name}")
    return data


def _read_managed_config(
    config_path: str | Path,
    *,
    expected_uid: int,
) -> AgentConfigV1:
    path = Path(config_path)
    dir_fd = _trusted_dir_fd(path.parent, expected_uid=expected_uid)
    try:
        try:
            info = os.stat(path.name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError as exc:
            raise PolicyTrustError("config file unavailable") from exc
        if not stat.S_ISREG(info.st_mode):
            raise PolicyTrustError("config file type invalid")
        if info.st_uid != expected_uid:
            raise PolicyTrustError("config file owner invalid")
        if stat.S_IMODE(info.st_mode) & 0o022:
            raise PolicyTrustError("config file is writable by group or other")
        if info.st_size > 1024 * 1024:
            raise PolicyTrustError("config file too large")
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path.name, flags, dir_fd=dir_fd)
        except OSError as exc:
            raise PolicyTrustError("config file unavailable") from exc
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode):
                raise PolicyTrustError("config file type invalid")
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise PolicyTrustError("config file changed while opening")
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > 1024 * 1024:
                    raise PolicyTrustError("config file too large")
                chunks.append(chunk)
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)

    try:
        raw = yaml.safe_load(b"".join(chunks).decode("utf-8"))
        return AgentConfigV1.model_validate({} if raw is None else raw)
    except (UnicodeDecodeError, yaml.YAMLError, ValidationError, ValueError, TypeError) as exc:
        raise PolicyTrustError("config is not policy-manager compatible") from exc


def _write_new_or_match_file(
    dir_fd: int,
    name: str,
    content: bytes,
    *,
    expected_uid: int,
    expected_gid: int,
    mode: int,
) -> None:
    try:
        existing = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        existing = None
    except OSError as exc:
        raise PolicyTrustError(f"trust file unavailable: {name}") from exc

    if existing is not None:
        current = _read_exact_file(
            dir_fd,
            name,
            expected_uid=expected_uid,
            expected_gid=expected_gid,
            mode=mode,
            exact_size=len(content),
        )
        if current != content:
            raise PolicyTrustError(f"immutable trust file mismatch: {name}")
        return

    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        fd = os.open(name, flags, mode, dir_fd=dir_fd)
    except OSError as exc:
        raise PolicyTrustError(f"trust file create failed: {name}") from exc
    try:
        os.fchmod(fd, mode)
        if os.geteuid() == 0:
            os.fchown(fd, expected_uid, expected_gid)
        view = memoryview(content)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(dir_fd)


def _write_atomic_new_or_match_file(
    dir_fd: int,
    name: str,
    content: bytes,
    *,
    expected_uid: int,
    expected_gid: int,
    mode: int,
) -> None:
    try:
        current = _read_exact_file(
            dir_fd, name, expected_uid=expected_uid, expected_gid=expected_gid,
            mode=mode, exact_size=len(content),
        )
    except PolicyTrustError:
        try:
            os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise
    else:
        if current != content:
            raise PolicyTrustError(f"immutable trust file mismatch: {name}")
        return

    temp_name = f".{name}.tmp-{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(temp_name, flags, mode, dir_fd=dir_fd)
        os.fchmod(fd, mode)
        if os.geteuid() == 0:
            os.fchown(fd, expected_uid, expected_gid)
        view = memoryview(content)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.rename(temp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)
    except OSError as exc:
        raise PolicyTrustError(f"trust file atomic create failed: {name}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temp_name, dir_fd=dir_fd)
        except FileNotFoundError:
            pass


def _prepare_host_attestation_key_unlocked(
    trust_dir: str | Path = DEFAULT_TRUST_DIR,
    *,
    expected_uid: int = 0,
    expected_gid: int = 0,
) -> tuple[bytes, str]:
    root = Path(trust_dir)
    dir_fd = _trusted_dir_fd(root, expected_uid=expected_uid)
    try:
        try:
            seed = _read_exact_file(
                dir_fd,
                "attestation.key",
                expected_uid=expected_uid,
                expected_gid=expected_gid,
                mode=0o600,
                exact_size=32,
            )
        except PolicyTrustError as exc:
            try:
                os.stat("attestation.key", dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                private_key = Ed25519PrivateKey.generate()
                seed = private_key.private_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PrivateFormat.Raw,
                    encryption_algorithm=serialization.NoEncryption(),
                )
                _write_new_or_match_file(
                    dir_fd,
                    "attestation.key",
                    seed,
                    expected_uid=expected_uid,
                    expected_gid=expected_gid,
                    mode=0o600,
                )
            except OSError:
                raise exc
            else:
                raise exc
        private_key = Ed25519PrivateKey.from_private_bytes(seed)
        public_raw = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return public_raw, key_id_for_public_key(private_key.public_key())
    finally:
        os.close(dir_fd)


def _finalize_root_trust_unlocked(
    trust_dir: str | Path,
    *,
    host_id: str,
    authority_public_key: bytes,
    expected_uid: int = 0,
    expected_gid: int = 0,
) -> None:
    try:
        if str(UUID(host_id)) != host_id:
            raise ValueError
        if len(authority_public_key) != 32:
            raise ValueError
        Ed25519PublicKey.from_public_bytes(authority_public_key)
    except ValueError as exc:
        raise PolicyTrustError("invalid trust bootstrap material") from exc

    root = Path(trust_dir)
    dir_fd = _trusted_dir_fd(root, expected_uid=expected_uid)
    try:
        _read_exact_file(
            dir_fd,
            "attestation.key",
            expected_uid=expected_uid,
            expected_gid=expected_gid,
            mode=0o600,
            exact_size=32,
        )
        _write_new_or_match_file(
            dir_fd,
            "policy-authority.pub",
            authority_public_key,
            expected_uid=expected_uid,
            expected_gid=expected_gid,
            mode=0o644,
        )
        _write_new_or_match_file(
            dir_fd,
            "host-id",
            (host_id + "\n").encode("ascii"),
            expected_uid=expected_uid,
            expected_gid=expected_gid,
            mode=0o644,
        )
    finally:
        os.close(dir_fd)


def save_pending_trusted_enrollment(
    trust_dir: str | Path,
    *,
    host_id: str,
    credential: str,
    authority_public_key: bytes,
    attestation_key_id: str,
    expected_uid: int = 0,
    expected_gid: int = 0,
) -> None:
    if not credential or len(authority_public_key) != 32:
        raise PolicyTrustError("invalid pending enrollment material")
    payload = json.dumps(
        {
            "host_id": host_id,
            "credential": credential,
            "authority_public_key_hex": authority_public_key.hex(),
            "attestation_key_id": attestation_key_id,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    with policy_transaction_lock(trust_dir, expected_uid=expected_uid):
        root = Path(trust_dir)
        dir_fd = _trusted_dir_fd(root, expected_uid=expected_uid)
        try:
            _write_atomic_new_or_match_file(
                dir_fd,
                "pending-enrollment.json",
                payload,
                expected_uid=expected_uid,
                expected_gid=expected_gid,
                mode=0o600,
            )
        finally:
            os.close(dir_fd)


def load_pending_trusted_enrollment(
    trust_dir: str | Path,
    *,
    expected_uid: int = 0,
    expected_gid: int = 0,
) -> PendingTrustedEnrollment | None:
    with policy_transaction_lock(trust_dir, expected_uid=expected_uid):
        root = Path(trust_dir)
        dir_fd = _trusted_dir_fd(root, expected_uid=expected_uid)
        try:
            try:
                raw = _read_exact_file(
                    dir_fd,
                    "pending-enrollment.json",
                    expected_uid=expected_uid,
                    expected_gid=expected_gid,
                    mode=0o600,
                )
            except PolicyTrustError:
                try:
                    os.stat("pending-enrollment.json", dir_fd=dir_fd, follow_symlinks=False)
                except FileNotFoundError:
                    return None
                raise
            payload = json.loads(raw.decode("utf-8"))
            host_id = str(payload["host_id"])
            credential = str(payload["credential"])
            authority_public_key = bytes.fromhex(str(payload["authority_public_key_hex"]))
            attestation_key_id = str(payload["attestation_key_id"])
            if str(UUID(host_id)) != host_id or not credential or len(authority_public_key) != 32:
                raise ValueError
            Ed25519PublicKey.from_public_bytes(authority_public_key)
            seed = _read_exact_file(
                dir_fd,
                "attestation.key",
                expected_uid=expected_uid,
                expected_gid=expected_gid,
                mode=0o600,
                exact_size=32,
            )
            actual_key_id = key_id_for_public_key(
                Ed25519PrivateKey.from_private_bytes(seed).public_key()
            )
            if not secrets.compare_digest(actual_key_id, attestation_key_id):
                raise ValueError
            return PendingTrustedEnrollment(
                host_id=host_id,
                credential=credential,
                authority_public_key=authority_public_key,
                attestation_key_id=attestation_key_id,
            )
        except (KeyError, TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PolicyTrustError("pending enrollment material invalid") from exc
        finally:
            os.close(dir_fd)


def clear_pending_trusted_enrollment(
    trust_dir: str | Path,
    *,
    expected_uid: int = 0,
) -> None:
    with policy_transaction_lock(trust_dir, expected_uid=expected_uid):
        root = Path(trust_dir)
        dir_fd = _trusted_dir_fd(root, expected_uid=expected_uid)
        try:
            try:
                os.unlink("pending-enrollment.json", dir_fd=dir_fd)
            except FileNotFoundError:
                return
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)


def load_root_trust(
    trust_dir: str | Path = DEFAULT_TRUST_DIR,
    *,
    expected_uid: int = 0,
    expected_gid: int = 0,
) -> RootTrustMaterial:
    root = Path(trust_dir)
    dir_fd = _trusted_dir_fd(root, expected_uid=expected_uid)
    try:
        authority_raw = _read_exact_file(
            dir_fd,
            "policy-authority.pub",
            expected_uid=expected_uid,
            expected_gid=expected_gid,
            mode=0o644,
            exact_size=32,
        )
        attestation_raw = _read_exact_file(
            dir_fd,
            "attestation.key",
            expected_uid=expected_uid,
            expected_gid=expected_gid,
            mode=0o600,
            exact_size=32,
        )
        host_raw = _read_exact_file(
            dir_fd,
            "host-id",
            expected_uid=expected_uid,
            expected_gid=expected_gid,
            mode=0o644,
        )
    finally:
        os.close(dir_fd)

    try:
        host_text = host_raw.decode("ascii")
        if not host_text.endswith("\n") or host_text.count("\n") != 1:
            raise ValueError
        host_id = host_text[:-1]
        if str(UUID(host_id)) != host_id:
            raise ValueError
        authority_public = Ed25519PublicKey.from_public_bytes(authority_raw)
        attestation_private = Ed25519PrivateKey.from_private_bytes(attestation_raw)
    except (UnicodeDecodeError, ValueError) as exc:
        raise PolicyTrustError("root trust material invalid") from exc

    return RootTrustMaterial(
        host_id=host_id,
        authority_public_key=authority_public,
        authority_key_id=key_id_for_public_key(authority_public),
        attestation_private_key=attestation_private,
        attestation_key_id=key_id_for_public_key(attestation_private.public_key()),
    )


@contextmanager
def policy_transaction_lock(
    trust_dir: str | Path = DEFAULT_TRUST_DIR,
    *,
    expected_uid: int = 0,
) -> object:
    root = Path(trust_dir)
    dir_fd = _trusted_dir_fd(root, expected_uid=expected_uid)
    fd = -1
    try:
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(_LOCK_NAME, flags, 0o600, dir_fd=dir_fd)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != expected_uid:
            raise PolicyTrustError("policy lock file invalid")
        if stat.S_IMODE(info.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield fd
    except OSError as exc:
        raise PolicyTrustError("policy lock unavailable") from exc
    finally:
        if fd >= 0:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
        os.close(dir_fd)


def prepare_host_attestation_key(
    trust_dir: str | Path = DEFAULT_TRUST_DIR,
    *,
    expected_uid: int = 0,
    expected_gid: int = 0,
) -> tuple[bytes, str]:
    with policy_transaction_lock(trust_dir, expected_uid=expected_uid):
        return _prepare_host_attestation_key_unlocked(
            trust_dir,
            expected_uid=expected_uid,
            expected_gid=expected_gid,
        )


def finalize_root_trust(
    trust_dir: str | Path,
    *,
    host_id: str,
    authority_public_key: bytes,
    expected_uid: int = 0,
    expected_gid: int = 0,
) -> None:
    with policy_transaction_lock(trust_dir, expected_uid=expected_uid):
        _finalize_root_trust_unlocked(
            trust_dir,
            host_id=host_id,
            authority_public_key=authority_public_key,
            expected_uid=expected_uid,
            expected_gid=expected_gid,
        )


def attest_policy_state(
    challenge: PolicyStateChallengePayloadV1,
    *,
    expected_host_id: str,
    config_path: str | Path,
    trust_dir: str | Path = DEFAULT_TRUST_DIR,
    now: int | None = None,
    expected_uid: int = 0,
    expected_gid: int = 0,
) -> SignatureEnvelopeV1:
    current_time = int(time.time()) if now is None else now
    if isinstance(current_time, bool) or not isinstance(current_time, int):
        raise PolicyTrustError("invalid current time")
    if challenge.expires_at <= current_time:
        raise PolicyTrustError("policy challenge expired")
    if challenge.expires_at > current_time + _POLICY_CHALLENGE_TTL_SECONDS + _POLICY_CLOCK_SKEW_SECONDS:
        raise PolicyTrustError("policy challenge expiry invalid")

    with policy_transaction_lock(trust_dir, expected_uid=expected_uid):
        trust = load_root_trust(
            trust_dir,
            expected_uid=expected_uid,
            expected_gid=expected_gid,
        )
        if trust.host_id != expected_host_id:
            raise PolicyTrustError("policy challenge host mismatch")

        managed_config = _read_managed_config(
            config_path,
            expected_uid=expected_uid,
        )
        policy = PolicyDocumentV1.model_validate(
            managed_config.model_dump(exclude={"agent"})
        )
        signed = PolicyStateAttestationSignedV1(
            host_id=trust.host_id,
            challenge_id=challenge.challenge_id,
            nonce_b64u=challenge.nonce_b64u,
            attestation_key_id=trust.attestation_key_id,
            config_digest=sha256_digest(managed_config),
            policy_digest=sha256_digest(policy),
            config_document=managed_config,
            issued_at=current_time,
        )
        return sign_model(
            trust.attestation_private_key,
            signed,
            key_id=trust.attestation_key_id,
        )


_REPLAY_LEDGER_NAME = ".policy-apply-replay.json"


def _read_replay_ledger(
    dir_fd: int,
    *,
    expected_uid: int,
    expected_gid: int,
    now: int,
) -> dict[str, int]:
    try:
        raw = _read_exact_file(
            dir_fd,
            _REPLAY_LEDGER_NAME,
            expected_uid=expected_uid,
            expected_gid=expected_gid,
            mode=0o600,
            max_size=1024 * 1024,
        )
    except PolicyTrustError as exc:
        try:
            os.stat(_REPLAY_LEDGER_NAME, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return {}
        raise exc
    if len(raw) > 1024 * 1024:
        raise PolicyTrustError("policy replay ledger too large")
    try:
        value = json.loads(raw.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyTrustError("policy replay ledger invalid") from exc

    if isinstance(value, list):
        if (
            len(value) > _REPLAY_LEDGER_MAX_ENTRIES
            or any(not isinstance(item, str) for item in value)
            or len(set(value)) != len(value)
        ):
            raise PolicyTrustError("policy replay ledger invalid")
        try:
            info = os.stat(_REPLAY_LEDGER_NAME, dir_fd=dir_fd, follow_symlinks=False)
        except OSError as exc:
            raise PolicyTrustError("policy replay ledger invalid") from exc
        replay_until = (
            int(info.st_mtime)
            + _POLICY_AUTHORIZATION_MAX_TTL_SECONDS
            + _POLICY_CLOCK_SKEW_SECONDS
        )
        if replay_until <= now:
            return {}
        return {request_id: replay_until for request_id in value}

    if not isinstance(value, dict) or set(value) != {"version", "entries"}:
        raise PolicyTrustError("policy replay ledger invalid")
    if value.get("version") != _REPLAY_LEDGER_VERSION:
        raise PolicyTrustError("policy replay ledger invalid")
    entries = value.get("entries")
    if not isinstance(entries, dict) or len(entries) > _REPLAY_LEDGER_MAX_ENTRIES:
        raise PolicyTrustError("policy replay ledger invalid")

    ledger: dict[str, int] = {}
    for request_id, replay_until in entries.items():
        if (
            not isinstance(request_id, str)
            or isinstance(replay_until, bool)
            or not isinstance(replay_until, int)
            or replay_until <= 0
        ):
            raise PolicyTrustError("policy replay ledger invalid")
        if replay_until > now:
            ledger[request_id] = replay_until
    return ledger


def _atomic_write_at(dir_fd: int, name: str, content: bytes, *, uid: int, gid: int, mode: int) -> None:
    temp_name = f".{name}.tmp-{os.getpid()}-{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    renamed = False
    try:
        fd = os.open(temp_name, flags, 0o600, dir_fd=dir_fd)
        os.fchmod(fd, mode)
        if os.geteuid() == 0:
            os.fchown(fd, uid, gid)
        view = memoryview(content)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise OSError("short write")
            view = view[n:]
        os.fsync(fd)
        os.close(fd); fd = -1
        os.rename(temp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        renamed = True
        os.fsync(dir_fd)
    except OSError as exc:
        if renamed:
            raise PolicyApplyStateUnknownError(
                "atomic policy write committed before durability confirmation"
            ) from exc
        raise PolicyTrustError("atomic policy write failed") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temp_name, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        except OSError:
            pass


def apply_signed_policy(
    envelope: SignatureEnvelopeV1,
    *,
    config_path: str | Path,
    trust_dir: str | Path = DEFAULT_TRUST_DIR,
    now: int | None = None,
    expected_uid: int = 0,
    expected_gid: int = 0,
) -> tuple[str, str]:
    """Apply one Hub-authorized policy transaction. Returns (status, observed_digest)."""
    current_time = int(time.time()) if now is None else now
    if isinstance(current_time, bool) or not isinstance(current_time, int):
        raise PolicyTrustError("invalid current time")
    config = Path(config_path)
    if config.parent != Path(trust_dir):
        raise PolicyTrustError("managed config must reside in trust directory")

    with policy_transaction_lock(trust_dir, expected_uid=expected_uid):
        trust = load_root_trust(trust_dir, expected_uid=expected_uid, expected_gid=expected_gid)
        try:
            authorization = verify_signed_model(
                trust.authority_public_key, envelope, PolicyApplyAuthorizationV1
            )
        except SignatureValidationError as exc:
            raise PolicyTrustError("policy authorization invalid") from exc
        if authorization.authority_key_id != trust.authority_key_id:
            raise PolicyTrustError("policy authorization key mismatch")
        if authorization.host_id != trust.host_id:
            raise PolicyTrustError("policy authorization host mismatch")
        if (
            authorization.issued_at > current_time + _POLICY_CLOCK_SKEW_SECONDS
            or authorization.expires_at <= current_time
        ):
            raise PolicyTrustError("policy authorization expired")

        dir_fd = _trusted_dir_fd(config.parent, expected_uid=expected_uid)
        try:
            ledger = _read_replay_ledger(
                dir_fd,
                expected_uid=expected_uid,
                expected_gid=expected_gid,
                now=current_time,
            )
            if authorization.request_id in ledger:
                raise PolicyTrustError("policy authorization replay")

            current = _read_managed_config(config, expected_uid=expected_uid)
            current_digest = sha256_digest(current)
            if current_digest != authorization.expected_config_digest:
                return "conflict", current_digest

            desired = AgentConfigV1.model_validate({
                **authorization.desired_policy_document.model_dump(mode="json"),
                "agent": current.agent.model_dump(mode="json"),
            })
            desired_digest = sha256_digest(desired)
            if desired_digest != authorization.desired_config_digest:
                raise PolicyTrustError("desired config digest mismatch")

            info = os.stat(config.name, dir_fd=dir_fd, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != expected_uid:
                raise PolicyTrustError("config file invalid")
            mode = stat.S_IMODE(info.st_mode)
            if mode & 0o022:
                raise PolicyTrustError("config file is writable by group or other")
            rendered_document = desired.model_dump(mode="json")
            rendered_document["allowed_commands"] = [
                rule.command
                if rule.allowed_subcommands is None and not rule.privileged
                else rule.model_dump(mode="json")
                for rule in desired.allowed_commands
            ]
            rendered = yaml.safe_dump(
                rendered_document,
                sort_keys=True,
                allow_unicode=True,
            ).encode("utf-8")

            next_ledger = dict(ledger)
            next_ledger[authorization.request_id] = (
                authorization.expires_at + _POLICY_CLOCK_SKEW_SECONDS
            )
            if len(next_ledger) > _REPLAY_LEDGER_MAX_ENTRIES:
                raise PolicyTrustError("policy replay ledger capacity exceeded")
            ledger_raw = json.dumps(
                {
                    "version": _REPLAY_LEDGER_VERSION,
                    "entries": dict(sorted(next_ledger.items())),
                },
                separators=(",", ":"),
            ).encode("ascii") + b"\n"
            if len(ledger_raw) > 1024 * 1024:
                raise PolicyTrustError("policy replay ledger too large")

            _atomic_write_at(
                dir_fd,
                config.name,
                rendered,
                uid=expected_uid,
                gid=info.st_gid,
                mode=mode,
            )

            try:
                _atomic_write_at(
                    dir_fd,
                    _REPLAY_LEDGER_NAME,
                    ledger_raw,
                    uid=expected_uid,
                    gid=expected_gid,
                    mode=0o600,
                )
            except PolicyTrustError as exc:
                raise PolicyApplyStateUnknownError(
                    "policy config committed but replay ledger finalization failed"
                ) from exc
            return "helper_success", desired_digest
        finally:
            os.close(dir_fd)
