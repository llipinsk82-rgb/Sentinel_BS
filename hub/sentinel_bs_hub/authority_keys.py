from __future__ import annotations

import os
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Mapping

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinel_bs_shared.policy_crypto import key_id_for_public_key

if TYPE_CHECKING:
    from .storage import SQLiteStorage


class AuthorityKeyError(RuntimeError):
    pass


class AuthorityKeyUnavailable(AuthorityKeyError):
    pass


@dataclass(frozen=True, slots=True)
class PolicyAuthorityKeyring:
    canonical_key_id: str
    canonical_generation: int
    staged_key_id: str | None
    staged_generation: int | None
    signers: Mapping[str, Ed25519PrivateKey]

    def __post_init__(self) -> None:
        if self.canonical_generation < 1:
            raise AuthorityKeyError("authority keyring invalid")
        if not 1 <= len(self.signers) <= 2 or self.canonical_key_id not in self.signers:
            raise AuthorityKeyError("authority keyring invalid")
        if self.staged_key_id is None:
            if self.staged_generation is not None or len(self.signers) != 1:
                raise AuthorityKeyError("authority keyring invalid")
        elif (
            self.staged_generation != self.canonical_generation + 1
            or self.staged_key_id not in self.signers
            or self.staged_key_id == self.canonical_key_id
            or len(self.signers) != 2
        ):
            raise AuthorityKeyError("authority keyring invalid")

    def signer_for(self, key_id: str) -> Ed25519PrivateKey:
        try:
            return self.signers[key_id]
        except KeyError as exc:
            raise AuthorityKeyUnavailable("authority key unavailable") from exc

    def canonical_public_binding(self) -> tuple[bytes, str]:
        signer = self.signer_for(self.canonical_key_id)
        raw = signer.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return raw, self.canonical_key_id


@dataclass(frozen=True, slots=True)
class _SeedFile:
    path: Path
    data: bytes
    key: Ed25519PrivateKey
    key_id: str
    uid: int
    gid: int
    mode: int
    dev: int
    ino: int

    @property
    def public(self) -> bytes:
        return self.key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )


class PolicyAuthorityKeyStore:
    def __init__(self, current_seed_path: str | Path) -> None:
        self.current_path = Path(current_seed_path)
        name = self.current_path.name
        if name.endswith(".seed"):
            base = name[:-5]
            suffix = ".seed"
        else:
            base = name
            suffix = ""
        self.next_path = self.current_path.with_name(f"{base}.next{suffix}")
        self.previous_path = self.current_path.with_name(f"{base}.previous{suffix}")

    @staticmethod
    def _open_parent(path: Path) -> int:
        try:
            info = os.lstat(path.parent)
        except OSError as exc:
            raise AuthorityKeyError("authority key directory unavailable") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise AuthorityKeyError("authority key directory invalid")
        if info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
            raise AuthorityKeyError("authority key directory permissions invalid")
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            return os.open(path.parent, flags)
        except OSError as exc:
            raise AuthorityKeyError("authority key directory unavailable") from exc

    @classmethod
    def _read_seed(
        cls,
        path: Path,
        *,
        mode: int,
        expected_uid: int | None = None,
        expected_gid: int | None = None,
    ) -> _SeedFile:
        dir_fd = cls._open_parent(path)
        fd = -1
        try:
            try:
                info = os.stat(path.name, dir_fd=dir_fd, follow_symlinks=False)
            except OSError as exc:
                raise AuthorityKeyError("authority key unavailable") from exc
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != (0 if expected_uid is None else expected_uid)
                or (expected_gid is not None and info.st_gid != expected_gid)
                or stat.S_IMODE(info.st_mode) != mode
                or info.st_size != 32
            ):
                raise AuthorityKeyError("authority key file invalid")
            flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(path.name, flags, dir_fd=dir_fd)
            except OSError as exc:
                raise AuthorityKeyError("authority key unavailable") from exc
            opened = os.fstat(fd)
            if (
                not stat.S_ISREG(opened.st_mode)
                or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                or opened.st_uid != info.st_uid
                or opened.st_gid != info.st_gid
                or stat.S_IMODE(opened.st_mode) != mode
                or opened.st_size != 32
            ):
                raise AuthorityKeyError("authority key file changed while opening")
            data = b""
            while len(data) <= 32:
                chunk = os.read(fd, 33 - len(data))
                if not chunk:
                    break
                data += chunk
            if len(data) != 32:
                raise AuthorityKeyError("authority key file invalid")
            try:
                key = Ed25519PrivateKey.from_private_bytes(data)
            except ValueError as exc:
                raise AuthorityKeyError("authority key file invalid") from exc
            return _SeedFile(
                path=path,
                data=data,
                key=key,
                key_id=key_id_for_public_key(key.public_key()),
                uid=opened.st_uid,
                gid=opened.st_gid,
                mode=mode,
                dev=opened.st_dev,
                ino=opened.st_ino,
            )
        finally:
            if fd >= 0:
                os.close(fd)
            os.close(dir_fd)

    @staticmethod
    def _exists(path: Path) -> bool:
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise AuthorityKeyError("authority key unavailable") from exc
        if stat.S_ISLNK(info.st_mode):
            raise AuthorityKeyError("authority key file invalid")
        return True

    @classmethod
    def _atomic_write(
        cls,
        path: Path,
        data: bytes,
        *,
        mode: int,
        uid: int,
        gid: int,
        replace: bool,
    ) -> None:
        if len(data) != 32:
            raise AuthorityKeyError("authority key seed invalid")
        dir_fd = cls._open_parent(path)
        temp = f".{path.name}.tmp-{secrets.token_hex(8)}"
        fd = -1
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
            flags |= getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(temp, flags, mode, dir_fd=dir_fd)
            os.fchmod(fd, mode)
            os.fchown(fd, uid, gid)
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise AuthorityKeyError("authority key write failed")
                view = view[written:]
            os.fsync(fd)
            os.close(fd)
            fd = -1
            if replace:
                os.replace(temp, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            else:
                try:
                    os.link(
                        temp,
                        path.name,
                        src_dir_fd=dir_fd,
                        dst_dir_fd=dir_fd,
                        follow_symlinks=False,
                    )
                except FileExistsError:
                    raise AuthorityKeyError("authority key file already exists")
                os.unlink(temp, dir_fd=dir_fd)
            os.fsync(dir_fd)
        except AuthorityKeyError:
            raise
        except OSError as exc:
            raise AuthorityKeyError("authority key write failed") from exc
        finally:
            if fd >= 0:
                os.close(fd)
            try:
                os.unlink(temp, dir_fd=dir_fd)
            except (FileNotFoundError, OSError):
                pass
            os.close(dir_fd)

    def _optional_seed(
        self,
        path: Path,
        *,
        mode: int,
        expected_uid: int,
        expected_gid: int,
    ) -> _SeedFile | None:
        if not self._exists(path):
            return None
        return self._read_seed(
            path,
            mode=mode,
            expected_uid=expected_uid,
            expected_gid=expected_gid,
        )

    def load(self, storage: "SQLiteStorage") -> PolicyAuthorityKeyring:
        state = storage.get_authority_campaign_state()
        if state is None:
            raise AuthorityKeyError("authority state unavailable")
        current = self._read_seed(self.current_path, mode=0o640)
        next_seed = self._optional_seed(
            self.next_path,
            mode=0o640,
            expected_uid=current.uid,
            expected_gid=current.gid,
        )
        previous = self._optional_seed(
            self.previous_path,
            mode=0o600,
            expected_uid=current.uid,
            expected_gid=current.gid,
        )

        if state.campaign_id is not None:
            if previous is not None:
                raise AuthorityKeyError("authority recovery slot occupied")
            if (
                current.key_id != state.canonical_key_id
                or next_seed is None
                or next_seed.key_id != state.target_key_id
                or next_seed.public != state.target_public_key
                or state.target_generation != state.canonical_generation + 1
            ):
                raise AuthorityKeyError("authority keyring does not match campaign")
            signers = MappingProxyType(
                {
                    current.key_id: current.key,
                    next_seed.key_id: next_seed.key,
                }
            )
            return PolicyAuthorityKeyring(
                canonical_key_id=current.key_id,
                canonical_generation=state.canonical_generation,
                staged_key_id=next_seed.key_id,
                staged_generation=state.target_generation,
                signers=signers,
            )

        if current.key_id == state.canonical_key_id:
            canonical = current
        elif next_seed is not None and next_seed.key_id == state.canonical_key_id:
            canonical = next_seed
        else:
            raise AuthorityKeyError("canonical authority key unavailable")
        return PolicyAuthorityKeyring(
            canonical_key_id=state.canonical_key_id,
            canonical_generation=state.canonical_generation,
            staged_key_id=None,
            staged_generation=None,
            signers=MappingProxyType({canonical.key_id: canonical.key}),
        )

    def current_public_binding(self) -> tuple[bytes, str]:
        current = self._read_seed(self.current_path, mode=0o640)
        return current.public, current.key_id

    def previous_public_binding(self) -> tuple[bytes, str] | None:
        current = self._read_seed(self.current_path, mode=0o640)
        previous = self._optional_seed(
            self.previous_path,
            mode=0o600,
            expected_uid=current.uid,
            expected_gid=current.gid,
        )
        if previous is None:
            return None
        return previous.public, previous.key_id

    def stage_or_adopt_next_seed(self) -> tuple[bytes, str]:
        current = self._read_seed(self.current_path, mode=0o640)
        if self._exists(self.previous_path):
            self._read_seed(
                self.previous_path,
                mode=0o600,
                expected_uid=current.uid,
                expected_gid=current.gid,
            )
            raise AuthorityKeyError("authority recovery slot occupied")
        existing = self._optional_seed(
            self.next_path,
            mode=0o640,
            expected_uid=current.uid,
            expected_gid=current.gid,
        )
        if existing is not None:
            return existing.public, existing.key_id
        return self.stage_next_seed(secrets.token_bytes(32))

    def stage_next_seed(self, seed: bytes) -> tuple[bytes, str]:
        try:
            key = Ed25519PrivateKey.from_private_bytes(seed)
        except ValueError as exc:
            raise AuthorityKeyError("authority key seed invalid") from exc
        current = self._read_seed(self.current_path, mode=0o640)
        if self._exists(self.previous_path):
            self._read_seed(
                self.previous_path,
                mode=0o600,
                expected_uid=current.uid,
                expected_gid=current.gid,
            )
            raise AuthorityKeyError("authority recovery slot occupied")
        if self._exists(self.next_path):
            existing = self._read_seed(
                self.next_path,
                mode=0o640,
                expected_uid=current.uid,
                expected_gid=current.gid,
            )
            if existing.data != seed:
                raise AuthorityKeyError("authority next key mismatch")
            return existing.public, existing.key_id
        self._atomic_write(
            self.next_path,
            seed,
            mode=0o640,
            uid=current.uid,
            gid=current.gid,
            replace=False,
        )
        created = self._read_seed(
            self.next_path,
            mode=0o640,
            expected_uid=current.uid,
            expected_gid=current.gid,
        )
        return created.public, key_id_for_public_key(key.public_key())

    def finalize_promoted_files(self, canonical_key_id: str) -> None:
        current = self._read_seed(self.current_path, mode=0o640)
        next_seed = self._optional_seed(
            self.next_path,
            mode=0o640,
            expected_uid=current.uid,
            expected_gid=current.gid,
        )
        if current.key_id == canonical_key_id:
            if next_seed is not None:
                if next_seed.key_id != canonical_key_id:
                    raise AuthorityKeyError("authority next key mismatch")
                self._unlink_verified(next_seed)
            return
        if next_seed is None or next_seed.key_id != canonical_key_id:
            raise AuthorityKeyError("canonical authority key unavailable")

        previous = self._optional_seed(
            self.previous_path,
            mode=0o600,
            expected_uid=current.uid,
            expected_gid=current.gid,
        )
        if previous is None:
            self._atomic_write(
                self.previous_path,
                current.data,
                mode=0o600,
                uid=current.uid,
                gid=current.gid,
                replace=False,
            )
        elif previous.data != current.data:
            raise AuthorityKeyError("authority previous key mismatch")

        self._atomic_write(
            self.current_path,
            next_seed.data,
            mode=0o640,
            uid=current.uid,
            gid=current.gid,
            replace=True,
        )
        reread = self._read_seed(
            self.current_path,
            mode=0o640,
            expected_uid=current.uid,
            expected_gid=current.gid,
        )
        if reread.key_id != canonical_key_id:
            raise AuthorityKeyError("canonical authority key unavailable")
        next_seed = self._read_seed(
            self.next_path,
            mode=0o640,
            expected_uid=current.uid,
            expected_gid=current.gid,
        )
        if next_seed.key_id != canonical_key_id:
            raise AuthorityKeyError("authority next key mismatch")
        self._unlink_verified(next_seed)

    @classmethod
    def _unlink_verified(cls, seed: _SeedFile) -> None:
        dir_fd = cls._open_parent(seed.path)
        try:
            try:
                current = os.stat(seed.path.name, dir_fd=dir_fd, follow_symlinks=False)
            except OSError as exc:
                raise AuthorityKeyError("authority key unavailable") from exc
            if (
                not stat.S_ISREG(current.st_mode)
                or (current.st_dev, current.st_ino) != (seed.dev, seed.ino)
                or current.st_uid != seed.uid
                or current.st_gid != seed.gid
                or stat.S_IMODE(current.st_mode) != seed.mode
                or current.st_size != 32
            ):
                raise AuthorityKeyError("authority key changed before unlink")
            os.unlink(seed.path.name, dir_fd=dir_fd)
            os.fsync(dir_fd)
        except AuthorityKeyError:
            raise
        except OSError as exc:
            raise AuthorityKeyError("authority key unlink failed") from exc
        finally:
            os.close(dir_fd)

    def retire_previous(
        self, storage: "SQLiteStorage", expected_previous_key_id: str
    ) -> None:
        state = storage.get_authority_campaign_state()
        if state is None or state.campaign_id is not None:
            raise AuthorityKeyError("authority campaign state not safe for retirement")
        self.load(storage)
        current = self._read_seed(self.current_path, mode=0o640)
        previous = self._optional_seed(
            self.previous_path,
            mode=0o600,
            expected_uid=current.uid,
            expected_gid=current.gid,
        )
        if previous is None or previous.key_id != expected_previous_key_id:
            raise AuthorityKeyError("authority previous key mismatch")
        with storage.connect() as connection:
            referenced = connection.execute(
                "SELECT 1 FROM hosts WHERE authority_key_id = ? LIMIT 1",
                (expected_previous_key_id,),
            ).fetchone()
        if referenced is not None:
            raise AuthorityKeyError("authority previous key still referenced")
        self._unlink_verified(previous)
