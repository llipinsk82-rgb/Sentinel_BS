"""Handle-verified local Windows filesystem operations.

Hold ancestor directory handles without FILE_SHARE_DELETE while operating.
Open reads without following reparse points, verify the actual final path
and reject multiply-linked files before accessing their contents.
"""
from __future__ import annotations

import ctypes
import os
import stat
from contextlib import contextmanager, ExitStack
from ctypes import wintypes
from pathlib import Path

from .policy import PolicyDenied


class _FileInformation(ctypes.Structure):
    _fields_ = [
        ("attributes", wintypes.DWORD),
        ("creation", wintypes.FILETIME),
        ("access", wintypes.FILETIME),
        ("write", wintypes.FILETIME),
        ("volume", wintypes.DWORD),
        ("size_high", wintypes.DWORD),
        ("size_low", wintypes.DWORD),
        ("links", wintypes.DWORD),
        ("index_high", wintypes.DWORD),
        ("index_low", wintypes.DWORD),
    ]


def _api():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    k.CreateFileW.restype = wintypes.HANDLE
    k.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.POINTER(_FileInformation)]
    k.GetFileInformationByHandle.restype = wintypes.BOOL
    k.GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD,
    ]
    k.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    k.GetFileType.argtypes = [wintypes.HANDLE]
    k.GetFileType.restype = wintypes.DWORD
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.CloseHandle.restype = wintypes.BOOL
    return k


def _open(k, path: Path, *, directory: bool):
    access = 0x81 if directory else 0x80000000  # LIST_DIRECTORY + READ_ATTRIBUTES / GENERIC_READ
    share = 3 if directory else 1  # never FILE_SHARE_DELETE
    flags = 0x00200000 | (0x02000000 if directory else 0)
    handle = k.CreateFileW(str(path), access, share, None, 3, flags, None)
    if handle in (None, ctypes.c_void_p(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    return handle


def _verify(k, handle, path: Path, *, directory: bool, deny_hardlinks: bool = True):
    info = _FileInformation()
    if not k.GetFileInformationByHandle(handle, ctypes.byref(info)):
        raise ctypes.WinError(ctypes.get_last_error())
    if k.GetFileType(handle) != 1 or info.attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise PolicyDenied("non-disk or reparse handle denied")
    if bool(info.attributes & stat.FILE_ATTRIBUTE_DIRECTORY) != directory:
        raise PolicyDenied("unexpected Windows file type")
    if not directory and deny_hardlinks and info.links != 1:
        raise PolicyDenied("Windows hard-linked file denied")
    buffer = ctypes.create_unicode_buffer(32768)
    size = k.GetFinalPathNameByHandleW(handle, buffer, len(buffer), 0)
    if not size or size >= len(buffer):
        raise PolicyDenied("Windows final path unavailable")
    final = buffer.value
    if not final.startswith("\\\\?\\") or Path(final[4:]) != path:
        raise PolicyDenied("Windows final path mismatch")
    return info


@contextmanager
def locked_parents(path: Path):
    if os.name != "nt":
        yield
        return
    k = _api()
    with ExitStack() as stack:
        for parent in reversed(path.parents):
            handle = _open(k, parent, directory=True)
            stack.callback(k.CloseHandle, handle)
            _verify(k, handle, parent, directory=True)
        yield


def read_verified(path: Path, limit: int) -> bytes:
    """Read at most limit bytes, only from the authorized verified file."""
    if os.name != "nt":
        with path.open("rb") as handle:
            return handle.read(limit)
    import msvcrt
    k = _api()
    handle = _open(k, path, directory=False)
    try:
        _verify(k, handle, path, directory=False)
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        k.CloseHandle(handle)
        raise
    with os.fdopen(fd, "rb") as stream:
        return stream.read(limit)


def read_verified_range(path: Path, offset: int, limit: int):
    """Read one range from a verified file handle and return both fstat snapshots."""
    if os.name != "nt":
        with path.open("rb") as stream:
            before = os.fstat(stream.fileno())
            stream.seek(offset)
            data = stream.read(limit)
            after = os.fstat(stream.fileno())
            return data, before, after
    import msvcrt
    k = _api()
    handle = _open(k, path, directory=False)
    try:
        _verify(k, handle, path, directory=False)
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        k.CloseHandle(handle)
        raise
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        stream.seek(offset)
        data = stream.read(limit)
        after = os.fstat(stream.fileno())
        return data, before, after

@contextmanager
def locked_directory(path: Path):
    """Verify and hold the directory itself, as well as its ancestors."""
    with locked_parents(path):
        if os.name != "nt":
            yield
            return
        k = _api()
        handle = _open(k, path, directory=True)
        try:
            _verify(k, handle, path, directory=True)
            yield
        finally:
            k.CloseHandle(handle)

class _RenameInformation(ctypes.Structure):
    _fields_ = [
        ("replace", wintypes.DWORD),
        ("root_directory", wintypes.HANDLE),
        ("name_length", wintypes.DWORD),
        ("name", wintypes.WCHAR * 1),
    ]


def rename_verified(source: Path, target: Path) -> None:
    """Rename the verified source handle without replacing an existing file."""
    if os.name != "nt":
        raise PolicyDenied("native Windows rename required")
    k = _api()
    k.SetFileInformationByHandle.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
    ]
    k.SetFileInformationByHandle.restype = wintypes.BOOL
    # DELETE + READ_ATTRIBUTES, no sharing of writes or deletes.
    handle = k.CreateFileW(str(source), 0x10080, 1, None, 3, 0x00200000, None)
    if handle in (None, ctypes.c_void_p(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        _verify(k, handle, source, directory=False)
        encoded = str(target).encode("utf-16-le")
        offset = _RenameInformation.name.offset
        size = max(ctypes.sizeof(_RenameInformation), offset + len(encoded) + 2)
        buffer = ctypes.create_string_buffer(size)
        info = _RenameInformation.from_buffer(buffer)
        info.replace = 0
        info.root_directory = None
        info.name_length = len(encoded)
        ctypes.memmove(ctypes.addressof(buffer) + offset, encoded, len(encoded))
        if not k.SetFileInformationByHandle(handle, 3, buffer, size):
            raise ctypes.WinError(ctypes.get_last_error())
        _verify(k, handle, target, directory=False)
    finally:
        k.CloseHandle(handle)

@contextmanager
def locked_executable(path: Path):
    """Keep the checked native executable and its ancestors stable while running."""
    if os.name != "nt":
        yield
        return
    from .policy import validate_local_windows_path
    from .windows_acl import verify_executable_security
    validate_local_windows_path(path, deny_hardlinks=False)
    with locked_parents(path):
        k = _api()
        handle = _open(k, path, directory=False)
        try:
            # Servicing hardlinks are normal for protected Windows system binaries.
            _verify(k, handle, path, directory=False, deny_hardlinks=False)
            try:
                verify_executable_security(path)
            except PermissionError as exc:
                raise PolicyDenied(str(exc)) from exc
            yield
        finally:
            k.CloseHandle(handle)
