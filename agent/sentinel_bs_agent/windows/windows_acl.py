"""Restrict Windows identity files to the service identity and trusted admins."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
from pathlib import Path

_DACL_SECURITY_INFORMATION = 0x4
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
_SE_FILE_OBJECT = 1
_SE_DACL_PROTECTED = 0x1000
_FILE_ALL_ACCESS = 0x1F01FF
_P = ctypes.c_void_p
_D = wintypes.DWORD
_B = wintypes.BOOL


def _api():
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.argtypes = []
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = _B
    kernel.LocalFree.argtypes = [_P]
    kernel.LocalFree.restype = _P
    advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, _D, ctypes.POINTER(wintypes.HANDLE)]
    advapi.OpenProcessToken.restype = _B
    advapi.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, _P, _D, ctypes.POINTER(_D)]
    advapi.GetTokenInformation.restype = _B
    advapi.ConvertSidToStringSidW.argtypes = [_P, ctypes.POINTER(wintypes.LPWSTR)]
    advapi.ConvertSidToStringSidW.restype = _B
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, _D, ctypes.POINTER(_P), ctypes.POINTER(_D),
    ]
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = _B
    advapi.GetSecurityDescriptorDacl.argtypes = [_P, ctypes.POINTER(_B), ctypes.POINTER(_P), ctypes.POINTER(_B)]
    advapi.GetSecurityDescriptorDacl.restype = _B
    advapi.SetNamedSecurityInfoW.argtypes = [wintypes.LPWSTR, ctypes.c_int, _D, _P, _P, _P, _P]
    advapi.SetNamedSecurityInfoW.restype = _D
    advapi.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR, ctypes.c_int, _D, ctypes.POINTER(_P), ctypes.POINTER(_P),
        ctypes.POINTER(_P), ctypes.POINTER(_P), ctypes.POINTER(_P),
    ]
    advapi.GetNamedSecurityInfoW.restype = _D
    advapi.GetSecurityDescriptorControl.argtypes = [_P, ctypes.POINTER(wintypes.WORD), ctypes.POINTER(_D)]
    advapi.GetSecurityDescriptorControl.restype = _B
    advapi.GetAce.argtypes = [_P, _D, ctypes.POINTER(_P)]
    advapi.GetAce.restype = _B
    return advapi, kernel


def _check(result) -> None:
    if not result:
        raise ctypes.WinError(ctypes.get_last_error())


def _sid_string(advapi, kernel, sid) -> str:
    result = wintypes.LPWSTR()
    _check(advapi.ConvertSidToStringSidW(sid, ctypes.byref(result)))
    try:
        return result.value
    finally:
        kernel.LocalFree(ctypes.cast(result, _P))


def _process_sid(advapi, kernel) -> str:
    token = wintypes.HANDLE()
    _check(advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)))
    try:
        size = _D()
        advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        if not size.value:
            raise ctypes.WinError(ctypes.get_last_error())
        buffer = ctypes.create_string_buffer(size.value)
        _check(advapi.GetTokenInformation(token, 1, buffer, size, ctypes.byref(size)))
        # TOKEN_USER starts with SID_AND_ATTRIBUTES, whose first field is PSID.
        sid = ctypes.cast(buffer, ctypes.POINTER(_P)).contents.value
        return _sid_string(advapi, kernel, sid)
    finally:
        kernel.CloseHandle(token)


def _trusted_sids(advapi, kernel) -> set[str]:
    return {"S-1-5-18", "S-1-5-32-544", _process_sid(advapi, kernel)}


def is_local_system() -> bool:
    import os
    if os.name != "nt":
        return False
    try:
        return _process_sid(*_api()) == "S-1-5-18"
    except OSError:
        return False


def protect_identity_file(path: Path) -> None:
    advapi, kernel = _api()
    sddl = "D:P" + "".join(f"(A;;FA;;;{sid})" for sid in sorted(_trusted_sids(advapi, kernel)))
    descriptor = _P()
    _check(advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, ctypes.byref(descriptor), None
    ))
    try:
        present, defaulted, dacl = _B(), _B(), _P()
        _check(advapi.GetSecurityDescriptorDacl(
            descriptor, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)
        ))
        if not present.value or not dacl.value:
            raise PermissionError("identity DACL missing")
        error = advapi.SetNamedSecurityInfoW(
            str(path), _SE_FILE_OBJECT,
            _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION,
            None, None, dacl, None,
        )
        if error:
            raise ctypes.WinError(error)
    finally:
        kernel.LocalFree(descriptor)
    verify_identity_file(path)


def verify_identity_file(path: Path) -> None:
    advapi, kernel = _api()
    trusted = _trusted_sids(advapi, kernel)
    descriptor, dacl = _P(), _P()
    error = advapi.GetNamedSecurityInfoW(
        str(path), _SE_FILE_OBJECT, _DACL_SECURITY_INFORMATION, None, None,
        ctypes.byref(dacl), None, ctypes.byref(descriptor),
    )
    if error:
        raise ctypes.WinError(error)
    try:
        control, revision = wintypes.WORD(), _D()
        _check(advapi.GetSecurityDescriptorControl(
            descriptor, ctypes.byref(control), ctypes.byref(revision)
        ))
        if not dacl.value or not control.value & _SE_DACL_PROTECTED:
            raise PermissionError("identity DACL is not protected")
        # ACL header: AceCount is the WORD at byte offset 4.
        count = wintypes.WORD.from_address(dacl.value + 4).value
        actual = set()
        for i in range(count):
            ace = _P()
            _check(advapi.GetAce(dacl, i, ctypes.byref(ace)))
            # ACCESS_ALLOWED_ACE: type, flags, size, mask, SID.
            ace_type = ctypes.c_ubyte.from_address(ace.value).value
            flags = ctypes.c_ubyte.from_address(ace.value + 1).value
            mask = _D.from_address(ace.value + 4).value
            size = wintypes.WORD.from_address(ace.value + 2).value
            if ace_type != 0 or flags != 0 or size < 16 or mask != _FILE_ALL_ACCESS:
                raise PermissionError("identity DACL contains unexpected access")
            sid = _sid_string(advapi, kernel, ace.value + 8)
            if sid not in trusted:
                raise PermissionError("identity DACL contains unexpected trustee")
            actual.add(sid)
        if actual != trusted:
            raise PermissionError("identity DACL is incomplete")
    finally:
        kernel.LocalFree(descriptor)


def file_security(path: Path) -> tuple[str, str, bool, bytes]:
    """Read owner, primary group, DACL and inheritance protection."""
    advapi, kernel = _api()
    descriptor, owner, group, dacl = _P(), _P(), _P(), _P()
    error = advapi.GetNamedSecurityInfoW(str(path), _SE_FILE_OBJECT,
        0x7, ctypes.byref(owner), ctypes.byref(group), ctypes.byref(dacl), None,
        ctypes.byref(descriptor))
    if error:
        raise ctypes.WinError(error)
    try:
        if not owner.value or not group.value or not dacl.value:
            raise PermissionError("incomplete file security descriptor")
        control, revision = wintypes.WORD(), _D()
        _check(advapi.GetSecurityDescriptorControl(descriptor, ctypes.byref(control), ctypes.byref(revision)))
        length = wintypes.WORD.from_address(dacl.value + 2).value
        return (_sid_string(advapi, kernel, owner), _sid_string(advapi, kernel, group),
            bool(control.value & _SE_DACL_PROTECTED), ctypes.string_at(dacl.value, length))
    finally:
        kernel.LocalFree(descriptor)


def copy_file_security(source: Path, destination: Path) -> None:
    """Preserve the owner, group and exact DACL before publishing, or fail closed."""
    expected = file_security(source)
    if file_security(destination) == expected:
        return
    advapi, kernel = _api()
    descriptor, owner, group, dacl = _P(), _P(), _P(), _P()
    error = advapi.GetNamedSecurityInfoW(str(source), _SE_FILE_OBJECT,
        0x7, ctypes.byref(owner), ctypes.byref(group), ctypes.byref(dacl), None,
        ctypes.byref(descriptor))
    if error:
        raise ctypes.WinError(error)
    try:
        flags = 0x7 | (_PROTECTED_DACL_SECURITY_INFORMATION if expected[2] else 0x20000000)
        error = advapi.SetNamedSecurityInfoW(str(destination), _SE_FILE_OBJECT,
            flags, owner, group, dacl, None)
        if error:
            raise ctypes.WinError(error)
    finally:
        kernel.LocalFree(descriptor)
    if file_security(destination) != expected:
        raise PermissionError("candidate security differs from original")


def verify_admin_storage(path: Path, *, directory: bool = False, inherited: bool = False) -> None:
    """Require the installer's protected SYSTEM/Administrators-only ACL."""
    import struct
    owner, _, protected, acl = file_security(path)
    expected = {"S-1-5-18", "S-1-5-32-544"}
    if owner not in expected or (not inherited and not protected) or len(acl) < 8:
        raise PermissionError("unexpected administrator storage security")
    _, _, size, count, _ = struct.unpack_from("<BBHHH",acl)
    if size != len(acl) or count != 2:
        raise PermissionError("unexpected administrator storage ACL")
    offset = 8
    actual = set()
    for _ in range(count):
        if offset+16 > len(acl):
            raise PermissionError("invalid administrator storage ACE")
        kind, flags, length, mask = struct.unpack_from("<BBHI",acl,offset)
        sid = acl[offset+8:offset+length]
        if (kind != 0 or flags not in ({0,16} if inherited else {3 if directory else 0}) or mask != _FILE_ALL_ACCESS
                or length < 16 or offset+length > len(acl)
                or len(sid)<8 or sid[0]!=1 or len(sid)!=8+4*sid[1]):
            raise PermissionError("unexpected administrator storage ACE")
        authority=int.from_bytes(sid[2:8],"big")
        sub=[str(int.from_bytes(sid[i:i+4],"little")) for i in range(8,len(sid),4)]
        text="S-1-"+str(authority)+("-"+"-".join(sub) if sub else "")
        if text not in expected or text in actual:
            raise PermissionError("unexpected administrator storage trustee")
        actual.add(text)
        offset += length
    if actual != expected:
        raise PermissionError("incomplete administrator storage ACL")
