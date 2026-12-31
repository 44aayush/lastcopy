"""Create a file with an owner-only access list. Import this on Windows only."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import msvcrt
import os

_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1
_SDDL_REVISION_1 = 1
_GENERIC_WRITE = 0x40000000
_CREATE_NEW = 1
_FILE_ATTRIBUTE_NORMAL = 0x80
_INVALID_HANDLE = wintypes.HANDLE(-1).value


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", wintypes.LPVOID),
        ("bInheritHandle", wintypes.BOOL),
    ]


_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)


def _declare(library, name: str, restype, *argtypes):
    function = getattr(library, name)
    function.restype = restype
    function.argtypes = argtypes
    return function


_BOOL, _DWORD, _HANDLE = wintypes.BOOL, wintypes.DWORD, wintypes.HANDLE
_LPVOID, _LPCWSTR = wintypes.LPVOID, wintypes.LPCWSTR
_get_current_process = _declare(_kernel32, "GetCurrentProcess", _HANDLE)
_close_handle = _declare(_kernel32, "CloseHandle", _BOOL, _HANDLE)
_local_free = _declare(_kernel32, "LocalFree", _LPVOID, _LPVOID)
_create_file = _declare(
    _kernel32,
    "CreateFileW",
    _HANDLE,
    _LPCWSTR,
    _DWORD,
    _DWORD,
    ctypes.POINTER(_SecurityAttributes),
    _DWORD,
    _DWORD,
    _HANDLE,
)
_open_process_token = _declare(
    _advapi32, "OpenProcessToken", _BOOL, _HANDLE, _DWORD, ctypes.POINTER(_HANDLE)
)
_get_token_information = _declare(
    _advapi32,
    "GetTokenInformation",
    _BOOL,
    _HANDLE,
    ctypes.c_int,
    _LPVOID,
    _DWORD,
    ctypes.POINTER(_DWORD),
)
_sid_to_string = _declare(
    _advapi32, "ConvertSidToStringSidW", _BOOL, _LPVOID, ctypes.POINTER(_LPVOID)
)
_string_to_descriptor = _declare(
    _advapi32,
    "ConvertStringSecurityDescriptorToSecurityDescriptorW",
    _BOOL,
    _LPCWSTR,
    _DWORD,
    ctypes.POINTER(_LPVOID),
    ctypes.POINTER(_DWORD),
)


def _last_error(path: str | None = None) -> OSError:
    code = ctypes.get_last_error()
    return OSError(0, ctypes.FormatError(code), path, code)


def _current_user_sid() -> str:
    token = _HANDLE()
    if not _open_process_token(_get_current_process(), _TOKEN_QUERY, ctypes.byref(token)):
        raise _last_error()
    try:
        size = _DWORD()
        _get_token_information(token, _TOKEN_USER, None, 0, ctypes.byref(size))
        buffer = ctypes.create_string_buffer(size.value)
        if not _get_token_information(token, _TOKEN_USER, buffer, size, ctypes.byref(size)):
            raise _last_error()
    finally:
        _close_handle(token)
    # The buffer starts with a pointer to the SID, which is stored further along in it.
    sid = ctypes.cast(buffer, ctypes.POINTER(_LPVOID))[0]
    text = _LPVOID()
    if not _sid_to_string(sid, ctypes.byref(text)):
        raise _last_error()
    try:
        return ctypes.wstring_at(text.value)
    finally:
        _local_free(text)


def create_owner_only(path: str) -> int:
    """Create path for the current user, SYSTEM and administrators, and return its descriptor.

    Windows ignores the mode given to os.open. The list is set as the file is created, so there
    is no moment when others could open it. It names the user, not the owner: a file made from
    an elevated prompt can belong to the Administrators group instead.
    """
    # "P" for protected: nothing is inherited from the folder.
    sddl = f"D:P(A;;FA;;;{_current_user_sid()})(A;;FA;;;SY)(A;;FA;;;BA)"
    descriptor = _LPVOID()
    if not _string_to_descriptor(sddl, _SDDL_REVISION_1, ctypes.byref(descriptor), None):
        raise _last_error(path)
    try:
        attributes = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
        handle = _create_file(
            path,
            _GENERIC_WRITE,
            0,
            ctypes.byref(attributes),
            _CREATE_NEW,
            _FILE_ATTRIBUTE_NORMAL,
            None,
        )
        if handle is None or handle == _INVALID_HANDLE:
            raise _last_error(path)
    finally:
        _local_free(descriptor)

    try:
        return msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY | os.O_NOINHERIT)
    except BaseException:
        _close_handle(handle)
        raise
