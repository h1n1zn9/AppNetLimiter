"""Pointer-safe Win32 bindings shared by startup, deployment and the GUI."""
import ctypes as ct
from ctypes import wintypes as w
from contextlib import contextmanager

kernel32 = ct.WinDLL("kernel32", use_last_error=True)
advapi32 = ct.WinDLL("advapi32", use_last_error=True)
shell32 = ct.WinDLL("shell32", use_last_error=True)


class SECURITY_ATTRIBUTES(ct.Structure):
    _fields_ = [("nLength", w.DWORD), ("lpSecurityDescriptor", ct.c_void_p),
                ("bInheritHandle", w.BOOL)]


def bind(fn, result, *args):
    fn.restype = result
    fn.argtypes = args


SA = ct.POINTER(SECURITY_ATTRIBUTES)
bind(kernel32.CreateMutexW, w.HANDLE, SA, w.BOOL, w.LPCWSTR)
bind(kernel32.CreateEventW, w.HANDLE, SA, w.BOOL, w.BOOL, w.LPCWSTR)
bind(kernel32.OpenEventW, w.HANDLE, w.DWORD, w.BOOL, w.LPCWSTR)
bind(kernel32.SetEvent, w.BOOL, w.HANDLE)
bind(kernel32.CloseHandle, w.BOOL, w.HANDLE)
bind(kernel32.WaitForSingleObject, w.DWORD, w.HANDLE, w.DWORD)
bind(kernel32.ProcessIdToSessionId, w.BOOL, w.DWORD, ct.POINTER(w.DWORD))
bind(kernel32.LocalFree, ct.c_void_p, ct.c_void_p)
bind(shell32.ShellExecuteW, ct.c_void_p, w.HWND, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, ct.c_int)
bind(advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW, w.BOOL,
     w.LPCWSTR, w.DWORD, ct.POINTER(ct.c_void_p), ct.c_void_p)
bind(advapi32.SetFileSecurityW, w.BOOL, w.LPCWSTR, w.DWORD, ct.c_void_p)


@contextmanager
def descriptor(sddl):
    ptr = ct.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ct.byref(ptr), None):
        raise ct.WinError(ct.get_last_error())
    try:
        yield ptr
    finally:
        kernel32.LocalFree(ptr)

bind(advapi32.GetFileSecurityW, w.BOOL, w.LPCWSTR, w.DWORD, ct.c_void_p, w.DWORD, ct.POINTER(w.DWORD))
bind(advapi32.GetSecurityDescriptorOwner, w.BOOL, ct.c_void_p, ct.POINTER(ct.c_void_p), ct.POINTER(w.BOOL))
bind(advapi32.IsWellKnownSid, w.BOOL, ct.c_void_p, ct.c_int)
bind(shell32.SHGetFolderPathW, ct.c_long, w.HWND, ct.c_int, w.HANDLE, w.DWORD, w.LPWSTR)
bind(kernel32.GetSystemDirectoryW, w.UINT, w.LPWSTR, w.UINT)
bind(kernel32.CreateDirectoryW, w.BOOL, w.LPCWSTR, SA)
