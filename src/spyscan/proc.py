# src/spyscan/proc.py
"""How spyscan starts the Windows tools it reads from.

The packaged app has no console, so Windows opens a visible one for every
console program it starts (PowerShell, schtasks, driverquery, wevtutil, ...)
unless that start says not to: about a hundred windows flashed by per scan.
Every subprocess call passes ``creationflags=NO_WINDOW``
(tests/test_no_console_windows.py checks them all).

Windows' own tools are started by full path (``system_tool``): a bare name is
looked up in the current folder and PATH, where a planted powershell.exe would
run in place of the real one, often elevated.
"""
import ctypes
import ntpath
import subprocess

import psutil

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def is_admin() -> bool:
    """Whether this process holds administrator rights."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except AttributeError:                       # not Windows: tests only
        return True


UNNAMED_USER = "a user whose name Windows did not give"


def _session_user() -> str:
    """DOMAIN\\name of who is signed in to the desktop session spyscan runs in, ''
    if nobody is. Raises OSError when Windows does not say."""
    wts = ctypes.WinDLL("wtsapi32", use_last_error=True)
    wts.WTSQuerySessionInformationW.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_ulong)]
    wts.WTSFreeMemory.argtypes = [ctypes.c_void_p]
    this_session, said = 0xFFFFFFFF, []
    for what in (7, 5):                          # WTSDomainName, WTSUserName
        text, size = ctypes.c_void_p(), ctypes.c_ulong()
        if not wts.WTSQuerySessionInformationW(None, this_session, what,
                                               ctypes.byref(text), ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        said.append(ctypes.wstring_at(text.value))
        wts.WTSFreeMemory(text)
    return "\\".join(said) if said[1] else ""


def other_desktop_user() -> str:
    """Who is signed in at this desktop, if spyscan runs as someone else ('' if not).

    "Run as administrator" with another account's password does that: HKCU and the
    user folders are then that account's, not those of the person at the screen."""
    try:
        me, user = psutil.Process().username(), _session_user()
    except (psutil.Error, OSError):
        return UNNAMED_USER
    except AttributeError:                       # not Windows: tests only
        return ""
    # by name alone: Windows can give the same PC's domain in two ways
    same = user.rpartition("\\")[2].lower() == me.rpartition("\\")[2].lower()
    return "" if same else user


def system_tool(*parts: str) -> str:
    """Full path of a tool in System32. Asks Windows, not %SystemRoot%, which
    whoever started spyscan can set."""
    buf = ctypes.create_unicode_buffer(260)
    try:
        ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
    except AttributeError:                       # not Windows: tests only
        pass
    return ntpath.join(buf.value or r"C:\Windows\System32", *parts)
