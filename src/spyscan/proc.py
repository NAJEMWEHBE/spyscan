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

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def is_admin() -> bool:
    """Whether this process holds administrator rights."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except AttributeError:                       # not Windows: tests only
        return True


def system_tool(*parts: str) -> str:
    """Full path of a tool in System32. Asks Windows, not %SystemRoot%, which
    whoever started spyscan can set."""
    buf = ctypes.create_unicode_buffer(260)
    try:
        ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
    except AttributeError:                       # not Windows: tests only
        pass
    return ntpath.join(buf.value or r"C:\Windows\System32", *parts)
