# src/spyscan/powershell.py
"""The one way spyscan runs PowerShell: constant script text, data out-of-band.

Every value that comes from the scanned machine (file paths, shortcut names,
registry data) is attacker-influenced. Splicing it into a ``-Command`` string is
command injection, and escaping cannot be made reliable: PowerShell treats the
typographic quotes U+2018/U+2019/U+201A/U+201B as single quotes, so a Startup
shortcut named ``a<U+2019>;<payload>;<U+2019>b.lnk`` escapes an ASCII-only ``''``
escape (audit #1).

So the script text here is always a constant written by spyscan, and the data
travels on stdin as ASCII-only JSON (``ensure_ascii`` -> ``\\uXXXX`` escapes, so the
console code page can never mangle a non-ASCII path). The script sees it as
``$data``. Output is forced to UTF-8 so non-ASCII paths come back intact.
"""
from __future__ import annotations
import json
import os
import subprocess

from spyscan.proc import NO_WINDOW, system_tool

# Prepended to every script. UTF-8 output; $data parsed from stdin JSON.
_PRELUDE = ("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            "$data = [Console]::In.ReadToEnd() | ConvertFrom-Json; ")


def encode_data(data) -> bytes:
    """ASCII-only JSON bytes for ``data`` (what goes on PowerShell's stdin)."""
    return json.dumps(data, ensure_ascii=True).encode("ascii")


def _env() -> dict[str, str]:
    """Our environment, with only Windows' own PowerShell modules on the module path.

    Started from PowerShell 7, spyscan inherits a PSModulePath that Windows
    PowerShell cannot use: Get-AuthenticodeSignature then fails to load and every
    signature reads as unknown. A folder put first there could also answer in
    place of Windows' own commands.
    """
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    root = os.environ.get("SystemRoot") or os.environ.get("windir")
    if root:
        env["PSModulePath"] = root + r"\System32\WindowsPowerShell\v1.0\Modules"
    return env


def run(script: str, data=None, *, timeout: float = 60) -> bytes:
    """Run ``script`` (constant text) with ``data`` available as ``$data``.

    Returns stdout bytes (UTF-8), or b"" on any failure (PowerShell missing,
    timeout). Never raises: every caller treats empty output as 'no signal'.
    """
    try:
        out = subprocess.run(
            [system_tool("WindowsPowerShell", "v1.0", "powershell.exe"),
             "-NoProfile", "-NonInteractive", "-Command", _PRELUDE + script],
            input=encode_data(data), capture_output=True, timeout=timeout,
            creationflags=NO_WINDOW, env=_env())
        return out.stdout or b""
    except Exception:
        return b""


_DONE = "spyscan-done"


def query(script: str, data=None, *, timeout: float = 60) -> tuple[bytes, bool]:
    """``run``, plus whether the script reached its end: (output, finished).

    Empty output alone cannot tell "nothing found" from "it failed". Any error ends
    the script before the closing mark. A command that cannot be found or loaded
    needs the preference: its own ``-ErrorAction`` is never read."""
    out = run(f"$ErrorActionPreference = 'Stop'; {script}; '{_DONE}'", data,
              timeout=timeout).rstrip()
    finished = out.endswith(_DONE.encode("ascii"))
    return (out[:-len(_DONE)] if finished else out), finished
