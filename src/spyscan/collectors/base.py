from __future__ import annotations
import csv
import io
import os
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from spyscan.facts import Fact

# Temp-ish path fragments: an image/exe/launch path containing one of these runs
# from a user-writable, low-trust location (%TEMP%, AppData) -- a strong "not a
# normally-installed program" signal. SINGLE SOURCE OF TRUTH: every collector
# derives its ``from_temp`` attr from is_tempish(), so the heuristic is spelled once.
_TEMPISH = ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\appdata\\roaming\\")


# How the registry says a list has ended; any other error means it was cut short.
NO_MORE_ITEMS = 259


def is_tempish(path: str) -> bool:
    """True if ``path`` sits under a temp/AppData location (case-insensitive)."""
    low = (path or "").lower()
    return any(t in low for t in _TEMPISH)


def _oem_codepage() -> int | None:
    """The console (OEM) code page Windows tools like schtasks write in."""
    try:
        import ctypes
        return int(ctypes.windll.kernel32.GetOEMCP())
    except Exception:
        return None


def decode_console(raw: bytes) -> str:
    """Decode a Windows console tool's output (audit #12).

    UTF-8 when it is valid UTF-8 (incl. pure ASCII, so English output decodes
    exactly as before), otherwise the OEM code page (cp437/850/720...), which is
    what schtasks/driverquery write on a non-English system.
    """
    raw = raw or b""
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        pass
    cp = _oem_codepage()
    if cp:
        try:
            return raw.decode(f"cp{cp}", errors="replace")
        except LookupError:
            pass
    return raw.decode("utf-8", errors="replace")


def has_csv_column(raw: bytes, column: str) -> bool:
    """True when the first CSV row of a console tool's output names ``column``.

    schtasks/driverquery localize their headers, so a missing English column
    means "this Windows is not English" -> use the PowerShell fallback (#12).
    """
    text = decode_console(raw).lstrip()
    if not text:
        return False
    header = next(csv.reader(io.StringIO(text)), [])
    return column in (h.strip() for h in header)


# ".exe" that ends a program's name, not one inside a folder name (a.exe.d\\b.exe):
# the end (a list may leave a comma there), what Windows splits at, or a switch glued on
# (cmd.exe/c). A comma or an odd Unicode space is an ordinary letter in a folder name.
_EXE_END = re.compile(r'\.exe(?=$|[ \t"]|[,;]+$|/\w+(?:[ \t:]|$))', re.IGNORECASE)


def expand_percent(path: str) -> str:
    """Fill in %NAME% like Windows does. os.path.expandvars also fills in $NAME, which
    to Windows is a plain folder name: an implant in such a folder would have some
    other, properly signed file checked in its place."""
    return re.sub(r"%([^%]+)%", lambda m: os.environ.get(m.group(1), m.group(0)), path)


def exe_from_command(cmd: str) -> str:
    """Best-effort image path out of a launch command (Run value, service
    PathName, task action).

    ``"C:\\Program Files\\App\\a.exe" -x`` -> ``C:\\Program Files\\App\\a.exe``
    ``C:\\Windows\\system32\\userinit.exe,`` -> ``C:\\Windows\\system32\\userinit.exe``
    ``rundll32.exe foo,Bar``                 -> ``rundll32.exe``
    Returns "" for an empty command. Never raises.
    """
    c = (cmd or "").strip()
    if not c:
        return ""
    if c[0] == '"':
        end = c.find('"', 1)
        return c[1:end] if end > 0 else c[1:]
    first = re.split(r"[ \t]", c, maxsplit=1)[0]
    if not re.search(r"[\\/]|\.exe", first, re.IGNORECASE):
        return first                 # "cmd /c C:\\x\\a.exe": the .exe is not the program
    m = _EXE_END.search(c)
    if m:
        return c[:m.end()]
    return re.split(r"[ \t]+", c, maxsplit=1)[0]


@dataclass(frozen=True)
class ScanContext:
    """Per-scan config threaded into every collector's collect()/gather().

    Built once by the service layer at the start of a scan/baseline and passed
    down, so a collector that needs runtime config (today only ``canary``, which
    resolves its state file from ``root``) gets it WITHOUT importing ``service``
    (that would be an import cycle -- service imports the collectors). ``now`` is a
    single scan-wide timestamp (epoch seconds) so time-sensitive collectors are
    deterministic under test. ``problems`` collects what could not be checked, in
    words for the user: a part that failed must never read as a clean one.
    """
    root: Path
    now: float
    problems: list[str] = field(default_factory=list)
    covered: set[str] = field(default_factory=set)      # what a fuller tool took over


class Collector(ABC):
    """The collector spine: gather (impure) -> parse (pure) -> Facts.

    A subclass sets ``name`` and implements ``gather``/``parse``; ``collect`` is
    the shared template that runs the two halves. Shared detection signals live in
    this module (``is_tempish``, above) so no collector re-spells them.
    """
    name: str = ""

    @abstractmethod
    def gather(self, ctx: ScanContext) -> object:
        """Impure edge: read the OS/an external tool, return raw data."""
        ...

    @abstractmethod
    def parse(self, raw: object) -> list[Fact]:
        """Pure: raw data -> Facts. No I/O, no clock, no ctx."""
        ...

    def collect(self, ctx: ScanContext) -> list[Fact]:
        """gather(ctx) -> parse -> Facts. The one place the sequence lives."""
        return self.parse(self.gather(ctx))
