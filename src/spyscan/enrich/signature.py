from __future__ import annotations
import json
import ntpath
import os
import stat
import time

from spyscan import powershell
from spyscan.allowlist import is_microsoft_signer
from spyscan.collectors.base import expand_path, plain_path

# Statuses that say nothing about the FILE's signature: the probe could not read
# it ('' = file missing / PowerShell printed only the separator) or cannot judge
# this file type. These are UNKNOWN (None), never unsigned (audit #10).
# UnknownError is deliberately NOT here: it is what an untrusted (e.g.
# self-signed) chain returns, which is exactly an implant's "unverified".
_NO_VERDICT = frozenset({"", "notsupportedfileformat"})

_UNKNOWN = {"signed": None, "verified": None, "status": "error",
            "signer": "", "trusted_ms": False}


def parse_status(line: str) -> dict:
    """line = '<Status>|<SignerSubject>' from Get-AuthenticodeSignature."""
    status, _, signer = (line or "").partition("|")
    status = status.strip()
    signer = signer.strip()
    if status.lower() in _NO_VERDICT:
        return {**_UNKNOWN, "status": status or "unknown"}
    signed = status.lower() == "valid"
    # exact Microsoft subjects only: "contains microsoft" also matched the Hardware
    # Compatibility Publisher, which signs third-party drivers (audit #4)
    trusted_ms = signed and is_microsoft_signer(signer)
    # verified mirrors signed: True only when Authenticode Status == Valid.
    return {"signed": signed, "verified": signed, "status": status,
            "signer": signer, "trusted_ms": trusted_ms}


def resolve_image(path: str) -> str:
    """The real on-disk file a fact's image path names, or '' if none is found.

    Registry values are REG_EXPAND_SZ (``%windir%\\...``) and Winlogon/Run entries
    often name a bare program (``explorer.exe``, ``rundll32.exe``) that Windows
    finds on its own search path. Bare names are looked up in the Windows dir,
    System32 and PATH -- never the current directory (a planted file there must
    not stand in for the real one).
    """
    # blanks only: a no-break space is part of a file name, not padding around it
    p = plain_path(expand_path(str(path or "").strip(" \t\r\n").strip('"')))
    if not p:
        return ""
    if ntpath.dirname(p):
        return p if os.path.isfile(p) else ""
    names = [p] if "." in p else [p, p + ".exe"]
    root = os.environ.get("SystemRoot") or os.environ.get("windir") or ""
    dirs = [ntpath.join(root, "System32"), root] if root else []
    dirs += [d for d in os.environ.get("PATH", "").split(os.pathsep) if d and d != "."]
    for d in dirs:
        for n in names:
            cand = ntpath.join(d, n)
            if os.path.isfile(cand):
                return cand
    return ""


# Errors that mean "no such file" (2, 3) or server or share (53, 67), "not a
# possible name" (123, 161, 206) or "that is not a folder" (267). Any other one
# leaves open that a file is there.
_NOTHING_THERE = frozenset({2, 3, 53, 67, 123, 161, 206, 267})
_MAX_PATH_TRIED = 1024      # CreateProcess itself stops at 260 characters
_MAX_SEARCH_SECONDS = 20    # a server that is away answers slowly, at every blank


def _file_at(path: str) -> bool | None:
    """True when a file is there, False when none is (a folder is none), None
    when Windows will not say. Never raises."""
    try:
        return not stat.S_ISDIR(os.stat(path).st_mode)
    except ValueError:                           # a NUL: no file can be called that
        return False
    except OSError as e:
        if isinstance(e, (FileNotFoundError, NotADirectoryError)) or \
                getattr(e, "winerror", None) in _NOTHING_THERE:
            return False
        return None


def program_files(command: str) -> list[str]:
    """The files on this disk that ``command`` can start, in the order Windows
    meets them; [] when there is none (then nothing can be said about it).

    An unquoted ``C:\\x\\Update Manager\\a.exe -k`` is tried at every blank:
    ``C:\\x\\Update``, then ``C:\\x\\Update Manager\\a.exe``, each also with ``.exe``
    added. Folders are skipped. Windows stops at the first file, but the caller
    gets them all, so a signed file put in the way cannot vouch for the others.
    A place that cannot be looked at is listed too, and the search goes on:
    Windows walks past some of them (a junction that points at itself), so it
    must not hide the program behind it. Never raises.
    """
    c = plain_path(expand_path(str(command or "").strip(" \t\r\n")))
    if c.startswith('"'):
        quoted = plain_path(c[1:].partition('"')[0])
        prefixes = [quoted, quoted.rstrip(" ")]          # Windows drops blanks at the end
    else:
        prefixes = [c[:i] for i, ch in enumerate(c[:_MAX_PATH_TRIED]) if ch in " \t"]
        prefixes += [c] if len(c) <= _MAX_PATH_TRIED else []
    if not prefixes or not prefixes[0]:
        return []
    if not (ntpath.splitdrive(prefixes[0])[0] or prefixes[0][0] in "\\/"):
        found = resolve_image(prefixes[0])       # a bare name: Windows' own search
        return [found] if found else []
    files: list[str] = []
    started = time.monotonic()
    for prefix in prefixes:
        for p in (prefix.rstrip('"'), prefix.rstrip('"') + ".exe"):
            if p in files:
                continue
            if time.monotonic() - started > _MAX_SEARCH_SECONDS:
                return files + [p]               # not looked at: cannot be vouched for
            if _file_at(p) is not False:
                files.append(p)
    return files


# One answer per file, as one line of JSON carrying the file's place in the list:
# a certificate subject is text chosen by whoever signed the file, and JSON keeps
# a line break in it from posing as the next file's answer.
_SCRIPT = ("$i = 0; foreach ($p in $data) { $s = $null; "
           "try { $s = Get-AuthenticodeSignature -LiteralPath $p } catch {}; "
           "[pscustomobject]@{ i = $i; status = [string]$s.Status; "
           "signer = [string]$s.SignerCertificate.Subject } | ConvertTo-Json -Compress; $i++ }")
_FILES_PER_CALL = 100
# One file that never answers (held open, a dead disk) must not take the others
# with it: what was answered counts, and the rest is asked again without it.
_FIRST_TIMEOUT = 60         # a cold disk and a slow PowerShell start
_RETRY_TIMEOUT = 20         # once something hung: what one file used to get
_MAX_SILENT_CALLS = 10      # calls with no answer at all before giving up
_MAX_SECONDS = 300          # and a limit for the whole check
UNANSWERED = "unanswered"


def authenticode(path: str) -> dict:
    """``authenticode_many`` for one file."""
    return authenticode_many([path])[path]


def authenticode_many(paths: list[str]) -> dict[str, dict]:         # impure edge
    """The signature verdict of every path. Many files share one PowerShell start,
    which costs far more than a check, so no caller needs to leave files out.
    A file that is there but gave no verdict has the status UNANSWERED."""
    # The path goes to PowerShell as DATA (spyscan.powershell), never as script
    # text: NTFS names may hold ' ; and the typographic quotes PowerShell also
    # treats as quotes, so interpolation is command injection in the scanner's
    # (often elevated) context.
    verdicts = {p: dict(_UNKNOWN) for p in paths}
    named: dict[str, list[str]] = {}
    for p in verdicts:
        target = resolve_image(p)
        # Nothing on disk to look at: UNKNOWN, not unsigned (a failed probe must
        # score the same as no probe on the signature axis).
        if target:
            named.setdefault(target, []).append(p)
        elif ntpath.dirname(p) and _file_at(expand_path(p)) is None:
            verdicts[p]["status"] = UNANSWERED   # there may be one: say so
    for target, asked_as in named.items():
        for p in asked_as:
            verdicts[p]["status"] = UNANSWERED
    waiting = list(named)
    silent, started = 0, time.monotonic()
    while waiting and silent < _MAX_SILENT_CALLS and time.monotonic() - started < _MAX_SECONDS:
        chunk, waiting = waiting[:_FILES_PER_CALL], waiting[_FILES_PER_CALL:]
        answers = _ask(chunk, _RETRY_TIMEOUT if silent else _FIRST_TIMEOUT)
        for i, verdict in answers.items():
            for p in named[chunk[i]]:
                verdicts[p] = dict(verdict)
        left = [t for i, t in enumerate(chunk) if i not in answers]
        if not answers:
            silent += 1
            left = left[1:]         # asked first and nothing came: this one hangs
        waiting = left + waiting
    return verdicts


def _ask(chunk: list[str], timeout: float) -> dict[int, dict]:
    """One PowerShell start: the verdicts that came back, by place in ``chunk``.
    A timeout or a crash part-way keeps the answers printed before it."""
    out = powershell.run(_SCRIPT, chunk, timeout=timeout, partial=True)
    answers: dict[int, dict] = {}
    for line in out.decode("utf-8-sig", errors="replace").split("\n"):
        try:
            row = json.loads(line)
            i, status, signer = row["i"], str(row["status"]), str(row["signer"] or "")
        except (ValueError, KeyError, TypeError):
            continue
        if type(i) is int and 0 <= i < len(chunk):
            answers[i] = parse_status(f"{status}|{signer}")
            if not status.strip():
                # the file is there but could not be opened (held by a program)
                answers[i]["status"] = UNANSWERED
    return answers
