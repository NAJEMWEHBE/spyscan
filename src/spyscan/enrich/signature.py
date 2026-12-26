from __future__ import annotations
import json
import ntpath
import os

from spyscan import powershell
from spyscan.allowlist import is_microsoft_signer
from spyscan.collectors.base import expand_path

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
    p = expand_path(str(path or "").strip(" \t\r\n").strip('"'))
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


# One answer per file, as one line of JSON carrying the file's place in the list:
# a certificate subject is text chosen by whoever signed the file, and JSON keeps
# a line break in it from posing as the next file's answer.
_SCRIPT = ("$i = 0; foreach ($p in $data) { $s = $null; "
           "try { $s = Get-AuthenticodeSignature -LiteralPath $p } catch {}; "
           "[pscustomobject]@{ i = $i; status = [string]$s.Status; "
           "signer = [string]$s.SignerCertificate.Subject } | ConvertTo-Json -Compress; $i++ }")
_FILES_PER_CALL = 100       # a call that hangs or dies costs only its own files


def authenticode(path: str) -> dict:
    """``authenticode_many`` for one file."""
    return authenticode_many([path])[path]


def authenticode_many(paths: list[str]) -> dict[str, dict]:         # impure edge
    """The signature verdict of every path. Many files share one PowerShell start,
    which costs far more than a check, so no caller needs to leave files out."""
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
    targets = list(named)
    for start in range(0, len(targets), _FILES_PER_CALL):
        chunk = targets[start:start + _FILES_PER_CALL]
        # A timeout / PowerShell error comes back as b"": these stay unknown.
        out = powershell.run(_SCRIPT, chunk, timeout=60)
        for line in out.decode("utf-8-sig", errors="replace").split("\n"):
            try:
                row = json.loads(line)
                i, status, signer = row["i"], str(row["status"]), str(row["signer"] or "")
            except (ValueError, KeyError, TypeError):
                continue
            if type(i) is int and 0 <= i < len(chunk):
                for p in named[chunk[i]]:
                    verdicts[p] = parse_status(f"{status}|{signer}")
    return verdicts
