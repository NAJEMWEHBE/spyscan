from __future__ import annotations
import contextlib
import ntpath
import os

from spyscan import powershell
from spyscan.allowlist import host_name, is_microsoft_signer
from spyscan.collectors.base import expand_percent

# Statuses that say nothing about the FILE's signature: the probe could not read
# it ('' = file missing / PowerShell printed only the separator) or cannot judge
# this file type. These are UNKNOWN (None), never unsigned (audit #10).
# UnknownError is deliberately NOT here: it is what an untrusted (e.g.
# self-signed) chain returns, which is exactly an implant's "unverified".
_NO_VERDICT = frozenset({"", "notsupportedfileformat"})

_UNKNOWN = {"signed": None, "verified": None, "status": "error",
            "signer": "", "trusted_ms": False}

# The file is there, but its check timed out or could not open it.
UNANSWERED = "unanswered"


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


_LONGEST_PATH = 32767                 # of any file Windows can open


def resolve_image(path: str) -> str:
    """The first of ``files_named``, or '' if none is found."""
    return next(iter(files_named(path)), "")


def files_named(path: str) -> list[str]:
    """The real on-disk files a fact's image path can mean: one, or none, or two.

    Registry values are REG_EXPAND_SZ (``%windir%\\...``) and Winlogon/Run entries
    often name a bare program (``explorer.exe``, ``rundll32.exe``) that Windows
    finds on its own search path. Bare names are looked up in the Windows dir,
    System32 and PATH -- never the current directory (a planted file there must
    not stand in for the real one).
    """
    given = str(path or "").strip().strip('"')
    p = expand_percent(given)
    if p != given and ntpath.isabs(given) and os.path.isfile(given):
        # a folder really named %NAME%. If the other file exists too, which one runs
        # depends on who starts it
        return [given] + [p] * os.path.isfile(p)
    if not p or len(p) > _LONGEST_PATH:
        return []
    if ntpath.dirname(p):
        return [p] * os.path.isfile(p)
    names = [p] if "." in p else [p, p + ".exe"]
    root = os.environ.get("SystemRoot") or os.environ.get("windir") or ""
    dirs = [ntpath.join(root, "System32"), root] if root else []
    dirs += [d for d in os.environ.get("PATH", "").split(os.pathsep) if d and d != "."]
    for d in dirs:
        for n in names:
            cand = ntpath.join(d, n)
            if os.path.isfile(cand):
                return [cand]
    return []


def own_names(path: str) -> list[str] | None:
    """What a Microsoft-signed file calls itself, so that a renamed copy still tells.

    Read from the file, where it is part of what is signed. Windows' own version calls
    prefer a language file beside the program, which anyone can put there. A file that is
    no program has none; None if it is one and they cannot be read."""
    import pefile
    names = []
    try:
        with open(path, "rb") as f:
            if f.read(2) != b"MZ":
                return []
        with contextlib.closing(pefile.PE(path, fast_load=True)) as pe:
            pe.parse_data_directories(
                [pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
            for part in (p for info in getattr(pe, "FileInfo", []) for p in info):
                for table in getattr(part, "StringTable", []):
                    names += [table.entries.get(k, b"").decode("utf-8", "replace").strip("\0 ")
                              for k in (b"InternalName", b"OriginalFilename")]
    except (OSError, ValueError, pefile.PEFormatError):
        return None
    return sorted({n for name in names if (n := host_name(name))})


def authenticode(path: str) -> dict:         # impure edge
    # The path goes to PowerShell as DATA (spyscan.powershell), never as script
    # text: NTFS names may hold ' ; and the typographic quotes PowerShell also
    # treats as quotes, so interpolation is command injection in the scanner's
    # (often elevated) context.
    # a full path that is there is that file, also with a %NAME% in it
    target = path if ntpath.isabs(path) and os.path.isfile(path) else resolve_image(path)
    if not target:
        # Nothing on disk to look at: UNKNOWN, not unsigned (a failed probe must
        # score the same as no probe on the signature axis).
        return dict(_UNKNOWN)
    ps = ("$s=Get-AuthenticodeSignature -LiteralPath $data;"
          "\"$($s.Status)|$($s.SignerCertificate.Subject)\"")
    out = powershell.run(ps, target, timeout=20)
    # A timeout / PowerShell error comes back as b"" -> parse_status('') -> unknown.
    verdict = parse_status(out.decode("utf-8-sig", errors="replace").strip())
    verdict["file_names"] = own_names(target) if verdict["trusted_ms"] else []
    if verdict["file_names"] is None:            # it may be a renamed script host
        return {**_UNKNOWN, "status": UNANSWERED}
    # still unknown to the scoring, but the user is told (service._summary)
    return {**verdict, "status": UNANSWERED} if verdict["status"] == "unknown" else verdict
