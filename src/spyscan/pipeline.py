# src/spyscan/pipeline.py
from __future__ import annotations
import itertools
import os
import re
from pathlib import Path
from spyscan.facts import Fact, image_path_of, make_key
from spyscan.collectors.base import exe_from_command
from spyscan.finding import Finding
from spyscan.diff import diff_facts
from spyscan.score import score_fact, no_resolvable_parent
from spyscan.rules.ioc import IOCMatcher
from spyscan.allowlist import Allowlist, passes_arguments, runs_powershell, script_host_args
from spyscan.enrich import signature as _signature
from spyscan.enrich import hashing as _hashing
from spyscan.resources import bundle_dir


def _default_allowlist_path() -> Path:
    """Frozen-aware default shipped allowlist: <repo>/config/allowlist.json in dev,
    the bundled copy under _MEIPASS when frozen. A missing file yields an empty
    allowlist, so this never crashes the scan. Only used when a caller passes no
    explicit allowlist (the service always does)."""
    return bundle_dir("config", "allowlist.json")

# Attrs of the signer result we copy onto a fact when enriching.
_SIGNER_ATTRS = ("signed", "verified", "trusted_ms", "signer", "file_names")
# Attrs of the defender result we copy onto a fact when enriching.
# the signature attrs of a fact nobody can vouch for
_NOBODYS_WORD = {"signed": None, "verified": None, "trusted_ms": False}
_DEFENDER_ATTRS = ("defender_hit", "threat")
# Persistence-class fact kinds where a vanished baseline entry is notable (possible
# exfil-then-cleanup). Ephemeral kinds (process/connection/device_use) churn normally
# and are excluded to avoid a false-positive firehose. See candidate #05.
_PERSISTENCE_KINDS = frozenset({"autostart", "driver", "service", "scheduled_task"})


def observed_deltas(baseline_fact: Fact | None, f: Fact) -> dict:
    """Deliberate observed-vs-baseline comparison (ADR 0002 follow-up).

    ``observed`` is invisible to the baseline diff by design; these are the two
    places where a *delta* in volatile state is itself weak (+1) evidence:

    * process: single instance at baseline, multiple now -- a second copy of the
      same binary appeared (possible injected/masqueraded twin). Multi->multi
      churn (svchost 83->85) stays silent.
    * driver: Stopped at baseline, Running now -- a dormant driver activated.
      Manual-start drivers flip on demand, hence +1 not more.

    Returns derived attrs for score_fact. {} when the fact is new (no baseline
    entry) or the baseline predates ADR 0002 (observed loads as {}).
    """
    if baseline_fact is None:
        return {}
    out: dict = {}
    if f.kind == "process":
        b_n = baseline_fact.observed.get("instance_count")
        c_n = f.observed.get("instance_count")
        if b_n == 1 and isinstance(c_n, int) and c_n > 1:
            out["instances_grew"] = f"1->{c_n}"
    elif f.kind == "driver":
        b_state = (baseline_fact.observed.get("state") or "").strip().lower()
        c_state = (f.observed.get("state") or "").strip().lower()
        if c_state == "running" and b_state and b_state != "running":
            out["driver_started"] = True
    return out


def _procname_for(f: Fact) -> str:
    """Best candidate process/entry name to test against the IOC procname list.

    autoruns facts carry attrs['entry']; process facts label as 'name (pid N)'.
    """
    return f.attrs.get("entry") or f.label.split(" ")[0]


def _default_signer(path: str) -> dict:
    """Real, defaulted signer: thin wrapper over enrich.signature.authenticode.

    Never raises (authenticode swallows its own errors); returns unknown on any
    failure so a slow/failed signing call can never crash the scan.
    """
    try:
        return _signature.authenticode(path)
    except Exception:
        # unknown (None), not unsigned (False): a failed/slow signer must not be
        # penalized as unsigned by score_fact (see enrich.signature.authenticode).
        return {"signed": None, "verified": None, "trusted_ms": False, "signer": "",
                "status": _signature.UNANSWERED}


def _exe_path_for(f: Fact) -> str:
    """Resolvable on-disk image path for a fact, or '' if none.

    Services and tasks hold a COMMAND LINE (PathName / Task To Run), so the
    program is cut out of it first (audit #5)."""
    if f.kind == "scheduled_task":
        return exe_from_command(str(f.attrs.get("task_to_run") or ""))
    if f.kind == "service":
        return exe_from_command(image_path_of(f.attrs))
    return image_path_of(f.attrs)


_MAX_FILES = 8
_MAX_NAME_ENDS = 64      # a Run value may hold a million words: a scan must still finish


def _files_for(f: Fact) -> list[str]:
    """Every file on disk that a fact's program can be; its bare path if none is found.

    A command line without quotes can also mean a longer path that is there:
    C:\\x\\a.exe d\\b.exe is a.exe told "d\\b.exe", or b.exe in the folder "a.exe d"."""
    path = _exe_path_for(f)
    files = _signature.files_named(path)
    # a.exe,d\\b.exe: that name, or a.exe to a part of Windows that reads a list there
    if listed := re.search(r"\.exe(?=[,;])", path, re.IGNORECASE):
        files += _signature.files_named(path[:listed.end()])
    command = str(f.attrs.get("task_to_run") or f.attrs.get("path")
                  or f.attrs.get("launch_string") or "").strip()
    if (f.kind in ("scheduled_task", "service", "autostart") and not command.startswith('"')
            and re.search(r"[\\/]", path)):
        ends = re.compile(r"(?<=\S)(?=[ \t]|$)").finditer(command, len(path) + 1)
        for m in itertools.islice(ends, _MAX_NAME_ENDS):       # each place a name can end
            files += _signature.files_named(command[:m.start()])
        if next(ends, None):
            files.append(command + "|")      # too many to try: no file can be named so, so unclear
    return list(dict.fromkeys(files)) or [path]


def _worst_signature(files: list[str], signer) -> tuple[str, dict]:
    """The file with the worst answer, and that answer: a second file must neither vouch
    for an unsigned one nor hide it. Unsigned, then unknown, then signed, then Microsoft's."""
    def rank(answer):
        signed = answer[1].get("signed")
        return 0 if signed is False else 1 if signed is None else 3 if answer[1].get("trusted_ms") else 2
    unanswered = {"signed": None, "status": _signature.UNANSWERED}

    def ask(p):
        try:
            return signer(p)
        except Exception:                         # unknown -- never crash the scan
            return unanswered
    answers = [(p, ask(p)) for p in files[:_MAX_FILES]]
    if len(files) > _MAX_FILES:
        answers.append((files[_MAX_FILES], unanswered))
    path, sig = min(answers, key=rank)
    names = {n for _, s in answers for n in s.get("file_names") or ()}
    return path, {**sig, "file_names": sorted(names)} if names else sig


def _file_id(path: str):
    """The file itself: one file has many spellings, and two files can differ in a letter
    that lower() makes the same."""
    try:
        s = os.stat(path)
    except (OSError, ValueError):
        return path
    stream = os.path.basename(path).partition(":")[2]         # a.exe:b.exe is not a.exe, but has its id
    return (s.st_dev, s.st_ino, stream) if s.st_ino else path       # some network drives give no id


def _defender_says(files: list[str], defender, answers: dict) -> dict:
    """Defender's answer for every file an entry can mean: the first hit counts.
    ``answers`` keeps what it said, so a file many entries run is scanned once."""
    said = {"defender_hit": False, "threat": "", "scanned": len(files) <= _MAX_FILES}
    for p in files[:_MAX_FILES]:
        this = _file_id(p)
        if this not in answers:
            try:
                answers[this] = defender(p)
            except Exception:
                answers[this] = {"scanned": False}
        dv = answers[this]
        if dv.get("defender_hit"):
            return dv
        said["scanned"] &= dv.get("scanned") is not False
    return said


def _is_enrich_candidate(finding: "Finding") -> bool:
    """Cheap-signal heuristic: is this fact worth the slow per-file signer call?

    A candidate is a process or persistence fact (autostart, service, task,
    driver -- audit #5) with an executable path and a cheap signal: score >= 3,
    a temp path, a process with no resolvable parent, a new fact, or first look.
    """
    fact = finding.fact
    if fact.kind != "process" and fact.kind not in _PERSISTENCE_KINDS:
        return False
    if not _exe_path_for(fact):
        return False
    a = fact.attrs
    if finding.score >= 3:
        return True
    if a.get("from_temp"):
        return True
    if fact.kind == "process" and no_resolvable_parent(fact):
        return True
    if a.get("is_new"):
        return True
    if a.get("first_look"):
        return True       # first look: every persistence image gets a signature check
    return False


# Where a script host's payload must not come from (first look, audit #18):
# user-writable folders, a network share, a URL, inline script or base64.
_PAYLOAD_PLACES = ("\\users\\", "\\programdata\\", "\\appdata\\", "\\temp\\",
                   "http://", "https://", "vbscript:", "javascript:")
_ENCODED_FLAGS = frozenset({"-e", "-ec", "-en", "-enc", "-encodedcommand"})
# PowerShell started by another host: cmd /c ... powershell.exe <its switches>
_POWERSHELL = re.compile(r"(?:^|\W|/[ckr])(?:powershell|pwsh)(?:\.exe)?[\"']?\s+")


_MAX_SWITCHES = 2000


def _hides_its_script(switches: str) -> bool:
    """Whether PowerShell is told to hide its window or run an encoded script. It takes
    any short form of a switch, after a / or any dash; what follows the script's name
    is the script's own. Nobody needs thousands of letters of switches: that is hiding too."""
    cut = len(switches) > _MAX_SWITCHES
    words = switches[:_MAX_SWITCHES].split()
    if cut:
        words = words[:-1]                                # it may be half a word
    for i, word in enumerate(words):
        if word[0] not in "-/\u2013\u2014\u2015":
            if i and words[i - 1][0] in "-/\u2013\u2014\u2015":
                continue                                  # the value of the switch before it
            return False
        switch, _, value = word[1:].partition(":")
        if not switch:
            continue
        if switch == "ec" or "encodedcommand".startswith(switch):
            return True
        if "windowstyle".startswith(switch):
            value = (value or "".join(words[i + 1:i + 2])).strip("\"'")
            if value == "1" or (value and "hidden".startswith(value)):
                return True
        if "file".startswith(switch) or "command".startswith(switch):
            return False
    return cut


def _script_payload(a: dict) -> bool:
    """True when a script/proxy host is handed a hidden payload, or one from a
    user-writable or remote place (rundll32 with a System32 DLL is not; with a
    ProgramData one is)."""
    for args in script_host_args(a):
        low = args.lower()
        plain = low.replace('"', "")      # to a program, "-enc" and -enc are the same
        if low.startswith("\\\\") or " \\\\" in low or any(p in low for p in _PAYLOAD_PLACES):
            return True
        if any(t in _ENCODED_FLAGS for t in plain.split()):
            return True
        for text in (low, plain):
            starts = [m.end() for m in _POWERSHELL.finditer(text)] + [0] * runs_powershell(a)
            if any(_hides_its_script(text[n:n + _MAX_SWITCHES + 1]) for n in starts):
                return True
    return False


def _under_windir(path: str) -> bool:
    return (path or "").lower().replace("/", "\\").startswith(
        ("c:\\windows\\", "%windir%", "%systemroot%"))


def _apply_allowlist(a: dict, entity_key: str, allowlist: Allowlist,
                     observed: dict | None = None) -> None:
    """Set a['allowlisted']/a['allowlist_reason'] in place if the fact matches a
    user allowlist rule. score_fact treats this exactly like the Microsoft floor
    (known-bad always overrides), so it can never hide real malware.

    A process's command lines live in ``observed`` (volatile, never diffed) but
    the Microsoft floor must see them: an MS-signed powershell.exe running a
    payload is not "known good" (audit #4)."""
    attrs = dict(a)
    attrs.setdefault("entity_key", entity_key)
    if observed and observed.get("cmdlines"):
        attrs.setdefault("cmdlines", list(observed["cmdlines"]))
    # decided again after the signature check, which may take back an earlier yes
    a.pop("allowlisted", None)
    a.pop("allowlist_reason", None)
    ok, reason = allowlist.matches(attrs)
    if ok:
        a["allowlisted"] = True
        a["allowlist_reason"] = reason


def build_findings(baseline: list[Fact], current: list[Fact],
                   ioc: IOCMatcher, *, signer=None, defender=None,
                   max_enrich: int = 50, defender_max: int = 10,
                   log=print, allowlist=None, dns=None,
                   first_look: bool = False) -> list["Finding"]:
    """Mark is_new via baseline diff, enrich with IOC hits, score, then run a
    SCOPED + CAPPED signature/Defender enrichment pass over the most suspicious
    process/autostart facts and re-score just those.

    Args:
      signer:    callable(path)->{signed,verified,trusted_ms,signer}. Defaults to
                 a thin wrapper over enrich.signature.authenticode (real, but
                 only ever called for at most ``max_enrich`` candidates).
      defender:  callable(path)->{defender_hit,threat}, or None (off by default;
                 a heavy per-file MpCmdRun scan ~2 min each, so opt-in only).
      max_enrich: hard cap on signer/hash calls; surplus candidates are skipped
                 and marked ``signature_over_limit``, so the service can tell the
                 user how many (never a silent cap).
      defender_max: separate, tighter cap on the Defender scans -- only the most
                 -suspicious ``defender_max`` files STILL actionable after the
                 signature check are scanned; the rest log a skip notice.
      allowlist: an Allowlist of user known-good rules, or None to load the
                 shipped config/allowlist.json. A matched fact is flagged
                 allowlisted and floored to INFO by score_fact -- but ONLY when
                 no known-bad signal fires, so it can never hide real malware.

    A failed/slow signer or defender call is treated as 'unknown' (try/except),
    so enrichment can never crash the scan.

    IOC enrichment notes:
      * ioc_procname_hit  -- process name (or autoruns entry) vs implant-daemon list.
      * ioc_domain_hit    -- netconns carry remote IPs, not hostnames, so the
                            remote IP is mapped back to its names through ``dns``
                            (an enrich.dnscache.DnsCache; None = no cache) and each
                            name is tested (audit #13).
      * dns_lookup        -- a cached lookup of a listed domain that no connection
                            explains becomes its own finding.
    """
    if signer is None:
        signer = _default_signer
    if allowlist is None:
        allowlist = Allowlist.load(_default_allowlist_path())

    # first look (audit #18): no baseline at all -- nothing is new, nothing was
    # removed, and persistence is judged on absolute signals instead
    d = ({"added": [], "changed": [], "removed": []} if first_look
         else diff_facts(baseline, current))
    new_keys = {f.entity_key for f in d["added"]} | {f.entity_key for f in d["changed"]}
    base_by_key = {} if first_look else {f.entity_key: f for f in baseline}

    # --- first pass: cheap signals only ---
    findings = []
    explained: set[str] = set()          # IOC names already shown on a connection
    for f in current:
        a = dict(f.attrs)
        a["is_new"] = f.entity_key in new_keys
        # observed deltas: volatile state is diff-blind, but two transitions are
        # deliberately read back as weak evidence (see observed_deltas)
        a.update(observed_deltas(base_by_key.get(f.entity_key), f))

        # IOC enrichment
        if a.get("remote_ip"):
            hit = _ioc_host_for(a["remote_ip"], ioc, dns)
            a["ioc_domain_hit"] = hit is not None
            if hit:
                a["ioc_domain"] = hit
                explained.add(hit)
        if f.kind in ("process", "autostart"):
            a["ioc_procname_hit"] = ioc.match_proc(_procname_for(f))
        if first_look and f.kind in _PERSISTENCE_KINDS:
            a["first_look"] = True
            if _script_payload(a):
                a["script_payload"] = True

        # user allowlist (floors to INFO in score_fact unless known-bad fires)
        _apply_allowlist(a, f.entity_key, allowlist, f.observed)

        enriched = Fact(f.collector, f.entity_key, f.kind, f.label, a, f.attack_id,
                        f.observed)
        r = score_fact(enriched)
        findings.append(Finding(fact=enriched, score=r["score"],
                                bucket=r["bucket"], reasons=r["reasons"],
                                attack_id=f.attack_id))

    # --- second pass: scoped + capped signature/Defender enrichment ---
    for fd in findings:
        fact = fd.fact
        # Autoruns can give a determinate signature result without an image path.
        if (fact.kind in _PERSISTENCE_KINDS and not _exe_path_for(fact)
                and (first_look or fact.attrs.get("is_new"))
                and not (fact.collector == "autoruns" and fact.attrs.get("verified") is not None)):
            fact.attrs["signature_no_file"] = True      # names no file to check
    candidates = [fd for fd in findings if _is_enrich_candidate(fd)]
    if first_look:
        # ties: third-party images before Windows' own (nearly all Microsoft)
        candidates.sort(key=lambda x: (x.score, not _under_windir(_exe_path_for(x.fact))),
                        reverse=True)
    else:
        candidates.sort(key=lambda x: x.score, reverse=True)
    if len(candidates) > max_enrich:
        skipped = len(candidates) - max_enrich
        log(f"  [enrich] {len(candidates)} candidates, cap {max_enrich}: "
            f"skipping {skipped} (raise max_enrich to enrich more)")
        for fd in candidates[max_enrich:]:
            a = fd.fact.attrs
            a["signature_over_limit"] = True
            if a.get("allowlisted") and passes_arguments(a):
                # passed on autorunsc's word: a renamed script host still tells by its own name
                try:
                    a["file_names"] = _signature.own_names(_files_for(fd.fact)[0])
                except Exception:
                    a["file_names"] = None
                if a["file_names"] is None:
                    a.update(_NOBODYS_WORD)
                if a.get("first_look") and _script_payload(a):
                    a["script_payload"] = True
                _apply_allowlist(a, fd.fact.entity_key, allowlist, fd.fact.observed)
                r = score_fact(fd.fact)
                fd.score, fd.bucket, fd.reasons = r["score"], r["bucket"], r["reasons"]
        candidates = candidates[:max_enrich]

    # Defender is opt-in AND heavy (per-file MpCmdRun ~2 min), so it is capped hard
    # at defender_max -- the most-suspicious candidates first (list is score-desc).
    defender_used = defender_skipped = 0
    defender_answers: dict = {}
    for fd in candidates:
        # %windir%\... and bare 'rundll32.exe' -> the real file, so the hash and
        # Defender see the same file the signer does (audit #10)
        files = _files_for(fd.fact)
        a = fd.fact.attrs
        path, sig = _worst_signature(files, signer)
        unanswered = sig.get("status") == _signature.UNANSWERED
        # autorunsc spoke of one file, and not of what a script host is told to run
        if (sig.get("signed") is None and a.get("verified")
                and (len(files) > 1 or unanswered and passes_arguments(a))):
            a.update(_NOBODYS_WORD)
        if unanswered:
            a["signature_unanswered"] = True
        # A determinate probe (signed is True/False) replaces the cheap autoruns
        # signal. An UNKNOWN probe (signed is None: timeout/error) must NOT clobber
        # an existing determinate signal to None -- e.g. an autoruns '(Not verified)'
        # would lose its unsigned penalty. Failed probe = no probe: copy nothing.
        if sig.get("signed") is not None:
            for k in _SIGNER_ATTRS:
                if k in sig:
                    a[k] = sig[k]
        elif "signed" in sig and a.get("verified") is None and not a.get("signature_unanswered"):
            a["signature_no_file"] = True    # nothing there to check, or no such file type
        if a.get("first_look") and _script_payload(a):
            a["script_payload"] = True            # a renamed script host is known only now
        # hash enrichment: compute the file's sha256 so a user sha256/md5 allowlist
        # rule can match process/driver/service facts too (autoruns already ships a
        # hash from autorunsc). GATED on the allowlist actually having hash rules, so
        # it costs nothing by default -- the shipped allowlist has none, and the
        # known-bad hash-IOC engine was deliberately dropped, so allowlist is the
        # only consumer of sha256.
        if allowlist.sha256 and not a.get("sha256") and len(files) == 1:
            h = _hashing.sha256(path)
            if h:
                a["sha256"] = h
        # Defender: opt-in second opinion that CAN disagree with the signature (a
        # signed-but-abused binary should still be flagged), capped at defender_max
        # since each scan is ~2 min. Candidates are score-desc, so the cap keeps the
        # most-suspicious first.
        if defender is not None:
            new = any(_file_id(p) not in defender_answers for p in files[:_MAX_FILES])
            if defender_used < defender_max or not new:
                dv = _defender_says(files, defender, defender_answers)
                for k in _DEFENDER_ATTRS:
                    if k in dv:
                        a[k] = dv[k]
                if dv.get("scanned") is False:
                    a["defender_unanswered"] = True
                defender_used += new
            else:
                defender_skipped += 1
                a["defender_over_limit"] = True
        # re-apply the allowlist: enrichment may have resolved a signer/sha that
        # now matches a signer/hash rule (path_globs already matched in pass 1).
        _apply_allowlist(a, fd.fact.entity_key, allowlist, fd.fact.observed)
        # re-score with the freshly-enriched attrs (interacts with FIX 1: a now-
        # signed temp app can be allowlisted; a now-flagged one escalates)
        r = score_fact(fd.fact)
        fd.score, fd.bucket, fd.reasons = r["score"], r["bucket"], r["reasons"]

    if defender_skipped:
        log(f"  [defender] scanned {defender_used} file(s) (cap {defender_max}); "
            f"skipped {defender_skipped} still-suspicious file(s) -- raise defender_max "
            f"to scan more")

    # removed persistence: a persistence entry present at baseline but gone now is a possible
    # exfil-then-cleanup signal (candidate #05). Scored low (+3 -> INFO alone) so benign uninstalls
    # stay silent; only a vanished entry that ALSO looks suspicious (unsigned/temp/known-bad) or is
    # not allowlisted-away climbs to REVIEW/ALERT. Ephemeral kinds are excluded. The allowlist floor
    # (ADR 0001) and known-bad override still apply because we route through _apply_allowlist + score_fact.
    for rf in d["removed"]:
        if rf.kind not in _PERSISTENCE_KINDS:
            continue
        a = dict(rf.attrs)
        a["removed_since_baseline"] = True
        a.pop("is_new", None)  # a removed entry is not "new"; drop any stale baseline flag
        _apply_allowlist(a, rf.entity_key, allowlist, rf.observed)
        gone = Fact(rf.collector, rf.entity_key, rf.kind, rf.label, a, rf.attack_id,
                    rf.observed)
        r = score_fact(gone)
        findings.append(Finding(fact=gone, score=r["score"], bucket=r["bucket"],
                                reasons=r["reasons"], attack_id=rf.attack_id))

    # a cached lookup of a listed domain with no connection that explains it:
    # something on this PC resolved a known C2 domain (audit #13)
    for name in sorted(dns.names if dns is not None else ()):
        if name in explained or not ioc.match_domain(name):
            continue
        key = make_key("dnscache", name)
        a = {"name": name, "ioc_dns_hit": True}
        _apply_allowlist(a, key, allowlist)        # an entity_keys rule can quiet it
        hit = Fact("dnscache", key, "dns_lookup", f"DNS lookup: {name}", a, "T1071")
        r = score_fact(hit)
        findings.append(Finding(fact=hit, score=r["score"], bucket=r["bucket"],
                                reasons=r["reasons"], attack_id="T1071"))

    return sorted(findings, key=lambda x: x.score, reverse=True)


def _ioc_host_for(remote_ip: str, ioc: IOCMatcher, dns) -> str | None:
    """The listed domain a remote IP belongs to, or None. A literal IP entry
    still matches; otherwise every cached name that resolved to it is tested."""
    if ioc.match_domain(remote_ip):
        return remote_ip
    names = dns.by_ip.get(remote_ip, ()) if dns is not None else ()
    for name in sorted(names):
        if ioc.match_domain(name):
            return name
    return None
