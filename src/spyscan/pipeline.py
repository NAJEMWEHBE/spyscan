# src/spyscan/pipeline.py
from __future__ import annotations
from pathlib import Path
from spyscan.facts import Fact, image_path_of, make_key
from spyscan.collectors.base import exe_from_command, first_exe, split_command
from spyscan.finding import Finding
from spyscan.diff import diff_facts
from spyscan.score import score_fact, no_resolvable_parent
from spyscan.rules.ioc import IOCMatcher
from spyscan.rules.proxy_hosts import POWERSHELL_HOSTS
from spyscan.allowlist import REFUSED_UNREADABLE, Allowlist, microsoft_floor, script_host_args
from spyscan.enrich import signature as _signature
from spyscan.enrich import hashing as _hashing
from spyscan.enrich import peinfo as _peinfo
from spyscan.resources import bundle_dir


def _default_allowlist_path() -> Path:
    """Frozen-aware default shipped allowlist: <repo>/config/allowlist.json in dev,
    the bundled copy under _MEIPASS when frozen. A missing file yields an empty
    allowlist, so this never crashes the scan. Only used when a caller passes no
    explicit allowlist (the service always does)."""
    return bundle_dir("config", "allowlist.json")

# Attrs of the signer result we copy onto a fact when enriching.
_SIGNER_ATTRS = ("signed", "verified", "trusted_ms", "signer")
# Attrs of the defender result we copy onto a fact when enriching.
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


def _check_signatures(paths: list[str]) -> dict[str, dict]:
    """The real signature check, for every path at once. Never raises: a check
    that fails as a whole leaves every path UNANSWERED, which is unknown (not
    unsigned) to the scoring and is shown to the user."""
    try:
        return _signature.authenticode_many(paths)
    except Exception:
        return {p: {"signed": None, "status": _signature.UNANSWERED} for p in paths}


def _exe_path_for(f: Fact) -> str:
    """Resolvable on-disk image path for a fact, or '' if none.

    Services and tasks hold a COMMAND LINE (PathName / Task To Run), so the
    program is cut out of it first (audit #5), the way CreateProcess cuts it
    and the Microsoft floor reads it (split_command), so the file signed is
    the file that runs. So does an Autoruns row that leaves Image Path blank."""
    if f.kind == "scheduled_task":
        return split_command(str(f.attrs.get("task_to_run") or "")).program
    if f.kind == "service":
        return split_command(image_path_of(f.attrs)).program
    return image_path_of(f.attrs) or (
        split_command(str(f.attrs.get("launch_string") or "")).program
        if f.kind == "autostart" else "")


def _commands_of(f: Fact) -> list[str]:
    """The command line(s) a fact runs, where the collector has them whole: a
    task, a service, a Run value, the parts of a Winlogon value, an Autoruns row
    with a blank Image Path. [] where the program is named apart from the
    arguments, exactly (a Startup shortcut, a process, a driver)."""
    a = f.attrs
    launch = str(a.get("launch_string") or "")
    commands = []
    if f.kind == "scheduled_task":
        commands = [str(a.get("task_to_run") or "")]
    elif f.kind == "service":
        commands = [image_path_of(a)]
    elif f.kind == "autostart" and a.get("source") == "native" and \
            str(a.get("location") or "").endswith("\\Winlogon"):
        commands = launch.split("; ") + [launch]       # the collector joined them
    elif f.kind == "autostart" and (not a.get("image_path") or (
            a.get("source") == "native" and "shortcut" not in a
            and exe_from_command(launch) == a.get("image_path"))):
        commands = [launch]
    return [c for c in dict.fromkeys(commands) if c.strip()]


def _first_exe_files(f: Fact) -> list[str]:
    """The file(s) v0.2.0 checked for a fact (first_exe), those that are there."""
    named = [first_exe(c) for c in _commands_of(f)] or [_exe_path_for(f)]
    return [p for p in map(_signature.resolve_image, named) if p]


def _files_for(f: Fact) -> list[str]:
    """The file(s) to check for a fact: those its command can start on this disk,
    in Windows' order (signature.program_files), and always the one v0.2.0 checked;
    else its image path as it is ('' if none)."""
    commands = _commands_of(f)
    path = _exe_path_for(f)
    files = [p for c in commands for p in _signature.program_files(c)]
    if not files:
        # %windir%\\... and bare 'rundll32.exe' -> the real file, so the hash and
        # Defender see the same file the signer does (audit #10); and where Windows
        # would start nothing ('a.exe,'), the text still names a file to check
        files = [p for p in map(_signature.resolve_image,
                                [path] + [exe_from_command(c) for c in commands]) if p][:1]
    once = {}
    for p in files + _first_exe_files(f):
        once.setdefault(p.lower(), p)
    return list(once.values()) or [path]


def _worst(files: list[str], signer, allowlist: Allowlist) -> tuple[str, dict, list[str]]:
    """(file, its verdict) for the least trusted of ``files``: an unsigned one,
    else one nobody could judge, else one signed by a company nobody vouches for,
    else a Microsoft one (the floor may still refuse it), else one a signer rule
    of the user covers. So no file is trusted for another file's signer. And
    every file that gave no answer, whichever one was chosen."""
    verdicts: list[tuple[str, dict]] = []
    for path in files:
        try:
            verdicts.append((path, signer(path) or {}))
        except Exception:
            verdicts.append((path, {}))      # unknown -- never crash the scan
    silent = [p for p, sig in verdicts if sig.get("status") == _signature.UNANSWERED]

    def trust(verdict: tuple[str, dict]) -> int:
        sig = verdict[1]
        if not sig.get("signed"):
            return 0 if sig.get("signed") is False else 1
        return 4 if allowlist.signer_rule(sig.get("signer")) else 3 if sig.get("trusted_ms") else 2
    path, sig = min(verdicts, key=trust)         # the first of the least trusted
    return path, sig, silent


def _defender_files(judged: str, files: list[str], first: list[str]) -> list[str]:
    """What Defender looks at: the file Windows starts (the first that can be
    opened), the one v0.2.0 scanned (``first``), the one that was judged and the
    longest path the command can mean. No others, and no place that cannot be
    opened: names put in the way must not use up the scans, nor take the place of
    the file that runs."""
    if len(files) == 1:
        return [judged]
    there = [p for p in files if _signature.resolve_image(p)]
    known = {p.lower() for p in first}
    return list(dict.fromkeys(there[:1] + [p for p in there if p.lower() in known]
                              + [p for p in there if p == judged] + there[-1:]))


def _hash_for(files: list[str], known: set[str]) -> str | None:
    """The sha256 a known-good hash rule may match: when a command can start
    several files, one that no rule knows speaks for all of them."""
    hashes = [_hashing.sha256(p) for p in files]
    return next((h for h in hashes if not h or h not in known), hashes[0])


def _is_enrich_candidate(finding: "Finding") -> bool:
    """Cheap-signal heuristic: is this fact worth the slow per-file signer call?

    A candidate is a process or persistence fact (autostart, service, task,
    driver -- audit #5) that already looks suspicious from the cheap signals:
    score >= 3, OR runs from temp, OR no resolvable parent, OR is a new fact
    that has a real exe path.
    """
    fact = finding.fact
    if fact.kind != "process" and fact.kind not in _PERSISTENCE_KINDS:
        return False
    a = fact.attrs
    if finding.score >= 3:
        return True
    if a.get("from_temp"):
        return True
    if fact.kind == "process" and no_resolvable_parent(fact):
        return True
    if a.get("is_new") and _exe_path_for(fact):
        return True
    if a.get("first_look") and _exe_path_for(fact):
        return True       # first look: every persistence image gets a signature check
    return False


# Where a script host's payload must not come from (first look, audit #18):
# user-writable folders, a network share, a URL, inline script or base64.
_PAYLOAD_PLACES = ("\\users\\", "\\programdata\\", "\\appdata\\", "\\temp\\",
                   "http://", "https://", "vbscript:", "javascript:")
_ENCODED_FLAGS = frozenset({"-e", "-ec", "-en", "-enc", "-encodedcommand"})
# PowerShell reads a parameter from '-' or '/', and from the en dash, em dash and
# horizontal bar a copy-pasted command line may carry.
_PS_FLAG_CHARS = "-/\u2013\u2014\u2015"


def _ps_inline_script(args: str) -> bool:
    """True when PowerShell arguments carry the script itself: -EncodedCommand
    by any prefix PowerShell accepts (-e, -ec, -en, -enc, -enco...), or
    -Command (-c, -co...) followed by script text."""
    toks = args.split()
    for i, tok in enumerate(toks):
        tok = tok.strip("\"'")
        if not tok or tok[0] not in _PS_FLAG_CHARS:
            continue
        name = tok[1:].split(":", 1)[0].lower()
        if name in ("e", "ec") or (len(name) >= 2 and (
                "encodedcommand".startswith(name) or "encodedarguments".startswith(name))):
            return True
        if (name == "c" or (len(name) >= 2 and "command".startswith(name))) and i + 1 < len(toks):
            return True
    return False


def _script_payload(a: dict) -> bool:
    """True when a script/proxy host is handed a payload from a user-writable or
    remote place (rundll32 with a System32 DLL is not; with a ProgramData one is),
    or PowerShell is handed the script inline. Variables in the arguments are
    expanded first (script_host_args), so a raw %TEMP% counts."""
    for host, args in script_host_args(a):
        raw = args.lower()
        low = raw.replace("/", "\\")              # C:/Users/... is a user folder too
        if raw.startswith("\\\\") or " \\\\" in raw or any(
                p in low or p in raw for p in _PAYLOAD_PLACES):
            return True
        if any(t in _ENCODED_FLAGS for t in raw.split()):
            return True
        if (host in POWERSHELL_HOSTS or "powershell" in low or "pwsh" in low) and \
                _ps_inline_script(args):
            return True
    return False


def _under_windir(path: str) -> bool:
    return (path or "").lower().replace("/", "\\").startswith(
        ("c:\\windows\\", "%windir%", "%systemroot%"))


def _apply_allowlist(a: dict, entity_key: str, allowlist: Allowlist,
                     observed: dict | None = None, kind: str = "") -> None:
    """Set a['allowlisted']/a['allowlist_reason'] in place if the fact matches a
    user allowlist rule. score_fact treats this exactly like the Microsoft floor
    (known-bad always overrides), so it can never hide real malware.

    A process's command lines live in ``observed`` (volatile, never diffed) but
    the Microsoft floor must see them: an MS-signed powershell.exe running a
    payload is not "known good" (audit #4).

    Each call decides afresh: after enrichment the floor may be refused where
    the cheap pass gave it (the verified file turned out to be a renamed script
    host). When a Microsoft-signed fact is refused, a['floor_refused'] says why,
    so scoring can give it a true reason.

    A driver's ``path`` is one file, never a command line: it is handed to the
    floor as the parsed image, the same whole path the signature probe verified
    (_exe_path_for), so a blank in its folder name is not read as an argument."""
    attrs = dict(a)
    attrs.setdefault("entity_key", entity_key)
    if kind == "driver" and a.get("path"):
        attrs.setdefault("image", str(a["path"]))
    if observed and observed.get("cmdlines"):
        attrs.setdefault("cmdlines", list(observed["cmdlines"]))
    for key in ("allowlisted", "allowlist_reason", "floor_refused", "command_unreadable"):
        a.pop(key, None)
    ok, reason = allowlist.matches(attrs)
    if ok:
        a["allowlisted"] = True
        a["allowlist_reason"] = reason
    else:
        _floored, why = microsoft_floor(attrs)
        if why:
            a["floor_refused"] = why
            a["command_unreadable"] = why == REFUSED_UNREADABLE


def build_findings(baseline: list[Fact], current: list[Fact],
                   ioc: IOCMatcher, *, signer=None, defender=None,
                   max_enrich: int | None = None, defender_max: int = 10,
                   log=print, allowlist=None, dns=None,
                   first_look: bool = False) -> list["Finding"]:
    """Mark is_new via baseline diff, enrich with IOC hits, score, then run a
    SCOPED + CAPPED signature/Defender enrichment pass over the most suspicious
    process/autostart facts and re-score just those.

    Args:
      signer:    callable(path)->{signed,verified,trusted_ms,signer}. None (the
                 default) checks every candidate's real signature in one go.
      defender:  callable(path)->{defender_hit,threat}, or None (off by default;
                 a heavy per-file MpCmdRun scan ~2 min each, so opt-in only).
      max_enrich: optional cap on signer/hash calls; surplus candidates are
                 skipped with a one-line notice. The service sets none: the app
                 shows no log, so there a cap would be a silent one.
      defender_max: separate, tighter cap on the Defender scans -- only the most
                 -suspicious ``defender_max`` entries STILL actionable after the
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
        _apply_allowlist(a, f.entity_key, allowlist, f.observed, f.kind)

        enriched = Fact(f.collector, f.entity_key, f.kind, f.label, a, f.attack_id,
                        f.observed)
        r = score_fact(enriched)
        findings.append(Finding(fact=enriched, score=r["score"],
                                bucket=r["bucket"], reasons=r["reasons"],
                                attack_id=f.attack_id))

    # --- second pass: scoped + capped signature/Defender enrichment ---
    candidates = [fd for fd in findings if _is_enrich_candidate(fd)]
    if first_look:
        # ties: third-party images before Windows' own (nearly all Microsoft)
        candidates.sort(key=lambda x: (x.score, not _under_windir(_exe_path_for(x.fact))),
                        reverse=True)
    else:
        candidates.sort(key=lambda x: x.score, reverse=True)
    if max_enrich is not None and len(candidates) > max_enrich:
        skipped = len(candidates) - max_enrich
        log(f"  [enrich] {len(candidates)} candidates, cap {max_enrich}: "
            f"skipping {skipped} (raise max_enrich to enrich more)")
        candidates = candidates[:max_enrich]

    files = [_files_for(fd.fact) for fd in candidates]
    if signer is None:
        checked = _check_signatures(sorted({p for some in files for p in some} - {""}))
        signer = lambda p: checked.get(p) or {}
    unanswered: set[str] = set()
    built_names: dict[str, str] = {}     # path -> OriginalFilename (svchost.exe: 200 services)

    # Defender is opt-in AND heavy (per-file MpCmdRun ~2 min), so it is capped hard
    # at defender_max -- the most-suspicious candidates first (list is score-desc).
    # An entry whose command can mean several files takes one turn, not several.
    defender_used = defender_skipped = 0
    for fd, some in zip(candidates, files):
        if not some[0]:
            continue
        a = fd.fact.attrs
        path, sig, silent = _worst(some, signer, allowlist)
        if silent:
            a["signature_unanswered"] = True
            unanswered.update(silent)
        try:
            # A determinate probe (signed is True/False) replaces the cheap autoruns
            # signal. An UNKNOWN probe (signed is None: timeout/error) must NOT clobber
            # an existing determinate signal to None -- e.g. an autoruns '(Not verified)'
            # would lose its unsigned penalty. Failed probe = no probe: copy nothing.
            if sig.get("signed") is not None:
                for k in _SIGNER_ATTRS:
                    if k in sig:
                        a[k] = sig[k]
                # the Microsoft floor judges the file this probe verified: its
                # folder, and the name built into it (a renamed cmd.exe is still
                # cmd), not a re-spelling of the command line
                a["signed_image"] = path
                if path not in built_names:
                    built_names[path] = _peinfo.original_filename(path)
                a["original_filename"] = built_names[path]
        except Exception:
            pass  # treat as unknown -- never crash the scan
        # hash enrichment: compute the file's sha256 so a user sha256/md5 allowlist
        # rule can match process/driver/service facts too (autoruns already ships a
        # hash from autorunsc). GATED on the allowlist actually having hash rules, so
        # it costs nothing by default -- the shipped allowlist has none, and the
        # known-bad hash-IOC engine was deliberately dropped, so allowlist is the
        # only consumer of sha256.
        if allowlist.sha256 and not a.get("sha256"):
            h = _hash_for(some, allowlist.sha256)
            if h:
                a["sha256"] = h
        # Defender: opt-in second opinion that CAN disagree with the signature (a
        # signed-but-abused binary should still be flagged), capped at defender_max
        # since each scan is ~2 min. Candidates are score-desc, so the cap keeps the
        # most-suspicious first.
        wanted = [] if defender is None else \
            _defender_files(path, some, _first_exe_files(fd.fact))
        if wanted and defender_used >= defender_max:
            defender_skipped += 1
        elif wanted:
            defender_used += 1
            for p in wanted:
                try:
                    dv = defender(p)
                    for k in _DEFENDER_ATTRS:
                        if k in dv:
                            a[k] = dv[k]
                except Exception:
                    pass
                if a.get("defender_hit"):
                    break                   # one bad file is enough
        # now that the files are known, so is where the arguments can begin: every
        # file the command can start has a say, and a payload once seen stays seen,
        # so a file put in the way can add to what is shown but never hide it
        if a.get("first_look") and any(
                _script_payload({**a, "signed_image": p}) for p in some):
            a["script_payload"] = True
        # re-apply the allowlist: enrichment may have resolved a signer/sha that
        # now matches a signer/hash rule (path_globs already matched in pass 1).
        _apply_allowlist(a, fd.fact.entity_key, allowlist, fd.fact.observed, fd.fact.kind)
        # re-score with the freshly-enriched attrs (interacts with FIX 1: a now-
        # signed temp app can be allowlisted; a now-flagged one escalates)
        r = score_fact(fd.fact)
        fd.score, fd.bucket, fd.reasons = r["score"], r["bucket"], r["reasons"]

    if unanswered:
        log(f"  [signature] {len(unanswered)} file{'' if len(unanswered) == 1 else 's'} "
            f"gave no answer: {'; '.join(sorted(unanswered)[:10])}")
    if defender_skipped:
        log(f"  [defender] scanned {defender_used} entries (cap {defender_max}); "
            f"skipped {defender_skipped} still-suspicious -- raise defender_max "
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
        _apply_allowlist(a, rf.entity_key, allowlist, rf.observed, rf.kind)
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
