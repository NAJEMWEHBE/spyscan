# src/spyscan/service.py
"""Reusable scan service shared by the CLI and the desktop app (DRY).

This wraps the existing engine (collectors -> pipeline.build_findings ->
report renderers) behind two plain functions so both the `spyscan` CLI and the
`spyscan-app` GUI drive identical detection logic. NOTHING here re-implements
detection; it only orchestrates the pieces that cli.py already wired together.

Paths (DB, indicators, allowlist, runs/) are all resolved from a `root`
argument so tests can repoint them via tmp_path, exactly like the CLI tests do.
"""
from __future__ import annotations
import glob
import socket
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from spyscan.store import BaselineStore
from spyscan.collectors import COLLECTORS
from spyscan.collectors.base import ScanContext
from spyscan.pipeline import build_findings
from spyscan.enrich import defender as _defender
from spyscan.enrich import dnscache as _dnscache
from spyscan.finding import Finding
from spyscan.score import Bucket
from spyscan.rules.ioc import IOCMatcher
from spyscan.allowlist import Allowlist
from spyscan.collectors import autoruns as _autoruns
from spyscan.report.json_out import render_json
from spyscan.report.html import render_html
from spyscan.resources import (resource_dir, bundle_dir, app_base, is_frozen,
                               is_source_checkout)
from spyscan import canary

# Writable runtime base: dev -> repo root; frozen -> the dir next to the exe.
# baseline.db + runs/ live here so a one-file build's throwaway _MEIPASS is never
# used for state. ``service.ROOT`` is THE single seam: monkeypatch it and every
# resolver below repoints, because each reads it at CALL TIME via ``_root``.
# baseline.db is derived from the resolved root (``<root>/baseline.db``) inside
# run_baseline/run_scan, so there is no separate DB seam to keep in sync.
ROOT = app_base()


def _root(root: Path | None) -> Path:
    """Resolve a path root: an explicit value wins; ``None`` falls back to the
    live module ``ROOT`` read AT CALL TIME (so a test that monkeypatches
    ``service.ROOT`` takes effect even for callers that pass nothing)."""
    return Path(root) if root is not None else ROOT


def storage_error(err: Exception, root: Path | None = None) -> str:
    """What a file or database error means for the user, naming the folder
    spyscan writes to, with advice only where the fault is known."""
    folder = _root(root)
    if isinstance(err, sqlite3.DatabaseError) and not isinstance(err, sqlite3.OperationalError):
        return (f"baseline.db is damaged ({err}). Delete {folder / 'baseline.db'} and set a "
                "new baseline on a machine you trust.")
    if isinstance(err, sqlite3.OperationalError) and "full" in str(err):
        advice = " Free some space on that disk, then try again."
    elif isinstance(err, sqlite3.OperationalError) and "locked" in str(err):
        advice = " Close the other program that is using it, then try again."
    elif isinstance(err, (PermissionError, sqlite3.OperationalError)):
        advice = (" Close any program that is using it, or run it from a folder you can write to, "
                  "such as one inside Documents.")
    else:
        advice = ""
    return f"could not read or write its files in {folder}: {err}.{advice}"


def indicators_dir(root: Path | None = None) -> Path:
    """IOC indicator-list dir.

    Frozen or installed: the copy shipped INSIDE the package (read-only; for an
    installed wheel the root-relative path would point into Python's Lib and load
    silently empty, audit #20). Source checkout: the in-tree
    ``<root>/src/spyscan/rules/indicators`` so tests that repoint ``root`` (and
    the real source tree) keep working.
    """
    if is_frozen() or not is_source_checkout():
        return resource_dir("rules", "indicators")
    return _root(root) / "src" / "spyscan" / "rules" / "indicators"


def allowlist_path(root: Path | None = None) -> Path:
    """Active allowlist config file.

    Frozen: prefer a user-editable copy next to the exe (``<exe>/config``) if it
    exists, else the bundled default; this lets a user tune the allowlist without
    re-freezing. Dev: the in-tree ``<root>/config/allowlist.json``.
    """
    if is_frozen():
        external = app_base() / "config" / "allowlist.json"
        return external if external.exists() else bundle_dir("config", "allowlist.json")
    return _root(root) / "config" / "allowlist.json"


def allowlist_edit_path(root: Path | None = None) -> Path:
    """The allowlist file to tell the user about: one that outlives the app.

    The one-file build unpacks its bundled copy into a temp folder that is deleted
    on exit, so there it is the copy next to the exe, even before it exists."""
    active = allowlist_path(root)
    if is_frozen() and not active.is_relative_to(app_base()):
        return app_base() / "config" / "allowlist.json"
    return active


def dev_self_globs() -> list[str]:
    """Allowlist globs for spyscan's OWN interpreter when run from source in a venv.

    The shipped allowlist is empty (audit #7: a generic ``*\\.venv\\scripts\\*``
    floored an implant hidden in any folder named .venv). Running from source,
    the only thing worth quieting is the venv this very process runs from, so it
    is matched by absolute path, computed here at run time. Frozen builds and
    non-venv interpreters get nothing.
    """
    if is_frozen() or sys.prefix == sys.base_prefix:
        return []
    scripts = str(Path(sys.prefix) / "Scripts").lower()
    return [glob.escape(scripts) + "\\*"]


def runs_dir(root: Path | None = None) -> Path:
    """Per-run report output dir resolved against a given root."""
    return _root(root) / "runs"


def canary_state_path(root: Path | None = None) -> Path:
    """Canary honeyfile state file, resolved against ``root``.

    Delegates to ``canary.default_state_path`` -- the ONE place the
    ``config/canary_state.json`` join is spelled -- so every surface and the
    canary module itself agree on the location.

    The scan-time canary *collector* also resolves through the same join: it
    cannot import ``service`` (that is a cycle -- service imports the collectors),
    so instead of asking here it reads ``canary.default_state_path(ctx.root)``,
    where ``ctx.root`` is the scan root the service threaded in via ScanContext.
    Both therefore resolve against the same root -- the surface path and the
    scan-time read stay in lock-step. See ``tests/test_canary_collector.py``
    (``test_scantime_collector_honors_ctx_root``).
    """
    return canary.default_state_path(_root(root))


# What the user calls the part a collector covers.
_PART = {"canary": "decoys", "services_tasks": "services and tasks", "netconns": "connections",
         "autostart_native": "autostart entries", "autoruns": "autostart entries",
         "consentstore": "camera and microphone use"}


def collect_all(ctx: ScanContext, log=print) -> list:
    """Run every collector; a single failing collector must not kill the scan.

    Kept here (not just in cli) so the app and any future caller share the same
    fault-tolerant collection. The CLI keeps its own thin wrapper that delegates
    here, so the existing `cli._collect_all` monkeypatch in tests still works.

    ``ctx`` is threaded into each collector so config-needing collectors (canary)
    resolve their paths from the scan root without importing service.
    """
    facts = []
    for c in COLLECTORS:
        try:
            facts += c.collect(ctx)
        except Exception as e:  # one collector failing must not kill the scan
            log(f"  [warn] collector {c.name} failed: {e}")
            # autorunsc is an optional extra; without it the native collector runs
            if not isinstance(e, _autoruns.NotInstalled):
                part = _PART.get(c.name, c.name)
                if c.name == "autoruns" and "autostart" not in ctx.covered:
                    part = "the fuller autostart list"      # the built-in check still runs
                ctx.problems.append(f"{part}: {e}")
    return facts


def run_baseline(root: Path | None = None, db: Path | None = None, *,
                 collect=None, log=print, gaps: list[str] | None = None) -> int:
    """Capture a trusted-machine baseline. Returns the saved fact count; parts that
    could not be read are logged and added to ``gaps``."""
    root = _root(root)
    db = Path(db) if db is not None else root / "baseline.db"
    store = BaselineStore(db)
    ctx = ScanContext(root=root, now=time.time())
    facts = collect(ctx) if collect is not None else collect_all(ctx, log=log)
    store.save_baseline(facts)
    log(f"baseline saved: {len(facts)} facts -> {db}")
    for gap in ctx.problems:
        log(f"  WARNING: not checked: {gap}")
    if gaps is not None:
        gaps += ctx.problems
    return len(facts)


def _summary(findings: list[Finding]) -> dict:
    """Bucket counts + allowlisted + total for the UI/headers."""
    alert = sum(1 for f in findings if f.bucket == Bucket.ALERT)
    review = sum(1 for f in findings if f.bucket == Bucket.REVIEW)
    info = sum(1 for f in findings if f.bucket == Bucket.INFO)
    allowlisted = sum(1 for f in findings if f.fact.attrs.get("allowlisted"))
    unchecked = sum(1 for f in findings if f.fact.attrs.get("signature_unanswered"))
    return {"alert": alert, "review": review, "info": info,
            "allowlisted": allowlisted, "unchecked": unchecked, "total": len(findings)}


def _live_dns():
    """The live DNS client cache (never raises). One seam, so the test suite can
    keep every scan off the real cache (tests/conftest.py)."""
    return _dnscache.gather()


def run_scan(root: Path | None = None, db: Path | None = None, *,
             collect=None, log=print, enable_defender: bool = False,
             ind: Path | None = None, allowlist_file: Path | None = None,
             dns=None) -> dict:
    """Run a full scan: collect -> load IOC + allowlist -> build_findings ->
    write both report files -> return a structured dict.

    Returns:
      {
        "meta": {"host", "when"},   # + "not_checked": [...] if anything was left out
        "summary": {"alert","review","info","allowlisted","unchecked","total"},
        "findings": [...ALL findings, every bucket...],
        "report_html_path": str,
        "report_json_path": str,
      }

    `ind` / `allowlist_file` optionally override the root-derived defaults; the
    CLI and app pass neither and let service resolve them from `root` (service is
    the single owner of path/config resolution). The service-level tests still use
    these overrides to point at a tmp indicators/allowlist dir.

    `enable_defender` opts into the heavy per-file Windows Defender second-opinion
    scan (off by default); build_findings caps how many files it actually scans.

    A missing baseline raises RuntimeError so callers (CLI/app) can report it
    explicitly. Detection itself is delegated to build_findings.
    """
    root = _root(root)
    db = Path(db) if db is not None else root / "baseline.db"
    store = BaselineStore(db)
    base = store.load_baseline()
    if not base:
        raise RuntimeError("no baseline yet - run a baseline first")

    current, gaps, kw = _scan_inputs(root, collect, log, enable_defender, ind,
                                     allowlist_file, dns)
    findings = build_findings(base, current, max_enrich=SCAN_LIMIT, **kw)
    return _write_reports(root, findings, _with_entry_gaps(gaps, findings, "a scan", SCAN_LIMIT))


def _scan_inputs(root, collect, log, enable_defender, ind, allowlist_file, dns):
    """Collect, then load everything build_findings needs (shared by scan and
    first look). Returns (current facts, meta naming what could not be checked,
    build_findings keyword args)."""
    ctx = ScanContext(root=root, now=time.time())
    current = collect(ctx) if collect is not None else collect_all(ctx, log=log)
    ioc = IOCMatcher.from_dir(ind if ind is not None else indicators_dir(root))
    # Load the user allowlist (known-good software); known-bad always overrides
    # it in score_fact, so it can never hide real malware.
    allowlist = Allowlist.load(
        allowlist_file if allowlist_file is not None else allowlist_path(root))
    allowlist.path_globs.extend(dev_self_globs())
    # Defender is a heavy, opt-in per-file second opinion (off by default). When
    # enabled, pass its on-demand single-file scanner; build_findings caps how many
    # of the most-suspicious files it actually scans (defender_max).
    # The DNS cache maps remote IPs back to names for the domain IOC list (#13).
    cache = dns() if dns is not None else _live_dns()
    if getattr(cache, "failed", False):
        ctx.problems.append("names looked up lately (the DNS cache): Windows gave no list")
    gaps = {"not_checked": list(ctx.problems)} if ctx.problems else {}
    return current, gaps, {"ioc": ioc, "allowlist": allowlist, "log": log, "dns": cache,
                           "defender": _defender.scan_file if enable_defender else None,
                           "defender_max": DEFENDER_LIMIT}


# Signature checks per run, most suspicious first: each one starts a PowerShell.
SCAN_LIMIT = 50
FIRST_LOOK_LIMIT = 150
DEFENDER_LIMIT = 10            # files a run hands to Defender: each takes minutes


def _with_entry_gaps(gaps: dict, findings: list[Finding], run: str, limit: int) -> dict:
    """``gaps`` plus how many entries were left out of a check, and why, if any."""
    said = []
    for mark, check, why in (
            ("signature_over_limit", "signature", f"{run} checks the {limit} most suspicious"),
            ("signature_no_file", "signature", "no file named or found, or a kind that carries none"),
            ("defender_over_limit", "Defender scan", f"{run} scans the {DEFENDER_LIMIT} most suspicious"),
            ("defender_unanswered", "Defender scan", "it gave no answer")):
        n = sum(1 for f in findings if f.fact.attrs.get(mark))
        if n:
            said.append(f"the {check}{'' if n == 1 else 's'} of {n} entr{'y' if n == 1 else 'ies'} ({why})")
    return {**gaps, "not_checked": [*gaps.get("not_checked", []), *said]} if said else gaps


FIRST_LOOK_MODE = "first look (no baseline)"


def run_triage(root: Path | None = None, *, collect=None, log=print,
               enable_defender: bool = False, ind: Path | None = None,
               allowlist_file: Path | None = None, dns=None) -> dict:
    """First look (audit #18): score THIS machine's current state on absolute
    signals, with no baseline. For a PC the user already suspects, where taking
    a baseline would absorb the implant as "trusted". Same return shape and
    report files as run_scan, with meta["mode"] set; never touches baseline.db.
    """
    root = _root(root)
    current, gaps, kw = _scan_inputs(root, collect, log, enable_defender, ind,
                                     allowlist_file, dns)
    # every persistence image is a signature candidate here, so the cap is higher
    findings = build_findings([], current, max_enrich=FIRST_LOOK_LIMIT, first_look=True, **kw)
    return _write_reports(root, findings, {"mode": FIRST_LOOK_MODE, **_with_entry_gaps(
        gaps, findings, "a first look", FIRST_LOOK_LIMIT)})


def _write_reports(root: Path, findings: list[Finding], extra_meta: dict) -> dict:
    meta = {"host": socket.gethostname(),
            "when": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            **extra_meta}

    runs = runs_dir(root)
    runs.mkdir(parents=True, exist_ok=True)     # root too, on a fresh install
    html_path = runs / "last_scan.html"
    json_path = runs / "last_scan.json"
    json_path.write_text(render_json(findings, meta), encoding="utf-8")
    html_path.write_text(render_html(findings, meta), encoding="utf-8")

    return {
        "meta": meta,
        "summary": _summary(findings),
        "findings": findings,
        "report_html_path": str(html_path),
        "report_json_path": str(json_path),
    }
