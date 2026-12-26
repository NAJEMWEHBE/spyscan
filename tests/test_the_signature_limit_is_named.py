"""A run checks the signatures of its most suspicious entries only. How many were
left out was a log line the windowed app never shows; a held file said nothing."""
import json

import pytest

from spyscan import cli, powershell, service
from spyscan.collectors import autostart_native as native
from spyscan.enrich import signature


def _entries(folder, n):
    facts = []
    for i in range(n):
        f = folder / f"tool{i:03d}.exe"
        f.write_text("inert text")
        facts.append(native._mk("HKCU\\Run", f.name, str(f), str(f), native.RUN_ATTACK,
                                {"from_temp": False}))
    return facts


@pytest.fixture
def pc(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "ROOT", tmp_path)
    monkeypatch.setattr(service, "_live_dns", lambda: None)
    monkeypatch.setattr(powershell, "run", lambda *a, **k: b"NotSigned|")
    return tmp_path


@pytest.mark.parametrize("extra,said", [
    (0, None),
    (1, "the signature of 1 entry (a first look checks the 150 most suspicious)"),
    (7, "the signatures of 7 entries (a first look checks the 150 most suspicious)")])
def test_a_first_look_counts_what_the_limit_left_out(pc, monkeypatch, capsys, extra, said):
    facts = _entries(pc, 150 + extra)
    monkeypatch.setattr(service, "collect_all", lambda ctx, log=print: facts)
    assert cli.main(["triage"]) == 0
    out = capsys.readouterr().out
    report = json.loads((pc / "runs" / "last_scan.json").read_text(encoding="utf-8"))
    page = (pc / "runs" / "last_scan.html").read_text(encoding="utf-8")
    assert report["meta"].get("not_checked") == ([said] if said else None)
    assert (f"not checked: {said}" in out) is (f"Not checked: {said}" in page) is bool(said)


def test_a_scan_counts_them_too(pc):
    from spyscan.store import BaselineStore
    old, new = _entries(pc, 1), _entries(pc, 53)[1:]
    BaselineStore(pc / "baseline.db").save_baseline(old)
    res = service.run_scan(pc, collect=lambda ctx: old + new, log=lambda *a: None)
    assert res["meta"]["not_checked"] == [
        "the signatures of 2 entries (a scan checks the 50 most suspicious)"]


@pytest.mark.parametrize("printed,answered", [(b"", False), (b"|\r\n", False), (b"NotSigned|", True),
                                              (b"NotSupportedFileFormat|", True)])
def test_a_check_without_an_answer_is_told_apart(tmp_path, monkeypatch, printed, answered):
    f = tmp_path / "held.exe"
    f.write_text("inert text")
    monkeypatch.setattr(powershell, "run", lambda *a, **k: printed)
    assert (signature.authenticode(str(f))["status"] != signature.UNANSWERED) is answered
    # nothing on disk is no failed check
    assert signature.authenticode(str(tmp_path / "gone.exe"))["status"] != signature.UNANSWERED


def test_a_held_file_is_named(pc, monkeypatch, capsys):
    facts = _entries(pc, 2)
    monkeypatch.setattr(service, "collect_all", lambda ctx, log=print: facts)
    monkeypatch.setattr(powershell, "run", lambda script, data=None, **k:
                        b"" if "tool001" in str(data) else b"NotSigned|")
    assert cli.main(["triage"]) == 0
    assert "1 entry gave no answer to the signature check" in capsys.readouterr().out
    report = json.loads((pc / "runs" / "last_scan.json").read_text(encoding="utf-8"))
    page = (pc / "runs" / "last_scan.html").read_text(encoding="utf-8")
    assert facts[1].label in page and "gave no answer to the signature check" in page
    assert sum("stays unchecked" in json.dumps(f) for f in report["findings"]) == 1
