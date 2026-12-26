"""Files share one PowerShell start, so one file that never answers (held open on
purpose, or on a dead disk) must cost only itself: the others keep their verdict,
and the user is told what stayed unchecked."""
import json
import subprocess
import types

import pytest

from spyscan import service
from spyscan.allowlist import Allowlist
from spyscan.enrich import signature
from spyscan.facts import Fact
from spyscan.report.html import render_html
from spyscan.rules.ioc import IOCMatcher
from spyscan.pipeline import build_findings


@pytest.fixture
def files(tmp_path):
    out = []
    for i in range(250):
        p = tmp_path / f"f{i:03}.exe"
        p.write_bytes(b"MZ")
        out.append(str(p))
    return out


def _powershell(monkeypatch, stuck, timed_out=True, tail=b""):
    """A PowerShell that answers file by file until it meets a stuck one."""
    calls = []

    def fake_run(args, **kw):
        paths = json.loads(kw["input"].decode("ascii"))
        calls.append(paths)
        lines = []
        for i, p in enumerate(paths):
            if p in stuck:
                break
            lines.append(json.dumps({"i": i, "status": "NotSigned", "signer": ""}).encode())
        else:
            return types.SimpleNamespace(returncode=0, stderr=b"", stdout=b"\r\n".join(lines))
        out = b"".join(line + b"\r\n" for line in lines) + tail
        if timed_out:
            raise subprocess.TimeoutExpired(args, kw["timeout"], output=out or None)
        return types.SimpleNamespace(returncode=1, stderr=b"", stdout=out)

    monkeypatch.setattr(subprocess, "run", fake_run)
    return calls


@pytest.mark.parametrize("timed_out", [True, False])
@pytest.mark.parametrize("stuck", [[0], [50], [99], [100, 101], [3, 120, 249]])
def test_only_the_file_that_does_not_answer_stays_unchecked(files, monkeypatch, stuck, timed_out):
    held = [files[i] for i in stuck]
    calls = _powershell(monkeypatch, held, timed_out)
    got = signature.authenticode_many(files)
    assert [p for p in files if got[p]["signed"] is None] == held
    assert {got[p]["status"] for p in held} == {"unanswered"}
    assert len(calls) <= 3 + 2 * len(stuck)


def test_half_a_line_is_not_an_answer(files, monkeypatch):
    _powershell(monkeypatch, [files[1]], tail=b'{"i": 1, "status": "Val')
    got = signature.authenticode_many(files[:3])
    assert [got[p]["signed"] for p in files[:3]] == [False, None, False]


def test_a_powershell_that_never_works_is_given_up_on(files, monkeypatch):
    calls = _powershell(monkeypatch, files)
    got = signature.authenticode_many(files)
    assert {r["status"] for r in got.values()} == {"unanswered"}
    assert len(calls) <= 10


def test_the_whole_check_has_a_time_limit(files, monkeypatch):
    # one answer per call would otherwise keep a scan busy for hours
    clock = [0.0]
    monkeypatch.setattr(signature.time, "monotonic", lambda: clock[0])

    def one_answer(args, **kw):
        clock[0] += kw["timeout"]
        raise subprocess.TimeoutExpired(args, kw["timeout"],
                                        output=b'{"i": 0, "status": "Valid", "signer": ""}\r\n')
    monkeypatch.setattr(subprocess, "run", one_answer)
    signature.authenticode_many(files)
    assert clock[0] <= 6 * 60


def test_other_collectors_never_see_a_cut_off_answer(monkeypatch):
    # half a service list would read as services that were removed
    from spyscan import powershell

    def cut_off(args, **kw):
        raise subprocess.TimeoutExpired(args, 1, output=b"Name\r\nhalf")
    monkeypatch.setattr(subprocess, "run", cut_off)
    assert powershell.run("x") == b""


def _drivers(files):
    return [Fact("drivers", f"drivers::{i}", "driver", f"driver: {i}",
                 {"module": str(i), "path": p, "from_temp": False}) for i, p in enumerate(files)]


def test_the_user_is_told_what_stayed_unchecked(files, monkeypatch, capsys):
    _powershell(monkeypatch, [files[1]])
    log = []
    found = build_findings([], _drivers(files[:3]), IOCMatcher(), allowlist=Allowlist(),
                           first_look=True, log=log.append)
    assert service._summary(found)["unchecked"] == 1
    assert any("1 file" in line for line in log)
    page = render_html(found, {})
    assert "driver: 1" in page and "gave no answer" in page
    held = next(f for f in found if f.fact.label == "driver: 1")
    assert any("signature check" in r for r in held.reasons)
    from spyscan import cli
    cli._print_result({"findings": found, "summary": service._summary(found),
                       "report_html_path": "x"})
    assert "gave no answer" in capsys.readouterr().out


def test_a_check_that_fails_as_a_whole_is_not_silent(files, monkeypatch):
    def broken(paths):
        raise RuntimeError("boom")
    monkeypatch.setattr(signature, "authenticode_many", broken)
    found = build_findings([], _drivers(files[:3]), IOCMatcher(), allowlist=Allowlist(),
                           first_look=True, log=lambda *a: None)
    assert service._summary(found)["unchecked"] == 3


def test_nothing_is_said_when_every_file_answered(files, monkeypatch):
    _powershell(monkeypatch, [])
    found = build_findings([], _drivers(files[:3]), IOCMatcher(), allowlist=Allowlist(),
                           first_look=True, log=lambda *a: None)
    assert service._summary(found)["unchecked"] == 0
    assert "gave no answer" not in render_html(found, {})
