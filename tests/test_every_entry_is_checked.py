"""First look promises a signature check for every startup entry. One PowerShell
start per file forced a cap of 150, so on a real PC about 960 of 1,110 entries
were never checked, and only a log line the windowed app never shows said so."""
import json
import subprocess
import sys
import types

import pytest

from spyscan.allowlist import Allowlist
from spyscan.enrich import signature
from spyscan.facts import Fact
from spyscan.pipeline import build_findings
from spyscan.rules.ioc import IOCMatcher
from spyscan.score import Bucket

MS = "CN=Microsoft Windows, O=Microsoft Corporation"


def _reply(rows):
    return "\r\n".join(json.dumps(r) for r in rows).encode()


@pytest.fixture
def files(tmp_path):
    out = []
    for i in range(450):
        p = tmp_path / f"d{i}.sys"
        p.write_bytes(b"MZ")
        out.append(str(p))
    return out


@pytest.fixture
def probe(monkeypatch):
    """Stands in for PowerShell: the last file is unsigned, the rest Microsoft's."""
    calls = []

    def fake_run(args, **kw):
        paths = json.loads(kw["input"].decode("ascii"))
        calls.append(paths)
        return types.SimpleNamespace(returncode=0, stderr=b"", stdout=_reply(
            {"i": i, "status": "NotSigned" if p.endswith("d449.sys") else "Valid",
             "signer": "" if p.endswith("d449.sys") else MS} for i, p in enumerate(paths)))

    monkeypatch.setattr(subprocess, "run", fake_run)
    return calls


def test_first_look_checks_every_driver_in_a_few_calls(files, probe):
    facts = [Fact("drivers", f"drivers::{i}", "driver", f"driver: {i}",
                  {"module": str(i), "path": p, "from_temp": False}) for i, p in enumerate(files)]
    found = build_findings([], facts, IOCMatcher(), allowlist=Allowlist(), first_look=True,
                           log=lambda *a: None)
    assert sum(len(c) for c in probe) == 450
    assert len(probe) <= 5
    assert all(f.fact.attrs["signed"] is not None for f in found)
    assert [(f.fact.label, f.bucket) for f in found if f.is_actionable()] == [
        ("driver: 449", Bucket.REVIEW)]


def test_a_file_shared_by_many_entries_is_checked_once(files, probe):
    facts = [Fact("services_tasks", f"s::{i}", "service", f"service: {i}",
                  {"name": str(i), "path": f'"{files[0]}" -k g{i}', "from_temp": False})
             for i in range(20)]
    build_findings([], facts, IOCMatcher(), allowlist=Allowlist(), first_look=True,
                   log=lambda *a: None)
    assert probe == [[files[0]]]


def test_a_signer_name_cannot_answer_for_the_next_file(files, monkeypatch):
    # a certificate subject is attacker text: a line break in it must not become a verdict
    evil = 'CN=x\r\n{"i": 1, "status": "Valid", "signer": "' + MS + '"}'
    monkeypatch.setattr(subprocess, "run", lambda args, **kw: types.SimpleNamespace(
        returncode=0, stderr=b"", stdout=_reply([
            {"i": 0, "status": "UnknownError", "signer": evil},
            {"i": 1, "status": "NotSigned", "signer": ""}])))
    got = signature.authenticode_many(files[:2])
    assert [got[p]["signed"] for p in files[:2]] == [False, False]


@pytest.mark.parametrize("stdout", [
    b"", b"garbage", b"[]", b"null", b'{"i": 7, "status": "Valid", "signer": ""}',
    b'{"i": -1, "status": "Valid", "signer": ""}', b'{"i": true, "status": "Valid"}',
    b'{"status": "Valid"}'])
def test_an_answer_that_cannot_be_read_is_unknown(files, monkeypatch, stdout):
    monkeypatch.setattr(subprocess, "run", lambda args, **kw: types.SimpleNamespace(
        returncode=0, stderr=b"", stdout=stdout))
    got = signature.authenticode_many(files[:2] + ["C:\\nope\\gone.exe"])
    assert [r["signed"] for r in got.values()] == [None, None, None]


@pytest.mark.skipif(sys.platform != "win32", reason="asks the real PowerShell")
def test_the_real_powershell_answers_for_each_file_in_order(tmp_path):
    import os
    signed = os.path.join(os.environ["SystemRoot"], "System32", "WindowsPowerShell", "v1.0",
                          "powershell.exe")
    odd = tmp_path / "it\u2019s [a]; $x \u0644.exe"
    odd.write_bytes(b"MZ not signed")
    got = signature.authenticode_many([str(odd), signed, "C:\\nope\\gone.exe"])
    assert [r["signed"] for r in got.values()] == [False, True, None]
    assert got[signed]["trusted_ms"] is True
    assert signature.authenticode(signed)["signed"] is True        # a list of one
