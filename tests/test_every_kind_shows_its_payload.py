"""However an entry spells a script host, and whatever kind of entry it is, a first
look shows what the host is handed. A command nobody can read is shown too: 'INFO,
its command line cannot be read' is a line the user never sees."""
import ntpath
import os

import pytest

from test_floor_judged_file import MS, UNKNOWN, UNSIGNED, _facts, _look, windows  # noqa: F401
from spyscan.collectors import autoruns
from spyscan.collectors.autostart_native import _parse_wmi
from spyscan.enrich import signature
from spyscan.score import Bucket

SILENT = {**UNKNOWN, "status": signature.UNANSWERED}
SPELLINGS = ["{0}\\{1}", "{0}\\..\\System32\\{1}", "{0}\\.\\{1}", "{0}\\\\{1}",
             "%windir%\\System32\\..\\System32\\{1}", "\\\\?\\{0}\\{1}"]
# the last two carry the host's own name
PAYLOADS = ["/c C:\\ProgramData\\n1.exe", "/c \\ProgramData\\n1.exe", "https://example.invalid/x.hta",
            "/c C:\\ProgramData\\{1}.exe", "/c \\ProgramData\\{1}.exe"]


def _named_apart(image, command):
    """The entries that name their program beside the command."""
    q = command.replace('"', '""')
    facts = _parse_wmi({"cmdline": f'Name,ExecutablePath,CommandLineTemplate\r\n'
                                   f'x,"{image}","{q}"'.encode()})
    facts += autoruns.parse(f'Entry Location,Entry,Image Path,Launch String,Signer\r\n'
                            f'Tasks,x,"{image}","{q}",(Verified) Microsoft Windows'.encode())
    # autorunsc often leaves Image Path blank: then only the command names the program
    facts += autoruns.parse(f'Entry Location,Entry,Image Path,Launch String,Signer\r\n'
                            f'Tasks,y,,"{q}",(Verified) Microsoft Windows'.encode())
    assert len(facts) == 3
    for f in facts:
        f.attrs["from_temp"] = False        # the stand-in Windows folder is under Temp
    return facts


@pytest.mark.parametrize("verdict", [MS, UNKNOWN, SILENT], ids=["microsoft", "unknown", "no answer"])
@pytest.mark.parametrize("ext", ["", ".exe"])
@pytest.mark.parametrize("payload", PAYLOADS)
@pytest.mark.parametrize("spelled", SPELLINGS)
@pytest.mark.parametrize("host", ["cmd", "rundll32"])
def test_the_payload_is_seen(windows, host, spelled, payload, ext, verdict):
    command = spelled.format(windows, host + ext) + " " + payload.format(windows, host)
    for fact in _facts(command) + _named_apart(f"{windows}\\{host}.exe", command):
        for first in (True, False):
            found = _look(fact, lambda p: dict(verdict), first_look=first)
            assert not found.fact.attrs.get("allowlisted"), (fact.collector, fact.kind, command)
            assert found.bucket == Bucket.REVIEW, (fact.collector, fact.kind, found.reasons)
            if first:
                assert found.fact.attrs.get("script_payload"), (fact.collector, fact.kind, command)


def test_a_bare_host_named_apart_keeps_the_floor(windows):
    for fact in _named_apart(f"{windows}\\cmd.exe", f"{windows}\\cmd.exe"):
        assert _look(fact, lambda p: dict(MS), first_look=True).fact.attrs.get("allowlisted")


def test_a_microsoft_program_whose_command_cannot_be_read_is_shown(windows):
    for fact in _facts(f"{windows}\\..\\System32\\sc.exe start x"):
        found = _look(fact, lambda p: dict(MS), first_look=True)
        assert found.bucket == Bucket.REVIEW
        assert "cannot be read" in " ".join(found.reasons)


@pytest.mark.parametrize("state", ["held open", "cannot be opened", "unsigned", "microsoft"])
@pytest.mark.parametrize("ext", ["", ".exe"])
@pytest.mark.parametrize("host,args", [
    ("cmd", "/c \\ProgramData\\n1.bat"), ("cmd", "/c \\ProgramData\\n1\\cmd.exe"),
    ("wscript", "\\Users\\Public\\n1.vbs"), ("rundll32", "\\\\srv\\share\\n1.dll,Go"),
    ("WindowsPowerShell\\v1.0\\powershell", "-w hidden -enc AAAA")])
def test_a_file_in_the_way_hides_nothing(windows, monkeypatch, host, args, ext, state):
    # the whole command can be read as one path, and somebody put a file there
    command = f"{windows}\\{host}{ext} {args}"
    program = f"{windows}\\{host}.exe"
    real = os.stat

    def in_the_way(p):
        return ntpath.normpath(str(p)).lower() == ntpath.normpath(command).lower()

    def stat(p, *a, **k):
        if not in_the_way(p):
            return real(p, *a, **k)
        if state == "cannot be opened":
            raise OSError(22, "the name of the file cannot be resolved", str(p), 1921)
        return real(program, *a, **k)
    facts = _facts(command) + _named_apart("", command) + _named_apart(program, command)
    before = [_look(f, lambda p: dict(MS), first_look=True).score for f in facts]
    monkeypatch.setattr(os, "stat", stat)
    assert len(signature.program_files(command)) == 2
    other = {"held open": SILENT, "unsigned": UNSIGNED, "microsoft": MS}.get(state, UNKNOWN)
    for fact, was in zip(facts, before):
        found = _look(fact, lambda p: dict(other if in_the_way(p) else MS), first_look=True)
        assert found.fact.attrs.get("script_payload"), (fact.collector, fact.kind, found.reasons)
        assert found.bucket == Bucket.REVIEW and found.score >= was


def _boxed(tmp_path, beside):
    box = tmp_path / "Update Manager"
    box.mkdir()
    (box / "agent.exe").write_bytes(b"MZ")
    (box / beside).write_text("a plain note")
    return str(box / "agent.exe"), str(box / beside)


@pytest.mark.parametrize("blocked", [False, True])
@pytest.mark.parametrize("which", [0, 1, 2])
def test_defender_sees_the_file_windows_starts(tmp_path, monkeypatch, blocked, which):
    exe, note = _boxed(tmp_path, "agent.exe -k run")
    if blocked:                                  # a junction to itself: cannot be opened
        real = os.stat

        def stat(p, *a, **k):
            if str(p).startswith(note):
                raise OSError(22, "the name of the file cannot be resolved", str(p), 1921)
            return real(p, *a, **k)
        monkeypatch.setattr(os, "stat", stat)
    asked = []

    def defender(p):
        asked.append(p)
        return {"defender_hit": p == exe, "threat": "x"}
    signed = {**MS, "trusted_ms": False, "signer": "Some Company"}
    found = _look(_facts(exe + " -k run")[which],
                  lambda p: dict(signed if p == exe else SILENT if blocked else UNSIGNED),
                  defender=defender)
    assert asked[0] == exe and found.fact.attrs["defender_hit"]
    assert found.bucket == Bucket.ALERT


def test_an_entry_with_several_files_costs_one_of_defenders_turns(tmp_path):
    from spyscan.allowlist import Allowlist
    from spyscan.pipeline import build_findings
    from spyscan.rules.ioc import IOCMatcher
    first, _ = _boxed(tmp_path, "agent.exe -k run")
    other = tmp_path / "other.exe"
    other.write_bytes(b"MZ")
    asked, said = [], []

    def defender(p):
        asked.append(p)
        return {"defender_hit": p == str(other), "threat": "x"}
    facts = [_facts(first + " -k run")[0], _facts(str(other))[1], _facts(str(other))[2]]
    found = build_findings([], facts, IOCMatcher(), allowlist=Allowlist(), defender=defender,
                           signer=lambda p: dict(UNSIGNED), defender_max=2, log=said.append)
    assert len(asked) == 3 and sum(bool(f.fact.attrs.get("defender_hit")) for f in found) == 1
    assert any("skipped 1" in s for s in said)
