"""The file named by the text up to the first '.exe' is always among the files that
are checked, whatever else the command can mean and whatever lies in the way. The
search on the disk could leave it out: 'update manager.exe -k', its folder on PATH,
was looked up as 'update', and the unsigned program behind it was never checked."""
import ntpath
import os

import pytest

from test_every_kind_shows_its_payload import SILENT, _named_apart
from test_floor_judged_file import MS, UNKNOWN, UNSIGNED, _facts, _look, windows  # noqa: F401
from spyscan.allowlist import Allowlist
from spyscan.collectors.autostart_native import _parse_winlogon
from spyscan.collectors.base import first_exe
from spyscan.enrich import signature
from spyscan.pipeline import _files_for
from spyscan.score import Bucket

OTHER = {"signed": True, "verified": True, "trusted_ms": False, "signer": "CN=Blue Company"}
IN_THE_WAY = {"held": SILENT, "unknown": UNKNOWN, "other company": OTHER, "microsoft": MS,
              "unsigned": UNSIGNED}


def _every_kind(command):
    facts = _facts(command) + _named_apart("", command) + _parse_winlogon([("HKCU", "Shell", command)])[:1]     # a comma starts the next one
    for f in facts:
        f.attrs["from_temp"] = False
    return facts


@pytest.fixture
def tools(windows, tmp_path, monkeypatch):  # noqa: F811
    """A folder on PATH."""
    folder = tmp_path / "Tools"
    folder.mkdir()
    monkeypatch.setenv("PATH", str(folder))
    return folder


def _verdicts(real, verdict, way):
    return lambda p: dict(verdict if p.lower() == str(real).lower() else way)


@pytest.mark.parametrize("way", IN_THE_WAY)
@pytest.mark.parametrize("name,beside", [
    ("update manager.exe", None), ("remote help.exe", None),
    ("blue helper.exe", "blue"), ("blue helper.exe", "blue.exe"), ("a b c.exe", "a b.exe")])
def test_a_bare_name_with_a_blank(tools, name, beside, way):
    real = tools / name
    real.write_bytes(b"MZ")
    if beside:
        (tools / beside).write_bytes(b"MZ")
    for fact in _every_kind(name + " -k"):
        for first in (True, False):
            found = _look(fact, _verdicts(real, UNSIGNED, IN_THE_WAY[way]), first_look=first)
            assert found.fact.attrs["signed"] is False, (fact.kind, first)
            assert found.bucket == Bucket.REVIEW, (fact.kind, first, found.reasons)
            found = _look(fact, _verdicts(real, OTHER, IN_THE_WAY[way]), first_look=first,
                          defender=lambda p: {"defender_hit": p.lower() == str(real).lower(), "threat": "x"})
            assert found.bucket in (Bucket.ALERT, Bucket.REVIEW) and found.fact.attrs["defender_hit"]


def test_the_parts_of_a_winlogon_value_are_read_one_by_one(tmp_path, monkeypatch):
    # they are kept as 'x.exe; x.exe /b', and a file may be called 'x.exe;'
    exe = tmp_path / "blue.exe"
    exe.write_bytes(b"MZ")
    (tmp_path / "blue.exe;").write_bytes(b"MZ")
    (tmp_path / "remote help.exe").write_bytes(b"MZ")
    monkeypatch.setenv("PATH", str(tmp_path))
    for value, real in ((f"{exe},{exe} /b", exe), ("remote,remote help.exe", tmp_path / "remote help.exe")):
        for fact in _parse_winlogon([("HKCU", "Shell", value)]):
            fact.attrs["from_temp"] = False
            found = _look(fact, _verdicts(real, UNSIGNED, SILENT), first_look=True)
            assert (found.bucket, found.fact.attrs["signed"]) == (Bucket.REVIEW, False)


def test_a_slow_search_does_not_drop_it(tmp_path, monkeypatch):
    exe = tmp_path / "Blue Big Box One" / "agent.exe"
    exe.parent.mkdir()
    exe.write_bytes(b"MZ")
    clock = iter(range(0, 100000, 15))
    monkeypatch.setattr(signature.time, "monotonic", lambda: next(clock))
    for fact in _every_kind(f"{exe} -k"):
        found = _look(fact, _verdicts(exe, UNSIGNED, UNKNOWN), first_look=True)
        assert found.bucket == Bucket.REVIEW, fact.kind


@pytest.mark.parametrize("vouched", [MS, OTHER], ids=["microsoft", "a signer the user trusts"])
def test_one_files_signer_does_not_vouch_for_another_file(windows, tmp_path, monkeypatch, vouched):  # noqa: F811
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "Program Files"))
    exe = tmp_path / "Program Files" / "Blue Agent" / "agent.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"MZ")
    (tmp_path / "Program Files" / "Blue.exe").write_bytes(b"MZ")
    rules = Allowlist(signers=["Blue Company"])
    third = {**OTHER, "signer": "CN=Someone Else"}
    for fact in _every_kind(f"{exe} -k"):
        found = _look(fact, _verdicts(exe, third, vouched), allowlist=rules)
        assert found.fact.attrs["signer"] == "CN=Someone Else"
        assert found.bucket == Bucket.REVIEW and not found.fact.attrs.get("allowlisted")
        if vouched is OTHER:
            both = _look(fact, lambda p: dict(vouched), allowlist=rules)
            assert both.fact.attrs.get("allowlisted")


def test_defender_is_given_it_between_two_other_files(tmp_path):
    exe = tmp_path / "Blue Agent" / "agent.exe"
    exe.parent.mkdir()
    for p in (exe, tmp_path / "Blue.exe", tmp_path / "Blue Agent" / "agent.exe -k run"):
        p.write_bytes(b"MZ")
    asked = []

    def defender(p):
        asked.append(p)
        return {"defender_hit": p == str(exe), "threat": "x"}
    for fact in _every_kind(f"{exe} -k run"):
        asked.clear()
        found = _look(fact, lambda p: dict(UNSIGNED if p.endswith("run") else MS), defender=defender)
        assert asked[0] == str(tmp_path / "Blue.exe") and found.fact.attrs["defender_hit"]


@pytest.mark.parametrize("quote", ["", '"'])
@pytest.mark.parametrize("args", ["", " -k", " a b.exe", ",x", " /c other.exe"])
@pytest.mark.parametrize("name", ["agent.exe", "update manager.exe", "cmd tool.exe", "a.b c.exe", "Agent.EXE"])
@pytest.mark.parametrize("folder", ["", "Tools\\", "Tools\\Update Box v1.2\\"])
def test_it_is_in_the_list_for_every_command(tools, folder, name, args, quote):
    base = tools.parent / folder if folder else tools
    base.mkdir(exist_ok=True)
    (base / name).write_bytes(b"MZ")
    for other in ("Tools\\Update", "Tools\\update", "Tools\\cmd", "Tools\\a.b"):
        (tools.parent / other).write_bytes(b"MZ")
    program = f"{base}\\{name}" if folder else name
    command = quote + program + quote + args
    if args == ",x" and quote:
        command = quote + program + quote
    real = ntpath.normpath(str(base / name)).lower()
    assert ntpath.basename(first_exe(command)).lower() == name.lower()
    for fact in _every_kind(command):
        assert real in [os.path.normpath(p).lower() for p in _files_for(fact)], (fact.kind, command)
