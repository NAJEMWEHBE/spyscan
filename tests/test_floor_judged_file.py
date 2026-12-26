"""The Microsoft floor and the signature check must agree on where the program ends.
The check finds the file on the disk ('...\\System32\\cmd' -> cmd.exe), so the floor
has to cut the command at that same file: read from the text alone,
'C:\\Windows\\System32\\cmd /c \\x\\evil.exe' was one long program with no arguments,
and the payload was called known good."""
import os

import pytest

from spyscan.allowlist import Allowlist
from spyscan.collectors.autostart_native import _parse_run
from spyscan.collectors.services_tasks import _parse_services, _parse_tasks
from spyscan.enrich import hashing, signature
from spyscan.enrich.signature import program_files
from spyscan.pipeline import build_findings
from spyscan.rules.ioc import IOCMatcher
from spyscan.score import Bucket

MS = {"signed": True, "verified": True, "trusted_ms": True, "signer": "Microsoft Windows"}
UNSIGNED = {"signed": False, "verified": False, "trusted_ms": False, "signer": ""}
UNKNOWN = {"signed": None, "verified": None, "trusted_ms": False, "signer": ""}
HOSTS = ["cmd", "rundll32", "mshta", "wscript", "regsvr32", "WindowsPowerShell\\v1.0\\powershell"]
PAYLOADS = ["/c \\ProgramData\\evil.exe", "\\ProgramData\\e.dll,Go x.exe", "-enc AAAA x.exe",
            "spool\\drivers\\color\\evil.vbs x.exe", "/c C:\\ProgramData\\evil.exe",
            "/c \\ProgramData\\evil.bat", "x\\evil.exe"]


@pytest.fixture
def windows(tmp_path, monkeypatch):
    root = tmp_path / "Windows"
    for name in HOSTS + ["svchost", "sc"]:
        p = root / "System32" / (name + ".exe")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"MZ")
    for key in ("SystemRoot", "windir"):
        monkeypatch.setenv(key, str(root))
    monkeypatch.setenv("SystemDrive", os.path.splitdrive(str(tmp_path))[0])
    monkeypatch.setenv("PATH", str(root / "System32"))
    return str(root / "System32")


def _facts(cmd):
    quoted = cmd.replace('"', '""')
    facts = [
        _parse_run([("HKCU", "native", "Run", "x", cmd)])[0],
        _parse_services(f'Name,DisplayName,PathName,StartMode,State,StartName,ServiceType\r\n'
                        f'x,x,"{quoted}",Auto,Running,LocalSystem,Own'.encode())[0],
        _parse_tasks(f'TaskName,Task To Run\r\n\\x,"{quoted}"'.encode())[0]]
    for f in facts:
        f.attrs["from_temp"] = False      # the stand-in Windows folder is under Temp
    return facts


def _look(fact, signer, first_look=False, **kw):
    return build_findings([], [fact], IOCMatcher(), allowlist=kw.pop("allowlist", Allowlist()),
                          first_look=first_look, signer=signer, log=lambda *a: None, **kw)[0]


@pytest.mark.parametrize("payload", PAYLOADS)
@pytest.mark.parametrize("ext", ["", ".exe"])
@pytest.mark.parametrize("host", HOSTS)
@pytest.mark.parametrize("where", ["full", "variable", "slashes"])
def test_no_host_with_something_to_run_gets_the_floor(windows, host, ext, payload, where):
    program = {"full": f"{windows}\\{host}", "variable": f"%windir%\\System32\\{host}",
               "slashes": f"{windows}\\{host}".replace("\\", "/")}[where] + ext
    for fact in _facts(f"{program} {payload}"):
        found = _look(fact, lambda p: dict(MS))
        assert not found.fact.attrs.get("allowlisted"), (fact.kind, found.reasons)
        assert found.bucket == Bucket.REVIEW


def test_first_look_sees_the_payload_of_a_host_without_its_ending(windows):
    for fact in _facts(f"{windows}\\cmd /c \\ProgramData\\evil.exe"):
        found = _look(fact, lambda p: dict(MS), first_look=True)
        assert found.bucket == Bucket.REVIEW, found.reasons


@pytest.mark.parametrize("cmd", ["{0}\\svchost.exe -k netsvcs", "{0}\\svchost -k netsvcs",
                                 '"{0}\\svchost.exe" -k netsvcs', "%windir%\\System32\\sc.exe",
                                 "{0}\\cmd.exe", "{0}\\cmd"])
def test_ordinary_commands_keep_the_floor(windows, cmd):
    for fact in _facts(cmd.format(windows)):
        found = _look(fact, lambda p: dict(MS))
        assert found.fact.attrs.get("allowlisted"), (fact.kind, found.reasons)


@pytest.mark.parametrize("ext", ["", ".exe"])
@pytest.mark.parametrize("where", ["{0}\\..\\System32", "{0}\\.", "%windir%\\.\\System32",
                                   "%windir%\\System32\\..\\System32"])
@pytest.mark.parametrize("host,args", [
    ("cmd", "/c C:\\ProgramData\\evil.exe"), ("rundll32", "C:\\ProgramData\\evil.dll,Go"),
    ("mshta", "https://example.invalid/x.hta"),
    ("WindowsPowerShell\\v1.0\\powershell", "-w hidden -enc AAAA")])
def test_dots_in_the_path_do_not_hide_the_payload(windows, where, host, ext, args):
    # Windows runs '...\\System32\\..\\System32\\cmd.exe': no floor, and still a host
    for fact in _facts(f"{where.format(windows)}\\{host}{ext} {args}"):
        found = _look(fact, lambda p: dict(MS), first_look=True)
        assert found.fact.attrs.get("script_payload"), (fact.kind, found.reasons)
        assert found.bucket == Bucket.REVIEW


def test_dots_in_a_shortcuts_target_do_not_hide_the_payload(windows):
    from spyscan.collectors.autostart_native import _parse_startup
    fact = _parse_startup([("user", "C:\\S", "a.lnk", "C:\\S\\a.lnk",
                            f"{windows}\\..\\System32\\cmd.exe", "/c C:\\ProgramData\\evil.exe")])[0]
    fact.attrs["from_temp"] = False
    assert _look(fact, lambda p: dict(MS), first_look=True).bucket == Bucket.REVIEW


@pytest.mark.parametrize("ext", ["", ".exe"])
def test_the_arguments_are_kept_as_written(windows, ext):
    # '//B' is an option of wscript, not a network path
    for fact in _facts(f'{windows}\\wscript{ext} //B "F:\\tools\\start.vbs"'):
        found = _look(fact, lambda p: dict(MS), first_look=True)
        assert not found.fact.attrs.get("script_payload"), fact.kind
        assert not found.fact.attrs.get("allowlisted")


@pytest.mark.parametrize("prefix", ["\\??\\", "\\\\?\\"])
def test_a_driver_spelled_the_kernels_way_is_checked(tmp_path, monkeypatch, prefix):
    # PowerShell cannot open '\\??\\C:\\x.sys', so these drivers were never checked
    sys_file = tmp_path / "x y.sys"
    sys_file.write_bytes(b"MZ")
    asked = []
    monkeypatch.setattr(signature.powershell, "run", lambda script, data, **k: asked.extend(data) or b"")
    signature.authenticode(prefix + str(sys_file))
    assert asked == [str(sys_file)]
    assert program_files(prefix + str(sys_file) + " -k") == [str(sys_file)]
    fact = _facts(prefix + str(sys_file))[1]
    assert _look(fact, lambda p: dict(MS)).fact.attrs["signed_image"] == str(sys_file)


@pytest.mark.parametrize("prefix", ["\\??\\", "\\\\?\\"])
def test_the_kernels_spelling_changes_nothing_about_the_floor(windows, prefix):
    for cmd, floored in (("svchost.exe -k netsvcs", True), ("cmd /c \\x\\evil.exe", False)):
        found = _look(_facts(f"{prefix}{windows}\\{cmd}")[1], lambda p: dict(MS))
        assert bool(found.fact.attrs.get("allowlisted")) is floored, (cmd, found.reasons)


# ---------------------------------------------------------------- places in the way

def _update_manager(tmp_path):
    (tmp_path / "Update Manager").mkdir()
    exe = tmp_path / "Update Manager" / "a.exe"
    exe.write_bytes(b"MZ")
    return str(exe)


def _unreadable(monkeypatch, ending):
    real = os.stat

    def stat(p, *a, **k):
        if str(p).endswith(ending):
            raise OSError(22, "the name of the file cannot be resolved", str(p), 1921)
        return real(p, *a, **k)
    monkeypatch.setattr(os, "stat", stat)


def test_a_place_that_cannot_be_opened_does_not_hide_the_program(tmp_path, monkeypatch):
    # a junction that points at itself, which any user can make; Windows walks past it
    exe = _update_manager(tmp_path)
    _unreadable(monkeypatch, "Update")
    assert program_files(exe) == [str(tmp_path / "Update"), exe]
    for fact in _facts(exe):
        found = _look(fact, lambda p: dict(UNSIGNED if p == exe else UNKNOWN), first_look=True)
        assert (found.bucket, found.fact.attrs["signed"]) == (Bucket.REVIEW, False)


def test_a_place_that_cannot_be_opened_is_named_as_unchecked(tmp_path, monkeypatch):
    exe = _update_manager(tmp_path)
    _unreadable(monkeypatch, "Update")
    got = signature.authenticode_many([str(tmp_path / "Update")])
    assert got[str(tmp_path / "Update")]["status"] == signature.UNANSWERED
    # and it is mentioned even when another candidate decides the verdict
    held = {**UNKNOWN, "status": signature.UNANSWERED}
    found = _look(_facts(exe)[1], lambda p: dict(UNSIGNED if p == exe else held))
    assert found.fact.attrs["signed"] is False
    assert found.fact.attrs["signature_unanswered"] is True


def test_the_search_for_a_program_has_a_time_limit(tmp_path, monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(signature.time, "monotonic", lambda: clock[0])

    def slow(p, *a, **k):
        clock[0] += 5
        raise OSError(22, "network", str(p), 64)
    monkeypatch.setattr(os, "stat", slow)
    assert program_files("\\\\gone\\share " + "x " * 200)
    assert clock[0] <= 30


def test_a_file_that_cannot_be_opened_is_unchecked_not_silent(tmp_path, monkeypatch):
    exe = _update_manager(tmp_path)
    monkeypatch.setattr(signature.powershell, "run",
                        lambda *a, **k: b'{"i": 0, "status": "", "signer": ""}')
    assert signature.authenticode(exe)["status"] == signature.UNANSWERED


def test_defender_looks_at_every_file_the_command_can_start(tmp_path):
    exe = _update_manager(tmp_path)
    (tmp_path / "Update").write_bytes(b"junk")
    asked = []

    def defender(p):
        asked.append(p)
        return {"defender_hit": p == exe, "threat": "x" if p == exe else ""}
    found = _look(_facts(exe)[0], lambda p: dict(UNSIGNED), defender=defender)
    assert asked == [str(tmp_path / "Update"), exe]
    assert found.bucket == Bucket.ALERT


def test_places_in_the_way_do_not_use_up_defenders_scans(tmp_path, monkeypatch):
    folder = tmp_path / "a b c d e f"
    folder.mkdir()
    exe = folder / "evil.exe"
    exe.write_bytes(b"MZ")
    real = os.stat

    def stat(p, *a, **k):
        if str(p).startswith(str(tmp_path / "a")) and not str(p).startswith(str(folder)):
            raise OSError(22, "the name of the file cannot be resolved", str(p), 1921)
        return real(p, *a, **k)
    monkeypatch.setattr(os, "stat", stat)
    asked = []

    def defender(p):
        asked.append(p)
        return {"defender_hit": p == str(exe), "threat": "x"}
    for verdict in (UNSIGNED, MS):
        asked.clear()
        found = _look(_facts(str(exe))[1], lambda p: dict(verdict if p == str(exe) else UNKNOWN),
                      defender=defender, defender_max=1)
        assert asked == [str(exe)] and found.fact.attrs["defender_hit"]


def test_one_known_hash_does_not_vouch_for_the_other_file(tmp_path):
    exe = _update_manager(tmp_path)
    (tmp_path / "Update").write_bytes(b"junk")
    junk, real = hashing.sha256(str(tmp_path / "Update")), hashing.sha256(exe)
    for known, ok in (([junk], False), ([real], False), ([junk, real], True)):
        found = _look(_facts(exe)[0], lambda p: dict(UNSIGNED), allowlist=Allowlist(sha256=known))
        assert bool(found.fact.attrs.get("allowlisted")) is ok
