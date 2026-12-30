"""Four ways a spy program could hide from spyscan, or have it start a planted tool."""
import os
import shutil
from pathlib import Path

import pytest

from spyscan.allowlist import Allowlist
from spyscan.collectors import autoruns, services_tasks
from spyscan.collectors import autostart_native as native
from spyscan.collectors.base import ScanContext
from spyscan.enrich import signature
from spyscan.pipeline import build_findings
from spyscan.rules.ioc import IOCMatcher

MS = {"signed": True, "verified": True, "trusted_ms": True, "status": "Valid",
      "signer": "CN=Microsoft Windows"}
PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
windows = pytest.mark.skipif(os.name != "nt", reason="Windows files and signatures")


# 1. a path is judged as the file Windows would open
def test_only_percent_names_are_filled_in(monkeypatch, tmp_path):
    monkeypatch.setenv("SPYSCAN_X", "real")
    for folder in ("$SPYSCAN_X", "${SPYSCAN_X}", "real"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "a.exe").write_bytes(b"x")
    for folder in ("$SPYSCAN_X", "${SPYSCAN_X}"):
        p = str(tmp_path / folder / "a.exe")
        assert signature.resolve_image(p) == p
    assert Path(signature.resolve_image(str(tmp_path / "%SPYSCAN_X%" / "a.exe"))) == (
        tmp_path / "real" / "a.exe")
    assert signature.resolve_image(str(tmp_path / "%SPYSCAN_NOT_SET%" / "a.exe")) == ""


# 2. Microsoft's PowerShell does not vouch for the script it is handed
def _judge(command, *, task, first_look):
    if task:
        facts = services_tasks._parse_tasks(
            f'TaskName,Task To Run\r\n\\T,"{command}"\r\n'.encode())
    else:
        facts = services_tasks._parse_services(
            f'Name,DisplayName,PathName\r\nS,S,"{command}"\r\n'.encode())
    found, = build_findings([], facts, IOCMatcher([], []), signer=lambda p: MS,
                            allowlist=Allowlist(), log=lambda *a: None, first_look=first_look)
    return found


@pytest.mark.parametrize("task", [True, False], ids=["task", "service"])
@pytest.mark.parametrize("first_look", [True, False], ids=["first-look", "with-baseline"])
@pytest.mark.parametrize("args", [
    "-w hidden -c iex(gc x)", "-WindowStyle Hidden -File x.ps1", "/w hidden -f x.ps1",
    "-windowstyle:hidden -f x.ps1", "-enc SQBFAFgA", "-encod SQBFAFgA", "/e SQBFAFgA",
    r"-f C:\Users\Public\x.ps1"])
def test_a_hidden_script_is_shown(task, first_look, args):
    assert _judge(f"{PS} {args}", task=task, first_look=first_look).bucket == "REVIEW"


@pytest.mark.parametrize("command", [
    r"C:\Windows\System32\svchost.exe -k netsvcs -p", r"C:\Windows\System32\defrag.exe -c -h",
    PS])
def test_windows_own_programs_stay_known_good(command):
    for task in (True, False):
        found = _judge(command, task=task, first_look=False)
        assert found.score == 0 and found.fact.attrs["allowlisted"]


@pytest.mark.parametrize("command", [
    r"C:\Windows\System32\rundll32.exe C:\Windows\System32\x.dll,Run",
    PS + " -ExecutionPolicy Bypass -File C:\\Windows\\x.ps1"])
def test_windows_own_script_tasks_do_not_fill_a_first_look(command):
    assert _judge(command, task=True, first_look=True).bucket == "INFO"


# 3. autorunsc runs only if it is Microsoft's, from a copy nobody else can change
@pytest.fixture
def tool(tmp_path, monkeypatch):
    exe = tmp_path / "autorunsc64.exe"
    exe.write_bytes(b"planted")
    monkeypatch.setattr(autoruns, "_resolve_autorunsc", lambda: exe)
    return exe


def test_a_planted_autorunsc_is_not_started(tool, tmp_path, monkeypatch):
    monkeypatch.setattr(signature, "authenticode", lambda p: {"trusted_ms": False})
    monkeypatch.setattr(autoruns.subprocess, "run", lambda *a, **k: pytest.fail("it ran"))
    assert not autoruns.autorunsc_available()
    ctx = ScanContext(root=tmp_path, now=0.0)
    with pytest.raises(PermissionError):
        autoruns.AutorunsCollector().gather(ctx)
    assert len(ctx.problems) == 1 and str(tool) in ctx.problems[0]
    # and it does not switch off the built-in autostart check
    monkeypatch.setattr(native, "_gather_run", lambda *a: ["checked"])
    for part in ("_gather_winlogon", "_gather_startup", "_gather_wmi"):
        monkeypatch.setattr(native, part, lambda *a: [])
    assert native.gather()["run"] == ["checked"]


@windows
def test_the_file_that_was_checked_is_the_file_that_runs(tool, monkeypatch):
    seen = []

    def checked(path):
        seen.append(Path(path))
        return True

    def run(argv, **kw):
        exe = Path(argv[0])
        assert exe == seen[-1] and exe.parent != tool.parent
        for change in (lambda: exe.write_bytes(b"swapped"), exe.unlink,
                       lambda: exe.rename(exe.with_name("b.exe")),
                       lambda: exe.parent.rename(exe.parent.with_name("moved"))):
            with pytest.raises(PermissionError):
                change()
        assert exe.read_bytes() == b"planted"
        return type("R", (), {"stdout": b"ok"})
    monkeypatch.setattr(autoruns, "microsofts_own", checked)
    monkeypatch.setattr(autoruns.subprocess, "run", run)
    assert autoruns.gather() == b"ok"
    assert not seen[-1].parent.exists()                       # nothing left behind


@windows
def test_a_real_microsoft_program_passes_and_runs(tool):
    shutil.copyfile(Path(os.environ["SystemRoot"], "System32", "where.exe"), tool)
    assert autoruns.autorunsc_available()
    autoruns.gather()
    tool.write_bytes(tool.read_bytes()[:-1] + b"!")            # one byte changed
    assert not autoruns.autorunsc_available()
