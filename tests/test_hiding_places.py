"""Four ways a spy program could hide from spyscan, or have it start a planted tool."""
import os
import re
import shutil
from pathlib import Path

import pytest

from spyscan import powershell
from spyscan.allowlist import Allowlist
from spyscan.collectors import autoruns, services_tasks
from spyscan.collectors import autostart_native as native
from spyscan.collectors.base import ScanContext
from spyscan.enrich import signature
from spyscan.pipeline import build_findings
from spyscan.proc import is_admin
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


def test_a_folder_literally_named_like_a_variable(monkeypatch, tmp_path):
    monkeypatch.setenv("SPYSCAN_X", "real")
    (tmp_path / "%SPYSCAN_X%").mkdir()
    literal = tmp_path / "%SPYSCAN_X%" / "a.exe"
    literal.write_bytes(b"implant")
    assert signature.resolve_image(str(literal)) == str(literal)
    # a signed file where the filled-in name points: nobody can say which one runs
    (tmp_path / "real").mkdir()
    (tmp_path / "real" / "a.exe").write_bytes(b"signed")
    assert signature.resolve_image(str(literal)) == ""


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
    "-windowstyle:hidden -f x.ps1", "-w h -f x.ps1", "-nop -w hid -c iex(x)", "-w 1 -c iex(x)",
    "-ep bypass -w 'hidden' -f x.ps1", "-enc SQBFAFgA", "-encod SQBFAFgA", "/e SQBFAFgA",
    r"-f C:\Users\Public\x.ps1"])
def test_a_hidden_script_is_shown(task, first_look, args):
    assert _judge(f"{PS} {args}", task=task, first_look=first_look).bucket == "REVIEW"


@pytest.mark.parametrize("first_look", [True, False], ids=["first-look", "with-baseline"])
@pytest.mark.parametrize("command,names", [
    (r"%ComSpec% /c C:\Users\Public\x.bat", ["cmd"]),
    (r'""C:\Windows\System32\cmd.exe""/c C:\Users\Public\x.bat', ["cmd"]),
    (PS + " -w hidden -f x.ps1", []),
    (r"C:\Tools\updater.exe -w hidden -f x.ps1", ["powershell"]),       # a renamed copy
    (r"C:\Tools\updater.exe /c C:\Users\Public\x.bat", ["cmd"])])
def test_a_disguised_script_host_is_shown(monkeypatch, command, names, first_look):
    monkeypatch.setenv("ComSpec", r"C:\Windows\System32\cmd.exe")
    monkeypatch.setitem(MS, "file_names", names)
    assert _judge(command, task=True, first_look=first_look).bucket == "REVIEW"


@windows
def test_a_renamed_program_still_tells_its_name(tmp_path):
    system = Path(os.environ["SystemRoot"], "System32")
    for real, name in (("cmd.exe", "cmd"), ("rundll32.exe", "rundll32"),
                       (r"WindowsPowerShell\v1.0\powershell.exe", "powershell")):
        shutil.copyfile(system / real, tmp_path / "updater.exe")
        for path in (system / real, tmp_path / "updater.exe"):
            said = signature.authenticode(str(path))
            assert said["trusted_ms"] and name in said["file_names"], path


@pytest.mark.parametrize("command", [
    r"C:\Windows\System32\svchost.exe -k netsvcs -p", r"C:\Windows\System32\defrag.exe -c -h",
    PS])
def test_windows_own_programs_stay_known_good(command):
    for task in (True, False):
        found = _judge(command, task=task, first_look=False)
        assert found.score == 0 and found.fact.attrs["allowlisted"]


@pytest.mark.parametrize("args", [
    "/c powershell -w h -c iex(x)", "/c start /min pwsh.exe -nop -enc SQBFAFgA",
    r"/c C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -e SQBFAFgA"])
def test_a_hidden_script_started_through_cmd_is_shown(args):
    found = _judge(rf"C:\Windows\System32\cmd.exe {args}", task=True, first_look=True)
    assert found.bucket == "REVIEW"


@pytest.mark.parametrize("command", [
    r"C:\Windows\System32\cmd.exe /e:on /c C:\Windows\x.cmd",
    r"C:\Windows\System32\cscript.exe /e:vbscript C:\Windows\x.txt",
    PS + r" -NoProfile -File C:\Windows\x.ps1 /env prod -w 1",         # the script's own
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


@pytest.mark.parametrize("said", [
    {"trusted_ms": False, "file_names": ["sysinternals autoruns"]},
    {"trusted_ms": True, "file_names": ["cmd"]},              # cmd.exe under its name
    {"trusted_ms": True}])
def test_a_planted_autorunsc_is_not_started(tool, tmp_path, monkeypatch, said):
    monkeypatch.setattr(signature, "authenticode", lambda p: said)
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


def test_the_real_autorunsc_is_accepted(tool, monkeypatch):
    monkeypatch.setattr(signature, "authenticode", lambda p: {
        "trusted_ms": True, "file_names": ["sysinternals autoruns", "autoruns"]})
    assert autoruns.autorunsc_available()
    monkeypatch.setattr(autoruns, "_SIZE_LIMIT", 3)            # smaller than the file
    assert not autoruns.autorunsc_available()
    with pytest.raises(PermissionError):
        autoruns.gather()


@windows
def test_another_microsoft_program_under_its_name_is_refused(tool):
    shutil.copyfile(Path(os.environ["SystemRoot"], "System32", "cmd.exe"), tool)
    assert signature.authenticode(str(tool))["trusted_ms"]
    assert not autoruns.autorunsc_available()
    with pytest.raises(PermissionError):
        autoruns.gather()


@windows
@pytest.mark.parametrize("admin", [True, False])
def test_an_elevated_scan_keeps_its_copy_where_only_administrators_write(monkeypatch, admin):
    monkeypatch.setattr(autoruns, "is_admin", lambda: admin)
    made = []
    monkeypatch.setattr(autoruns, "_admin_folder", lambda: made.append(1) or _Folder())
    with autoruns._private_folder():
        pass
    assert bool(made) is admin


class _Folder:
    def __enter__(self):
        return "x"

    def __exit__(self, *e):
        pass


@pytest.mark.skipif(os.name != "nt" or not is_admin(), reason="needs administrator rights")
def test_only_administrators_can_write_beside_the_copy():
    with autoruns._admin_folder() as folder:
        (Path(folder) / "a.exe").write_bytes(b"x")
        assert Path(folder).parent == Path(os.environ["ProgramFiles"])
        for path in (folder, str(Path(folder) / "a.exe")):
            sddl = powershell.run("(Get-Acl -LiteralPath $data).Sddl", path).decode().strip()
            rights = {who: what for what, who in re.findall(r"\(A;[^;]*;(\w+);;;(\w+)\)", sddl)}
            assert rights == {"SY": "FA", "BA": "FA", "OW": "FR"}, sddl
            assert path != folder or sddl.startswith("O:BA"), sddl
    assert not Path(folder).exists()


def test_an_autorunsc_that_cannot_be_read_is_named(tool, tmp_path, monkeypatch):
    # the Store's app aliases: Windows can start them, but no program can read them
    def denied(*a, **k):
        raise OSError(22, "Invalid argument")
    monkeypatch.setattr(autoruns, "microsofts_own", lambda p: False)
    monkeypatch.setattr(autoruns, "open", denied, raising=False)
    ctx = ScanContext(root=tmp_path, now=0.0)
    with pytest.raises(OSError):
        autoruns.AutorunsCollector().gather(ctx)
    assert len(ctx.problems) == 1 and "Invalid argument" in ctx.problems[0]
