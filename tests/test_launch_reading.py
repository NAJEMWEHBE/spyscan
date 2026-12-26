"""Gaps an independent review found: commands whose program was read wrongly, and
Microsoft-signed launches that kept the known-good floor while running other code."""
import pytest

from spyscan.allowlist import Allowlist, microsoft_floor
from spyscan.collectors.autostart_native import _parse_run, _parse_wmi
from spyscan.collectors.base import exe_from_command, expand_path
from spyscan.enrich import signature
from spyscan.pipeline import build_findings
from spyscan.rules.ioc import IOCMatcher
from spyscan.score import Bucket

SYS = "C:\\Windows\\System32"
EVIL = "C:\\ProgramData\\evil.exe"
SIGNED = {"signed": True, "verified": True, "trusted_ms": True, "signer": "Microsoft Windows"}


@pytest.fixture(autouse=True)
def _windows_env(monkeypatch):
    for key, value in {"SystemRoot": "C:\\Windows", "windir": "C:\\Windows", "SystemDrive": "C:",
                       "ComSpec": SYS + "\\cmd.exe", "ProgramFiles": "C:\\Program Files",
                       "ProgramData": "C:\\ProgramData"}.items():
        monkeypatch.setenv(key, value)


def _floor(**attrs):
    return microsoft_floor({**SIGNED, **attrs})[0]


@pytest.mark.parametrize("cmd,program", [
    ("cmd /c " + EVIL, "cmd"),
    ("powershell -w hidden C:\\Users\\Public\\evil.exe", "powershell"),
    (SYS + "\\cmd /c " + EVIL, SYS + "\\cmd"),
    ("%ComSpec% /c " + EVIL, "%ComSpec%"),
    (SYS + "\\cmd.exe/c " + EVIL, SYS + "\\cmd.exe"),
    ("C:\\Tools\\sc.exe.bat", "C:\\Tools\\sc.exe.bat"),
    ("C:\\Tools\\a.cmd C:\\Tools\\b.exe", "C:\\Tools\\a.cmd"),
    ("C:\\Tools\\svchost.exe\u00a0 -k netsvcs", "C:\\Tools\\svchost.exe\u00a0"),
    # unchanged readings
    ("C:\\Program Files\\My App\\a.exe -x", "C:\\Program Files\\My App\\a.exe"),
    ("%ProgramFiles%\\My App\\a.exe", "%ProgramFiles%\\My App\\a.exe"),
    ("C:\\Users\\j.doe x\\a.exe /bg", "C:\\Users\\j.doe x\\a.exe"),
])
def test_the_program_of_a_run_value(cmd, program):
    assert exe_from_command(cmd) == program


@pytest.mark.parametrize("cmd", ["cmd /c " + EVIL, "cmd.exe /c " + EVIL, "%ComSpec% /c " + EVIL,
                                 "powershell -w hidden C:\\Users\\Public\\evil.exe"])
def test_first_look_reviews_a_host_launching_a_program(cmd):
    facts = _parse_run([("HKCU", "native", "Run", "Updater", cmd)])
    found = build_findings([], facts, IOCMatcher(), allowlist=Allowlist(), first_look=True,
                           signer=lambda p: dict(SIGNED), log=lambda *a: None)
    assert [f.bucket for f in found] == [Bucket.REVIEW]


def test_only_percent_variables_are_expanded(monkeypatch):
    monkeypatch.setenv("SPY_X", "C:\\Here")
    assert expand_path("%SPY_X%\\a.exe") == "C:\\Here\\a.exe"
    assert expand_path("%spy_x%\\a.exe") == "C:\\Here\\a.exe"
    assert expand_path("5%'%SPY_X%'") == "5%'C:\\Here'"
    for raw in ("$SPY_X\\a.exe", "${SPY_X}\\a.exe", "%NOT_SET_X%\\a.exe", "100%"):
        assert expand_path(raw) == raw


def test_the_signature_probe_opens_the_file_windows_runs(tmp_path, monkeypatch):
    monkeypatch.setenv("SPY_DIR", str(tmp_path))
    real, planted = tmp_path / "a.exe", tmp_path / "a.exe\u00a0"
    real.write_bytes(b"real")
    assert signature.resolve_image("%SPY_DIR%\\a.exe") == str(real)
    assert signature.resolve_image("$SPY_DIR\\a.exe") == ""
    planted.write_bytes(b"planted")
    assert signature.resolve_image(str(planted)) == str(planted)


@pytest.mark.parametrize("cmd", [
    SYS + '\\tar.exe -cf C:\\ProgramData\\o.tar --use-compress-program "cmd /c x" a.txt',
    "$SystemRoot\\System32\\sc.exe",
    SYS + "\\svchost.exe\u00a0 -k netsvcs",
])
def test_these_commands_lose_the_floor(cmd):
    assert not _floor(task_to_run=cmd)
    assert not _floor(path=cmd)


@pytest.mark.parametrize("original", ["pwsh.dll", ".NET Host", "mavinject64.exe", "WLRMNDR.EXE",
                                      "rasdlui.exe", "Register-CimProvider2.exe"])
def test_a_renamed_host_is_known_by_the_name_inside_the_file(original):
    cmd = '"C:\\Program Files\\Tool\\updater.exe" C:\\ProgramData\\x.ps1'
    assert not _floor(task_to_run=cmd, original_filename=original)


def test_a_wmi_template_that_leaves_out_the_program_is_still_an_argument():
    raw = ('"Name","ExecutablePath","CommandLineTemplate"\r\n"E","' + SYS +
           '\\cmd.exe","/c\\ProgramData\\x.bat"\r\n').encode()
    fact = _parse_wmi({"cmdline": raw})[0]
    assert not _floor(**{k: v for k, v in fact.attrs.items() if k not in SIGNED})


@pytest.mark.parametrize("args", ["-IdleTask -TaskName WdCacheMaintenance",
                                  "Scan -ScheduleJob -ScanTrigger 55"])
def test_the_unquoted_defender_tasks_keep_the_floor(args):
    cmd = ("C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26110.10-0"
           "\\MpCmdRun.exe " + args)
    assert _floor(task_to_run=cmd)


def test_other_unquoted_programdata_folders_still_lose_it():
    assert not _floor(task_to_run="C:\\ProgramData\\Windows Defender\\Platform\\1\\MpCmdRun.exe -x")
