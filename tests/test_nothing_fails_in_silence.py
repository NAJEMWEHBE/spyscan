"""A check that failed must not read as a check that found nothing: each of these
once ended in "Device likely clean" with no word about what was missed. Stand-ins
only: no helper program starts."""
import json
import os
import sqlite3
import subprocess
from pathlib import Path

import pytest

from spyscan import canary, canary_audit, cli, powershell, service
from spyscan.allowlist import Allowlist
from spyscan.collectors import autoruns, drivers, services_tasks
from spyscan.collectors import autostart_native as native
from spyscan.collectors.base import Collector
from spyscan.enrich import defender, dnscache, signature
from spyscan.facts import Fact
from spyscan.pipeline import build_findings
from spyscan.rules.ioc import IOCMatcher

VALID = {"signed": True, "verified": True, "trusted_ms": False, "status": "Valid", "signer": "CN=Other"}


@pytest.fixture
def pc(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "ROOT", tmp_path)
    monkeypatch.setattr(autoruns, "_resolve_autorunsc", lambda: tmp_path / "autorunsc64.exe")
    monkeypatch.setattr(service, "COLLECTORS", [native.AutostartNativeCollector()])
    monkeypatch.setattr(native, "_gather_run", lambda *a: [])
    monkeypatch.setattr(native, "_gather_winlogon", lambda *a: [])
    monkeypatch.setattr(native, "_startup_dirs", lambda: [("user", str(tmp_path / "startup"))])
    (tmp_path / "startup").mkdir()
    _powershell(monkeypatch, answers=True)
    return tmp_path


def _powershell(monkeypatch, *, answers):
    """A PowerShell that finds nothing, or one that never answers."""
    def run(args, **kw):
        if not answers:
            raise subprocess.TimeoutExpired(args, 60)
        end = args[-1].rsplit("'", 2)[1] if args[-1].endswith("'") else ""
        return subprocess.CompletedProcess(args, 0, end.encode() + b"\r\n", b"")
    monkeypatch.setattr(powershell.subprocess, "run", run)


def _first_look(pc, **kw):
    res = service.run_triage(pc, log=lambda *a: None, **kw)
    page = (pc / "runs" / "last_scan.html").read_text(encoding="utf-8")
    return res["meta"].get("not_checked", []), "likely clean" in page


def test_nothing_missed_is_still_likely_clean(pc):
    assert _first_look(pc) == ([], True)


@pytest.mark.parametrize("part,said", [("_gather_run", "registry"), ("_gather_winlogon", "sign-in"),
                                       ("_gather_startup", "Startup folder"), ("_gather_wmi", "WMI")])
def test_a_failed_autostart_part_is_named(pc, monkeypatch, part, said):
    def boom(*a):
        raise OSError("blocked")
    monkeypatch.setattr(native, part, boom)
    gaps, clean = _first_look(pc)
    assert len(gaps) == 1 and said in gaps[0] and "blocked" in gaps[0] and not clean


def test_wmi_that_never_answers_is_named(pc, monkeypatch):
    _powershell(monkeypatch, answers=False)
    gaps, clean = _first_look(pc)
    assert any("WMI" in g for g in gaps) and not clean


def test_shortcuts_whose_programs_are_unknown_are_named(pc, monkeypatch):
    (pc / "startup" / "tool.lnk").write_bytes(b"inert")
    _powershell(monkeypatch, answers=False)
    gaps, _clean = _first_look(pc)
    assert any("shortcut" in g for g in gaps)


def test_a_startup_folder_that_cannot_be_opened_is_named_and_a_missing_one_is_not(pc, monkeypatch):
    (pc / "startup").rmdir()
    assert _first_look(pc) == ([], True)

    def denied(folder):
        raise PermissionError(13, "Access is denied")
    monkeypatch.setattr(native.os, "listdir", denied)
    gaps, clean = _first_look(pc)
    assert len(gaps) == 1 and "Startup folder" in gaps[0] and not clean


def test_an_autorunsc_that_prints_nothing_is_named(pc, monkeypatch):
    # the native collector steps aside for it, so no autostart entry was checked at all
    (pc / "autorunsc64.exe").write_bytes(b"inert")
    monkeypatch.setattr(service, "COLLECTORS",
                        [native.AutostartNativeCollector(), autoruns.AutorunsCollector()])
    gaps, clean = _first_look(pc)
    assert len(gaps) == 1 and "autorunsc gave no list" in gaps[0] and not clean


def _entries(*commands):
    return lambda ctx: [f for i, c in enumerate(commands) for f in services_tasks._parse_services(
        f'Name,DisplayName,PathName\r\nx{i},x{i},"{c}"\r\n'.encode())]


def test_entries_whose_file_is_not_found_are_counted(pc):
    gaps, clean = _first_look(pc, collect=_entries(str(pc / "gone.exe"), "COM handler"))
    assert len(gaps) == 1 and "signatures of 2 entries" in gaps[0] and not clean


def test_a_signature_check_that_breaks_is_unanswered():
    def broken(path):
        raise RuntimeError("no")
    found, = build_findings([], _entries(r"C:\Apps\a.exe")(None), IOCMatcher(), first_look=True,
                            signer=broken, allowlist=Allowlist(), log=lambda *a: None)
    assert found.fact.attrs["signature_unanswered"] and found.score == 2


@pytest.mark.parametrize("code,answered", [(0, True), (2, True), (1, False), (-1, False)])
def test_defender_says_whether_it_scanned(monkeypatch, code, answered):
    monkeypatch.setattr(defender.subprocess, "run", lambda a, **k: subprocess.CompletedProcess(a, code, "", ""))
    assert defender.scan_file("x")["scanned"] is answered


def test_defender_scans_that_did_not_happen_are_named(pc, monkeypatch):
    monkeypatch.setattr(signature, "authenticode", lambda p: dict(VALID))
    monkeypatch.setattr(service._defender, "scan_file",
                        lambda p: {"defender_hit": False, "threat": "", "scanned": "a1.exe" not in p})
    apps = _entries(*(rf"C:\Apps\a{i}.exe" for i in range(12)))
    gaps, clean = _first_look(pc, collect=apps, enable_defender=True)
    assert len(gaps) == 2 and not clean
    assert any("Defender" in g and "1 entry" in g and "no answer" in g for g in gaps)
    assert any("Defender" in g and "2 entries" in g and "10 most suspicious" in g for g in gaps)


def test_a_dns_cache_that_could_not_be_read_is_named(pc, monkeypatch):
    assert dnscache.gather() == dnscache.DnsCache()          # empty, but it answered
    _powershell(monkeypatch, answers=False)
    monkeypatch.setattr(native, "_gather_wmi", lambda *a: {})
    monkeypatch.setattr(service, "_live_dns", dnscache.gather)
    gaps, clean = _first_look(pc)
    assert len(gaps) == 1 and "DNS" in gaps[0] and not clean


class _Broken(Collector):
    name = "drivers"

    def gather(self, ctx):
        raise RuntimeError("blocked")

    def parse(self, raw):
        return []


def test_a_baseline_with_a_failed_part_says_so(pc, monkeypatch, capsys):
    monkeypatch.setattr(service, "COLLECTORS", [_Broken()])
    assert cli.main(["baseline"]) == 0
    assert "not checked: drivers: blocked" in capsys.readouterr().out
    from spyscan.app.server import TOKEN_HEADER, create_app
    app = create_app(root=pc)
    said = app.test_client().post("/api/baseline", json={},
                                  headers={TOKEN_HEADER: app.config["SPYSCAN_TOKEN"]}).get_json()
    assert said["ok"] and said["not_checked"] == ["drivers: blocked"]


def test_clear_names_the_decoys_it_could_not_remove_even_when_the_list_is_held(tmp_path, monkeypatch):
    state = tmp_path / "s.json"
    canary.deploy(targets=[tmp_path / "d"], state_path=state, now=1.0)
    held = json.loads(state.read_text(encoding="utf-8"))["canaries"][0]["path"]
    unlink = Path.unlink

    def one_is_open(self, *a, **k):
        if str(self) == held:
            raise PermissionError(13, "in use")
        return unlink(self, *a, **k)

    def list_is_held(*a):
        raise PermissionError(13, "list in use")
    monkeypatch.setattr(Path, "unlink", one_is_open)
    monkeypatch.setattr(canary, "_save_state", list_is_held)
    with pytest.raises(OSError) as e:
        canary.clear(state)
    assert held in str(e.value) and "list in use" in str(e.value)


def test_a_broken_baseline_row_is_a_damaged_baseline(pc, capsys):
    service.run_baseline(pc, collect=lambda ctx: [Fact("p", "k", "process", "x", {})])
    con = sqlite3.connect(pc / "baseline.db")
    con.execute("UPDATE baseline SET fact_json = '{'")
    con.commit()
    con.close()
    assert cli.main(["scan"]) == 1
    assert "baseline.db is damaged" in capsys.readouterr().err


def test_a_full_disk_gets_its_own_advice(tmp_path):
    said = service.storage_error(sqlite3.OperationalError("database or disk is full"), tmp_path)
    assert "Free some space" in said and "using it" not in said


def test_a_taken_port_is_not_a_storage_error(tmp_path, monkeypatch, capsys):
    from spyscan.app import launch
    monkeypatch.setattr(service, "ROOT", tmp_path)

    def taken(*a, **k):
        raise OSError(10048, "address in use")
    monkeypatch.setattr(launch, "make_server", taken)
    assert cli.main(["app"]) == 1
    err = capsys.readouterr().err
    assert "port" in err and "files in" not in err


def test_windows_own_tools_are_started_by_full_path(tmp_path, monkeypatch):
    """A powershell.exe planted in the current folder or early on PATH must not run
    in place of Windows' own: scans are often elevated."""
    started = []

    def run(args, **kw):
        started.append(args[0])
        return subprocess.CompletedProcess(args, 0, b"" if not kw.get("text") else "", b"")
    monkeypatch.undo()
    monkeypatch.setattr(subprocess, "run", run)
    powershell.run("1")
    drivers.gather()
    services_tasks.gather()
    canary_audit._wevtutil_runner(["x"], None)
    names = {os.path.basename(p).lower() for p in started}
    assert names == {"powershell.exe", "driverquery.exe", "schtasks.exe", "wevtutil.exe"}
    system = os.path.join(os.environ["SystemRoot"], "System32").lower()
    assert all(p.lower().startswith(system + os.sep) and os.path.isfile(p) for p in started)


def test_an_autorunsc_in_the_current_folder_is_not_picked_up(tmp_path, monkeypatch):
    (tmp_path / "autorunsc64.exe").write_bytes(b"inert")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", ".;" + os.environ.get("PATH", ""))
    assert Path(autoruns._resolve_autorunsc()).resolve() != (tmp_path / "autorunsc64.exe").resolve()
    monkeypatch.setenv("PATH", str(tmp_path))
    assert Path(autoruns._resolve_autorunsc()) == tmp_path / "autorunsc64.exe"


# What the real MpCmdRun prints when it cannot scan (Defender off, file gone): it
# ends with 2, the same code as for a threat, and the file was called infected.
SCAN_FAILED = "CmdTool: Failed with hr = 0x80004005. Check C:\\x\\MpCmdRun.log for more information"


@pytest.mark.parametrize("out,hit,scanned", [
    (SCAN_FAILED, False, False),
    ("Scan starting...\n" + SCAN_FAILED, False, False),
    ("Threat : Trojan:Win32/Wacatac.B!ml\n" + SCAN_FAILED, True, True),
    ("Scanning C:\\x\\a.exe found 1 threats.", True, True)])
def test_a_defender_that_could_not_scan_accuses_nobody(monkeypatch, out, hit, scanned):
    monkeypatch.setattr(defender.subprocess, "run",
                        lambda a, **k: subprocess.CompletedProcess(a, 2, out, ""))
    said = defender.scan_file("x")
    assert (said["defender_hit"], said["scanned"]) == (hit, scanned)


def _task_list(monkeypatch, admin):
    monkeypatch.setattr(services_tasks, "is_admin", lambda: admin)
    monkeypatch.setattr(services_tasks, "gather", lambda: {
        "services": b"Name,PathName\r\n", "tasks": b"TaskName,Task To Run\r\n"})
    monkeypatch.setattr(service, "COLLECTORS", [services_tasks.ServicesTasksCollector()])


def test_tasks_only_an_administrator_can_see_are_named(pc, monkeypatch):
    _task_list(monkeypatch, admin=True)
    assert _first_look(pc) == ([], True)
    _task_list(monkeypatch, admin=False)
    gaps, clean = _first_look(pc)
    assert len(gaps) == 1 and "administrator" in gaps[0] and not clean


def test_a_shortcut_that_gave_no_program_is_named(pc, monkeypatch):
    for n in ("good", "bad"):
        (pc / "startup" / f"{n}.lnk").write_bytes(b"inert")
    good = str(pc / "startup" / "good.lnk")

    def one_answer(args, **kw):
        end = args[-1].rsplit("'", 2)[1] if args[-1].endswith("'") else ""
        rows = f'"Path","Target","Args"\r\n"{good}","C:\\a.exe",""\r\n' if "WScript" in args[-1] else ""
        return subprocess.CompletedProcess(args, 0, (rows + end).encode(), b"")
    monkeypatch.setattr(powershell.subprocess, "run", one_answer)
    problems = []
    rows = native._gather_startup(problems)
    assert {r[2]: r[4] for r in rows} == {"good.lnk": "C:\\a.exe", "bad.lnk": ""}
    assert len(problems) == 1 and "1 shortcut" in problems[0]


@pytest.mark.parametrize("winerror,named", [(259, False), (5, True)])
def test_a_registry_list_cut_short_is_named(monkeypatch, winerror, named):
    import winreg
    from spyscan.collectors import consentstore

    def ends(*a):
        raise OSError(0, "ends here", None, winerror)
    monkeypatch.setattr(winreg, "EnumValue", ends)
    monkeypatch.setattr(winreg, "EnumKey", ends)
    for part in (native._gather_run, consentstore.gather):
        problems = []
        assert part(problems) == [] and bool(problems) is named, part


def test_camera_use_that_may_not_be_read_is_named(pc, monkeypatch):
    import winreg
    from spyscan.collectors import consentstore

    def denied(*a):
        raise PermissionError(13, "Access is denied")
    monkeypatch.setattr(winreg, "OpenKey", denied)
    monkeypatch.setattr(service, "COLLECTORS", [consentstore.ConsentStoreCollector()])
    gaps, clean = _first_look(pc)
    assert len(gaps) == 1 and "camera and microphone" in gaps[0] and not clean


def test_an_entry_that_names_no_file_is_counted(pc):
    script = native._mk("WMI: root/subscription ActiveScriptEventConsumer", "x", "", "VBScript", "T1546.003")
    gaps, clean = _first_look(pc, collect=lambda ctx: [script])
    assert len(gaps) == 1 and "signature of 1 entry" in gaps[0] and not clean


@pytest.mark.parametrize("row", [
    b'{"collector": "p", "entity_key": ["k"], "kind": "process", "label": "x"}', b"\xff\xfe{"])
def test_any_unreadable_baseline_row_is_a_damaged_baseline(pc, capsys, row):
    service.run_baseline(pc, collect=lambda ctx: [Fact("p", "k", "process", "x", {})])
    con = sqlite3.connect(pc / "baseline.db")
    con.execute("UPDATE baseline SET fact_json = CAST(? AS TEXT)", (row,))
    con.commit()
    con.close()
    assert cli.main(["scan"]) == 1
    assert "baseline.db is damaged" in capsys.readouterr().err


def test_two_apps_cannot_share_a_port(monkeypatch):
    from spyscan.app import launch
    _url, httpd, _t = launch.start_server(log=lambda *a: None)
    try:
        with pytest.raises(launch.PortTaken):
            launch.start_server(httpd.server_port, log=lambda *a: None)[1].shutdown()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_the_packaged_app_shows_a_start_failure_in_a_box(monkeypatch):
    # windowed build: there is no console to print to
    from spyscan.app import launch
    shown = []

    def taken():
        raise launch.PortTaken("port 1 is taken")
    monkeypatch.setattr(launch, "start_server", taken)
    monkeypatch.setattr(launch, "_message_box", shown.append)
    monkeypatch.setattr(launch.sys, "stderr", None)
    assert launch.main() == 1
    assert shown == ["port 1 is taken"]
