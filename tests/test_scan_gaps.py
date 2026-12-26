"""A part of the scan that failed must be named in the result. Only a log line said
so, which the windowed app never shows: it read "Device likely clean"."""
import json

import pytest

from spyscan import canary, cli, service
from spyscan.collectors.base import Collector


class _Broken(Collector):
    name = "services_tasks"

    def gather(self, ctx):
        raise RuntimeError("PowerShell <did> not start")

    def parse(self, raw):
        return []


@pytest.fixture
def pc(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "ROOT", tmp_path)
    return tmp_path


def _collectors(monkeypatch, *wanted):
    monkeypatch.setattr(service, "COLLECTORS", list(wanted))


def test_a_failed_part_is_named_in_the_result_and_both_reports(pc, monkeypatch, capsys):
    _collectors(monkeypatch, _Broken())
    assert cli.main(["triage"]) == 0
    assert "services and tasks: PowerShell <did> not start" in capsys.readouterr().out
    meta = json.loads((pc / "runs" / "last_scan.json").read_text(encoding="utf-8"))["meta"]
    assert meta["not_checked"] == ["services and tasks: PowerShell <did> not start"]
    page = (pc / "runs" / "last_scan.html").read_text(encoding="utf-8")
    assert "PowerShell &lt;did&gt; not start" in page and "likely clean" not in page


def test_lists_windows_did_not_give_are_named(pc, monkeypatch):
    # these collectors swallow a tool that does not start and hand on nothing
    from spyscan.collectors import drivers, services_tasks
    _collectors(monkeypatch, services_tasks.ServicesTasksCollector(), drivers.DriversCollector())

    def nothing_starts(*a, **k):
        raise OSError("blocked")
    monkeypatch.setattr("subprocess.run", nothing_starts)
    said = service.run_triage(pc, log=lambda *a: None)["meta"]["not_checked"]
    assert [s.split(":")[0] for s in said] == ["services", "scheduled tasks", "drivers"]
    assert "likely clean" not in (pc / "runs" / "last_scan.html").read_text(encoding="utf-8")


def test_the_services_stay_when_only_the_tasks_fail(pc):
    from spyscan.collectors import services_tasks
    from spyscan.collectors.base import ScanContext
    ctx = ScanContext(root=pc, now=1.0)
    services = b'"Name","DisplayName","PathName"\r\n"x","x","C:\\x.exe"\r\n'
    with pytest.MonkeyPatch.context() as m:
        m.setattr(services_tasks, "gather", lambda: {"services": services, "tasks": b""})
        facts = services_tasks.ServicesTasksCollector().collect(ctx)
    assert len(facts) == 1 and [p.split(":")[0] for p in ctx.problems] == ["scheduled tasks"]


def test_a_damaged_decoy_list_is_named(pc, monkeypatch):
    from spyscan.collectors.canary import CanaryCollector
    _collectors(monkeypatch, CanaryCollector())
    state = canary.default_state_path(pc)
    state.parent.mkdir(parents=True)
    state.write_text('{"canaries": [{}]}')
    said = service.run_triage(pc, log=lambda *a: None)["meta"]["not_checked"]
    assert len(said) == 1 and said[0].startswith("decoys: ") and "damaged" in said[0]


def test_the_optional_autoruns_tool_is_not_a_gap(pc, monkeypatch):
    # it ships without it: the native collector covers the autostarts
    from spyscan.collectors import autoruns
    monkeypatch.setattr(autoruns, "_resolve_autorunsc", lambda: pc / "autorunsc64.exe")
    _collectors(monkeypatch, autoruns.AutorunsCollector())
    res = service.run_triage(pc, log=lambda *a: None)
    assert "not_checked" not in res["meta"]
    assert "likely clean" in (pc / "runs" / "last_scan.html").read_text(encoding="utf-8")
