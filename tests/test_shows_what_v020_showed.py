"""Entries v0.2.0 shows that an unreleased version hid: four from a draft of
v0.2.1, and services and tasks whose command can be read two ways. Plain text files
and stand-ins only: no program starts, and nothing here is a real threat."""
import pytest

from spyscan import allowlist, powershell
from spyscan.allowlist import Allowlist
from spyscan.collectors import autostart_native as native
from spyscan.collectors import services_tasks
from spyscan.pipeline import _script_payload, build_findings
from spyscan.rules.ioc import IOCMatcher

OTHER = {"signed": True, "verified": True, "trusted_ms": False, "signer": "CN=Other Company"}
UNSIGNED = {"signed": False, "verified": False, "trusted_ms": False, "signer": ""}


@pytest.fixture(autouse=True)
def nothing_starts(monkeypatch):
    def run(*a, **k):
        raise AssertionError("a test must not start a program")
    monkeypatch.setattr("subprocess.run", run)


def _look(facts, *, first_look, **kw):
    kw.setdefault("allowlist", Allowlist())
    for f in facts:
        f.attrs["from_temp"] = False          # pytest's own folder is a temp folder
    return build_findings([], facts, IOCMatcher(), first_look=first_look,
                          max_enrich=150 if first_look else 50, log=lambda *a: None, **kw)


def _run_value(path, command=None):
    return native._mk("HKCU\\Run", path.name, str(path), command or str(path), native.RUN_ATTACK)


@pytest.mark.parametrize("folder", [r"Tools\.", r"Tools\sub\..", "Tools"])
@pytest.mark.parametrize("suffix", ["", '"'])
def test_uncertain_image_keeps_risk_evidence_without_gaining_trust(monkeypatch, folder, suffix):
    monkeypatch.setattr(allowlist, "PROXY_HOSTS", {"fixture.exe"})
    image = f"C:\\{folder}\\fixture.exe{suffix}"
    args = r"C:\ProgramData\sample.txt"
    attrs = dict(image_path=image, launch_string=f"{image} {args}", trusted_ms=True)
    assert not allowlist.microsoft_floor(attrs)[0]
    assert allowlist.script_host_args(attrs) == [("fixture.exe", args)]
    assert _script_payload(attrs)


@pytest.mark.parametrize("engine", ["notepad.exe", "notepad", "VBScript"])
def test_a_script_engine_is_not_a_program_that_vouches(engine):
    # an inline WMI script: only the engine has a name, and it is not a file
    microsoft = {"signed": True, "verified": True, "trusted_ms": True,
                 "signer": "CN=Microsoft Windows, O=Microsoft Corporation"}
    raw = {"script": f"Name,ScriptingEngine,ScriptFileName\nInert,{engine},\n".encode()}
    for first_look, score in ((True, 2), (False, 4)):
        found, = _look(native._parse_wmi(raw), first_look=first_look, signer=lambda p: microsoft)
        assert found.score == score and not found.fact.attrs.get("allowlisted")


@pytest.mark.parametrize("silent", [1, 10, 30])
def test_files_that_never_answer_cost_only_themselves(tmp_path, monkeypatch, silent):
    files = [tmp_path / f"a{i:02d}-silent.exe" for i in range(silent)]
    files += [tmp_path / f"m{i:02d}.exe" for i in range(20)]
    for f in files:
        f.write_text("inert text")
    monkeypatch.setattr(powershell, "run", lambda script, data=None, **k:
                        b"" if "-silent" in str(data) else b"NotSigned|")
    found = _look([_run_value(f) for f in files], first_look=True)
    said = {f.fact.attrs["entry"]: f for f in found}
    for f in files:
        held = "-silent" in f.name
        assert said[f.name].score == (2 if held else 4)
        assert bool(said[f.name].fact.attrs.get("signature_unanswered")) is held


def test_a_broken_signature_beside_the_program_does_not_vouch_for_it(tmp_path):
    real, beside = tmp_path / "agent.exe", tmp_path / "agent.exe.exe"
    real.write_text("inert text")
    beside.write_text("inert text")
    signer = {str(real): OTHER, str(beside): {**UNSIGNED, "signer": "CN=Trusted Vendor"}}.get
    for first_look, score in ((True, 2), (False, 4)):
        found, = _look([_run_value(real, f'"{real}" -k')], first_look=first_look, signer=signer,
                       allowlist=Allowlist(signers=["trusted vendor"]))
        assert found.score == score and not found.fact.attrs.get("allowlisted")


def test_two_winlogon_programs_are_two_entries_and_both_are_checked(tmp_path):
    one, two = tmp_path / "remote a; b.exe", tmp_path / "remote x; y.exe"
    one.write_text("inert text")
    two.write_text("inert text")
    given = []

    def defender(path):
        given.append(path)
        return {"defender_hit": path == str(two), "threat": "stand-in"}
    facts = native._parse_winlogon([("HKCU", "Shell", f"{one},{two}")])
    assert [f.attrs["image_path"] for f in facts] == [str(one), str(two)]
    for first_look, clean, hit in ((True, 2, 9), (False, 4, 11)):
        found = {f.fact.attrs["image_path"]: f.score for f in _look(
            facts, first_look=first_look, defender=defender,
            signer={str(one): OTHER, str(two): UNSIGNED}.get)}
        assert found == {str(one): clean, str(two): hit}
    assert set(given) == {str(one), str(two)}


def _service(command):
    return services_tasks._parse_services(
        f'Name,DisplayName,PathName\r\nx,x,"{command}"\r\n'.encode())


def _task(command):
    return services_tasks._parse_tasks(f'TaskName,Task To Run\r\n\\x,"{command}"\r\n'.encode())


MICROSOFT = {"signed": True, "verified": True, "trusted_ms": True,
             "signer": "CN=Microsoft Windows, O=Microsoft Corporation"}


@pytest.fixture
def kit(tmp_path):
    """v1.2 (a file) and 'v1.2 Kit\\agent.exe': an unquoted command can mean either."""
    folder = tmp_path / "v1.2 Kit"
    folder.mkdir()
    (tmp_path / "v1.2").write_text("inert text")
    (folder / "agent.exe").write_text("inert text")
    return str(tmp_path / "v1.2"), str(folder / "agent.exe")


@pytest.mark.parametrize("entry", [_service, _task])
@pytest.mark.parametrize("first_look,shown", [(True, 4), (False, 6)])
def test_the_program_up_to_its_exe_is_checked(kit, entry, first_look, shown):
    short, agent = kit
    for unsigned in (agent, short):               # a bad answer about either file counts
        found, = _look(entry(f"{agent} -k"), first_look=first_look,
                       signer=lambda p: UNSIGNED if p == unsigned else OTHER)
        assert found.score == shown


@pytest.mark.parametrize("entry", [_service, _task])
@pytest.mark.parametrize("vouching", [0, 1])
def test_neither_of_two_files_vouches_for_the_entry(kit, entry, vouching):
    for verdict, rules in ((MICROSOFT, []), ({**OTHER, "signer": "CN=Trusted Vendor"},
                                             ["trusted vendor"])):
        found, = _look(entry(f"{kit[1]} -k"), first_look=False, allowlist=Allowlist(signers=rules),
                       signer=lambda p: verdict if p == kit[vouching] else OTHER)
        assert found.score == 4 and not found.fact.attrs.get("allowlisted")


@pytest.mark.parametrize("entry", [_service, _task])
def test_defender_gets_the_file_v020_gave_it_and_counts_one_entry(kit, entry):
    given = []

    def defender(path):
        given.append(path)
        return {"defender_hit": path == kit[1], "threat": "stand-in"}
    facts = entry(f"{kit[1]} -k") + entry(f"{kit[1]} -other")
    found = _look(facts, first_look=False, signer=lambda p: OTHER, defender=defender, defender_max=2)
    assert [f.score for f in found] == [9, 9] and given == [kit[1], kit[1]]


def test_a_silent_second_file_is_named(kit):
    found, = _look(_task(f"{kit[1]} -k"), first_look=True, signer=lambda p:
                   {"signed": None, "status": "unanswered"} if p == kit[0] else OTHER)
    assert found.fact.attrs["signature_unanswered"] and found.score == 2


def test_a_plain_command_is_checked_once_and_keeps_its_signer(tmp_path, monkeypatch):
    agent = tmp_path / "agent.exe"
    agent.write_text("inert text")
    asked = []

    def signer(path):
        asked.append(path)
        return {**OTHER, "signer": "CN=Trusted Vendor"}
    found, = _look(_service(f"{agent} -k"), first_look=False, signer=signer,
                   allowlist=Allowlist(signers=["trusted vendor"]))
    assert asked == [str(agent)] and found.fact.attrs["allowlisted"]
