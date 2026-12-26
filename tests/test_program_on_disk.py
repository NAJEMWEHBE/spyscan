"""Which file an unquoted command starts depends on what is on the disk: Windows
tries every prefix that ends at a blank and stops at the first file. Reading the
text alone cut 'C:\\x\\Update Manager\\a.exe' to 'C:\\x\\Update', a file that does not
exist, so an unsigned program was scored as merely unchecked."""
import pytest

from spyscan.allowlist import Allowlist, is_microsoft_signer
from spyscan.collectors.autostart_native import _parse_run, _parse_startup
from spyscan.collectors.base import exe_from_command, expand_path
from spyscan.collectors.services_tasks import _parse_services, _parse_tasks
from spyscan.enrich.signature import program_files
from spyscan.pipeline import build_findings
from spyscan.rules.ioc import IOCMatcher
from spyscan.score import Bucket

SIGNED = {"signed": True, "verified": True, "trusted_ms": True, "signer": "Microsoft Windows"}
UNSIGNED = {"signed": False, "verified": False, "trusted_ms": False, "signer": ""}
FOLDERS = ["Update Manager", "Remote Mouse", "node.js tools", "my.tools v2", "Plain Folder",
           "Update - Manager", "Update -x Manager", "cmd tools"]


def _put(folder, *names):
    folder.mkdir(parents=True, exist_ok=True)
    for name in names:
        (folder / name).write_bytes(b"MZ")


def _facts(cmd):
    return {
        "run": _parse_run([("HKCU", "native", "Run", "x", cmd)])[0],
        "service": _parse_services(
            f'Name,DisplayName,PathName,StartMode,State,StartName,ServiceType\r\n'
            f'x,x,"{cmd}",Auto,Running,LocalSystem,Own'.encode())[0],
        "task": _parse_tasks(f'TaskName,Task To Run\r\n\\x,"{cmd}"'.encode())[0]}


def _look(fact, signer, first_look=True):
    fact.attrs["from_temp"] = False       # the test folder itself is under Temp
    return build_findings([], [fact], IOCMatcher(), allowlist=Allowlist(),
                          first_look=first_look, signer=signer, log=lambda *a: None)[0]


@pytest.mark.parametrize("kind", ["run", "service", "task"])
@pytest.mark.parametrize("folder", FOLDERS)
def test_a_folder_name_cannot_hide_an_unsigned_program(tmp_path, folder, kind):
    _put(tmp_path / folder, "a.exe")
    exe, asked = str(tmp_path / folder / "a.exe"), []

    def signer(p):
        asked.append(p)
        return dict(UNSIGNED)
    found = _look(_facts(exe + " -x")[kind], signer)
    assert asked == [exe]
    assert (found.bucket, found.score) == (Bucket.REVIEW, 4)


@pytest.mark.parametrize("kind", ["run", "service", "task"])
@pytest.mark.parametrize("planted", ["Update", "Update.exe"])
def test_a_file_windows_meets_first_is_the_one_judged(tmp_path, kind, planted):
    _put(tmp_path / "Update Manager", "a.exe")
    _put(tmp_path, planted)
    found = _look(_facts(str(tmp_path / "Update Manager" / "a.exe"))[kind],
                  lambda p: dict(UNSIGNED if p.endswith(planted) else SIGNED))
    assert found.bucket == Bucket.REVIEW
    assert found.fact.attrs["signed"] is False


def test_a_signed_file_put_in_the_way_does_not_vouch_for_the_rest(tmp_path):
    _put(tmp_path / "Update Manager", "a.exe")
    _put(tmp_path, "Update.exe")
    found = _look(_facts(str(tmp_path / "Update Manager" / "a.exe"))["run"],
                  lambda p: dict(SIGNED if p.endswith("Update.exe") else UNSIGNED))
    assert found.fact.attrs["signed"] is False


def test_a_script_before_a_system_program_is_the_one_judged(tmp_path):
    # 'a.cmd \..\..\Windows\System32\sc.exe' runs a.cmd, though the whole text is
    # also the path of sc.exe
    _put(tmp_path / "x", "a.cmd")
    _put(tmp_path, "sc.exe")
    cmd = str(tmp_path / "x" / "a.cmd") + " \\..\\..\\sc.exe"
    for fact in _facts(cmd).values():
        found = _look(fact, lambda p: dict(UNSIGNED if p.endswith("a.cmd") else SIGNED))
        assert found.bucket == Bucket.REVIEW
        assert not found.fact.attrs.get("allowlisted")


def test_a_program_before_a_signed_one_is_the_one_judged(tmp_path):
    _put(tmp_path, "evil.com", "good.exe")
    found = _look(_facts(f"{tmp_path}\\evil.com {tmp_path}\\good.exe")["run"],
                  lambda p: dict(UNSIGNED if p.endswith("evil.com") else SIGNED))
    assert found.bucket == Bucket.REVIEW


def test_the_files_a_command_can_start(tmp_path, monkeypatch):
    monkeypatch.setenv("SPY_DIR", str(tmp_path))
    _put(tmp_path / "my.tools v2", "a.exe")
    exe = str(tmp_path / "my.tools v2" / "a.exe")
    (tmp_path / "my.tools").mkdir()                  # Windows skips a folder
    assert program_files(exe + " -k x") == [exe]
    assert program_files("%SPY_DIR%\\my.tools v2\\a.exe") == [exe]
    assert program_files(f'"{exe}" -k x') == [exe]
    assert program_files(f'"{exe[:-4]}" -k x') == [exe]
    assert program_files(f'"{exe[:-4]} " -k x') == [exe]         # Windows drops the blank
    assert program_files(f"{tmp_path}\\gone.exe") == []
    for odd in ("", " ", '"', "gone here\\a.exe", "C:\\a\0b c", "C:\\" + "a " * 20000):
        assert program_files(odd) == []


@pytest.mark.parametrize("kind", ["run", "service", "task"])
@pytest.mark.parametrize("tail", [",", ",0", '",'])
def test_a_command_windows_would_refuse_still_has_its_file_checked(tmp_path, kind, tail):
    _put(tmp_path / "app one", "a.exe")
    exe = str(tmp_path / "app one" / "a.exe")
    fact = _facts("x")[kind]
    fact.attrs[{"run": "launch_string", "service": "path", "task": "task_to_run"}[kind]] = exe + tail
    if kind == "run":
        fact.attrs["image_path"] = exe_from_command(exe + tail)
    found = _look(fact, lambda p: dict(UNSIGNED if p == exe else {}))
    assert found.bucket == Bucket.REVIEW
    signed = _look(fact, lambda p: dict(SIGNED))
    assert not signed.fact.attrs.get("allowlisted")


def test_a_startup_shortcut_names_its_file_exactly(tmp_path):
    _put(tmp_path / "Update Manager", "a.exe")
    _put(tmp_path, "Update.exe")
    exe, asked = str(tmp_path / "Update Manager" / "a.exe"), []
    fact = _parse_startup([("user", "C:\\S", "a.lnk", "C:\\S\\a.lnk", exe, "-x")])[0]
    _look(fact, lambda p: asked.append(p) or dict(UNSIGNED))
    assert asked == [exe]


@pytest.mark.parametrize("folder", ["Update Manager", "Remote Mouse", "node.js tools",
                                    "Update - Manager"])
def test_a_run_value_shows_the_whole_program(folder):
    exe = f"C:\\Apps\\{folder}\\a.exe"
    assert exe_from_command(exe + " -x") == exe


@pytest.mark.parametrize("cmd,host", [
    ("C:\\Windows\\System32\\cmd /c x\\evil.exe", "C:\\Windows\\System32\\cmd"),
    ("C:\\Windows\\System32\\cmd \\x\\evil.exe", "C:\\Windows\\System32\\cmd"),
    ("C:\\Windows\\System32\\mshta D:\\x\\evil.exe", "C:\\Windows\\System32\\mshta"),
    ("C:\\Windows\\System32\\cmd %TEMP%\\evil.exe", "C:\\Windows\\System32\\cmd"),
    ("cmd x\\evil.exe", "cmd")])
def test_a_host_and_its_argument_are_still_told_apart(cmd, host):
    assert exe_from_command(cmd) == host


def test_percent_signs_are_read_the_way_windows_reads_them(monkeypatch):
    monkeypatch.setenv("SPYA", "AA")
    assert expand_path("x%%SPYA%\\a.exe") == "x%AA\\a.exe"
    assert expand_path("%%SPYA%%") == "%AA%"
    assert expand_path("%%") == "%%"
    assert expand_path("%no such%SPYA%") == "%no suchAA"


@pytest.mark.parametrize("subject,ours", [
    ('O="x, CN=Microsoft Windows", CN=Evil', False),
    ('CN=Evil, O="x, CN=Microsoft Windows"', False),
    ('CN="Microsoft Windows", O=Microsoft Corporation', True),
    ("CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond", True),
    ("O=Microsoft Corporation, CN=Microsoft Windows", True),
    ('CN="""Microsoft Windows"""', False)])
def test_a_quoted_company_name_cannot_pose_as_the_signer(subject, ours):
    assert is_microsoft_signer(subject) is ours
