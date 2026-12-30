"""Windows PowerShell must load Windows' own modules, whoever started spyscan.

PowerShell 7 puts its module folders first in PSModulePath and every child process
inherits that. Windows PowerShell then finds the wrong Microsoft.PowerShell.Security,
cannot load it, and every signature check came back unknown without a word.
"""
import os
import subprocess
import sys

import pytest

from spyscan import powershell
from spyscan.enrich import signature


def _env_given(monkeypatch):
    seen = {}

    def fake_run(cmd, **kw):
        seen.update(kw)
        return subprocess.CompletedProcess(cmd, 0, b"", b"")
    monkeypatch.setattr(powershell.subprocess, "run", fake_run)
    powershell.run("1")
    return seen["env"]


def test_the_callers_module_path_is_not_passed_on(monkeypatch):
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    monkeypatch.setenv("PSModulePath", r"C:\Program Files\PowerShell\7\Modules")
    env = _env_given(monkeypatch)
    paths = [v for k, v in env.items() if k.upper() == "PSMODULEPATH"]
    assert paths == [r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules"]


def test_the_rest_of_the_environment_is_kept(monkeypatch):
    monkeypatch.setenv("SPYSCAN_TEST_MARK", "kept")
    assert _env_given(monkeypatch)["SPYSCAN_TEST_MARK"] == "kept"


@pytest.mark.skipif(sys.platform != "win32", reason="asks the real PowerShell")
def test_a_module_folder_put_first_cannot_answer_for_windows(tmp_path, monkeypatch):
    fake = tmp_path / "Microsoft.PowerShell.Security"
    fake.mkdir()
    (fake / "Microsoft.PowerShell.Security.psm1").write_text(
        "function Get-AuthenticodeSignature { param($LiteralPath) "
        "[pscustomobject]@{ Status = 'HashMismatch'; SignerCertificate = $null } }")
    monkeypatch.setenv("PSModulePath", f"{tmp_path};{os.environ.get('PSModulePath', '')}")
    exe = os.path.join(os.environ["SystemRoot"], "System32", "WindowsPowerShell", "v1.0",
                       "powershell.exe")
    assert signature.authenticode(exe)["status"] == "Valid"
