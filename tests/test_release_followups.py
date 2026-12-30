"""Faults the check before v0.2.1 found: a failed or partial look that read as a
full one, and an allowlist path that vanished with the app."""
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from spyscan import powershell, proc, service
from spyscan.collectors import autostart_native as native
from spyscan.collectors.base import ScanContext


@pytest.mark.skipif(os.name != "nt", reason="runs Windows PowerShell")
@pytest.mark.parametrize("script,finished", [
    ("Get-NoSuchCommand -ErrorAction Stop", False),     # e.g. its module will not load
    ("Get-Item -LiteralPath C:/no/such/file", False),
    ("'x'", True)])
def test_a_command_that_never_ran_is_not_finished(script, finished):
    assert powershell.query(script)[1] is finished


@pytest.mark.parametrize("signed_in,other", [
    ("PC\\Sara", "PC\\Sara"),                  # started with another account's password
    ("pc\\ADMIN", ""),
    ("WORKGROUP\\admin", ""),                 # Windows names a home PC's domain in two ways
    ("OFFICE\\admin", "OFFICE\\admin"),       # the same name, but another account
    ("", ""),                                 # nobody at this desktop: a service, a test runner
    (OSError(5, "Access is denied"), proc.UNNAMED_USER)])
def test_whose_desktop_this_is(monkeypatch, signed_in, other):
    def ask():
        if isinstance(signed_in, OSError):
            raise signed_in
        return signed_in
    monkeypatch.setattr(proc, "_session_user", ask)
    monkeypatch.setattr(proc, "_account_id", {"PC\\Admin": b"1", "WORKGROUP\\admin": b"1",
                                              "OFFICE\\admin": b"2"}.get)
    monkeypatch.setattr(proc.psutil, "Process", lambda: SimpleNamespace(username=lambda: "PC\\Admin"))
    assert proc.other_desktop_user() == other


@pytest.mark.skipif(os.name != "nt", reason="asks Windows")
def test_windows_knows_an_account_by_its_id():
    me = proc.psutil.Process().username()
    assert proc._account_id(me) == proc._account_id(me.upper()) != b""
    assert proc._account_id("NT AUTHORITY\\SYSTEM") not in (b"", proc._account_id(me))
    assert proc._account_id("NOWHERE\\nobody-by-this-name") == b""


@pytest.mark.skipif(os.name != "nt", reason="asks Windows")
def test_windows_says_who_is_signed_in():
    assert proc._session_user().rpartition("\\")[2].lower() in (
        "", proc.psutil.Process().username().rpartition("\\")[2].lower())


@pytest.mark.parametrize("other", ["PC\\Sara", ""])
def test_the_signed_in_users_own_entries_are_named_when_missed(monkeypatch, tmp_path, other):
    monkeypatch.setattr(native, "other_desktop_user", lambda: other)
    monkeypatch.setattr(native, "gather", lambda problems: {})
    ctx = ScanContext(root=tmp_path, now=0.0)
    native.AutostartNativeCollector().gather(ctx)
    assert [other in p for p in ctx.problems] == ([True] if other else [])


@pytest.mark.parametrize("unpacked_in_temp", [True, False])
def test_the_allowlist_to_edit_outlives_the_app(monkeypatch, tmp_path, unpacked_in_temp):
    app = tmp_path / "app"
    bundle = tmp_path / "Temp" / "_MEI1" if unpacked_in_temp else app / "_internal"
    monkeypatch.setattr(service, "is_frozen", lambda: True)
    monkeypatch.setattr(service, "app_base", lambda: app)
    monkeypatch.setattr(service, "bundle_dir", lambda *p: bundle.joinpath(*p))
    want = (app if unpacked_in_temp else bundle) / "config" / "allowlist.json"
    assert service.allowlist_edit_path() == want
    if unpacked_in_temp:
        want.parent.mkdir(parents=True)
        want.write_text("{}", encoding="utf-8")
        assert service.allowlist_path() == want        # and the app then reads it
