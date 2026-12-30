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


def _desktop(monkeypatch, me, explorers):
    """explorers: (session, user) for each running explorer.exe; ours is session 1."""
    monkeypatch.setattr(proc, "_session_of", lambda pid: 1 if pid is None else pid)
    monkeypatch.setattr(proc.psutil, "Process", lambda: SimpleNamespace(username=lambda: me))
    monkeypatch.setattr(proc.psutil, "process_iter", lambda attrs: [
        SimpleNamespace(info={"name": "explorer.exe", "pid": s, "username": u}) for s, u in explorers])


@pytest.mark.parametrize("explorers,other", [
    ([(1, "PC\\Sara")], "PC\\Sara"),        # started with another account's password
    ([(1, "pc\\ADMIN")], ""),
    ([(2, "PC\\Sara")], ""),                # signed in elsewhere, not at this desktop
    ([(1, None)], proc.UNNAMED_USER),         # someone, but Windows does not say who
    ([], "")])
def test_whose_desktop_this_is(monkeypatch, explorers, other):
    _desktop(monkeypatch, "PC\\Admin", explorers)
    assert proc.other_desktop_user() == other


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
