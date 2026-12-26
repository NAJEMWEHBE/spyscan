"""Run from a folder the user cannot write to (Program Files, a read-only share),
the CLI printed a raw traceback and the app only said 'HTTP 500'. Both must say
what is wrong in words the user can act on."""
import sqlite3

import pytest

from spyscan import cli, service

ERRORS = [PermissionError(13, "Permission denied", "baseline.db"),
          sqlite3.OperationalError("unable to open database file")]


def _raise(err):
    def boom(*a, **k):
        raise err
    return boom


@pytest.mark.parametrize("err", ERRORS)
@pytest.mark.parametrize("cmd,func", [("baseline", "run_baseline"), ("scan", "run_scan"),
                                      ("triage", "run_triage")])
def test_cli_explains_instead_of_a_traceback(tmp_path, monkeypatch, capsys, cmd, func, err):
    monkeypatch.setattr(service, "ROOT", tmp_path)
    monkeypatch.setattr(service, func, _raise(err))
    assert cli.main([cmd]) == 1
    msg = capsys.readouterr().err
    assert str(tmp_path) in msg and str(err) in msg


@pytest.mark.parametrize("err", ERRORS)
@pytest.mark.parametrize("route,func", [("baseline", "run_baseline"), ("scan", "run_scan"),
                                        ("triage", "run_triage")])
def test_app_answers_with_the_reason(tmp_path, monkeypatch, route, func, err):
    from spyscan.app.server import TOKEN_HEADER, create_app
    monkeypatch.setattr(service, func, _raise(err))
    app = create_app(root=tmp_path)
    r = app.test_client().post(f"/api/{route}", json={},
                               headers={TOKEN_HEADER: app.config["SPYSCAN_TOKEN"]})
    d = r.get_json()
    assert r.status_code == 500 and d["ok"] is False
    assert str(tmp_path) in d["error"] and str(err) in d["error"]


def test_the_advice_fits_the_fault(tmp_path):
    folder = [service.storage_error(e, tmp_path) for e in ERRORS]
    assert all("folder you can write to" in m for m in folder)
    damaged = service.storage_error(sqlite3.DatabaseError("file is not a database"), tmp_path)
    assert "baseline.db is damaged" in damaged and "folder you can write to" not in damaged
    other = service.storage_error(OSError(28, "No space left on device"), tmp_path)
    assert "No space left" in other and "folder you can write to" not in other


def test_a_damaged_baseline_is_named_by_a_real_scan(tmp_path, monkeypatch, capsys):
    (tmp_path / "baseline.db").write_bytes(b"not a database at all, just some text" * 20)
    monkeypatch.setattr(service, "ROOT", tmp_path)
    assert cli.main(["scan"]) == 1
    assert "baseline.db is damaged" in capsys.readouterr().err
