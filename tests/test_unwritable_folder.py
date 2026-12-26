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
