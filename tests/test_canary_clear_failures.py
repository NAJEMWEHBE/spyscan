"""A decoy that could not be deleted (open in another program, no permission) was
reported as 'already gone' and dropped from the state file, so the user was told
their decoys were cleared while one stayed on disk with nothing tracking it."""
from pathlib import Path

from spyscan import canary


def _lock(monkeypatch, name):
    real = Path.unlink

    def unlink(self, *a, **k):
        if self.name == name:
            raise PermissionError(13, "in use", str(self))
        return real(self, *a, **k)

    monkeypatch.setattr(Path, "unlink", unlink)
    return lambda: monkeypatch.setattr(Path, "unlink", real)


def _deploy(tmp_path):
    state = tmp_path / "config" / "canary_state.json"
    canary.deploy([tmp_path / "d"], state, now=1000.0, names=["a.txt", "b.txt"])
    return state, str(tmp_path / "d" / "a.txt"), str(tmp_path / "d" / "b.txt")


def test_a_locked_decoy_is_reported_and_stays_tracked(tmp_path, monkeypatch):
    state, a, b = _deploy(tmp_path)
    unlock = _lock(monkeypatch, "a.txt")

    res = canary.clear(state)
    assert res["removed"] == [b]
    assert res["missing"] == []
    assert res["failed"] == [a]
    assert canary.tracked_paths(state) == [a]
    assert [t["tripped"] for t in canary.check(state)] == [False]

    unlock()
    again = canary.clear(state)
    assert again == {"removed": [a], "missing": [], "failed": []}
    assert not state.exists() and not Path(a).exists()


def test_a_decoy_already_deleted_is_missing_not_failed(tmp_path):
    state, a, b = _deploy(tmp_path)
    Path(a).unlink()
    assert canary.clear(state) == {"removed": [b], "missing": [a], "failed": []}
    assert not state.exists()


def test_cli_says_so_and_exits_non_zero(tmp_path, monkeypatch, capsys):
    from spyscan import cli, service
    state, a, _ = _deploy(tmp_path)
    monkeypatch.setattr(service, "ROOT", tmp_path)
    _lock(monkeypatch, "a.txt")
    assert cli.main(["canary", "clear"]) == 1
    out = capsys.readouterr().out
    assert "could not be removed" in out and a in out
    assert "state cleared" not in out


def test_app_reports_failure_and_keeps_showing_the_decoy(tmp_path, monkeypatch):
    from spyscan.app.server import TOKEN_HEADER, create_app
    _, a, _ = _deploy(tmp_path)
    _lock(monkeypatch, "a.txt")
    app = create_app(root=tmp_path)
    c = app.test_client()
    h = {TOKEN_HEADER: app.config["SPYSCAN_TOKEN"]}
    d = c.post("/api/canary/clear", json={}, headers=h).get_json()
    assert d["ok"] is False and d["failed"] == [a]
    assert "1 decoy" in d["error"]
    left = c.get("/api/canary/status", headers=h).get_json()
    assert [x["path"] for x in left["canaries"]] == [a]
