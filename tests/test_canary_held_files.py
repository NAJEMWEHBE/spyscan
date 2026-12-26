"""Decoys and their list while another program holds them open, or while the disk
they are on is away. No decoy may be forgotten, and no advice may lose the list."""
import json
import os
from pathlib import Path

import pytest

from spyscan import canary, service

DENIED = PermissionError(13, "being used by another process")


def _files(folder):
    return sorted(p.name for p in folder.iterdir()) if folder.exists() else []


def _hold(monkeypatch, *names, method="unlink"):
    real = getattr(Path, method)

    def held(self, *a, **k):
        if self.name in names:
            raise DENIED
        return real(self, *a, **k)
    monkeypatch.setattr(Path, method, held)
    return lambda: monkeypatch.setattr(Path, method, real)


def _fail_save(monkeypatch, *which):
    real, calls = canary._save_state, []

    def save(path, data):
        calls.append(1)
        if len(calls) in which:
            raise OSError(28, "No space left on device")
        return real(path, data)
    monkeypatch.setattr(canary, "_save_state", save)


def test_one_held_decoy_does_not_stop_the_others_being_taken_back(tmp_path, monkeypatch):
    state, d = tmp_path / "config" / "canary_state.json", tmp_path / "d"
    _hold(monkeypatch, "a.txt")
    _fail_save(monkeypatch, 2, 3)
    with pytest.raises(OSError) as e:
        canary.deploy([d], state, now=1.0, names=["a.txt", "b.txt", "c.txt"])
    assert _files(d) == ["a.txt"]
    # the real reason, and the one file the user has to delete
    assert "No space left" in str(e.value) and str(d / "a.txt") in str(e.value)


def test_a_held_decoy_is_tracked_when_the_shorter_list_can_be_saved(tmp_path, monkeypatch):
    state, d = tmp_path / "config" / "canary_state.json", tmp_path / "d"
    _hold(monkeypatch, "a.txt")
    _fail_save(monkeypatch, 2)
    with pytest.raises(OSError, match="No space left"):
        canary.deploy([d], state, now=1.0, names=["a.txt", "b.txt"])
    assert canary.tracked_paths(state) == [str(d / "a.txt")]


def test_a_decoy_that_cannot_be_recorded_is_taken_back(tmp_path, monkeypatch):
    state, d = tmp_path / "config" / "canary_state.json", tmp_path / "d"

    def no_record(*a):
        raise DENIED
    monkeypatch.setattr(canary, "_record", no_record)
    res = canary.deploy([d], state, now=1.0, names=["a.txt"])
    assert res["planted"] == 0 and len(res["skipped"]) == 1
    assert _files(d) == [] and canary.tracked_paths(state) == []


def test_a_decoy_that_can_be_neither_recorded_nor_removed_is_tracked(tmp_path, monkeypatch):
    state, d = tmp_path / "config" / "canary_state.json", tmp_path / "d"
    real = canary._record

    def no_record(*a):
        raise DENIED
    monkeypatch.setattr(canary, "_record", no_record)
    release = _hold(monkeypatch, "a.txt")
    res = canary.deploy([d], state, now=1.0, names=["a.txt"])
    assert (res["planted"], res["skipped"]) == (1, [])
    assert canary.tracked_paths(state) == [str(d / "a.txt")]
    monkeypatch.setattr(canary, "_record", real)
    release()
    assert [t["tripped"] for t in canary.check(state)] == [False]
    assert canary.clear(state)["removed"] == [str(d / "a.txt")]


def test_a_file_that_appears_meanwhile_is_never_touched(tmp_path, monkeypatch):
    state, d = tmp_path / "config" / "canary_state.json", tmp_path / "d"
    d.mkdir()
    (d / "a.txt").write_text("the user's own")
    real = Path.exists
    monkeypatch.setattr(Path, "exists",
                        lambda self, **k: False if self.name == "a.txt" else real(self, **k))
    assert canary.deploy([d], state, now=1.0, names=["a.txt"])["planted"] == 0
    assert (d / "a.txt").read_text() == "the user's own"


@pytest.mark.parametrize("action", ["clear", "deploy"])
def test_a_list_that_is_only_held_is_not_called_damaged(tmp_path, monkeypatch, action):
    state, d = tmp_path / "config" / "canary_state.json", tmp_path / "d"
    canary.deploy([d], state, now=1.0, names=["a.txt"])
    _hold(monkeypatch, state.name, method="read_text")
    with pytest.raises(OSError) as e:
        canary.clear(state) if action == "clear" else canary.deploy([d], state, names=["b.txt"])
    assert not isinstance(e.value, canary.DamagedStateError)
    said = service.storage_error(e.value, tmp_path)
    assert str(state) in said and "close" in said.lower()
    assert "delete that file" not in said and "folder you can write to" not in said
    assert _files(d) == ["a.txt"]


@pytest.mark.parametrize("content", ['{"canaries": [{}]}', '{"canaries": ["x"]}',
                                     '{"canaries": {"a": 1}}', '{"canaries": [{"path": "C:/x"}]}',
                                     '{"canaries": [{"path": 5}]}',
                                     pytest.param('{"canaries": ' + "[" * 200000 + "]" * 200000
                                                  + "}", id="nested too deeply")])
def test_a_list_with_unusable_rows_is_damaged_not_a_crash(tmp_path, content):
    state = tmp_path / "canary_state.json"
    state.write_text(content)
    for action in (canary.clear, canary.check, canary.tracked_paths):
        with pytest.raises(canary.DamagedStateError):
            action(state)
    assert state.read_text() == content


def test_decoys_that_are_not_found_are_named(tmp_path, monkeypatch, capsys):
    # deleted, or on a disk that is not connected: only the user can tell
    from spyscan import cli
    monkeypatch.setattr(service, "ROOT", tmp_path)
    state, d = tmp_path / "config" / "canary_state.json", tmp_path / "d"
    canary.deploy([d], state, now=1.0, names=["a.txt", "b.txt"])
    (d / "b.txt").unlink()
    assert cli.main(["canary", "clear"]) == 0
    said = capsys.readouterr().out
    assert str(d / "b.txt") in said and "not connected" in said


def test_a_decoy_that_cannot_be_looked_at_is_not_called_gone(tmp_path, monkeypatch):
    state, d = tmp_path / "config" / "canary_state.json", tmp_path / "d"
    canary.deploy([d], state, now=1.0, names=["a.txt"])
    real = os.stat

    def stat(p, *a, **k):
        if str(p).endswith("a.txt"):
            raise PermissionError(13, "denied")
        return real(p, *a, **k)
    monkeypatch.setattr(os, "stat", stat)
    monkeypatch.setattr(Path, "stat", lambda self, **k: stat(str(self), **k))
    _hold(monkeypatch, "a.txt")
    assert canary.clear(state)["failed"] == [str(d / "a.txt")]


@pytest.mark.parametrize("damage", ["damaged", "held"])
def test_a_list_that_cannot_be_read_is_not_no_decoys(tmp_path, monkeypatch, capsys, damage):
    from spyscan import cli
    monkeypatch.setattr(service, "ROOT", tmp_path)
    state = tmp_path / "config" / "canary_state.json"
    canary.deploy([tmp_path / "d"], state, now=1.0, names=["a.txt"])
    if damage == "held":
        _hold(monkeypatch, state.name, method="read_text")
    else:
        state.write_text('{"canaries": [{}]}')
    for command in ("status", "audit-setup"):
        assert cli.main(["canary", command]) == 1
        got = capsys.readouterr()
        assert "no canaries" not in got.out and str(state) in got.err
    log = []
    from spyscan.collectors.base import ScanContext
    from spyscan.collectors.canary import CanaryCollector
    monkeypatch.setattr(service, "COLLECTORS", [CanaryCollector()])
    assert service.collect_all(ScanContext(root=tmp_path, now=2.0), log=log.append) == []
    assert any("decoy list" in line for line in log)


def test_a_held_baseline_gets_advice_that_fits(tmp_path):
    import sqlite3
    said = service.storage_error(sqlite3.OperationalError("database is locked"), tmp_path)
    assert "close" in said.lower() and "folder you can write to" not in said
