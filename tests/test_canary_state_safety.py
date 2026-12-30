"""The decoy list (canary_state.json) is the only record of where the decoys are.
A deploy that cannot save it must leave no decoys behind, and a clear must not
claim success, or throw the list away, when it could not do its job."""
import json
import os
from pathlib import Path

import pytest

from spyscan import canary


def _files(folder):
    return sorted(p.name for p in folder.iterdir()) if folder.exists() else []


def test_save_preserves_an_unrelated_temporary_file(tmp_path):
    state = tmp_path / "canary_state.json"
    other = tmp_path / "canary_state.json.tmp"
    other.write_bytes(b"unrelated")
    canary._save_state(state, {"canaries": []})
    assert other.read_bytes() == b"unrelated"
    assert json.loads(state.read_bytes()) == {"canaries": []}


@pytest.mark.parametrize("rows", [None, False, 0, "", {}])
def test_clear_preserves_invalid_lists(tmp_path, rows):
    state = tmp_path / "canary_state.json"
    before = json.dumps({"canaries": rows}).encode()
    state.write_bytes(before)
    with pytest.raises(canary.DamagedStateError):
        canary.clear(state)
    assert state.read_bytes() == before


@pytest.mark.parametrize("value", [True, False, float("inf"), float("-inf"), float("nan")])
def test_invalid_measurements_are_rejected(value):
    row = dict(path="a.txt", sha256="abc", size=1, mtime=2, atime=value)
    assert canary._parse_state(json.dumps({"canaries": [row]})) is None


def test_a_deploy_that_cannot_save_its_list_plants_nothing(tmp_path):
    (tmp_path / "config").write_text("a file where the folder should be")
    with pytest.raises(OSError):
        canary.deploy([tmp_path / "d"], tmp_path / "config" / "canary_state.json", now=1.0)
    assert _files(tmp_path / "d") == []


def test_a_list_that_fails_after_planting_takes_the_decoys_back(tmp_path, monkeypatch):
    state = tmp_path / "config" / "canary_state.json"
    canary.deploy([tmp_path / "d"], state, now=1.0, names=["old.txt"])
    real, calls = canary._save_state, []

    def second_save_fails(path, data):
        calls.append(1)
        if len(calls) == 2:
            raise PermissionError(13, "in use", str(path))
        return real(path, data)

    monkeypatch.setattr(canary, "_save_state", second_save_fails)
    with pytest.raises(PermissionError):
        canary.deploy([tmp_path / "d"], state, now=2.0, names=["new.txt"])
    assert _files(tmp_path / "d") == ["old.txt"]
    assert canary.tracked_paths(state) == [str(tmp_path / "d" / "old.txt")]


def test_a_damaged_list_is_kept_and_reported(tmp_path):
    state = tmp_path / "config" / "canary_state.json"
    canary.deploy([tmp_path / "d"], state, now=1.0, names=["a.txt"])
    damaged = state.read_text(encoding="utf-8")[:40]
    state.write_text(damaged, encoding="utf-8")
    for action in (lambda: canary.clear(state),
                   lambda: canary.deploy([tmp_path / "d"], state, now=2.0, names=["b.txt"])):
        with pytest.raises(canary.DamagedStateError, match="damaged"):
            action()
    assert state.read_text(encoding="utf-8") == damaged
    assert _files(tmp_path / "d") == ["a.txt"]


def test_a_list_that_cannot_be_deleted_is_not_reported_as_cleared(tmp_path, monkeypatch):
    state = tmp_path / "config" / "canary_state.json"
    canary.deploy([tmp_path / "d"], state, now=1.0, names=["a.txt"])
    real = Path.unlink

    def held(self, *a, **k):
        if self.name == state.name:
            raise PermissionError(13, "in use", str(self))
        return real(self, *a, **k)

    monkeypatch.setattr(Path, "unlink", held)
    with pytest.raises(OSError, match="decoys were removed"):
        canary.clear(state)
    monkeypatch.setattr(Path, "unlink", real)
    assert canary.clear(state)["missing"] == [str(tmp_path / "d" / "a.txt")]
    assert not state.exists()


def test_saving_the_list_leaves_no_half_written_file(tmp_path, monkeypatch):
    state = tmp_path / "config" / "canary_state.json"
    canary.deploy([tmp_path / "d"], state, now=1.0, names=["a.txt"])
    before = state.read_text(encoding="utf-8")

    def no_replace(*a, **k):
        raise PermissionError(13, "in use")

    monkeypatch.setattr(os, "replace", no_replace)
    with pytest.raises(OSError):
        canary._save_state(state, {"canaries": []})
    assert state.read_text(encoding="utf-8") == before
    assert _files(state.parent) == [state.name]
