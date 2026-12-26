"""The packaged app is windowed (spyscan.spec, console=False), so every helper
program it starts without CREATE_NO_WINDOW pops up a console window of its own:
one first look flashed about a hundred of them over whatever the user was doing,
and told anyone watching the screen that a scan was running."""
import ast
import subprocess
import sys
from pathlib import Path

from spyscan import powershell
from spyscan.proc import NO_WINDOW

SRC = Path(__file__).resolve().parents[1] / "src" / "spyscan"
_STARTERS = {"run", "Popen", "call", "check_call", "check_output"}


def _starts(tree):
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "subprocess" and node.func.attr in _STARTERS):
            yield node


def test_every_helper_program_is_started_without_a_window():
    seen, bare = 0, []
    for path in sorted(SRC.rglob("*.py")):
        for call in _starts(ast.parse(path.read_text(encoding="utf-8"))):
            seen += 1
            flags = [k.value for k in call.keywords if k.arg == "creationflags"]
            if not (flags and isinstance(flags[0], ast.Name) and flags[0].id == "NO_WINDOW"):
                bare.append(f"{path.relative_to(SRC)}:{call.lineno}")
    assert seen >= 6, "the search no longer finds the calls it is meant to check"
    assert not bare, f"started with a console window: {bare}"


def test_subprocess_is_only_used_through_its_module_name():
    # 'from subprocess import run' would slip past the check above
    for path in SRC.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom):
                assert node.module != "subprocess", path
            if isinstance(node, ast.Import):
                assert all(a.asname is None for a in node.names if a.name == "subprocess"), path


def test_the_flag_really_gives_the_child_no_console_window():
    out = subprocess.run(
        [sys.executable, "-c",
         "import ctypes; k = ctypes.windll.kernel32; "
         "k.GetConsoleWindow.restype = ctypes.c_void_p; print(k.GetConsoleWindow())"],
        capture_output=True, text=True, timeout=60, creationflags=NO_WINDOW)
    assert out.stdout.strip() == "None"


def test_powershell_passes_the_flag(monkeypatch):
    got = {}

    def fake(args, **kw):
        got.update(kw)
        return subprocess.CompletedProcess(args, 0, stdout=b"x", stderr=b"")

    monkeypatch.setattr(powershell.subprocess, "run", fake)
    assert powershell.run("'x'") == b"x"
    assert got["creationflags"] == subprocess.CREATE_NO_WINDOW
