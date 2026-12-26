# src/spyscan/proc.py
"""How spyscan starts the Windows tools it reads from.

The packaged app has no console, so Windows opens a visible one for every
console program it starts (PowerShell, schtasks, driverquery, wevtutil, ...)
unless that start says not to: about a hundred windows flashed by per scan.
Every subprocess call passes ``creationflags=NO_WINDOW``
(tests/test_no_console_windows.py checks them all).
"""
import subprocess

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
