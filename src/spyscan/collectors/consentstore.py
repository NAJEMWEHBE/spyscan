from __future__ import annotations
from spyscan.facts import Fact, make_key
from spyscan.collectors.base import NO_MORE_ITEMS, Collector, ScanContext

name = "consentstore"
_ATTACK = {"webcam": "T1125", "microphone": "T1123"}
_NONPACKAGED = "NonPackaged"


def _subkeys(winreg, key, errors):
    i = 0
    while True:
        try:
            yield winreg.EnumKey(key, i)
            i += 1
        except OSError as e:
            if e.winerror != NO_MORE_ITEMS:
                errors.append(e)
            return


def gather(problems: list[str] | None = None) -> list[tuple]:    # impure: walk registry
    import winreg
    rows, errors = [], []
    bases = [(winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")]
    root = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"

    def add(scope, cap, app_id):
        try:
            ak = winreg.OpenKey(hive, f"{root}\\{cap}\\{app_id}")
        except FileNotFoundError:
            return
        except OSError as e:
            errors.append(e)
            return
        rows.append((scope, cap, app_id,
                     _rd(winreg, ak, "LastUsedTimeStart", errors),
                     _rd(winreg, ak, "LastUsedTimeStop", errors)))

    for hive, scope in bases:
        for cap in ("webcam", "microphone"):
            try:
                k = winreg.OpenKey(hive, root + "\\" + cap)
            except FileNotFoundError:
                continue
            except OSError as e:
                errors.append(e)
                continue
            for app in _subkeys(winreg, k, errors):
                if app == _NONPACKAGED:
                    # Container, not an app (ADR 0002 rule 2): its children are the
                    # classic Win32 apps ('#'-encoded exe paths) -- the population
                    # the webcam/mic feature exists to watch. Enumerate them; never
                    # emit the container itself.
                    try:
                        nk = winreg.OpenKey(hive, f"{root}\\{cap}\\{app}")
                    except FileNotFoundError:
                        continue
                    except OSError as e:
                        errors.append(e)
                        continue
                    for child in _subkeys(winreg, nk, errors):
                        add(scope, cap, f"{app}\\{child}")
                else:
                    add(scope, cap, app)
    if errors and problems is not None:
        problems.append(f"camera and microphone use: {len(errors)} registry "
                        f"read{'' if len(errors) == 1 else 's'} failed ({errors[0]})")
    return rows


def _rd(winreg, key, val, errors):
    try:
        return winreg.QueryValueEx(key, val)[0]
    except FileNotFoundError:
        return None
    except OSError as e:
        errors.append(e)
        return None


def parse(rows: list[tuple]) -> list[Fact]:
    facts = []
    for scope, cap, app_id, start, stop in rows:
        container, _, leaf = app_id.partition("\\")
        if leaf:                     # NonPackaged\<raw>: '#'-encoded Win32 exe path
            app_name = leaf.replace("#", "\\")
            key_parts = (cap, scope, container, app_name)
            packaged = False
        else:                        # Store package id, used verbatim
            app_name = app_id
            key_parts = (cap, scope, app_name)
            packaged = True
        facts.append(Fact(
            collector=name,
            # HKCU and HKLM ConsentStore entries are distinct registry records, so
            # scope is identity (ADR 0002 rule 1) -- without it they collide.
            entity_key=make_key(name, *key_parts),
            kind="device_use",
            label=f"{cap}: {app_name}",
            attack_id=_ATTACK.get(cap),
            attrs={"scope": scope, "capability": cap, "app": app_name,
                   "packaged": packaged,
                   "last_start": start, "last_stop": stop,
                   "in_use_now": stop == 0},
        ))
    return facts


class ConsentStoreCollector(Collector):
    """Webcam/mic ConsentStore usage (registry). ctx only collects problems."""
    name = "consentstore"

    def gather(self, ctx: ScanContext) -> list[tuple]:
        return gather(ctx.problems)

    def parse(self, raw) -> list[Fact]:
        return parse(raw)
