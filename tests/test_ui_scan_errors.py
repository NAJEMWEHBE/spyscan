"""The scan buttons' error text must stay on the screen: doScan wrote the reason
and then reset the hint line, so a failed scan simply went quiet. Runs the real
app.js in Node against a stubbed page."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

APP_JS = Path(__file__).resolve().parents[1] / "src" / "spyscan" / "app" / "ui" / "app.js"
NODE = shutil.which("node")

HARNESS = r"""
const fs = require("fs"), vm = require("vm");
const [src, route, status, error] = [fs.readFileSync(process.argv[1], "utf8"),
  process.argv[2], Number(process.argv[3]), process.argv[4]];
const els = {};
const el = (id) => ({ textContent: "", innerHTML: "", hidden: false, disabled: false,
  addEventListener() {}, appendChild() {}, querySelector: (q) => get(id + q) });
const get = (id) => (els[id] ??= el(id));
const reply = { ok: false, status, json: async () => ({ ok: false, error }) };
const ctx = { console, setTimeout, window: {}, navigator: {}, confirm: () => true,
  document: { getElementById: get, createElement: () => el("new"), cookie: "" },
  fetch: async (u, o) => o ? reply
    : { ok: true, status: 200, json: async () => ({ deployed: false }) } };
vm.createContext(ctx);
vm.runInContext(src, ctx);
ctx.route = route;
vm.runInContext("doScan(route)", ctx).then(() =>
  console.log(JSON.stringify({ hint: get("scanHint").textContent,
                               busy: get("scanBtn").disabled })));
"""


def _scan(route, status, error):
    out = subprocess.run([NODE, "-e", HARNESS, str(APP_JS), route, str(status), error],
                         capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@pytest.mark.skipif(NODE is None, reason="needs Node to run app.js")
@pytest.mark.parametrize("route", ["/api/scan", "/api/triage"])
def test_a_failed_scan_says_why_and_the_button_works_again(route):
    # the folder is called 'baseline': the text must not be mistaken for a missing one
    got = _scan(route, 500, "could not read or write its files in D:\\baseline")
    assert got == {"hint": "Scan failed: could not read or write its files in D:\\baseline",
                   "busy": False}


@pytest.mark.skipif(NODE is None, reason="needs Node to run app.js")
def test_a_scan_without_a_baseline_says_to_set_one():
    got = _scan("/api/scan", 409, "no baseline yet - run a baseline first")
    assert got["hint"].startswith("No baseline yet")


@pytest.mark.skipif(NODE is None, reason="needs Node to run app.js")
@pytest.mark.parametrize("unchecked,said", [(0, False), (1, True), (3, True)])
def test_the_verdict_says_what_stayed_unchecked(unchecked, said):
    script = HARNESS[:HARNESS.index("ctx.route")] + (
        "vm.runInContext('showVerdict({alert: 0, review: 0, info: 5, unchecked: ' + route + '})', ctx);"
        "console.log(JSON.stringify(get('verdictSub').textContent));")
    out = subprocess.run([NODE, "-e", script, str(APP_JS), str(unchecked), "0", ""],
                         capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert out.returncode == 0, out.stderr
    assert ("gave no answer to the signature check" in json.loads(out.stdout)) is said


def _panel(call, reply):
    """What the decoy panel says after ``call`` when every request gets ``reply``."""
    script = HARNESS[:HARNESS.index("ctx.route")] + (
        "ctx.fetch = async () => ({ ok: true, status: 200, json: async () => JSON.parse(route) });"
        "vm.runInContext(status0, ctx).then(() =>"
        "console.log(JSON.stringify(get('canaryStatus').textContent)));").replace(
            "status0", "process.argv[4]")
    out = subprocess.run([NODE, "-e", script, str(APP_JS), json.dumps(reply), "0", call],
                         capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@pytest.mark.skipif(NODE is None, reason="needs Node to run app.js")
def test_a_decoy_list_that_cannot_be_read_is_not_no_decoys():
    said = _panel("refreshCanary()", {"ok": False, "error": "the decoy list X is damaged"})
    assert "the decoy list X is damaged" in said


@pytest.mark.skipif(NODE is None, reason="needs Node to run app.js")
def test_the_old_decoy_rows_go_when_the_list_cannot_be_read():
    script = HARNESS[:HARNESS.index("ctx.route")] + (
        # after the page's own first refresh has finished
        "setTimeout(() => {"
        "get('canaryList').innerHTML = 'old rows'; get('canaryList').hidden = false;"
        "get('canaryMeta').textContent = '1 armed';"
        "ctx.fetch = async () => ({ ok: false, json: async () => ({ error: 'damaged' }) });"
        "vm.runInContext('refreshCanary()', ctx).then(() => console.log(JSON.stringify("
        "[get('canaryList').innerHTML, get('canaryList').hidden, get('canaryMeta').textContent])));"
        "}, 50);")
    out = subprocess.run([NODE, "-e", script, str(APP_JS), "", "0", ""],
                         capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == ["", True, ""]


@pytest.mark.skipif(NODE is None, reason="needs Node to run app.js")
def test_a_clean_verdict_names_the_part_that_was_not_checked():
    script = HARNESS[:HARNESS.index("ctx.route")] + (
        "vm.runInContext('showVerdict({alert: 0, review: 0, info: 5, unchecked: 0}, "
        "{not_checked: [\"decoys: the list is damaged\"]})', ctx);"
        "console.log(JSON.stringify(get('verdictSub').textContent));")
    out = subprocess.run([NODE, "-e", script, str(APP_JS), "", "0", ""],
                         capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert out.returncode == 0, out.stderr
    said = json.loads(out.stdout)
    assert "decoys: the list is damaged" in said and "likely clean" not in said


@pytest.mark.skipif(NODE is None, reason="needs Node to run app.js")
def test_clearing_names_the_decoys_that_were_not_found():
    said = _panel("doCanaryClear()", {"ok": True, "removed": [], "missing": ["E:\\d\\b.txt"],
                                      "failed": [], "deployed": False})
    assert "E:\\d\\b.txt" in said and "not connected" in said
