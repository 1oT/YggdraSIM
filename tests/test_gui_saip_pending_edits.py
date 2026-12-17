# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""The SAIP workbench's pending edits, run under node on the page's own code.

An editor whose fields were changed holds the edit and applies it when it
leaves the page or before a save; its own Apply, Cancel or Revert settles it,
and Undo or a discarding close drops it.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parents[1] / "gui_frontend" / "src" / "js" / "saip-workbench.js"

_HARNESS = r"""
var logged = [];
var logBus = { emit: function (e) { logged.push(e); } };
var activePkg = { id: "pkg-a" };
function saipActivePackage() { return activePkg; }
var observerCallback = null;
function MutationObserver(cb) { observerCallback = cb; }
MutationObserver.prototype.observe = function () {};
function El(tag, opts) {
  opts = opts || {};
  this.tagName = tag.toUpperCase();
  this.type = opts.type || "";
  this.textContent = opts.text || "";
  this.title = "";
  this.disabled = false;
  this.parent = null;
  this.children = [];
  this.listeners = {};
  this.attached = false;
  this.clicks = 0;
  var classes = new Set();
  this.classList = {
    add: function (c) { classes.add(c); },
    remove: function (c) { classes.delete(c); },
    contains: function (c) { return classes.has(c); },
  };
}
El.prototype.append = function (child) { child.parent = this; this.children.push(child); return child; };
Object.defineProperty(El.prototype, "isConnected", { get: function () {
  var node = this;
  while (node) { if (node.attached) return true; node = node.parent; }
  return false;
} });
El.prototype.addEventListener = function (type, fn, capture) {
  var key = (capture ? "capture:" : "") + type;
  (this.listeners[key] = this.listeners[key] || []).push(fn);
};
El.prototype.removeAttribute = function (name) { if (name === "title") this.title = ""; };
El.prototype.contains = function (other) {
  for (var node = other; node; node = node.parent) { if (node === this) return true; }
  return false;
};
El.prototype.closest = function (selector) {
  for (var node = this; node; node = node.parent) {
    if (selector === "button" && node.tagName === "BUTTON") return node;
    if (selector === "[data-saip-no-pending]" && node.noPending) return node;
  }
  return null;
};
El.prototype.querySelector = function () { return null; };
El.prototype.dispatch = function (type) {
  var ev = { type: type, target: this };
  var path = [];
  for (var node = this; node; node = node.parent) path.unshift(node);
  path.forEach(function (n) { (n.listeners["capture:" + type] || []).forEach(function (fn) { fn(ev); }); });
  path.reverse().forEach(function (n) { (n.listeners[type] || []).forEach(function (fn) { fn(ev); }); });
};
El.prototype.click = function () { if (this.disabled) return; this.clicks += 1; this.dispatch("click"); };
var document = { body: new El("body") };
document.body.attached = true;

%s

function editor(parent, refuses) {
  var scope = parent.append(new El("div"));
  var input = scope.append(new El("input", { type: "text" }));
  var apply = scope.append(new El("button", { text: "Apply" }));
  // An Apply that reaches the session sends a request (saipMutationFetch).
  if (!refuses) apply.addEventListener("click", function () { _saipMutationSeq += 1; });
  var cancel = scope.append(new El("button", { text: "Cancel" }));
  var search = scope.append(new El("input", { type: "search" }));
  saipTrackPendingEdits(scope, apply);
  return { scope: scope, input: input, apply: apply, cancel: cancel, search: search };
}

var out = {};
var host = document.body.append(new El("div"));

var a = editor(host);
a.input.dispatch("input");
out.marked = a.scope.classList.contains("saip-edit-pending");
host.children = []; a.scope.parent = null;
observerCallback();
out.appliedOnLeave = a.apply.clicks;
out.settledAfterLeave = a.scope.classList.contains("saip-edit-pending");
observerCallback();
out.appliedOnce = a.apply.clicks;

var b = editor(host);
b.input.dispatch("input");
b.apply.click();
b.scope.parent = null;
observerCallback();
out.ownApplyOnly = b.apply.clicks;

var c = editor(host);
c.input.dispatch("input");
c.cancel.click();
c.scope.parent = null;
observerCallback();
out.cancelApplies = c.apply.clicks;

var d = editor(host);
d.search.dispatch("input");
out.searchMarks = d.scope.classList.contains("saip-edit-pending");

var outer = editor(host);
var inner = editor(outer.scope);
inner.input.dispatch("change");
out.innerMarked = inner.scope.classList.contains("saip-edit-pending");
out.outerMarked = outer.scope.classList.contains("saip-edit-pending");
saipDropPendingEdits({ id: "pkg-a" });

var e = editor(host);
e.input.dispatch("input");
activePkg = { id: "pkg-b" };
var f = editor(host);
f.input.dispatch("input");
saipDropPendingEdits({ id: "pkg-a" });
out.dropOwnPackage = e.scope.classList.contains("saip-edit-pending");
out.keepOtherPackage = f.scope.classList.contains("saip-edit-pending");
saipApplyPendingEdits({ id: "pkg-b" });
out.flushApplies = f.apply.clicks;

var g = editor(host);
g.input.dispatch("input");
g.apply.disabled = true;
saipApplyPendingEdits(null);
out.waitsWhileDisabled = g.apply.clicks;
g.apply.disabled = false;
out.loggedBefore = logged.length;

var k = editor(host);
var picker = k.scope.append(new El("select"));
picker.addEventListener("change", function () { _saipMutationSeq += 1; });
picker.dispatch("change");
out.selfApplyingMarks = k.scope.classList.contains("saip-edit-pending");

var m = editor(host);
var toolbar = m.scope.append(new El("div"));
toolbar.noPending = true;
var recordSelect = toolbar.append(new El("select"));
recordSelect.dispatch("change");
out.browsingMarks = m.scope.classList.contains("saip-edit-pending");
out.hasPending = saipHasPendingEdits({ id: "pkg-b" });
var h = editor(host, true);
h.input.dispatch("input");
h.scope.parent = null;
observerCallback();
setTimeout(function () {
  out.appliesWhenEnabled = g.apply.clicks;
  out.hasPendingAfter = saipHasPendingEdits({ id: "pkg-b" });
  out.refusedLogged = logged.map(function (e) { return e.message; });
  console.log(JSON.stringify(out));
}, 150);
"""


def _pending_edit_source() -> str:
    text = _SRC.read_text(encoding="utf-8")
    editable = text[text.index("  function saipEventTargetIsEditable("):text.index("  // Ctrl/Cmd+Enter in a control")]
    block = text[text.index("  // Pending edits."):text.index("  // Session mutations in flight.")]
    return editable + block


def test_pending_edits_are_applied_when_the_editor_goes() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    script = _HARNESS % _pending_edit_source()
    proc = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert out["marked"] is True
    assert out["appliedOnLeave"] == 1
    assert out["settledAfterLeave"] is False
    assert out["appliedOnce"] == 1
    assert out["ownApplyOnly"] == 1
    assert out["cancelApplies"] == 0
    assert out["searchMarks"] is False
    assert out["innerMarked"] is True
    assert out["outerMarked"] is False
    assert out["dropOwnPackage"] is False
    assert out["keepOtherPackage"] is True
    assert out["flushApplies"] == 1
    assert out["waitsWhileDisabled"] == 0
    assert out["appliesWhenEnabled"] == 1
    assert out["selfApplyingMarks"] is False
    assert out["browsingMarks"] is False
    assert out["hasPending"] is True
    assert out["hasPendingAfter"] is False
    # Only an edit refused after its editor left the page goes to the dock.
    assert out["loggedBefore"] == 0
    assert len(out["refusedLogged"]) == 1
    assert "not applied" in out["refusedLogged"][0]


def test_the_workbench_applies_and_drops_at_the_right_points() -> None:
    text = _SRC.read_text(encoding="utf-8")

    def body(name: str) -> str:
        start = text.index(f"function {name}(")
        return text[start:text.index("\n  }\n", start)]

    assert "saipApplyPendingEdits(pkg)" in body("saipFlushPendingAutoApplies")
    assert "saipDropPendingEdits(pkg)" in body("saipCancelPendingAutoApplies")
    assert "saipDropPendingEdits(pkg)" in body("saipRibbonHistory")
    # Closing asks when an edit is pending and drops it.
    assert text.count("var unsaved = pkg.dirty === true || saipHasPendingEdits(pkg);") == 2
    assert "saipFlushPendingAutoApplies(pkg)" in body("saipSavePackage")
    for helper in ("saipBindApplyChord", "_saipWizardApplyButton", "saipMakeApplyBar", "saipTypedFieldRow"):
        assert "saipTrackPendingEdits(" in body(helper), helper
    assert "saipTrackPendingEdits(tr, btn)" in body("saipFileRenderGeneral")
    assert "_saipMutationSeq += 1" in body("saipMutationFetch")
