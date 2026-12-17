# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The SAIP Tool lints a package when it opens and after every save.

``saipAutoLintDue`` decides at each render of the Validation panel whether a
lint starts: open and save ask for one whether the panel is folded or not,
an edit only while it is expanded, and the panel's Auto switch (kept in
``localStorage``) turns all of it off. The predicate runs under node on a
state table; the wiring around it is read from the canonical source.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest


_ROOT = Path(__file__).resolve().parents[1]
_SOURCE = _ROOT / "gui_frontend/src/js/saip-workbench.js"


def _function(body: str, name: str) -> str:
    start = body.index("function " + name + "(")
    end = body.index("\n  function ", start + 1)
    async_end = body.find("\n  async function ", start + 1)
    if async_end != -1:
        end = min(end, async_end)
    return body[start:end]


# (auto switch, package state, lint due)
_CASES = [
    # Open and save: due whether the panel is folded or expanded.
    (True, {"valAutoLintPending": True, "valDockCollapsed": True}, True),
    (True, {"valAutoLintPending": True, "valDockCollapsed": False}, True),
    (True, {"valAutoLintPending": True, "validation": {"score": 90}}, True),
    # An edit: due only while the panel is expanded and holds no result.
    (True, {"valAutoRunPending": True, "valDockCollapsed": True}, False),
    (True, {"valAutoRunPending": True, "valDockCollapsed": False}, True),
    (True, {"valAutoRunPending": True, "valDockCollapsed": False, "validation": {}}, False),
    # Nothing asked for.
    (True, {"valDockCollapsed": False}, False),
    # A run in flight, a session that is gone, no session.
    (True, {"valAutoLintPending": True, "validationRunning": True}, False),
    (True, {"valAutoLintPending": True, "sessionUnavailable": True}, False),
    (True, {"valAutoLintPending": True, "sessionId": ""}, False),
    # The Auto switch off: never.
    (False, {"valAutoLintPending": True, "valDockCollapsed": True}, False),
    (False, {"valAutoRunPending": True, "valDockCollapsed": False}, False),
]


@pytest.mark.skipif(shutil.which("node") is None, reason="node not on PATH")
def test_auto_lint_due_follows_the_state_table() -> None:
    body = _SOURCE.read_text(encoding="utf-8")
    key_line = next(
        line for line in body.splitlines() if "var SAIP_AUTO_LINT_KEY = " in line
    )
    script = "\n".join(
        [
            "var store = {};",
            "var window = { localStorage: {",
            "  getItem: function (k) { return k in store ? store[k] : null; },",
            "  setItem: function (k, v) { store[k] = String(v); },",
            "} };",
            key_line,
            _function(body, "saipAutoLintEnabled"),
            _function(body, "saipSetAutoLintEnabled"),
            _function(body, "saipAutoLintDue"),
            "var cases = " + json.dumps(_CASES) + ";",
            "var out = cases.map(function (c) {",
            "  saipSetAutoLintEnabled(c[0]);",
            "  var pkg = Object.assign({ sessionId: 's1' }, c[1]);",
            "  return Boolean(saipAutoLintDue(pkg));",
            "});",
            "store = {};",
            "out.push(saipAutoLintEnabled());",
            "console.log(JSON.stringify(out));",
        ]
    )
    result = subprocess.run(
        ["node", "-e", script], capture_output=True, text=True, timeout=30, check=True
    )
    answers = json.loads(result.stdout)
    assert answers[:-1] == [case[2] for case in _CASES]
    # No stored choice reads as on.
    assert answers[-1] is True


def test_open_arms_the_lint_only_with_the_switch_on() -> None:
    body = _SOURCE.read_text(encoding="utf-8")
    assert "valAutoLintPending: saipAutoLintEnabled()," in body


def test_save_asks_for_a_lint_on_success_only() -> None:
    save = _function(_SOURCE.read_text(encoding="utf-8"), "saipSavePackage")
    success = save.index("await saipRefreshDirty(pkg);")
    arm = save.index("if (saipAutoLintEnabled()) pkg.valAutoLintPending = true;")
    failure = save.index("} catch (err) {")
    assert success < arm < failure
    assert save.index("if (!resp.ok) {") < success


def test_render_starts_the_due_lint_before_the_folded_return() -> None:
    render = _function(_SOURCE.read_text(encoding="utf-8"), "renderSaipValidation")
    due = render.index("if (saipAutoLintDue(pkg)) {")
    assert due < render.index("if (pkg.valDockCollapsed) return;")
    assert "pkg.valAutoLintPending = false;" in render[due:]


def test_a_run_keeps_the_header_and_an_edit_clears_the_running_flag() -> None:
    body = _SOURCE.read_text(encoding="utf-8")
    run = _function(body, "saipRunValidation")
    assert "host.innerHTML" not in run
    assert "pkg.validationRunning = true;" in run
    assert "saipRefreshPeLintChips(pkg);" in run
    invalidate = _function(body, "saipInvalidateValidation")
    assert "pkg.validationRunning = false;" in invalidate
    chips = _function(body, "saipRefreshPeLintChips")
    assert "saipActivePackage() !== pkg" in chips
