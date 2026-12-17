# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""SAIP workbench: the LCSI list of the FCP editor and the path-and-FID GFM Add file.

The helpers run under ``node`` from the built bundle. The LCSI names follow
ETSI TS 102 221 V18.4.0 §11.1.1.4.9 Table 11.7b, every row: no information,
creation, initialisation, operational activated / deactivated (b2 any),
termination (b1-b2 any), proprietary (b8-b5 not all zero), RFU for the rest.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

from tests.test_gui_saip_fcp_link_and_apply_keys import _function
from tests.test_gui_saip_sd_key_decode_and_ef_size_decimal import _array

_REPO_ROOT = Path(__file__).resolve().parents[1]
_APP_JS = _REPO_ROOT / "yggdrasim_common" / "gui_server" / "static" / "app.js"
_SOURCE = _REPO_ROOT / "gui_frontend" / "src" / "js" / "saip-workbench.js"


def _table_11_7b(value: int) -> str:
    if value & 0xF0:
        return "proprietary"
    if value == 0x00:
        return "no information"
    if value == 0x01:
        return "creation state"
    if value == 0x03:
        return "initialisation state"
    if value in (0x05, 0x07):
        return "operational - activated"
    if value in (0x04, 0x06):
        return "operational - deactivated"
    if value in (0x0C, 0x0D, 0x0E, 0x0F):
        return "termination state"
    return "RFU"


_HARNESS = r"""
__DEFS__

function fakeElement(tag) {
  var listeners = {};
  return {
    tagName: String(tag).toUpperCase(), value: "", children: [], options: [], attrs: {},
    appendChild: function (child) { this.children.push(child); if (child.tagName === "OPTION") this.options.push(child); return child; },
    addEventListener: function (type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
    dispatchEvent: function (event) { (listeners[event.type] || []).forEach(function (fn) { fn(event); }); },
    fire: function (type) { this.dispatchEvent({ type: type }); },
    setAttribute: function (k, v) { this.attrs[k] = v; },
    focus: function () { this.focused = true; },
  };
}
var document = { createElement: fakeElement };
function Event(type) { this.type = type; }

var out = {};
out.names = [];
for (var v = 0; v < 256; v++) out.names.push(saipLcsiStateName(v));
out.options = _SAIP_LCSI_OPTIONS.map(function (o) { return [o.hex, o.label]; });

var input = fakeElement("input");
input.value = "05";
var seen = [];
input.addEventListener("input", function () { seen.push(input.value); });
var select = saipBuildLcsiSelect(input);
out.sync = [select.value];
select.value = "0C"; select.fire("change");
out.sync.push(input.value, seen.slice());
input.value = "8a"; input.fire("input"); out.sync.push(select.value);
input.value = ""; input.fire("input"); out.sync.push(select.value);
input.value = "07"; input.fire("input"); out.sync.push(select.value);
select.value = "other"; select.fire("change"); out.sync.push(input.value, !!input.focused);
out.firstDisabled = select.options[0].disabled === true;

var views = [
  { fieldPath: "fileManagementCMD[0][1]", fileId: "6F3A" },
  { fieldPath: "fileManagementCMD[1][1]", fileId: "6F99" },
  { fieldPath: "fileManagementCMD[2][1]", fileId: "6f99" },
];
var pkg = { gfmFocusFile: { sectionKey: "gfm", transactionIndex: 2, fileId: "6F99" } };
out.focus = [saipGfmTakeFocusIndex(pkg, "gfm", views), pkg.gfmFocusFile];
pkg.gfmFocusFile = { sectionKey: "gfm", transactionIndex: 1, fileId: "6F99" };
out.focus.push(saipGfmTakeFocusIndex(pkg, "other", views), pkg.gfmFocusFile !== null);
out.focus.push(saipGfmTakeFocusIndex(pkg, "gfm", views));
out.focus.push(saipGfmTakeFocusIndex({}, "gfm", views));
pkg.gfmFocusFile = { sectionKey: "gfm", index: 9 };
out.focus.push(saipGfmTakeFocusIndex(pkg, "gfm", views));
pkg.gfmFocusFile = { sectionKey: "gfm", index: 1 };
out.focus.push(saipGfmTakeFocusIndex(pkg, "gfm", views));
process.stdout.write(JSON.stringify(out));
"""


@unittest.skipUnless(shutil.which("node") and _APP_JS.exists(), "node or the built bundle missing")
class LcsiAndGfmHelperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        bundle = _APP_JS.read_text(encoding="utf-8")
        defs = "\n".join(
            [_array(bundle, "_SAIP_LCSI_OPTIONS")]
            + [
                _function(bundle, name)
                for name in ("saipLcsiStateName", "saipBuildLcsiSelect", "saipGfmTakeFocusIndex")
            ]
        )
        completed = subprocess.run(
            ["node", "-e", _HARNESS.replace("__DEFS__", defs)],
            capture_output=True, text=True, timeout=30, check=False,
        )
        if completed.returncode != 0:
            raise AssertionError(completed.stderr)
        cls.out = json.loads(completed.stdout)

    def test_every_byte_reads_as_table_11_7b_says(self) -> None:
        self.assertEqual(self.out["names"], [_table_11_7b(value) for value in range(256)])

    def test_the_list_offers_every_defined_value_once(self) -> None:
        hexes = [row[0] for row in self.out["options"]]
        defined = [f"{v:02X}" for v in range(16) if _table_11_7b(v) not in ("RFU",)]
        self.assertEqual(sorted(hexes), sorted(defined))
        self.assertEqual(len(hexes), len(set(hexes)))
        self.assertEqual(hexes[0], "05")
        for hex_value, label in self.out["options"]:
            self.assertTrue(label.startswith(hex_value + " "), label)

    def test_list_and_hex_follow_each_other(self) -> None:
        self.assertEqual(
            self.out["sync"],
            ["05", "0C", ["0C"], "other", "", "07", "07", True],
        )
        self.assertTrue(self.out["firstDisabled"])

    def test_the_added_file_is_selected_once(self) -> None:
        self.assertEqual(self.out["focus"], [2, None, 0, True, 1, 0, 2, 1])


class WiringTests(unittest.TestCase):
    def test_lcsi_row_carries_the_list_and_gfm_add_asks_path_and_fid(self) -> None:
        source = _SOURCE.read_text(encoding="utf-8")
        start = source.index("  function saipGfmBuildAddFileBar(")
        bar = source[start : source.index("\n  function ", start + 1)]
        self.assertNotIn('"Descriptor"', bar)
        self.assertNotIn("file_descriptor", bar)
        self.assertIn("pkg.gfmFocusFile = {", bar)
        self.assertIn("td2.insertBefore(saipBuildLcsiSelect(input), input);", source)
        self.assertIn("selectRow(saipGfmTakeFocusIndex(pkg, sectionKey, cmdViews));", source)
        # Remove file sits at the end of the file's Current DF strip and asks there.
        self.assertIn("whereActions.appendChild(saipGfmBuildRemoveControl(", source)
        start = source.index("  function saipGfmBuildRemoveControl(")
        control = source[start : source.index("\n  function ", start + 1)]
        self.assertIn('"/api/actions/saip.gfm_remove_file/run"', control)
        self.assertIn("field_path: v.fieldPath", control)
        self.assertNotIn("window.confirm", control)


if __name__ == "__main__":
    unittest.main()
