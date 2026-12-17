# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The FCP editor's special file information boxes and its one pattern row.

ETSI TS 102 222 V17.1.0 section 6.3.2.2.2 Table 5 codes the special file
information byte: b8 high update activity, b7 readable and updatable when
deactivated, and any value with b6..b1 set is RFU. The editor shows b8 and b7
as boxes beside the hex and keeps every other bit as it is. Table 4a note 1
keeps tags 'C1' (fill pattern) and 'C2' (repeat pattern) apart, so the editor
has one pattern row with a choice of which the hex is applied as. The helpers
run from the built bundle under ``node``.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

from tests.test_gui_saip_json_find import _function


_REPO_ROOT = Path(__file__).resolve().parents[1]
_APP_JS = _REPO_ROOT / "yggdrasim_common" / "gui_server" / "static" / "app.js"
_SOURCE_JS = _REPO_ROOT / "gui_frontend" / "src" / "js" / "saip-workbench.js"
_NAMING = _REPO_ROOT / "guides" / "NAMING_CONVENTIONS.md"

# TS 102 222 V17.1.0 Table 5, every defined value, plus RFU and malformed input.
_TABLE_5 = {
    "00": {"b8": False, "b7": False, "rfu": 0},
    "40": {"b8": False, "b7": True, "rfu": 0},
    "80": {"b8": True, "b7": False, "rfu": 0},
    "C0": {"b8": True, "b7": True, "rfu": 0},
}

_PATTERN_CASES = {
    "none": {},
    "own_fill": {"proprietary_fill_pattern": "00FF"},
    "own_repeat": {"proprietary_repeat_pattern": "A55A"},
    "both_own": {"proprietary_fill_pattern": "00FF", "proprietary_repeat_pattern": "A55A"},
    "template_fill_own_repeat": {
        "proprietary_fill_pattern": "FF", "proprietary_fill_pattern_source": "template",
        "proprietary_repeat_pattern": "A55A",
    },
    "template_repeat_only": {
        "proprietary_repeat_pattern": "00", "proprietary_repeat_pattern_source": "template",
    },
}

_HARNESS = r"""
var SAIP_SPECIAL_INFO_BITS = [
  { mask: 0x80, label: "High update activity", bit: "b8" },
  { mask: 0x40, label: "Readable and updatable when deactivated", bit: "b7" },
];
%(defs)s
var table = %(table)s;
var out = { parse: {}, setBits: {}, patterns: {} };
Object.keys(table).concat(["41", "3F", "", "1", "XY"]).forEach(function (hex) {
  out.parse[hex] = saipSpecialInfoByte(hex);
});
out.setBits = {
  b8_on_00: saipSpecialInfoWithBit("00", 0x80, true),
  b7_on_80: saipSpecialInfoWithBit("80", 0x40, true),
  b8_off_C0: saipSpecialInfoWithBit("C0", 0x80, false),
  b7_off_41: saipSpecialInfoWithBit("41", 0x40, false),
  b7_on_empty: saipSpecialInfoWithBit("", 0x40, true),
  both_off_C0: saipSpecialInfoWithBit(saipSpecialInfoWithBit("C0", 0x80, false), 0x40, false),
};
var cases = %(cases)s;
Object.keys(cases).forEach(function (k) { out.patterns[k] = saipFcpPatternState(cases[k]); });
process.stdout.write(JSON.stringify(out));
"""


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class HelperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        source = _APP_JS.read_text(encoding="utf-8")
        defs = "\n".join(
            _function(source, name)
            for name in ("saipSpecialInfoByte", "saipSpecialInfoWithBit", "saipFcpPatternState")
        )
        script = _HARNESS % {
            "defs": defs, "table": json.dumps(_TABLE_5), "cases": json.dumps(_PATTERN_CASES),
        }
        result = subprocess.run(
            ["node", "-e", script], capture_output=True, text=True, timeout=30, check=False,
        )
        if result.returncode != 0:
            raise AssertionError(result.stderr)
        cls.out = json.loads(result.stdout)

    def test_every_table_5_value_reads_as_its_bits(self) -> None:
        for hex_value, bits in _TABLE_5.items():
            with self.subTest(value=hex_value):
                parsed = self.out["parse"][hex_value]
                self.assertTrue(parsed["valid"])
                self.assertEqual(bool(parsed["byte"] & 0x80), bits["b8"])
                self.assertEqual(bool(parsed["byte"] & 0x40), bits["b7"])
                self.assertEqual(parsed["rfu"], bits["rfu"])

    def test_rfu_bits_are_reported_and_kept(self) -> None:
        self.assertEqual(self.out["parse"]["41"]["rfu"], 0x01)
        self.assertEqual(self.out["parse"]["3F"]["rfu"], 0x3F)
        self.assertEqual(self.out["setBits"]["b7_off_41"], "01")

    def test_an_empty_byte_is_the_default_and_malformed_input_is_flagged(self) -> None:
        self.assertTrue(self.out["parse"][""]["empty"])
        self.assertEqual(self.out["parse"][""]["byte"], 0)
        self.assertFalse(self.out["parse"]["1"]["valid"])
        self.assertFalse(self.out["parse"]["XY"]["valid"])

    def test_the_boxes_set_their_bit_and_both_off_gives_00(self) -> None:
        self.assertEqual(self.out["setBits"]["b8_on_00"], "80")
        self.assertEqual(self.out["setBits"]["b7_on_80"], "C0")
        self.assertEqual(self.out["setBits"]["b8_off_C0"], "40")
        self.assertEqual(self.out["setBits"]["b7_on_empty"], "40")
        # Both unticked sends '00', a value the server takes; the field is
        # never left empty, which it refuses.
        self.assertEqual(self.out["setBits"]["both_off_C0"], "00")

    def test_the_pattern_row_starts_on_the_files_own_pattern(self) -> None:
        patterns = self.out["patterns"]
        self.assertEqual((patterns["none"]["kind"], patterns["none"]["value"]), ("fillPattern", ""))
        self.assertEqual((patterns["own_fill"]["kind"], patterns["own_fill"]["value"]), ("fillPattern", "00FF"))
        self.assertEqual(
            (patterns["own_repeat"]["kind"], patterns["own_repeat"]["value"]), ("repeatPattern", "A55A"),
        )
        self.assertEqual(patterns["template_repeat_only"]["kind"], "repeatPattern")
        self.assertTrue(patterns["template_repeat_only"]["inherited"])

    def test_only_two_own_patterns_conflict(self) -> None:
        patterns = self.out["patterns"]
        self.assertTrue(patterns["both_own"]["conflict"])
        self.assertEqual(patterns["both_own"]["other"], "A55A")
        # TCA SAIP v3.4.1 section 8.3.3: the Fcp's pattern overwrites the
        # template's, so a template fill under an own repeat is no conflict.
        mixed = patterns["template_fill_own_repeat"]
        self.assertFalse(mixed["conflict"])
        self.assertEqual((mixed["kind"], mixed["value"]), ("repeatPattern", "A55A"))
        for name in ("none", "own_fill", "own_repeat", "template_repeat_only"):
            self.assertFalse(patterns[name]["conflict"], name)


class WiringTests(unittest.TestCase):
    def setUp(self) -> None:
        self.source = _SOURCE_JS.read_text(encoding="utf-8")

    def test_the_special_info_row_carries_the_boxes(self) -> None:
        general = _function(self.source, "saipFileRenderGeneral")
        self.assertIn('if (spec.sub === "proprietaryEFInfo.specialFileInformation") {', general)
        self.assertIn("td2.appendChild(saipBuildSpecialInfoBits(input));", general)

    def test_the_kind_choice_neither_applies_nor_clears_the_hex(self) -> None:
        editor = _function(self.source, "saipBuildFcpPatternEditor")
        change = editor[editor.index('select.addEventListener("change"'):]
        change = change[: change.index("});")]
        self.assertNotIn("click", change)
        self.assertNotIn("input.value", change)
        self.assertIn('input.dataset.sub = "proprietaryEFInfo." + select.value;', change)

    def test_an_empty_pattern_reaches_the_server_and_a_removal_is_logged(self) -> None:
        apply = _function(self.source, "saipApplyFieldEdit")
        self.assertIn('|| subKey === "proprietaryEFInfo.fillPattern"', apply)
        self.assertIn('|| subKey === "proprietaryEFInfo.repeatPattern");', apply)
        self.assertIn("data.pattern_removed", apply)

    def test_labels_are_anchored(self) -> None:
        naming = _NAMING.read_text(encoding="utf-8")
        self.assertIn("| Fill / repeat pattern", naming)
        self.assertIn("| High update activity (b8), Readable and updatable when deactivated (b7)", naming)


if __name__ == "__main__":
    unittest.main()
