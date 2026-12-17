# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""SAIP workbench: decoded key usage and access in the PE-SD key rows, and the
EF size edited in decimal beside its hex.

The helpers run under ``node`` from the built bundle. Key usage is GP Card
Spec v2.4 §11.1.9 Tables 11-17 and 11-18 (9 bits, the second byte's b7-b1
RFU); key access is §11.1.10 Table 11-19, every row (4 values, 2 ranges).
"""

from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

from tests.test_gui_saip_fcp_link_and_apply_keys import _function, _table


_REPO_ROOT = Path(__file__).resolve().parents[1]
_APP_JS = _REPO_ROOT / "yggdrasim_common" / "gui_server" / "static" / "app.js"
_SOURCE = _REPO_ROOT / "gui_frontend" / "src" / "js" / "saip-workbench.js"


def _array(source: str, name: str) -> str:
    start = source.index(f"var {name} = [")
    end = source.index("];", start)
    return source[start : end + 2]


_HARNESS = r"""
__DEFS__

function fakeElement(tag) {
  var listeners = {};
  var attrs = {};
  return {
    tagName: String(tag).toUpperCase(), value: "", children: [], attrs: attrs,
    appendChild: function (child) { this.children.push(child); return child; },
    addEventListener: function (type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
    fire: function (type) { (listeners[type] || []).forEach(function (fn) { fn({ target: this }); }, this); },
    setAttribute: function (k, v) { attrs[k] = String(v); },
    removeAttribute: function (k) { delete attrs[k]; },
    toggleAttribute: function (k, on) { if (on) attrs[k] = ""; else delete attrs[k]; },
  };
}
var document = { createElement: fakeElement };

var out = {};
out.usage = ["18", "14", "48", "3C", "82", "C8", "8080", "0001", "", "1"]
  .map(saipSdKeyUsageReading);
out.access = ["00", "01", "02", "03", "1F", "20", "FE", "FF", "", "123"]
  .map(saipSdKeyAccessReading);
out.decToHex = [
  ["1500", "05DC"], ["100", "05DC"], ["300", "17"], ["70000", ""], ["0", ""],
  ["4294967295", ""], ["4294967296", ""], ["12a", "05"], ["", "05"], ["255", "0000000A"],
].map(function (pair) { return saipEfSizeHexFromDecimal(pair[0], pair[1]); });

var hex = fakeElement("input");
hex.value = "05DC";
var wrap = saipBuildEfSizeDecimalInput(hex);
var dec = wrap.children[0];
var steps = [];
function snap() {
  steps.push({ hex: hex.value, dec: dec.value,
               hexInvalid: "aria-invalid" in hex.attrs, decInvalid: "aria-invalid" in dec.attrs });
}
snap();
dec.value = "2048"; dec.fire("input"); snap();
hex.value = "0010"; hex.fire("input"); snap();
dec.value = "12a"; dec.fire("input"); snap();
hex.value = "XYZ"; hex.fire("input"); snap();
dec.value = "70000"; dec.fire("input"); snap();
out.steps = steps;
process.stdout.write(JSON.stringify(out));
"""


def _run_node() -> dict:
    bundle = _APP_JS.read_text(encoding="utf-8")
    defs = "\n".join(
        [
            _table(bundle, "_GP_KEY_USAGE_NAMED"),
            _table(bundle, "_SAIP_SD_KEY_ACCESS_SHORT"),
            _array(bundle, "_SAIP_KEY_USAGE_OPTIONS"),
            _array(bundle, "_SAIP_KEY_ACCESS_OPTIONS"),
        ]
        + [
            _function(bundle, name)
            for name in (
                "saipSdKeyUsageReading",
                "saipSdKeyAccessReading",
                "saipEfSizeHexFromDecimal",
                "saipBuildEfSizeDecimalInput",
            )
        ]
    )
    completed = subprocess.run(
        ["node", "-e", _HARNESS.replace("__DEFS__", defs)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if completed.returncode != 0:
        raise AssertionError(completed.stderr)
    return json.loads(completed.stdout)


@unittest.skipUnless(shutil.which("node") and _APP_JS.exists(), "node or the built bundle missing")
class SdKeyReadingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.out = _run_node()

    def test_usage_names_the_gp_value_and_lists_the_bits(self) -> None:
        usage = self.out["usage"]
        self.assertEqual(usage[0]["short"], "(C-ENC)")
        self.assertEqual(
            usage[0]["long"],
            "Secure messaging command data fields, Confidentiality (CT)",
        )
        self.assertEqual(usage[1]["short"], "(C-MAC)")
        self.assertEqual(usage[2]["short"], "(C-DEK)")
        # '3C' is no value GlobalPlatform names: bits only.
        self.assertEqual(usage[3]["short"], "")
        self.assertEqual(usage[3]["long"].count(", "), 3)
        self.assertEqual(usage[4]["short"], "(PK.SD.AUT)")
        self.assertEqual(usage[5]["short"], "(C-DEK + R-DEK)")

    def test_usage_second_byte_key_agreement_and_rfu(self) -> None:
        usage = self.out["usage"]
        self.assertTrue(usage[6]["long"].endswith("Key Agreement (KAT)"))
        self.assertEqual(usage[7]["long"], "RFU bits of the second byte")

    def test_usage_that_is_no_qualifier_is_left_undecoded(self) -> None:
        for reading in self.out["usage"][8:]:
            self.assertEqual((reading["short"], reading["long"]), ("", ""))

    def test_access_covers_every_row_of_table_11_19(self) -> None:
        access = [(r["short"], r["long"]) for r in self.out["access"]]
        self.assertEqual(access[0], ("(SD + apps)", "Security Domain and any associated application"))
        self.assertEqual(access[1], ("(SD only)", "Security Domain only"))
        self.assertEqual(
            access[2], ("(apps only)", "Any associated application but not the Security Domain"),
        )
        self.assertEqual(access[3], ("(RFU)", "RFU"))
        self.assertEqual(access[4], ("(RFU)", "RFU"))
        self.assertEqual(access[5], ("(proprietary)", "Reserved for proprietary use"))
        self.assertEqual(access[6], ("(proprietary)", "Reserved for proprietary use"))
        self.assertEqual(access[7], ("(not available)", "Not available"))
        self.assertEqual(access[8], ("", ""))
        self.assertEqual(access[9], ("", ""))


@unittest.skipUnless(shutil.which("node") and _APP_JS.exists(), "node or the built bundle missing")
class EfSizeDecimalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.out = _run_node()

    def test_decimal_to_hex_keeps_the_stored_width_while_it_fits(self) -> None:
        self.assertEqual(
            self.out["decToHex"],
            ["05DC", "0064", "012C", "011170", "00", "FFFFFFFF", "", "", "", "000000FF"],
        )

    def test_each_input_rewrites_the_other(self) -> None:
        steps = self.out["steps"]
        self.assertEqual(steps[0], {"hex": "05DC", "dec": "1500", "hexInvalid": False, "decInvalid": False})
        self.assertEqual(steps[1], {"hex": "0800", "dec": "2048", "hexInvalid": False, "decInvalid": False})
        self.assertEqual(steps[2], {"hex": "0010", "dec": "16", "hexInvalid": False, "decInvalid": False})
        # A decimal that does not read leaves the hex as it was.
        self.assertEqual(steps[3], {"hex": "0010", "dec": "12a", "hexInvalid": False, "decInvalid": True})
        self.assertEqual(steps[4], {"hex": "XYZ", "dec": "", "hexInvalid": True, "decInvalid": False})
        # A valid decimal replaces an invalid hex and clears its mark.
        self.assertEqual(steps[5], {"hex": "011170", "dec": "70000", "hexInvalid": False, "decInvalid": False})


class WiringTests(unittest.TestCase):
    def test_sd_key_rows_show_the_readings(self) -> None:
        source = _SOURCE.read_text(encoding="utf-8")
        self.assertIn("var usage = saipSdKeyUsageReading(key.usage_qualifier_hex);", source)
        self.assertIn('var access = saipSdKeyAccessReading(key.key_access_hex || "00");', source)
        self.assertIn('decoded.className = "saip-sd-key-decode";', source)


if __name__ == "__main__":
    unittest.main()
