# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""EF.PNN wizard of the SAIP workbench against the Python Network Name codec.

TS 31.102 v19.5 §4.2.58 stores the network names as TS 24.008 v19.5
§10.5.3.5a Network Name contents. Octet 3 coding scheme 000 means GSM 7-bit
packed (Table 10.5.94), so a name written as one ASCII byte per character
behind '80' reads as other characters on a handset ("1oT" as "1ÜQ"). The
page's encoder is run under node, cut from the served bundle, and compared
octet for octet with ``_encode_network_name_ie``; the wizard itself runs on
a minimal DOM stand-in.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

from Tools.ProfilePackage.saip_asn1_decode import _decode_pnn_record
from Tools.ProfilePackage.saip_asn1_encode import _encode_network_name_ie

_BUNDLE = Path("yggdrasim_common/gui_server/static/app.js")

_PRELUDE = (
    "_SAIP_GSM7_ALPHABET",
    "_SAIP_GSM7_EXT",
    "_saipHexToBytes",
    "_saipHexPad2",
    "_saipBytesToHex",
    "_saipGsm7SeptetsToText",
    "_saipDecodeGsm7Packed",
    "_saipGsm7Septets",
    "_saipPackGsm7",
    "_saipEncodeNetworkNameIe",
    "_saipDecodeNetworkNameIe",
    "_saipReadBerTlvs",
    "_saipBerLength",
    "_saipBerTlv",
    "_saipWizardRow",
    "_saipWizardApplyButton",
    "_SAIP_RECORD_WIZARD_PNN",
)

# One septet, a full octet boundary (7 and 8 septets), an extension
# character, a character with no 7-bit code (UCS2), and the name of the
# field report.
_NAMES = ("A", "1oT", "abcdefg", "abcdefgh", "Net{1}", "Ωmega", "€uro", "Señal★", "")

# A DOM stand-in with what the wizard and its two row helpers touch.
_FAKE_DOM = r"""
function El(tag) {
  this.tagName = tag; this.children = []; this.className = ""; this.textContent = "";
  this.value = ""; this.listeners = {}; this.disabled = false;
  this.classList = { add: function () {} };
}
El.prototype.appendChild = function (c) { this.children.push(c); return c; };
El.prototype.addEventListener = function (t, f) { this.listeners[t] = f; };
const document = { createElement: function (t) { return new El(t); } };
function saipTrackPendingEdits() {}
function walk(el, out) { out.push(el); el.children.forEach(function (c) { walk(c, out); }); return out; }
async function runWizard(recordHex, size, edits) {
  const host = new El("div");
  let written = null;
  _SAIP_RECORD_WIZARD_PNN.render(host, recordHex, size, function (hex) { written = hex; return true; });
  const all = walk(host, []);
  const inputs = all.filter(function (e) { return e.tagName === "input"; });
  const shown = inputs.map(function (e) { return e.value; });
  edits.forEach(function (v, i) { if (v !== null) inputs[i].value = v; });
  const notes = all.filter(function (e) { return /saip-wizard-hint--warn/.test(e.className); })
    .map(function (e) { return e.textContent; });
  const kept = all.filter(function (e) { return e.className === "saip-wizard-hint" && /^Kept/.test(e.textContent); })
    .map(function (e) { return e.textContent; });
  const button = all.find(function (e) { return e.tagName === "button"; });
  button.listeners.click();
  await Promise.resolve();
  const status = all.find(function (e) { return /saip-wizard-status/.test(e.className); });
  return { shown: shown, notes: notes, kept: kept, written: written, status: status.textContent };
}
"""


class PnnNetworkNameWizardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app_js = _BUNDLE.read_text(encoding="utf-8")

    def _cut(self, name: str) -> str:
        for head, tail in (
            (f"\n  function {name}(", "\n  }\n"),
            (f"\n  var {name} = {{", "\n  };\n"),
            (f"\n  var {name} = \"", "\n"),
        ):
            start = self.app_js.find(head)
            if start < 0:
                continue
            stop = self.app_js.find(tail, start + len(head))
            self.assertGreater(stop, start, name)
            return self.app_js[start: stop + len(tail)]
        self.fail(f"{name} is not defined in the bundle")
        return ""

    def _node(self, body: str) -> object:
        node = shutil.which("node")
        if node is None:
            self.skipTest("Node.js is required to run the page's encoder.")
        script = "".join(self._cut(name) for name in _PRELUDE) + _FAKE_DOM + body
        completed = subprocess.run(
            [node, "-e", script], check=False, capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        return json.loads(completed.stdout)

    def _wizard(self, record_hex: str, size: int, edits: list) -> dict:
        return self._node(
            "runWizard(" + json.dumps(record_hex) + ", " + str(size) + ", "
            + json.dumps(edits) + ").then((r) => process.stdout.write(JSON.stringify(r)));\n"
        )

    def test_encoder_matches_python_codec(self) -> None:
        encoded = self._node(
            "const names = " + json.dumps(list(_NAMES)) + ";\n"
            "process.stdout.write(JSON.stringify(names.map((n) => "
            "_saipBytesToHex(_saipEncodeNetworkNameIe(n, false)))));\n"
        )
        expected = [_encode_network_name_ie(name).hex().upper() for name in _NAMES]
        self.assertEqual(encoded, expected)
        # TS 24.008 v19.5 Table 10.5.94: "1oT" is three septets in three
        # octets, three spare bits; seven septets leave seven, eight none.
        self.assertEqual(encoded[1], "83B13715")
        self.assertEqual(encoded[2][:2], "87")
        self.assertEqual(encoded[3][:2], "80")
        self.assertEqual(encoded[7][:2], "90")

    def test_decoder_reads_both_codings_back(self) -> None:
        decoded = self._node(
            "const names = " + json.dumps([n for n in _NAMES if n]) + ";\n"
            "process.stdout.write(JSON.stringify(names.map((n) => "
            "_saipDecodeNetworkNameIe(_saipEncodeNetworkNameIe(n, true)))));\n"
        )
        for name, reading in zip([n for n in _NAMES if n], decoded):
            self.assertEqual(reading["text"], name)
            self.assertTrue(reading["addCi"])
            self.assertIsNone(reading["asciiReading"])

    def test_decoder_boundaries(self) -> None:
        decoded = self._node(
            "const vs = [[], [0x80], [0x00, 0x31], [0xA0, 0x31], [0x80, 0x31, 0x6F, 0x54]];\n"
            "process.stdout.write(JSON.stringify(vs.map((v) => _saipDecodeNetworkNameIe(v))));\n"
        )
        self.assertEqual(decoded[0]["text"], "")
        self.assertEqual(decoded[1]["text"], "")
        self.assertIsNone(decoded[2]["text"])
        self.assertIsNone(decoded[3]["text"])
        self.assertEqual(decoded[4]["text"], "1ÜQ")
        self.assertEqual(decoded[4]["asciiReading"], "1oT")

    def test_wizard_writes_the_field_report_name_packed(self) -> None:
        result = self._wizard("FF" * 40, 40, ["1oT", "1oT"])
        self.assertEqual(result["written"], "430483B13715" + "450483B13715" + "FF" * 28)
        reading = _decode_pnn_record(result["written"])
        self.assertEqual((reading["fullName"], reading["shortName"]), ("1oT", "1oT"))

    def test_wizard_names_the_old_unpacked_record(self) -> None:
        old = "430480316F54" + "450480316F54" + "FF" * 28
        unchanged = self._wizard(old, 40, [None, None])
        self.assertEqual(unchanged["shown"], ["1ÜQ", "1ÜQ"])
        self.assertEqual(len(unchanged["notes"]), 2)
        self.assertIn('"1oT"', unchanged["notes"][0])
        self.assertEqual(unchanged["written"], old)
        retyped = self._wizard(old, 40, ["1oT", "1oT"])
        self.assertEqual(retyped["written"], "430483B13715" + "450483B13715" + "FF" * 28)

    def test_wizard_keeps_other_objects_and_add_ci(self) -> None:
        # '43' with Add CI set, no short name, '80' PLMN Additional Information.
        record = "4304" + "8BB13715" + "8004" + "00410042" + "FF" * 6
        result = self._wizard(record, 16, ["Net", None])
        self.assertEqual(len(result["kept"]), 1)
        full = _encode_network_name_ie("Net")
        self.assertEqual(
            result["written"],
            "43" + format(len(full), "02X") + format(full[0] | 0x08, "02X") + full[1:].hex().upper()
            + "8004" + "00410042" + "FF" * 4,
        )

    def test_wizard_refusals(self) -> None:
        missing_full = self._wizard("FF" * 20, 20, ["", "Short"])
        self.assertIsNone(missing_full["written"])
        self.assertIn("mandatory", missing_full["status"])
        too_long = self._wizard("FF" * 8, 8, ["A long network name", ""])
        self.assertIsNone(too_long["written"])
        self.assertIn("record size", too_long["status"])
        truncated = self._wizard("430A8031" + "FF" * 4, 8, ["X", ""])
        self.assertIsNone(truncated["written"])
        self.assertIn("Edit hex", truncated["status"])
        unreadable_short = self._wizard("430483B13715" + "45020031" + "FF" * 4, 14, ["1oT", ""])
        self.assertEqual(unreadable_short["written"], "430483B13715" + "45020031" + "FF" * 4)
        cleared = self._wizard("430483B13715" + "FF" * 4, 10, ["", ""])
        self.assertEqual(cleared["written"], "FF" * 10)

    def test_record_view_skips_a_fill_that_spans_records(self) -> None:
        # One fillFileContent for the whole file is no record's editor; the
        # record view shows the per-record reading instead.
        anchor = self.app_js.find("var decodedFallbackHost = document.createElement")
        self.assertGreater(anchor, 0)
        block = self.app_js[anchor: anchor + 3000]
        self.assertIn("fillLength > recordSize", block)
        self.assertIn("suppressEmptyDirectFileEditor: true", block)
        self.assertIn("saipRenderBackendDecoded(decodedFallbackHost", block)


if __name__ == "__main__":
    unittest.main()
