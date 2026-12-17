# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The SAIP PE list shows each PE's PEHeader identification beside its position.

TCA SAIP v3.4.1 section 8.1.3: every PE but the ProfileHeader opens with a
PEHeader whose ``identification`` is unique within the profile, and section
8.11 has an eUICC name that number in PEStatus when it reports an error. The
number need not follow the package order, so the list carries both. The
cases use rows where the two differ: on a package numbered in order the
position and the identification coincide and a list showing either would
pass.
"""

from __future__ import annotations

import importlib
import json
import shutil
import subprocess
import unittest
from pathlib import Path


_REPO_ROOT = Path(__file__).resolve().parents[1]
_APP_JS = _REPO_ROOT / "yggdrasim_common" / "gui_server" / "static" / "app.js"
_SOURCE_JS = _REPO_ROOT / "gui_frontend" / "src" / "js" / "saip-workbench.js"
_PROFILE = _REPO_ROOT / "Tools" / "ProfilePackage" / "profile" / "reference_test_profile.txt"


def _pysim_available() -> bool:
    try:
        importlib.import_module("pySim.esim.saip")
    except Exception:
        return False
    return True


def _function(source: str, name: str) -> str:
    """The text of ``function <name>(...) {...}``, braces matched outside string literals."""
    start = source.index(f"function {name}(")
    depth = 0
    quote = ""
    index = source.index("{", start)
    while index < len(source):
        char = source[index]
        if quote:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return source[start : index + 1]
        index += 1
    raise AssertionError(f"unterminated function {name}")


@unittest.skipUnless(_pysim_available(), "pySim not importable -- skipping")
class ListRowIdentificationTests(unittest.TestCase):
    """``saip.list_pes`` rows carry the PEHeader identification, not the position."""

    def setUp(self) -> None:
        self.saip = importlib.import_module("yggdrasim_common.gui_server.actions.saip")
        self.sessions = importlib.import_module("yggdrasim_common.gui_server.sessions")
        self.sid = self.saip._dispatch_open_package(ctx=None, path=str(_PROFILE))["session_id"]
        self.addCleanup(lambda: self.sessions.get_manager().close(self.sid))

    def _rows(self) -> list[dict]:
        return self.saip._dispatch_list_pes(ctx=None, session_id=self.sid)["rows"]

    def _header_identifications(self) -> list[object]:
        pes = self.sessions.get_manager().claim(self.sid)["pes"]
        out: list[object] = []
        for pe in pes.pe_list:
            key = getattr(pe, "header_name", "") if pe.type != "header" else ""
            header = pe.decoded.get(key) if key else None
            out.append(header.get("identification") if isinstance(header, dict) else None)
        return out

    def test_each_row_carries_its_pe_header_identification(self) -> None:
        rows = self._rows()
        self.assertEqual([row["identification"] for row in rows], self._header_identifications())
        self.assertIsNone(rows[0]["identification"], "the ProfileHeader has no PEHeader")
        self.assertEqual(rows[0]["type"], "header")
        for row in rows[1:]:
            self.assertIsInstance(row["identification"], int)
            self.assertIsInstance(row["mandated"], bool)

    def test_a_moved_pe_keeps_its_identification_and_changes_position(self) -> None:
        before = self._rows()
        moved = before[2]
        target = len(before) - 3
        self.saip._dispatch_reorder_pes(
            ctx=None, session_id=self.sid, from_index=2, to_index=target,
        )
        after = self._rows()
        self.assertEqual(after[target]["type"], moved["type"])
        self.assertEqual(after[target]["identification"], moved["identification"])
        self.assertNotEqual(after[target]["index"], after[target]["identification"])
        self.assertEqual([row["identification"] for row in after], self._header_identifications())


_HARNESS = r"""
function FakeNode(tag) {
  this.tag = tag;
  this.children = [];
  this.attrs = {};
  this.className = "";
  this.textContent = "";
  this.title = "";
  var node = this;
  this.classList = {
    add: function (name) { node.className = (node.className + " " + name).trim(); },
  };
}
FakeNode.prototype.appendChild = function (child) { this.children.push(child); return child; };
FakeNode.prototype.setAttribute = function (name, value) { this.attrs[name] = String(value); };
var document = { createElement: function (tag) { return new FakeNode(tag); } };
%(defs)s
var rows = %(rows)s;
var out = rows.map(function (row) {
  var label = saipPeIdentificationLabel(row);
  var numbers = saipBuildPeNumbers(row);
  return {
    label: label,
    wrapper: numbers.className,
    parts: numbers.children.map(function (child) {
      return {
        cls: child.className,
        text: child.textContent,
        title: child.title,
        hidden: child.attrs["aria-hidden"] || null,
      };
    }),
  };
});
process.stdout.write(JSON.stringify(out));
"""

# Positions and identifications of the first rows of a package whose issuer
# numbered the PEs out of package order: identification 13 sits at position 6.
_ROWS = [
    {"index": 0, "type": "header", "identification": None},
    {"index": 1, "type": "mf", "identification": 4},
    {"index": 3, "type": "pinCodes", "identification": 2},
    {"index": 6, "type": "genericFileManagement", "identification": 13},
]


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class PeCardNumbersTests(unittest.TestCase):
    """The card's right-hand column, run from the built bundle under node."""

    @classmethod
    def setUpClass(cls) -> None:
        source = _APP_JS.read_text(encoding="utf-8")
        defs = "\n".join(
            _function(source, name)
            for name in ("saipPeIdentificationLabel", "saipBuildPeNumbers")
        )
        script = _HARNESS % {"defs": defs, "rows": json.dumps(_ROWS)}
        result = subprocess.run(
            ["node", "-e", script], capture_output=True, text=True, timeout=30, check=False,
        )
        if result.returncode != 0:
            raise AssertionError(result.stderr)
        cls.out = json.loads(result.stdout)

    def test_identification_is_shown_beside_the_position(self) -> None:
        for row, got in zip(_ROWS, self.out):
            self.assertEqual(got["wrapper"], "saip-pe-card-numbers")
            ident, position = got["parts"]
            self.assertEqual(position["cls"], "saip-pe-card-id")
            self.assertEqual(position["text"], str(row["index"]))
            self.assertIn("Position " + str(row["index"]), position["title"])
            if row["identification"] is None:
                continue
            self.assertEqual(ident["cls"], "saip-pe-card-ident")
            self.assertEqual(ident["text"], "ID " + str(row["identification"]))
            self.assertIn("PEHeader identification " + str(row["identification"]), ident["title"])
            self.assertIn("Position in the package: " + str(row["index"]), ident["title"])

    def test_the_profile_header_keeps_an_empty_slot(self) -> None:
        got = self.out[0]
        self.assertIsNone(got["label"])
        ident = got["parts"][0]
        self.assertEqual(ident["cls"], "saip-pe-card-ident is-empty")
        self.assertEqual(ident["text"], "")
        self.assertEqual(ident["hidden"], "true")

    def test_the_failing_pe_reads_as_its_identification(self) -> None:
        got = self.out[3]
        self.assertEqual(got["label"]["text"], "ID 13")
        self.assertEqual(got["parts"][1]["text"], "6")


class SourceWiringTests(unittest.TestCase):
    """The card and the detail head use the helpers; the old wording is gone."""

    def setUp(self) -> None:
        self.source = _SOURCE_JS.read_text(encoding="utf-8")

    def test_card_and_detail_head_use_the_identification(self) -> None:
        card = _function(self.source, "saipBuildPeCard")
        self.assertIn("card.appendChild(saipBuildPeNumbers(row));", card)
        self.assertNotIn("PE identification (zero-based index)", self.source)
        start = self.source.index("  function renderSaipPeDetail(")
        detail = self.source[start : self.source.index("    host.appendChild(head);", start)]
        self.assertIn("saipPeIdentificationLabel({", detail)
        self.assertIn("data.pe_header ? data.pe_header.identification : null", detail)

    def test_locked_field_note_no_longer_calls_it_a_sequence_index(self) -> None:
        self.assertNotIn("PE sequence index -- managed by the encoder", self.source)
        self.assertIn("no move, removal or edit renumbers the others.", self.source)


class CompactListTests(unittest.TestCase):
    """The one-line list leaves the type label out."""

    def test_the_type_label_is_hidden_and_the_name_takes_its_room(self) -> None:
        css = (
            _REPO_ROOT / "gui_frontend" / "src" / "css" / "views" / "saip" / "pe-card-list.css"
        ).read_text(encoding="utf-8")
        self.assertIn(".saip-pe-cards--compact .saip-pe-card-sub {\n  display: none;\n}", css)
        name = css[css.index(".saip-pe-cards--compact .saip-pe-card-name {"):]
        name = name[: name.index("}")]
        self.assertIn("flex: 1 1 auto;", name)
        self.assertIn("min-width: 0;", name)


if __name__ == "__main__":
    unittest.main()
