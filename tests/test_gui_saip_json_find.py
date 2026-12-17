# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Text search in the SAIP workbench's JSON boxes.

Every JSON view is a textarea or a pre, and the package Find (Ctrl+F) leaves
textareas out because a textarea cannot hold marks. ``saipJsonFindWrap`` puts
a find row above each box. These tests run the matcher, the counter and the
painter from the built bundle under ``node``, enumerate the JSON views that
carry the row, and pin that no key typed in the field reaches the edit card
it sits in (whose Ctrl+Enter applies the JSON).
"""

from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path


_REPO_ROOT = Path(__file__).resolve().parents[1]
_APP_JS = _REPO_ROOT / "yggdrasim_common" / "gui_server" / "static" / "app.js"
_SOURCE_JS = _REPO_ROOT / "gui_frontend" / "src" / "js" / "saip-workbench.js"
_CSS = _REPO_ROOT / "gui_frontend" / "src" / "css" / "views" / "saip" / "json-find.css"
_CSS_ORDER = _REPO_ROOT / "gui_frontend" / "src" / "css" / ".css_order"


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


_HARNESS = r"""
function FakeNode(tag, text) {
  this.tagName = tag;
  this.children = [];
  this.className = "";
  this.textContent = text || "";
}
FakeNode.prototype.appendChild = function (child) { this.children.push(child); return child; };
FakeNode.prototype.removeChild = function (child) {
  this.children.splice(this.children.indexOf(child), 1);
  return child;
};
Object.defineProperty(FakeNode.prototype, "firstChild", {
  get: function () { return this.children[0] || null; },
});
var document = {
  createElement: function (tag) { return new FakeNode(tag); },
  createTextNode: function (text) { return new FakeNode("#text", text); },
};
var SAIP_JSON_FIND_MARK_CAP = 2000;
%(defs)s
var json = JSON.stringify({ fileDescriptor: "4121", proprietaryEFInfo: { fillPattern: "00FF" },
  fillFileContent: "FillPattern" }, null, 2);
var out = {
  empty: saipJsonFindMatches(json, ""),
  mixedCase: saipJsonFindMatches(json, "fillpattern"),
  exact: saipJsonFindMatches("aaaa", "aa"),
  capped: saipJsonFindMatches("abababab", "ab", 2),
  shifting: saipJsonFindMatches("İx İx", "İx"),
  countNone: saipJsonFindCountText({ total: 0, ranges: [] }, 0),
  countSome: saipJsonFindCountText({ total: 3, ranges: [[0, 1], [2, 3], [4, 5]] }, 1),
  countCapped: saipJsonFindCountText({ total: 5, ranges: [[0, 1], [2, 3]] }, 0),
};
var host = new FakeNode("pre");
var text = "ab-AB-ab";
saipJsonFindPaint(host, text, saipJsonFindMatches(text, "ab").ranges, 1);
out.painted = host.children.map(function (c) {
  return [c.tagName, c.className, c.textContent];
});
out.paintedText = host.children.map(function (c) { return c.textContent; }).join("");
process.stdout.write(JSON.stringify(out));
"""


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class MatcherTests(unittest.TestCase):
    """The pure parts of the search, run from the built bundle."""

    @classmethod
    def setUpClass(cls) -> None:
        source = _APP_JS.read_text(encoding="utf-8")
        defs = "\n".join(
            _function(source, name)
            for name in ("saipJsonFindMatches", "saipJsonFindCountText", "saipJsonFindPaint")
        )
        result = subprocess.run(
            ["node", "-e", _HARNESS % {"defs": defs}],
            capture_output=True, text=True, timeout=30, check=False,
        )
        if result.returncode != 0:
            raise AssertionError(result.stderr)
        cls.out = json.loads(result.stdout)

    def test_an_empty_query_matches_nothing(self) -> None:
        self.assertEqual(self.out["empty"], {"total": 0, "ranges": []})

    def test_matching_ignores_case(self) -> None:
        self.assertEqual(self.out["mixedCase"]["total"], 2)
        self.assertEqual(len(self.out["mixedCase"]["ranges"]), 2)

    def test_matches_do_not_overlap(self) -> None:
        self.assertEqual(self.out["exact"], {"total": 2, "ranges": [[0, 2], [2, 4]]})

    def test_marks_are_capped_but_every_match_is_counted(self) -> None:
        self.assertEqual(self.out["capped"], {"total": 4, "ranges": [[0, 2], [2, 4]]})
        self.assertEqual(self.out["countCapped"], "1 / 5 (first 2 marked)")

    def test_a_text_whose_lower_case_changes_length_is_searched_as_written(self) -> None:
        # Dotted capital I lowers to two code units; offsets must still
        # point into the original text.
        self.assertEqual(self.out["shifting"], {"total": 2, "ranges": [[0, 2], [3, 5]]})

    def test_the_count_reads_current_of_total(self) -> None:
        self.assertEqual(self.out["countNone"], "no match")
        self.assertEqual(self.out["countSome"], "2 / 3")

    def test_the_painter_keeps_the_text_and_marks_the_current_match(self) -> None:
        self.assertEqual(self.out["paintedText"], "ab-AB-ab")
        marks = [part for part in self.out["painted"] if part[0] == "mark"]
        self.assertEqual(
            [part[1] for part in marks],
            ["saip-json-find-hit", "saip-json-find-hit is-current", "saip-json-find-hit"],
        )


class WiringTests(unittest.TestCase):
    """Every JSON box of the workbench carries the find row."""

    def setUp(self) -> None:
        self.source = _SOURCE_JS.read_text(encoding="utf-8")

    def _between(self, start: str, end: str) -> str:
        begin = self.source.index(start)
        return self.source[begin : self.source.index(end, begin)]

    def test_each_json_view_is_wrapped(self) -> None:
        sites = {
            "PE JSON tab": ("  function renderSaipPeJsonView(", "card.appendChild(saipJsonFindWrap(ta));"),
            "file JSON tab": ("  function saipFileRenderJson(", "card.appendChild(saipJsonFindWrap(ta));"),
            "template files JSON tab": (
                "  function saipEditorRenderTemplateFilesWorkbenchCard(",
                "detailPanel.appendChild(saipJsonFindWrap(pre));",
            ),
            "GFM SHOW JSON": (
                "  function saipEditorRenderGfmCard(",
                "detailPanel.appendChild(saipJsonFindWrap(pre));",
            ),
            "record slices SHOW JSON": (
                "  function saipRenderRecordSlicedPanel(",
                "host.appendChild(saipJsonFindWrap(jsonPre));",
            ),
            "data payload SHOW JSON": (
                "  function saipRenderFileDataPayloadPanel(",
                "host.appendChild(saipJsonFindWrap(jsonPre));",
            ),
            "placeholder model Show JSON": (
                "  function saipRenderEditorPlaceholder(",
                "details.appendChild(saipJsonFindWrap(pre));",
            ),
            "decoded editor Show JSON": (
                "  function saipRenderEditorJsonFallback(",
                "jsonCaption.appendChild(saipJsonFindWrap(ta));",
            ),
        }
        for name, (start, line) in sites.items():
            with self.subTest(site=name):
                begin = self.source.index(start)
                self.assertIn(line, self.source[begin : begin + 40000])
        self.assertEqual(self.source.count("saipJsonFindWrap(") - 1, len(sites))

    def test_the_decoded_editor_json_is_not_inside_a_label(self) -> None:
        body = self._between("  function saipRenderEditorJsonFallback(", "jsonGrid.appendChild(jsonCaption);")
        self.assertNotIn('saipMakeLabeledInput(jsonGrid, "ASN.1-shaped JSON (apply source)", ta);', body)
        self.assertIn('jsonCaption = document.createElement("div");', body)

    def test_no_key_typed_in_the_field_reaches_the_card(self) -> None:
        wrap = _function(self.source, "saipJsonFindWrap")
        keydown = wrap[wrap.index('input.addEventListener("keydown"'):]
        keydown = keydown[: keydown.index("    });")]
        self.assertIn("ev.stopPropagation();", keydown.splitlines()[1])
        self.assertIn('if (ev.key === "Enter") {\n        ev.preventDefault();', keydown)
        self.assertIn('if (ev.key === "Escape") {\n        ev.preventDefault();', keydown)
        typed = wrap[wrap.index('input.addEventListener("input"'):]
        self.assertIn("ev.stopPropagation();", typed.splitlines()[1])
        self.assertIn('prevBtn.type = "button";', wrap)
        self.assertIn('nextBtn.type = "button";', wrap)
        self.assertIn('input.type = "search";', wrap)

    def test_the_package_find_leaves_the_backdrop_alone(self) -> None:
        # Ctrl+F marks text nodes with padded marks; inside the backdrop that
        # mirrors a textarea they would shift every mark after them.
        walker = _function(self.source, "_saipFindHighlightDetail")
        self.assertIn('node.parentNode.closest(".saip-json-find-backdrop")', walker)

    def test_the_marks_follow_a_value_set_without_an_input_event(self) -> None:
        wrap = _function(self.source, "saipJsonFindWrap")
        self.assertIn("if (boxText() !== state.text) render(false);", wrap)
        self.assertIn("if (!box.isConnected) {", wrap)


class StyleTests(unittest.TestCase):
    """The backdrop's marks change no layout; the stylesheet is in the bundle."""

    def setUp(self) -> None:
        self.css = _CSS.read_text(encoding="utf-8")

    def test_stylesheet_is_listed_after_the_find_overlay(self) -> None:
        order = _CSS_ORDER.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            order[order.index("views/saip/find-overlay.css") + 1], "views/saip/json-find.css",
        )

    def test_marks_carry_no_padding_and_the_backdrop_no_text(self) -> None:
        hit = self.css[self.css.index(".saip-json-find-hit {"):]
        hit = hit[: hit.index("}")]
        self.assertIn("padding: 0;", hit)
        backdrop = self.css[self.css.index(".saip-json-find-backdrop {"):]
        backdrop = backdrop[: backdrop.index("}")]
        self.assertIn("color: transparent;", backdrop)
        self.assertIn("pointer-events: none;", backdrop)
        self.assertIn(".saip-json-find-box.is-finding {", self.css)

    def test_a_hidden_box_hides_its_find_row(self) -> None:
        self.assertIn(
            ".saip-json-find-wrap:has(> .saip-json-find-stage > .saip-json-find-box[hidden])"
            " > .saip-json-find {",
            self.css,
        )


if __name__ == "__main__":
    unittest.main()
