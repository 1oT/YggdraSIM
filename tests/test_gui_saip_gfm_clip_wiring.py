# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""The SAIP workbench wiring of GFM copy / paste and of the per-package view state.

The behaviour was driven in the page; these checks keep the wiring that the
drive depended on from drifting.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

_SRC = Path(__file__).resolve().parents[1] / "gui_frontend" / "src" / "js" / "saip-workbench.js"


def _function(text: str, name: str) -> str:
    start = text.index(f"function {name}(")
    following = re.search(r"\n  (?:async )?function ", text[start + 1:])
    return text[start:start + 1 + following.start()] if following else text[start:]


class GfmClipWiringTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = _SRC.read_text(encoding="utf-8")

    def test_copy_and_paste_call_their_actions(self) -> None:
        self.assertIn('"/api/actions/saip.gfm_copy_files/run"', _function(self.text, "saipGfmBuildClipTools"))
        paste = _function(self.text, "saipGfmBuildPasteForm")
        self.assertIn('"/api/actions/saip.gfm_paste_files/run"', paste)
        # The question is answered with what was previewed, not with a later edit.
        self.assertIn("var sent = asked;", paste)
        self.assertIn('setAttribute("role", "alert")', paste)

    def test_both_surfaces_mount_the_strip(self) -> None:
        self.assertIn("saipGfmBuildClipTools(", _function(self.text, "saipEditorRenderGfmCard"))
        self.assertIn("saipGfmBuildClipTools(", _function(self.text, "renderSaipFileDetail"))

    def test_the_gfm_file_data_takes_the_file_image_from_the_server(self) -> None:
        # The image carries the fill or repeat pattern a file is created with;
        # the fill commands alone read as an erased (FF) body.
        card = _function(self.text, "saipEditorRenderGfmCard")
        self.assertIn("if (pkg.sessionId && v.fieldPath) {", card)
        self.assertNotIn("saipInlineTemplateActive(pkg) && pkg.sessionId && v.fieldPath", card)
        self.assertIn("saipLoadShowFile(pkg, sectionKey, v.fieldPath)", card)

    def test_the_tab_body_reads_the_panes_before_it_detaches_them(self) -> None:
        body = _function(self.text, "renderSaipTabBody")
        capture = body.index("saipCaptureListUiState(peList)")
        self.assertLess(capture, body.index('tabBody.innerHTML = ""'))
        self.assertLess(body.index("saipCaptureDetailUiState(detail)"), body.index('tabBody.innerHTML = ""'))
        self.assertIn("peList.__saipUiPkg = null;", body)
        self.assertIn("detail.__saipUiPkg = null;", body)

    def test_the_list_state_follows_the_element_that_scrolls(self) -> None:
        for name in ("saipCaptureListUiState", "saipRestoreListUiState"):
            self.assertIn("saipListScroller(peList)", _function(self.text, name))
        self.assertIn('".saip-pe-scroll"', _function(self.text, "saipListScroller"))


if __name__ == "__main__":
    unittest.main()
