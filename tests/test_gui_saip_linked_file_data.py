# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The Data tab of a link entry follows ``saip.show_file``'s ``link_source``.

A link entry (TCA SAIP V3.4.1 section 8.3.2 ``Fcp.linkPath``) shows the
source file's bytes under the source file's geometry, names that file in a
card, and a body write through it drops every cached view the backend
names. These checks read the canonical modular source; the bundle is
rebuilt from it.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest


_ROOT = Path(__file__).resolve().parents[1]
_SOURCE = _ROOT / "gui_frontend/src/js/saip-workbench.js"
_CSS = _ROOT / "gui_frontend/src/css/views/saip/applications-tab-cards.css"

# What the strip touches of the DOM; parts are listed by class and text.
_FAKE_DOM = r"""
function El(tag) {
  this.tagName = tag; this.children = []; this.className = ""; this.textContent = "";
  this.title = ""; this.attrs = {};
  var self = this;
  this.classList = { add: function (c) { self.className += (self.className ? " " : "") + c; } };
}
El.prototype.appendChild = function (c) { this.children.push(c); return c; };
El.prototype.addEventListener = function () {};
El.prototype.setAttribute = function (k, v) { this.attrs[k] = v; };
const document = { createElement: function (t) { return new El(t); } };
function saipFormatFidPath(v) { return String(v || ""); }
function show(card) {
  return {
    className: card.className,
    title: card.title,
    line: card.children[0].children.map(function (c) { return [c.className, c.textContent]; }),
    extra: card.children.slice(1).map(function (c) { return [c.className, c.textContent]; }),
  };
}
"""


def _function(body: str, name: str) -> str:
    start = body.index("function " + name + "(")
    end = body.index("\n  function ", start + 1)
    async_end = body.find("\n  async function ", start + 1)
    if async_end != -1:
        end = min(end, async_end)
    return body[start:end]


def test_data_tab_sizes_a_link_with_the_source_fcp_and_shows_the_source_card() -> None:
    body = _SOURCE.read_text(encoding="utf-8")
    render = _function(body, "saipFileRenderData")
    assert "var fcpForData = saipEffectiveFcpForData(data);" in render
    assert "saipBuildLinkSourceCard(data, pkg, peList, validation)" in render
    assert "saipFillPadLabel(data.fcp)" not in render
    assert render.count("saipFillPadLabel(fcpForData)") == 3
    # The entry's own template default does not apply to a resolved link.
    assert "if (showTemplateDefault && !linkSource) {" in render
    layout = _function(body, "saipFileRecordLayoutForData")
    assert "var fcp = saipEffectiveFcpForData(data);" in layout
    # One line: the link path, the source file to open and its PE; the
    # clause text is the strip's tooltip.
    card = _function(body, "saipBuildLinkSourceCard")
    assert 'addPart("saip-link-source-title", "Linked file");' in card
    assert 'addPart("saip-link-source-path", saipFormatFidPath(link.link_path)' in card
    assert "line.appendChild(jump);" in card
    assert "card.title = resolved" in card
    assert "saip-link-source-card--unresolved" in card
    # ``cc-hex`` makes a code box of the button (12 px padding, 8 px margin).
    assert "cc-hex" not in card
    css = _CSS.read_text(encoding="utf-8")
    assert ".saip-link-source-card {" in css
    assert ".saip-link-source-card--unresolved {" in css


def test_body_writes_drop_every_view_the_backend_names() -> None:
    body = _SOURCE.read_text(encoding="utf-8")
    drop = _function(body, "saipDropLinkedFileCaches")
    assert "data.link_entry" in drop
    assert "data.link_aliases" in drop
    assert "if (key !== requestKey) delete pkg.showFileCache[key];" in drop
    for name in ("saipApplyFileContent", "saipApplyRecordEdit"):
        apply = _function(body, name)
        assert "saipDropLinkedFileCaches(pkg, data, fileKey);" in apply, name


def _run_strip(links: list[dict]) -> list[dict]:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is required to run the page's strip.")
    body = _SOURCE.read_text(encoding="utf-8")
    script = (
        _FAKE_DOM
        + _function(body, "saipBuildLinkSourceCard")
        + "const links = " + json.dumps(links) + ";\n"
        + "process.stdout.write(JSON.stringify(links.map(function (l) {"
        + " return show(saipBuildLinkSourceCard({ link_source: l }, null, [], null)); })));\n"
    )
    completed = subprocess.run(
        [node, "-e", script], check=False, capture_output=True, text=True, timeout=20,
    )
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


def test_link_strip_is_one_line_with_the_clause_as_its_tooltip() -> None:
    resolved, unresolved, owning = _run_strip([
        {
            "resolved": True, "link_path": "7F20/6FC5", "friendly_name": "EF.PNN",
            "fid_chain": "3F00/7F20/6FC5", "section_key": "genericFileManagement",
            "source": "gfm",
        },
        {"resolved": False, "link_path": "7F20/6FC9", "reason": "no file matches"},
        {
            "resolved": True, "link_path": "7F20/6FC5", "friendly_name": "EF.PNN",
            "section_key": "usim", "source": "template", "own_content_bytes": 4,
            "chain": ["7F20/6FC5", "7F20/6FC6"],
        },
    ])
    assert resolved["className"] == "saip-link-source-card"
    assert resolved["title"].startswith("TCA SAIP v3.4.1 §8.3.2 linkPath")
    assert [cls for cls, _ in resolved["line"]] == [
        "saip-link-source-title",
        "saip-link-source-path",
        "saip-link-source-arrow",
        "btn btn-small saip-linkpath-jump saip-link-source-jump",
        "saip-link-source-pe",
        "saip-link-source-note",
    ]
    assert resolved["line"][3][1] == "Open EF.PNN (3F00/7F20/6FC5)"
    assert resolved["line"][4][1] == "in genericFileManagement"
    assert resolved["extra"] == []
    # A link that cannot be followed says why, in the same line.
    assert "saip-link-source-card--unresolved" in unresolved["className"]
    assert [cls for cls, _ in unresolved["line"]] == [
        "saip-link-source-title",
        "saip-link-source-path",
        "saip-link-source-note",
    ]
    assert "Not found: no file matches" in unresolved["line"][2][1]
    assert "Apply is refused" in unresolved["line"][2][1]
    # The chain and the entry's own content are the only additions.
    assert ["saip-link-source-path", "via 7F20/6FC5 -> 7F20/6FC6"] in owning["line"]
    assert owning["extra"][0][0] == "saip-link-source-own"
    assert owning["extra"][0][1].startswith("Own content: 4 B of fillFileContent")
