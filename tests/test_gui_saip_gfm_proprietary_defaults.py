# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The GFM card shows no ProprietaryInfo member the package does not carry.

TCA SAIP v3.4.1 section 8.3.2 gives ``specialFileInformation`` DEFAULT
'00'H and ``fileDetails`` DEFAULT '01'H. DER never encodes a member equal to
its default (ITU-T X.690 (02/2021) section 11.5) and the decoder fills it back
in, so every decoded createFCP with a ``proprietaryEFInfo`` carried
``fileDetails`` '01'. The GFM card built its FCP rows in the browser from that
payload and flagged the byte as forbidden on transparent and record EFs. The
server's FCP summary drops the fill-ins with ``_PROPRIETARY_INFO_DEFAULTS``;
the card now does the same with ``_SAIP_PROPRIETARY_INFO_DEFAULTS``.
"""

from __future__ import annotations

import importlib
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from tests.test_gui_saip_json_find import _function


_REPO_ROOT = Path(__file__).resolve().parents[1]
_APP_JS = _REPO_ROOT / "yggdrasim_common" / "gui_server" / "static" / "app.js"

_FUNCTIONS = (
    "saipGfmBuildCommandView",
    "saipGfmCommandOps",
    "saipChoiceTuple",
    "saipExtractHex",
    "saipGfmFileDisplayName",
    "saipDecodeFileDescriptor",
    "saipGfmFidLabel",
)
_TABLES = (
    "_SAIP_PROPRIETARY_INFO_DEFAULTS",
    "_SAIP_FD_STRUCTURE",
    "_SAIP_FD_FILETYPE",
    "_GFM_FID_NAMES",
    "_GFM_DF_NAMES",
)


def _table(source: str, name: str) -> str:
    start = source.index(f"var {name} = {{")
    return source[start : source.index("};", start) + 2]


def _js_defaults(source: str) -> dict[str, str]:
    body = _table(source, "_SAIP_PROPRIETARY_INFO_DEFAULTS")
    return dict(re.findall(r'(\w+): "([0-9A-F]+)"', body))


def _fcp(proprietary: dict[str, str], descriptor: str = "4121") -> dict:
    return {
        "fileDescriptor": descriptor,
        "fileID": "8101",
        "efFileSize": "05DC",
        "proprietaryEFInfo": proprietary,
    }


_CASES = {
    "decoder_fill_ins": _fcp({"specialFileInformation": "00", "fileDetails": "01"}),
    "set_special_info": _fcp(
        {"specialFileInformation": "40", "fillPattern": "0201FF", "fileDetails": "01"},
    ),
    "ber_tlv_details": _fcp({"fileDetails": "00"}, descriptor="3921"),
}


class DefaultsTableTests(unittest.TestCase):
    """The browser's table and the server's name the same defaults."""

    def test_tables_agree(self) -> None:
        saip = importlib.import_module("yggdrasim_common.gui_server.actions.saip")
        server = {key.lower(): value for key, value in saip._PROPRIETARY_INFO_DEFAULTS.items()}
        browser = _js_defaults(_APP_JS.read_text(encoding="utf-8"))
        self.assertEqual(browser, server)
        self.assertEqual(server, {"specialfileinformation": "00", "filedetails": "01"})


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class GfmFcpRowsTests(unittest.TestCase):
    """``saipGfmBuildCommandView`` run from the built bundle under node."""

    @classmethod
    def setUpClass(cls) -> None:
        source = _APP_JS.read_text(encoding="utf-8")
        defs = "\n".join(_function(source, name) for name in _FUNCTIONS)
        defs += "\n" + "\n".join(_table(source, name) for name in _TABLES)
        script = (
            defs
            + "\nvar cases = " + json.dumps({k: [["createFCP", v]] for k, v in _CASES.items()}) + ";"
            + "\nvar out = {};"
            + "\nObject.keys(cases).forEach(function (k) { out[k] = saipGfmBuildCommandView(cases[k]).fcp; });"
            + "\nprocess.stdout.write(JSON.stringify(out));"
        )
        result = subprocess.run(
            ["node", "-e", script], capture_output=True, text=True, timeout=30, check=False,
        )
        if result.returncode != 0:
            raise AssertionError(result.stderr)
        cls.out = json.loads(result.stdout)

    def test_decoder_fill_ins_are_not_shown(self) -> None:
        fcp = self.out["decoder_fill_ins"]
        self.assertNotIn("proprietary_details", fcp)
        self.assertNotIn("proprietary_special_info", fcp)

    def test_values_the_package_sets_are_kept(self) -> None:
        fcp = self.out["set_special_info"]
        self.assertEqual(fcp["proprietary_special_info"], "40")
        self.assertEqual(fcp["proprietary_fill_pattern"], "0201FF")
        self.assertNotIn("proprietary_details", fcp)

    def test_a_non_default_file_details_byte_is_kept(self) -> None:
        self.assertEqual(self.out["ber_tlv_details"]["proprietary_details"], "00")


if __name__ == "__main__":
    unittest.main()
