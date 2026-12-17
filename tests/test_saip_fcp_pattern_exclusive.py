# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""An Fcp carries one pattern at most, of up to 200 bytes, and Apply can clear it.

ETSI TS 102 222 V17.1.0 section 6.3.2.2.2 Table 4a note 1: tags 'C1' (fill
pattern) and 'C2' (repeat pattern) are never both present. TCA SAIP v3.4.1
section 8.3.2 types both as OCTET STRING (SIZE(1..200)); the editor capped
them at 32 bytes, so a package's own 171-byte pattern could not be applied
again. ``saip.update_file_field`` now writes one pattern and removes the
other in the same edit, and an empty value removes the pattern. Every check
reads the re-encoded package back, not the answer's summary row.
"""

from __future__ import annotations

import importlib
import unittest
from pathlib import Path


_PROFILE = (
    Path(__file__).resolve().parents[1] / "Tools" / "ProfilePackage" / "profile" / "reference_test_profile.txt"
)
_FILL = "proprietaryEFInfo.fillPattern"
_REPEAT = "proprietaryEFInfo.repeatPattern"


def _pysim_available() -> bool:
    try:
        importlib.import_module("pySim.esim.saip")
    except Exception:
        return False
    return True


@unittest.skipUnless(_pysim_available(), "pySim not importable -- skipping")
class PatternEditTests(unittest.TestCase):
    def setUp(self) -> None:
        self.saip = importlib.import_module("yggdrasim_common.gui_server.actions.saip")
        self.sessions = importlib.import_module("yggdrasim_common.gui_server.sessions")
        self.sid = self.saip._dispatch_open_package(ctx=None, path=str(_PROFILE))["session_id"]
        self.addCleanup(lambda: self.sessions.get_manager().close(self.sid))
        self.rows = self.saip._dispatch_list_files(ctx=None, session_id=self.sid)["rows"]

    def _row(self, file_id: str, source: str) -> dict:
        return next(
            row for row in self.rows
            if str(row.get("file_id", "")).upper() == file_id and row.get("source") == source
        )

    def _der(self) -> bytes:
        return bytes(self.sessions.get_manager().claim(self.sid)["pes"].to_der())

    def _edit(self, row: dict, sub_key: str, hex_value: str) -> dict:
        return self.saip._dispatch_update_file_field(
            ctx=None, session_id=self.sid, section_key=row["section_key"],
            field_path=row["field_path"], sub_key=sub_key, hex_value=hex_value,
        )

    def _proprietary(self, row: dict) -> dict | None:
        """The file's proprietaryEFInfo as a fresh decode of the package has it."""
        from pySim.esim.saip import ProfileElementSequence

        index = self.saip._resolve_pe_index(self.sessions.get_manager().claim(self.sid), row["section_key"])
        pe = ProfileElementSequence.from_der(self._der()).pe_list[index]
        choices = self.saip._mutable_file_choice_list_for_path(pe, row["field_path"])
        for _name, payload in choices:
            if isinstance(payload, dict) and "proprietaryEFInfo" in payload:
                return dict(payload["proprietaryEFInfo"])
        return None

    def test_a_pattern_up_to_200_bytes_is_accepted_and_201_refused(self) -> None:
        row = self._row("5031", "gfm")
        self._edit(row, _FILL, "5A" * 170 + "FF")
        self.assertEqual(self._proprietary(row)["fillPattern"], bytes.fromhex("5A" * 170 + "FF"))
        self._edit(row, _FILL, "AA" * 200)
        with self.assertRaisesRegex(ValueError, r"1\.\.200 bytes, got 201"):
            self._edit(row, _FILL, "AA" * 201)

    def test_setting_one_pattern_removes_the_other(self) -> None:
        row = self._row("5031", "gfm")
        answer = self._edit(row, _REPEAT, "A55A")
        self.assertEqual(answer["pattern_removed"], ["fillPattern"])
        proprietary = self._proprietary(row)
        self.assertEqual(proprietary["repeatPattern"], bytes.fromhex("A55A"))
        self.assertNotIn("fillPattern", proprietary)
        answer = self._edit(row, _FILL, "FF")
        self.assertEqual(answer["pattern_removed"], ["repeatPattern"])
        self.assertNotIn("repeatPattern", self._proprietary(row))

    def test_switching_back_restores_the_package(self) -> None:
        row = self._row("5031", "gfm")
        original = self._der()
        self._edit(row, _REPEAT, "FF")
        self.assertNotEqual(self._der(), original)
        self._edit(row, _FILL, "FF")
        self.assertEqual(self._der(), original)

    def test_an_empty_value_removes_the_pattern(self) -> None:
        row = self._row("5031", "gfm")
        answer = self._edit(row, _FILL, "")
        self.assertEqual(answer["pattern_removed"], ["fillPattern"])
        proprietary = self._proprietary(row) or {}
        self.assertNotIn("fillPattern", proprietary)
        self.assertNotIn("repeatPattern", proprietary)

    def test_set_then_clear_gives_back_the_original_bytes(self) -> None:
        # A GFM file and a template file, each without a pattern of its own:
        # the proprietaryEFInfo the edit created goes with the pattern, and
        # one the package carried stays.
        for file_id, source in (("6F54", "gfm"), ("6F07", "template")):
            with self.subTest(file=file_id):
                row = self._row(file_id, source)
                original = self._der()
                self._edit(row, _REPEAT, "AB")
                self.assertNotEqual(self._der(), original)
                self._edit(row, _REPEAT, "")
                self.assertEqual(self._der(), original)

    def test_a_refused_edit_changes_nothing(self) -> None:
        row = self._row("5031", "gfm")
        original = self._der()
        with self.assertRaises(ValueError):
            self._edit(row, _REPEAT, "zz")
        self.assertEqual(self._der(), original)


if __name__ == "__main__":
    unittest.main()
