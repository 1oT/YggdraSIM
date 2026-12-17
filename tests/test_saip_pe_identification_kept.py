# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""No edit renumbers the PEs; a new PE takes the next free identification.

TCA SAIP v3.4.1 section 8.1.3 asks only that each PEHeader identification be
unique, and section 8.11 has an eUICC name that number in PEStatus when it
reports an error. A package's numbers are the issuer's, so adding a PE (GUI
Insert PE, TUI quick add), pasting, moving, removing and the AKA wizard keep
every number already there, and the new PE takes one above the highest. The
cases number the package out of order first: on a package numbered 1..n in
package order a renumber can look like a keep.
"""

from __future__ import annotations

import copy
import importlib
import unittest
from pathlib import Path
from types import SimpleNamespace

from Tools.ProfilePackage.saip_pe_identification import (
    PE_IDENTIFICATION_MAX,
    assign_free_identification,
    pe_identification,
)


_REPO_ROOT = Path(__file__).resolve().parents[1]
_PROFILE = _REPO_ROOT / "Tools" / "ProfilePackage" / "profile" / "reference_test_profile.txt"


def _pysim_available() -> bool:
    try:
        importlib.import_module("pySim.esim.saip")
    except Exception:
        return False
    return True


def _pe(identification: object) -> SimpleNamespace:
    return SimpleNamespace(header_name="x-header", decoded={"x-header": {"identification": identification}})


class AssignTests(unittest.TestCase):
    """The rule itself, on stand-in PEs."""

    def test_a_free_own_number_is_kept(self) -> None:
        new = _pe(6)
        self.assertEqual(assign_free_identification(new, [_pe(4), _pe(13)]), 6)

    def test_a_taken_number_moves_one_above_the_highest(self) -> None:
        new = _pe(4)
        self.assertEqual(assign_free_identification(new, [_pe(4), _pe(13), _pe(2)]), 14)
        self.assertEqual(new.decoded["x-header"]["identification"], 14)

    def test_a_blank_takes_the_next_number_whatever_it_carries(self) -> None:
        new = _pe(1)
        self.assertEqual(assign_free_identification(new, [_pe(4), _pe(13)], keep_own=False), 14)

    def test_the_new_pe_does_not_count_against_itself(self) -> None:
        new = _pe(7)
        self.assertEqual(assign_free_identification(new, [_pe(3), new]), 7)

    def test_no_header_and_no_room_answer_none(self) -> None:
        self.assertIsNone(assign_free_identification(SimpleNamespace(decoded={}), [_pe(1)]))
        self.assertIsNone(
            assign_free_identification(_pe(0), [_pe(PE_IDENTIFICATION_MAX)], keep_own=False),
        )


@unittest.skipUnless(_pysim_available(), "pySim not importable -- skipping")
class EditsKeepNumbersTests(unittest.TestCase):
    """The GUI dispatcher and the TUI document functions on a real package."""

    def setUp(self) -> None:
        self.saip = importlib.import_module("yggdrasim_common.gui_server.actions.saip")
        self.sessions = importlib.import_module("yggdrasim_common.gui_server.sessions")
        from Tools.ProfilePackage.saip_json_codec import (
            build_decoded_document_from_sequence,
            build_profile_sequence_from_document,
        )

        self.build_sequence = build_profile_sequence_from_document
        self.sid = self.saip._dispatch_open_package(ctx=None, path=str(_PROFILE))["session_id"]
        self.addCleanup(lambda: self.sessions.get_manager().close(self.sid))
        pes = self._handle()["pes"]
        # Out of package order and with gaps, as an issuer may number them.
        for position, pe in enumerate(pes.pe_list):
            if pe_identification(pe) is not None:
                pe.decoded[pe.header_name]["identification"] = 100 + 7 * ((position * 5) % len(pes.pe_list))
        self.document = build_decoded_document_from_sequence(pes, intro_lines=["kept"])
        self._handle()["decoded_document"] = copy.deepcopy(self.document)

    def _handle(self) -> dict:
        return self.sessions.get_manager().claim(self.sid)

    def _numbers(self, document: dict) -> list[tuple[str, int | None]]:
        sequence = self.build_sequence(document, workspace_root=_REPO_ROOT)
        return [(pe.type, pe_identification(pe)) for pe in sequence.pe_list]

    def test_gui_insert_pe_keeps_every_number_and_takes_the_next(self) -> None:
        before = [pe_identification(pe) for pe in self._handle()["pes"].pe_list]
        answer = self.saip._dispatch_add_pe(
            ctx=None, session_id=self.sid, pe_type="pinCodes", insert_at=3,
        )
        after = [pe_identification(pe) for pe in self._handle()["pes"].pe_list]
        index = answer["pe_index"]
        self.assertEqual(after[:index] + after[index + 1:], before)
        self.assertEqual(after[index], max(v for v in before if v is not None) + 1)
        self.assertEqual(answer["identification"], after[index])

    def test_tui_quick_add_keeps_every_number_and_takes_the_next(self) -> None:
        from Tools.ProfilePackage.saip_pe_quick_add import insert_blank_pe_for_menu_id

        before = self._numbers(self.document)
        anchor = list(self.document["sections"].keys())[3]
        inserted = insert_blank_pe_for_menu_id(
            copy.deepcopy(self.document), _REPO_ROOT, menu_id="pinCodes", anchor_key=anchor,
        )
        after = self._numbers(inserted)
        added = [entry for entry in after if entry not in before]
        self.assertEqual(len(added), 1)
        self.assertEqual([entry for entry in after if entry != added[0]], before)
        self.assertEqual(added[0][1], max(n for _t, n in before if n is not None) + 1)

    def test_tui_move_and_remove_keep_every_number(self) -> None:
        from Tools.ProfilePackage.saip_pe_quick_add import (
            move_pe_in_document,
            remove_pe_from_document,
        )

        before = self._numbers(self.document)
        keys = list(self.document["sections"].keys())
        # pukCodes and pinCodes swap places; rfm goes. Neither touches the
        # file system the other PEs build on.
        self.assertEqual(keys[2:4], ["pukCodes", "pinCodes"])
        moved = move_pe_in_document(copy.deepcopy(self.document), _REPO_ROOT, section_key=keys[2], direction="down")
        after_move = self._numbers(moved)
        self.assertEqual(after_move[2:4], [before[3], before[2]])
        self.assertEqual(after_move[:2] + after_move[4:], before[:2] + before[4:])
        rfm = keys.index("rfm")
        removed = remove_pe_from_document(copy.deepcopy(self.document), _REPO_ROOT, section_key="rfm")
        self.assertEqual(self._numbers(removed), before[:rfm] + before[rfm + 1:])

    def test_the_aka_wizard_keeps_every_number(self) -> None:
        from Tools.ProfilePackage.saip_aka_wizard import apply_aka_configuration, first_aka_section_key

        before = self._numbers(self.document)
        updated = apply_aka_configuration(
            copy.deepcopy(self.document),
            _REPO_ROOT,
            section_key=first_aka_section_key(self.document),
            algorithm="milenage",
            key_hex="000102030405060708090A0B0C0D0E0F",
            opc_hex="101112131415161718191A1B1C1D1E1F",
        )
        self.assertEqual(self._numbers(updated), before)


if __name__ == "__main__":
    unittest.main()
