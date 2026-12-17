# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""saip.gfm_remove_file on the reference profile, by the address the GFM editor gives a file.

TCA SAIP v3.4.1 §8.3.5: a file goes with the fill commands that write it; a
DF or ADF that files are still created in stays.
"""

from __future__ import annotations

import importlib
import unittest
from pathlib import Path

_PROFILE = (
    Path(__file__).resolve().parents[1] / "Tools" / "ProfilePackage" / "profile"
    / "reference_test_profile.txt"
)


def _pysim_available() -> bool:
    try:
        importlib.import_module("pySim.esim.saip")
    except Exception:
        return False
    return True


@unittest.skipUnless(_pysim_available(), "pySim not importable -- skipping")
class GfmRemoveFileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.saip = importlib.import_module("yggdrasim_common.gui_server.actions.saip")
        self.sessions = importlib.import_module("yggdrasim_common.gui_server.sessions")
        self.sid = self.saip._dispatch_open_package(ctx=None, path=str(_PROFILE))["session_id"]
        self.addCleanup(lambda: self.sessions.get_manager().close(self.sid))
        self.remove = self.saip.GFM_REMOVE_FILE_SPEC.dispatcher

    def _der(self) -> bytes:
        return bytes(self.sessions.get_manager().claim(self.sid)["pes"].to_der())

    def _section(self, key: str) -> dict:
        return self.sessions.get_manager().claim(self.sid)["decoded_document"]["sections"][key]

    def test_an_ef_goes_with_its_content_and_undo_returns_it(self) -> None:
        before = self._der()
        commands = self._section("genericFileManagement")["fileManagementCMD"][0]
        self.assertEqual(commands[3][0], "createFCP")
        result = self.remove(
            None, session_id=self.sid, section_key="genericFileManagement",
            field_path="fileManagementCMD[0][3]",
        )
        self.assertEqual(result["summary"]["removed_commands"], 21)
        self.assertEqual(result["summary"]["removed_content_commands"], 20)
        import pySim.esim.saip as saip

        reread = saip.ProfileElementSequence.from_der(self._der())
        self.assertEqual(len(reread.pe_list), 17)
        self.assertLess(len(self._der()), len(before))
        self.saip._dispatch_undo(ctx=None, session_id=self.sid)
        self.assertEqual(self._der(), before)

    def test_containers_with_files_and_non_files_are_refused(self) -> None:
        before = self._der()
        for section, path in (
            ("genericFileManagement_2", "fileManagementCMD[0][0]"),  # DF, files follow
            ("genericFileManagement_3", "fileManagementCMD[0][1]"),  # DF a later filePath selects
            ("genericFileManagement_4", "fileManagementCMD[0][0]"),  # ADF, files follow
            ("genericFileManagement", "fileManagementCMD[0][0]"),  # filePath
        ):
            with self.assertRaises(ValueError, msg=(section, path)):
                self.remove(None, session_id=self.sid, section_key=section, field_path=path)
        self.assertEqual(self._der(), before)

    def test_a_field_path_that_does_not_read_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self.remove(
                None, session_id=self.sid, section_key="genericFileManagement",
                field_path="fileManagementCMD[0]",
            )


if __name__ == "__main__":
    unittest.main()
