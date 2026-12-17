# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""saip.update_pe_decoded: a whole profile element written back from its JSON tab.

The JSON tab shows ``saip.show_pe``'s ``decoded``; the action reads it back
by type (Tools/ProfilePackage/saip_pe_json.py), rebuilds the element through
pySim and keeps the session as it was when anything refuses.
"""

from __future__ import annotations

import copy
import importlib
import re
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
class RoundTripTests(unittest.TestCase):
    def test_every_element_of_the_reference_profile_reads_back_byte_for_byte(self) -> None:
        import pySim.esim.saip as saip

        from Tools.ProfilePackage.saip_pe_json import decoded_from_json
        from yggdrasim_common.gui_server.actions.saip import _jsonify_decoded

        der = bytes.fromhex(re.sub(r"[^0-9A-Fa-f]", "", _PROFILE.read_text(encoding="utf-8")))
        pes = saip.ProfileElementSequence.from_der(der)
        for pe in pes.pe_list:
            back = decoded_from_json(pe.type, _jsonify_decoded(pe.decoded))
            rebuilt = saip.ProfileElement.from_der(
                saip.asn1.encode("ProfileElement", (pe.type, back))
            )
            self.assertEqual(rebuilt.to_der(), pe.to_der(), pe.type)

    def test_text_that_looks_like_hex_stays_text(self) -> None:
        from Tools.ProfilePackage.saip_pe_json import decoded_from_json

        header = {
            "major-version": 2, "minor-version": 3, "profileType": "CAFE",
            "iccid": "98001032547698103214", "eUICC-Mandatory-services": {"usim": None},
            "eUICC-Mandatory-GFSTEList": ["2.23.143.1.2.1"],
        }
        back = decoded_from_json("header", header)
        self.assertEqual(back["profileType"], "CAFE")
        self.assertEqual(back["iccid"], bytes.fromhex("98001032547698103214"))

    def test_refusals_name_the_place(self) -> None:
        from Tools.ProfilePackage.saip_pe_json import PeJsonError, decoded_from_json

        base = {
            "major-version": 2, "minor-version": 3, "iccid": "98001032547698103214",
            "eUICC-Mandatory-services": {}, "eUICC-Mandatory-GFSTEList": [],
        }
        cases = {
            "header.profileTyp": dict(base, profileTyp="x"),
            "header.iccid": dict(base, iccid="9800103254769810321"),
            "header.major-version": dict(base, **{"major-version": "2"}),
            "header.eUICC-Mandatory-services.usim": dict(
                base, **{"eUICC-Mandatory-services": {"usim": 1}}
            ),
        }
        for path, payload in cases.items():
            with self.assertRaises(PeJsonError) as caught:
                decoded_from_json("header", payload)
            self.assertEqual(caught.exception.path, path)
        missing = dict(base)
        del missing["iccid"]
        with self.assertRaises(PeJsonError) as caught:
            decoded_from_json("header", missing)
        self.assertEqual(caught.exception.path, "header.iccid")
        with self.assertRaises(PeJsonError):
            decoded_from_json("no-such-pe", {})
        # Display summaries the server adds are skipped.
        self.assertNotIn("_summary", decoded_from_json("header", dict(base, _summary=[1])))


@unittest.skipUnless(_pysim_available(), "pySim not importable -- skipping")
class DispatcherTests(unittest.TestCase):
    def setUp(self) -> None:
        self.saip = importlib.import_module("yggdrasim_common.gui_server.actions.saip")
        self.sessions = importlib.import_module("yggdrasim_common.gui_server.sessions")
        self.sid = self.saip._dispatch_open_package(ctx=None, path=str(_PROFILE))["session_id"]
        self.addCleanup(lambda: self.sessions.get_manager().close(self.sid))

    def _shown(self, pe_type: str) -> dict:
        handle = self.sessions.get_manager().claim(self.sid)
        index = next(i for i, pe in enumerate(handle["pes"].pe_list) if pe.type == pe_type)
        return self.saip._dispatch_show_pe(ctx=None, session_id=self.sid, pe_index=index)

    def _der(self) -> bytes:
        return bytes(self.sessions.get_manager().claim(self.sid)["pes"].to_der())

    def test_a_file_edited_in_the_element_json_reaches_the_package(self) -> None:
        shown = self._shown("usim")
        payload = copy.deepcopy(shown["decoded"])
        # EF.IMSI takes the template's content here; the edit gives it its own.
        choices = payload["ef-imsi"]
        self.assertFalse([entry for entry in choices if entry[0] == "fillFileContent"])
        choices.append(["fillFileContent", "080910101032547698"])
        result = self.saip._dispatch_update_pe_decoded(
            ctx=None, session_id=self.sid, section_key=shown["section_key"], payload=payload
        )
        self.assertEqual(result["type"], "usim")
        self.assertGreaterEqual(result["dirty_pe_count"], 1)

        import pySim.esim.saip as saip

        reread = saip.ProfileElementSequence.from_der(self._der())
        usim = next(pe for pe in reread.pe_list if pe.type == "usim")
        self.assertIn(("fillFileContent", bytes.fromhex("080910101032547698")), usim.decoded["ef-imsi"])
        self.assertIn("080910101032547698", str(self._shown("usim")["decoded"]["ef-imsi"]))

    def test_a_refused_element_leaves_the_session_unchanged(self) -> None:
        before = self._der()
        shown = self._shown("akaParameter")
        payload = copy.deepcopy(shown["decoded"])
        payload["sqnOptionz"] = "00"
        with self.assertRaises(ValueError) as caught:
            self.saip._dispatch_update_pe_decoded(
                ctx=None, session_id=self.sid, section_key=shown["section_key"], payload=payload
            )
        self.assertIn("sqnOptionz", str(caught.exception))
        self.assertEqual(self._der(), before)

    def _rows(self, sid: str) -> str:
        import json

        rows = self.saip._dispatch_list_files(ctx=None, session_id=sid)["rows"]
        return json.dumps(rows, sort_keys=True, default=str)

    def test_every_element_applied_unchanged_keeps_bytes_and_file_rows(self) -> None:
        fresh = self.saip._dispatch_open_package(ctx=None, path=str(_PROFILE))["session_id"]
        self.addCleanup(lambda: self.sessions.get_manager().close(fresh))
        count = len(self.sessions.get_manager().claim(self.sid)["pes"].pe_list)
        for index in range(count):
            shown = self.saip._dispatch_show_pe(ctx=None, session_id=self.sid, pe_index=index)
            self.saip.UPDATE_PE_DECODED_SPEC.dispatcher(
                None, session_id=self.sid, section_key=shown["section_key"],
                payload=copy.deepcopy(shown["decoded"]),
            )
        self.assertEqual(count, 17)
        self.assertEqual(self._der(), bytes(self.sessions.get_manager().claim(fresh)["pes"].to_der()))
        self.assertEqual(self._rows(self.sid), self._rows(fresh))

    def test_a_refused_element_keeps_the_file_rows_and_undo_returns_an_edit(self) -> None:
        before_der, before_rows = self._der(), self._rows(self.sid)
        shown = self._shown("usim")
        refused = copy.deepcopy(shown["decoded"])
        refused["ef-imsx"] = []
        update = self.saip.UPDATE_PE_DECODED_SPEC.dispatcher
        with self.assertRaises(ValueError):
            update(None, session_id=self.sid, section_key=shown["section_key"], payload=refused)
        self.assertEqual((self._der(), self._rows(self.sid)), (before_der, before_rows))
        edited = copy.deepcopy(shown["decoded"])
        edited["ef-imsi"].append(["fillFileContent", "080910101032547698"])
        update(None, session_id=self.sid, section_key=shown["section_key"], payload=edited)
        self.assertNotEqual(self._der(), before_der)
        self.saip._dispatch_undo(ctx=None, session_id=self.sid)
        self.assertEqual((self._der(), self._rows(self.sid)), (before_der, before_rows))


@unittest.skipUnless(_pysim_available(), "pySim not importable -- skipping")
class PlaceholderTests(unittest.TestCase):
    def setUp(self) -> None:
        import os
        import tempfile
        from unittest import mock

        self.saip = importlib.import_module("yggdrasim_common.gui_server.actions.saip")
        self.sessions = importlib.import_module("yggdrasim_common.gui_server.sessions")
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        tokens = Path(scratch.name) / "universal.csv"
        tokens.write_text("", encoding="utf-8")
        env = mock.patch.dict(
            os.environ,
            {
                "YGGDRASIM_SAIP_UNIVERSAL_TOKENS": str(tokens),
                "YGGDRASIM_RUNTIME_ROOT": str(Path(scratch.name) / "runtime"),
            },
        )
        env.start()
        self.addCleanup(env.stop)
        self.sid = self.saip._dispatch_open_package(ctx=None, path=str(_PROFILE))["session_id"]
        self.addCleanup(lambda: self.sessions.get_manager().close(self.sid))

    def test_a_literal_typed_in_the_element_json_becomes_a_placeholder(self) -> None:
        update = self.saip.UPDATE_PE_DECODED_SPEC.dispatcher
        shown = self.saip._dispatch_show_pe(ctx=None, session_id=self.sid, pe_index=1)
        self.assertEqual(shown["type"], "mf")
        payload = copy.deepcopy(shown["decoded"])
        for entry in payload["ef-iccid"]:
            if entry[0] == "fillFileContent":
                entry[1] = "{iccid:ICCID:10}"
        result = update(None, session_id=self.sid, section_key="mf", payload=payload)
        self.assertEqual([item["literal"] for item in result["placeholders"]["added"]], ["{iccid:ICCID:10}"])
        again = self.saip._dispatch_show_pe(ctx=None, session_id=self.sid, pe_index=1)
        self.assertIn(["fillFileContent", "{iccid:ICCID:10}"], again["decoded"]["ef-iccid"])
        repeat = update(None, session_id=self.sid, section_key="mf", payload=copy.deepcopy(again["decoded"]))
        self.assertEqual((repeat["placeholders"]["added"], repeat["placeholders"]["reused"]), ([], 1))
        self.assertEqual(len(self.sessions.get_manager().claim(self.sid)["inline_placeholder_records"]), 1)

if __name__ == "__main__":
    unittest.main()
