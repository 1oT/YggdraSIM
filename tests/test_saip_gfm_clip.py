# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""saip.gfm_copy_files / saip.gfm_paste_files between two packages of the reference profile.

TCA SAIP v3.4.1 §8.3.5: a file is its createFCP with the fill commands
after it, created in the current DF a filePath selects; §8.3.2: an ADF is
addressed by its temporary file ID, which differs between profiles.
"""

from __future__ import annotations

import importlib
import json
import unittest
from pathlib import Path
from types import SimpleNamespace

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
class GfmClipTests(unittest.TestCase):
    def setUp(self) -> None:
        self.saip = importlib.import_module("yggdrasim_common.gui_server.actions.saip")
        self.sessions = importlib.import_module("yggdrasim_common.gui_server.sessions")
        self.clip_module = importlib.import_module("Tools.ProfilePackage.saip_gfm_clip")
        self.source = self._open()
        self.target = self._open()
        self.copy = self.saip.GFM_COPY_FILES_SPEC.dispatcher
        self.paste = self.saip.GFM_PASTE_FILES_SPEC.dispatcher

    def _open(self) -> str:
        sid = self.saip._dispatch_open_package(ctx=None, path=str(_PROFILE))["session_id"]
        self.addCleanup(lambda: self.sessions.get_manager().close(sid))
        return sid

    def _handle(self, sid: str) -> dict:
        return self.sessions.get_manager().claim(sid)

    def _der(self, sid: str) -> bytes:
        return bytes(self._handle(sid)["pes"].to_der())

    def _clip(self, section: str, path: str) -> str:
        return json.dumps(self.copy(None, session_id=self.source, section_key=section, field_path=path)["clip"])

    def _source_commands(self, section: str, t: int, c: int) -> list:
        transaction = self._handle(self.source)["decoded_document"]["sections"][section]["fileManagementCMD"][t]
        out = [transaction[c]]
        for entry in transaction[c + 1:]:
            if entry[0] not in ("fillFileOffset", "fillFileContent"):
                break
            out.append(entry)
        return out

    def _reread_transaction(self, sid: str, pe_index: int, t: int) -> list:
        import pySim.esim.saip as pysim_saip

        reread = pysim_saip.ProfileElementSequence.from_der(self._der(sid))
        return reread.pe_list[pe_index].decoded["fileManagementCMD"][t]

    def test_an_ef_with_its_content_pastes_into_an_existing_gfm_and_undo_returns(self) -> None:
        source_der = self._der(self.source)
        clip = self._clip("genericFileManagement", "fileManagementCMD[0][3]")
        self.assertEqual(self._der(self.source), source_der)
        before = self._der(self.target)
        result = self.paste(
            None, session_id=self.target, clip=clip, section_key="genericFileManagement",
            parent_path="3F00/7F10", file_id="6FF1",
        )
        self.assertEqual(result["files"], ["3F00/7F10/6FF1"])
        self.assertEqual(result["content_commands"], 20)
        written = self._reread_transaction(self.target, result["pe_index"], result["transaction_index"])
        self.assertEqual(written[0], ("filePath", bytes.fromhex("7F10")))
        source = self._source_commands("genericFileManagement", 0, 3)
        self.assertEqual(written[1][1]["fileID"], bytes.fromhex("6FF1"))
        expected_fcp = dict(source[0][1], fileID=bytes.fromhex("6FF1"))
        self.assertEqual(dict(written[1][1]), expected_fcp)
        self.assertEqual(written[2:], source[1:])
        self.saip._dispatch_undo(ctx=None, session_id=self.target)
        self.assertEqual(self._der(self.target), before)

    def test_a_df_takes_its_files_into_a_new_gfm_pe(self) -> None:
        clip = self._clip("genericFileManagement_2", "fileManagementCMD[0][0]")
        before = self._der(self.target)
        result = self.paste(None, session_id=self.target, clip=clip, parent_path="3F00", file_id="7F2F")
        self.assertEqual(result["file_count"], 29)
        self.assertEqual(result["section_key"], "genericFileManagement_5")
        rows = self.saip._filesystem_tree_rows(self._handle(self.target)["decoded_document"])
        pasted = [r["fid_chain"] for r in rows if r["fid_chain"].startswith("3F00/7F2F")]
        source = [
            r["fid_chain"].replace("3F00/7F20", "3F00/7F2F")
            for r in self.saip._filesystem_tree_rows(self._handle(self.source)["decoded_document"])
            if r["fid_chain"].startswith("3F00/7F20")
        ]
        self.assertEqual(pasted, source)
        written = self._reread_transaction(self.target, result["pe_index"], 0)
        # A filePath after the created DF: the paste does not rest on its
        # automatic selection.
        self.assertEqual([op for op, _v in written[:3]], ["filePath", "createFCP", "filePath"])
        self.assertEqual(written[2][1], bytes.fromhex("7F2F"))
        self.assertEqual(len(self._handle(self.target)["pes"].pe_list), 18)
        self.saip._dispatch_undo(ctx=None, session_id=self.target)
        self.assertEqual(len(self._handle(self.target)["pes"].pe_list), 17)
        self.assertEqual(self._der(self.target), before)

    def test_a_df_under_an_adf_follows_the_adf_temporary_file_id_of_the_target(self) -> None:
        handle = self._handle(self.target)
        sections = handle["decoded_document"]["sections"]
        for name, value in sections["usim"]["adf-usim"]:
            if name == "fileDescriptor":
                value["fileID"] = bytes.fromhex("7FF5")
        for transaction in sections["genericFileManagement_3"]["fileManagementCMD"]:
            for index, (op, value) in enumerate(transaction):
                if op == "filePath" and value[:2] == bytes.fromhex("7FF0"):
                    transaction[index] = (op, bytes.fromhex("7FF5") + value[2:])
        from Tools.ProfilePackage.saip_json_codec import build_profile_sequence_from_document

        handle["pes"] = build_profile_sequence_from_document(
            handle["decoded_document"], workspace_root=self.saip._workspace_root()
        )
        clip = self._clip("genericFileManagement_3", "fileManagementCMD[0][1]")
        self.assertEqual(json.loads(clip)["root"]["source_parent"], "ADF.USIM")
        result = self.paste(None, session_id=self.target, clip=clip, file_id="5F5A")
        self.assertEqual(result["destination"], "ADF.USIM")
        self.assertEqual(result["files"][0], "ADF.USIM/5F5A")
        self.assertEqual(len(result["files"]), 7)
        written = self._reread_transaction(self.target, result["pe_index"], 0)
        paths = [value for op, value in written if op == "filePath"]
        self.assertEqual(paths, [bytes.fromhex("7FF5"), bytes.fromhex("7FF55F5A")])

    def test_a_df_created_right_after_a_df_is_copied_inside_it(self) -> None:
        handle = self._handle(self.source)
        section = handle["decoded_document"]["sections"]["genericFileManagement_2"]

        def fcp(fid: str, descriptor: str, **extra: bytes) -> tuple:
            return ("createFCP", dict({
                "fileDescriptor": bytes.fromhex(descriptor), "fileID": bytes.fromhex(fid),
                "securityAttributesReferenced": b"\x05", "lcsi": b"\x05"}, **extra))

        # TCA SAIP v3.4.1 §8.3.5: 5F31 is created in 7F30, 6F01 in 5F31.
        section["fileManagementCMD"].append([
            ("filePath", b""),
            fcp("7F30", "7821", pinStatusTemplateDO=bytes.fromhex("010A")),
            fcp("5F31", "7821", pinStatusTemplateDO=bytes.fromhex("010A")),
            fcp("6F01", "4121", efFileSize=b"\x02"),
        ])
        t = len(section["fileManagementCMD"]) - 1
        clip = self._clip("genericFileManagement_2", f"fileManagementCMD[{t}][1]")
        self.assertEqual([f["parent"] for f in json.loads(clip)["files"]], [None, [], ["5F31"]])
        result = self.paste(None, session_id=self.target, clip=clip, parent_path="3F00", file_id="7F3F")
        self.assertEqual(result["files"], ["3F00/7F3F", "3F00/7F3F/5F31", "3F00/7F3F/5F31/6F01"])
        written = self._reread_transaction(self.target, result["pe_index"], 0)
        self.assertEqual(
            [value.hex().upper() for op, value in written if op == "filePath"],
            ["", "7F3F", "7F3F5F31"],
        )

    def test_a_file_id_the_destination_holds_is_refused(self) -> None:
        clip = self._clip("genericFileManagement", "fileManagementCMD[0][3]")
        before = self._der(self.target)
        with self.assertRaisesRegex(ValueError, "already holds 3F00/7F10/6F3C"):
            self.paste(None, session_id=self.target, clip=clip)
        with self.assertRaisesRegex(ValueError, "creates no DF"):
            self.paste(None, session_id=self.target, clip=clip, parent_path="3F00/7F99")
        with self.assertRaisesRegex(ValueError, "after"):
            # ADF.USIM is created by PE 7, after genericFileManagement (PE 5).
            self.paste(
                None, session_id=self.target, clip=clip, section_key="genericFileManagement",
                parent_path="ADF.USIM", file_id="6FF1",
            )
        self.assertEqual(self._der(self.target), before)

    def test_a_preview_changes_nothing(self) -> None:
        clip = self._clip("genericFileManagement", "fileManagementCMD[0][3]")
        before = self._der(self.target)
        result = self.paste(None, session_id=self.target, clip=clip, file_id="6FF1", preview=True)
        self.assertTrue(result["preview"])
        self.assertNotIn("pe_index", result)
        self.assertEqual(self._der(self.target), before)

    def test_a_link_file_and_references_are_named(self) -> None:
        clip = self._clip("genericFileManagement_2", "fileManagementCMD[0][68]")
        result = self.paste(None, session_id=self.target, clip=clip, file_id="6FF4")
        joined = " ".join(result["warnings"])
        self.assertIn("links to 7F106F54", joined)
        self.assertIn("securityAttributesReferenced", joined)

    def test_both_actions_are_registered(self) -> None:
        from yggdrasim_common.gui_server.actions.registry import get_registry

        registry = get_registry()
        self.assertIs(registry.get("saip.gfm_copy_files"), self.saip.GFM_COPY_FILES_SPEC)
        self.assertIs(registry.get("saip.gfm_paste_files"), self.saip.GFM_PASTE_FILES_SPEC)

    def test_an_adf_is_not_copied(self) -> None:
        with self.assertRaisesRegex(ValueError, "ADF cannot be copied"):
            self.copy(
                None, session_id=self.source, section_key="genericFileManagement_4",
                field_path="fileManagementCMD[0][0]",
            )

    def test_unresolved_placeholders_are_not_copied(self) -> None:
        handle = self._handle(self.source)
        content = self._source_commands("genericFileManagement_2", 0, 1)[2][1]
        handle["inline_placeholder_records"] = [
            SimpleNamespace(sentinel_hex=content.hex().upper(), literal="{VALUE}", variable_name="VALUE"),
        ]
        with self.assertRaisesRegex(ValueError, "VALUE"):
            self._clip("genericFileManagement_2", "fileManagementCMD[0][1]")

    def test_malformed_clips_are_refused(self) -> None:
        good = json.loads(self._clip("genericFileManagement_2", "fileManagementCMD[0][0]"))
        cases = []

        def variant(pattern, change):
            clip = json.loads(json.dumps(good))
            change(clip)
            cases.append((pattern, json.dumps(clip)))

        variant("not a GFM clip", lambda c: c.update({self.clip_module.CLIP_KEY: "other"}))
        variant("'filePath' where createFCP belongs",
                lambda c: c["files"][0]["commands"].insert(0, ["filePath", {"__ygg_saip_bytes__": ""}]))
        variant("Fcp has no member notAMember",
                lambda c: c["files"][0]["commands"][0][1].update({"notAMember": {"__ygg_saip_bytes__": "00"}}))
        variant("is not the file's", lambda c: c["files"][1].update({"file_id": "6F99"}))
        variant("5F01 is not created earlier", lambda c: c["files"][1].update({"parent": ["5F01"]}))
        variant("has no parent", lambda c: c["files"][0].update({"parent": []}))
        variant("UInt16", lambda c: c["files"][2]["commands"].append(["fillFileOffset", 70000]))
        cases.append(("not JSON", "not json"))
        before = self._der(self.target)
        for pattern, clip in cases:
            with self.assertRaisesRegex(ValueError, pattern):
                self.paste(None, session_id=self.target, clip=clip, file_id="7F2F", parent_path="3F00")
        self.assertEqual(self._der(self.target), before)

    def test_a_file_after_a_nested_df_is_selected_back_into_its_own_df(self) -> None:
        def fcp(fid: str, descriptor: str) -> tuple:
            return ("createFCP", {"fileDescriptor": bytes.fromhex(descriptor), "fileID": bytes.fromhex(fid)})

        files = [
            {"parent": None, "file_id": "7F2F", "kind": "df", "name": "", "commands": [fcp("7F2F", "7821")]},
            {"parent": [], "file_id": "5F01", "kind": "df", "name": "", "commands": [fcp("5F01", "7821")]},
            {"parent": [], "file_id": "6F01", "kind": "ef-trans", "name": "", "commands": [fcp("6F01", "4121")]},
        ]
        plan = self.clip_module.plan_paste(files, dest_hops=[])
        self.assertEqual(
            [(op, value.hex().upper() if op == "filePath" else value["fileID"].hex().upper())
             for op, value in plan["commands"]],
            [("filePath", ""), ("createFCP", "7F2F"), ("filePath", "7F2F"), ("createFCP", "5F01"),
             ("filePath", "7F2F"), ("createFCP", "6F01")],
        )

    def test_a_path_deeper_than_file_path_holds_is_refused(self) -> None:
        files = [{"parent": None, "file_id": "6F01", "kind": "ef-trans", "name": "", "commands": [
            ("createFCP", {"fileID": bytes.fromhex("6F01")})]}]
        with self.assertRaisesRegex(ValueError, "at most 4"):
            self.clip_module.plan_paste(files, dest_hops=["7F10", "5F3A", "5F01", "5F02", "5F03"])

    def test_two_added_gfm_pes_share_nothing(self) -> None:
        first = self.saip._dispatch_add_pe(None, session_id=self.target, pe_type="genericFileManagement", insert_at=14)
        sections = self._handle(self.target)["decoded_document"]["sections"]
        first_key = self.saip._sections_by_pe_index(self._handle(self.target)["decoded_document"])[first["pe_index"]]
        sections[first_key]["fileManagementCMD"].append([("filePath", b"")])
        sections[first_key]["gfm-header"]["pe-name"] = "first"
        second = self.saip._dispatch_add_pe(None, session_id=self.target, pe_type="genericFileManagement", insert_at=15)
        decoded = self._handle(self.target)["pes"].pe_list[second["pe_index"]].decoded
        self.assertEqual(decoded["fileManagementCMD"], [])
        self.assertNotEqual(decoded["gfm-header"].get("pe-name"), "first")

if __name__ == "__main__":
    unittest.main()
