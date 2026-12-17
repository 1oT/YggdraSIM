# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""DF GSM in the shipped ``fids.txt`` and its way into an older workspace copy.

The rows are TS 51.011 v4.15 §10.7 Figure 8 ("File identifiers and directory
structures of GSM"), the DFs under DF GSM as listed in §10.2 and their EFs
from §10.4.1 (DF SoLSA) and §10.4.2 (DF MExE). §10.3.40 is void and §10.3.47
EF EXT5 is not used, so Figure 8 shows 53 EFs for the 55 clauses of §10.3.
"""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Set
from unittest import mock

from SCP03.config import Config
from SCP03.logic.fs import FileSystemController

REPO_ROOT = Path(__file__).resolve().parents[1]
SEED_FIDS = REPO_ROOT / "SCP03" / "seeds" / "fids.txt"

# TS 51.011 v4.15 §10.7 Figure 8: the EFs directly under DF GSM.
GSM_EFS = (
    ("EF_LP", "6F05"), ("EF_IMSI", "6F07"), ("EF_KC", "6F20"), ("EF_DCK", "6F2C"),
    ("EF_PLMNSEL", "6F30"), ("EF_HPPLMN", "6F31"), ("EF_CNL", "6F32"),
    ("EF_ACMMAX", "6F37"), ("EF_SST", "6F38"), ("EF_ACM", "6F39"), ("EF_GID1", "6F3E"),
    ("EF_GID2", "6F3F"), ("EF_PUCT", "6F41"), ("EF_CBMI", "6F45"), ("EF_SPN", "6F46"),
    ("EF_CBMID", "6F48"), ("EF_BCCH", "6F74"), ("EF_ACC", "6F78"), ("EF_FPLMN", "6F7B"),
    ("EF_LOCI", "6F7E"), ("EF_AD", "6FAD"), ("EF_PHASE", "6FAE"), ("EF_VGCS", "6FB1"),
    ("EF_VGCSS", "6FB2"), ("EF_VBS", "6FB3"), ("EF_VBSS", "6FB4"), ("EF_EMLPP", "6FB5"),
    ("EF_AAEM", "6FB6"), ("EF_ECC", "6FB7"), ("EF_CBMIR", "6F50"), ("EF_NIA", "6F51"),
    ("EF_KCGPRS", "6F52"), ("EF_LOCIGPRS", "6F53"), ("EF_SUME", "6F54"),
    ("EF_PLMNWACT", "6F60"), ("EF_OPLMNWACT", "6F61"), ("EF_HPLMNWACT", "6F62"),
    ("EF_CPBCCH", "6F63"), ("EF_INVSCAN", "6F64"), ("EF_PNN", "6FC5"), ("EF_OPL", "6FC6"),
    ("EF_MBDN", "6FC7"), ("EF_EXT6", "6FC8"), ("EF_MBI", "6FC9"), ("EF_MWIS", "6FCA"),
    ("EF_CFIS", "6FCB"), ("EF_EXT7", "6FCC"), ("EF_SPDI", "6FCD"), ("EF_MMSN", "6FCE"),
    ("EF_EXT8", "6FCF"), ("EF_MMSICP", "6FD0"), ("EF_MMSUP", "6FD1"), ("EF_MMSUCP", "6FD2"),
)

# TS 51.011 v4.15 §10.2 list and Figure 8: the DFs under DF GSM, with the EFs
# §10.4.1 / §10.4.2 give them. The other six hold no EF this specification
# defines (DF CTS: 3GPP TS 11.19).
GSM_DFS = (
    ("IRIDIUM", "5F30", ()),
    ("GLOBALSTAR", "5F31", ()),
    ("ICO", "5F32", ()),
    ("ACES", "5F33", ()),
    ("MEXE", "5F3C", (("EF_MEXE_ST", "4F40"), ("EF_ORPK", "4F41"), ("EF_ARPK", "4F42"), ("EF_TPRPK", "4F43"))),
    ("EIA_TIA_553", "5F40", ()),
    ("CTS", "5F60", ()),
    ("SOLSA", "5F70", (("EF_SAI", "4F30"), ("EF_SLL", "4F31"))),
)

# The GSM file names that another DF of the seed carries under another FID.
SHARED_NAMES = (
    ("EF_KC", "6F20", "4F20"),
    ("EF_KCGPRS", "6F52", "4F52"),
    ("EF_CPBCCH", "6F63", "4F63"),
    ("EF_INVSCAN", "6F64", "4F64"),
    ("EF_NIA", "6F51", "6FD3"),
)

# A workspace copy seeded before DF GSM existed, with an operator's own edits:
# EF_BDN renamed onto '6F3D' (the seed has EF_CCP there), EF_LND moved off the
# seed's '6F44', and a DF of their own on '5F50', where the seed has DF GRAPHICS.
OLD_WORKSPACE = """\
MF:3F00
 EF_ICCID:2FE2

 TELECOM:7F10
  EF_ADN:6F3A
  EF_BDN:6F3D
  EF_LND:6F99
  OPERATOR_GFX:5F50
   EF_UNKNOWN:4Fxx

USIM:7FF0:7FFF:A0000000871002
 EF_IMSI:6F07
 EF_NIA:6FD3

 GSM_ACCESS:5F3B
  EF_KC:4F20
  EF_KCGPRS:4F52
  EF_CPBCCH:4F63
  EF_INVSCAN:4F64
"""


def _node(nodes: List[Dict[str, Any]], name: str) -> Dict[str, Any]:
    for node in nodes:
        if node["name"] == name:
            return node
    raise AssertionError(f"{name} not found among {[n['name'] for n in nodes]}")


def _names(nodes: List[Dict[str, Any]]) -> List[str]:
    return [node["name"] for node in nodes]


class _Card:
    """A card that answers SELECT by FID from its current DF only.

    TS 102 221 v18.4 §8.4.1: an EF is reachable as an immediate child of the
    current DF; P1 '08' selects by path from the MF.
    """

    def __init__(self, tree: Dict[str, Any]) -> None:
        self.tree = tree
        self.current: List[str] = []
        self.calls: List[str] = []

    def _children(self) -> Dict[str, Any]:
        node = self.tree
        for fid in self.current:
            node = node[fid]
        return node

    def transmit(self, cmd: str, silent: bool = False):
        del silent
        command = str(cmd or "").strip().upper()
        self.calls.append(command)
        if command in ("00A40004023F00", "00A40804023F00"):
            self.current = []
            return b"", 0x90, 0x00
        if command.startswith("00A4000402"):
            fid = command[10:14]
            children = self._children()
            if fid in children:
                if isinstance(children[fid], dict):
                    self.current = self.current + [fid]
                return b"", 0x90, 0x00
        return b"", 0x6A, 0x82


def _controller(card: Any, fids_file: Path) -> FileSystemController:
    controller = FileSystemController.__new__(FileSystemController)
    controller.tp = card
    controller.aid_registry = {}
    controller.current_fcp = {}
    controller.current_fid = None
    controller.scan_cache = {}
    controller.current_path_hint = ""
    controller._selection_restore_commands = []
    with mock.patch.object(Config, "FIDS_FILE", str(fids_file)):
        controller.fid_map = controller._load_fid_map()
    return controller


def _gsm_card() -> _Card:
    gsm: Dict[str, Any] = {fid: None for _name, fid in GSM_EFS}
    return _Card({"7F20": gsm})


class SeedDfGsmTests(unittest.TestCase):
    """The shipped seed carries TS 51.011 v4.15 §10.7 Figure 8 under MF."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.roots = FileSystemController._parse_tree_file(str(SEED_FIDS))
        cls.gsm = _node(_node(cls.roots, "MF")["children"], "GSM")

    def test_df_gsm_sits_under_mf_with_the_dcs1800_fallback(self) -> None:
        self.assertEqual(self.gsm["fids"], ["7F20", "7F21"])

    def test_every_ef_of_figure_8(self) -> None:
        children = self.gsm["children"]
        self.assertEqual(len(GSM_EFS), 53)
        for name, fid in GSM_EFS:
            with self.subTest(name=name):
                self.assertEqual(_node(children, name)["fids"], [fid])
        listed: Set[str] = {name for name, _fid in GSM_EFS} | {name for name, _fid, _efs in GSM_DFS}
        listed.add("EF_UNKNOWN")
        self.assertEqual(sorted(set(_names(children)) - listed), [])
        self.assertEqual(len(_names(children)), len(set(_names(children))))

    def test_every_df_under_df_gsm(self) -> None:
        children = self.gsm["children"]
        for name, fid, efs in GSM_DFS:
            with self.subTest(name=name):
                df = _node(children, name)
                self.assertEqual(df["fids"], [fid])
                # A wildcard child keeps a DF with no defined EF a DF in the
                # scan tree's kind classification.
                self.assertTrue(df["children"])
                self.assertEqual(
                    FileSystemController._classify_tree_node_kind(name, has_children=True), "df"
                )
                for ef_name, ef_fid in efs:
                    self.assertEqual(_node(df["children"], ef_name)["fids"], [ef_fid])

    def test_no_node_name_carries_the_path_separator(self) -> None:
        def walk(nodes: List[Dict[str, Any]]) -> None:
            for node in nodes:
                self.assertNotIn("/", node["name"])
                walk(node["children"])

        walk([self.gsm])

    def test_the_rest_of_figure_8_under_mf(self) -> None:
        mf = _node(self.roots, "MF")
        # DF IS-41 and DF FP-CTS: Figure 8 gives their FIDs and no EF.
        for name, fid in (("IS_41", "7F22"), ("FP_CTS", "7F23")):
            with self.subTest(name=name):
                df = _node(mf["children"], name)
                self.assertEqual(df["fids"], [fid])
                self.assertTrue(df["children"])
        telecom = _node(mf["children"], "TELECOM")
        # EF CMI: TS 51.011 v4.15 §10.5.16.
        self.assertEqual(_node(telecom["children"], "EF_CMI")["fids"], ["6F58"])


class OlderWorkspaceTests(unittest.TestCase):
    """A workspace copy made before DF GSM was in the seed."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name) / "fids.txt"
        self.workspace.write_text(OLD_WORKSPACE, encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _tree(self) -> List[Dict[str, Any]]:
        controller = FileSystemController.__new__(FileSystemController)
        with mock.patch.object(Config, "FIDS_FILE", str(self.workspace)):
            return controller._load_tree_structure()

    def test_scan_tree_gains_df_gsm_under_mf(self) -> None:
        mf = _node(self._tree(), "MF")
        gsm = _node(mf["children"], "GSM")
        self.assertEqual(gsm["fids"], ["7F20", "7F21"])
        self.assertEqual(_node(gsm["children"], "EF_SST")["fids"], ["6F38"])
        self.assertEqual(_node(mf["children"], "IS_41")["fids"], ["7F22"])
        self.assertEqual(_node(mf["children"], "FP_CTS")["fids"], ["7F23"])

    def test_operator_leaves_and_directories_hold(self) -> None:
        telecom = _node(_node(self._tree(), "MF")["children"], "TELECOM")
        names = _names(telecom["children"])
        # Leaves are never merged: the seed's EF_CCP on '6F3D' stays out, and
        # so does EF_SMS on '6F3C', a FID nothing in the workspace holds.
        self.assertNotIn("EF_CCP", names)
        self.assertNotIn("EF_SMS", names)
        self.assertEqual(_node(telecom["children"], "EF_BDN")["fids"], ["6F3D"])
        # A seed DF whose FID an operator DF already holds stays out.
        self.assertNotIn("GRAPHICS", names)
        self.assertIn("OPERATOR_GFX", names)
        # A seed DF on a free FID comes in.
        self.assertIn("PHONEBOOK", names)

    def test_name_map_keeps_workspace_fids_first(self) -> None:
        controller = _controller(_gsm_card(), self.workspace)
        for name, gsm_fid, other_fid in SHARED_NAMES:
            with self.subTest(name=name):
                self.assertEqual(controller.fid_map[name], [other_fid, gsm_fid])
        self.assertEqual(controller.fid_map["GSM"], ["7F20", "7F21"])
        self.assertEqual(controller.fid_map["EF_PHASE"], ["6FAE"])
        # A name outside the DFs taken in keeps the workspace FIDs alone: the
        # seed's EF_LND '6F44' is not added beside the operator's '6F99'.
        self.assertEqual(controller.fid_map["EF_LND"], ["6F99"])

    def test_an_unreadable_workspace_file_still_gives_a_name_map(self) -> None:
        self.workspace.write_bytes(b"\xff\xfe MF:3F00\n")
        controller = FileSystemController.__new__(FileSystemController)
        with mock.patch.object(Config, "FIDS_FILE", str(self.workspace)):
            with contextlib.redirect_stdout(io.StringIO()):
                mapping = controller._load_fid_map()
        self.assertEqual(mapping["MF"], ["3F00"])
        self.assertEqual(mapping["EF_SST"], ["6F38"])

    def test_listed_gsm_files_select_by_path(self) -> None:
        for name, gsm_fid, _other_fid in SHARED_NAMES:
            with self.subTest(name=name):
                card = _gsm_card()
                controller = _controller(card, self.workspace)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertTrue(controller.select(f"MF/GSM/{name}", silent=True))
                self.assertEqual(card.calls[-1], f"00A4000402{gsm_fid}")


class FreshWorkspaceTests(unittest.TestCase):
    """A workspace seeded from the current seed resolves both homes of a shared name."""

    def test_shared_names_select_in_df_gsm(self) -> None:
        for name, gsm_fid, other_fid in SHARED_NAMES:
            with self.subTest(name=name):
                card = _gsm_card()
                controller = _controller(card, SEED_FIDS)
                self.assertIn(gsm_fid, controller.fid_map[name])
                self.assertIn(other_fid, controller.fid_map[name])
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertTrue(controller.select(f"MF/GSM/{name}", silent=True))
                self.assertEqual(card.calls[-1], f"00A4000402{gsm_fid}")

    def test_gsm_access_still_selects_its_own_file(self) -> None:
        card = _Card({"7F20": {}, "5F3B": {"4F20": None}})
        controller = _controller(card, SEED_FIDS)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(controller.select("MF/GSM_ACCESS/EF_KC", silent=True))
        self.assertEqual(card.calls[-1], "00A40004024F20")


if __name__ == "__main__":
    unittest.main()
