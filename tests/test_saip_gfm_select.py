# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Tests for ``saip_gfm_select`` -- single-DF-context GFM helpers."""

from __future__ import annotations

import unittest

from Tools.ProfilePackage import saip_gfm_select as G


def _pe_with(transactions: list[list[tuple[str, object]]]) -> dict:
    return {"fileManagementCMD": transactions}


class NormaliseDfPathTests(unittest.TestCase):

    def test_empty_is_mf_root(self) -> None:
        self.assertEqual(G.normalise_df_path(""), "")

    def test_strips_leading_mf(self) -> None:
        self.assertEqual(G.normalise_df_path("3F007F10"), "7F10")

    def test_rejects_odd_fid(self) -> None:
        with self.assertRaises(ValueError):
            G.normalise_df_path("7F1")

    def test_rejects_non_hex(self) -> None:
        with self.assertRaises(ValueError):
            G.normalise_df_path("ZZZZ")


class GetDfContextTests(unittest.TestCase):

    def test_canonical_layout(self) -> None:
        pe = _pe_with([[
            ("filePath", b"\x7f\x10"),
            ("createFCP", {"fileID": b"\x6f\x3a"}),
            ("createFCP", {"fileID": b"\x6f\x40"}),
        ]])
        ctx = G.get_df_context(pe)
        self.assertEqual(ctx["df_path_hex"], "7F10")
        self.assertEqual(ctx["file_count"], 2)
        self.assertEqual(ctx["extra_filepath_count"], 0)
        self.assertEqual(ctx["warnings"], [])

    def test_divergent_filepaths_raise_warning(self) -> None:
        pe = _pe_with([
            [("filePath", b""), ("createFCP", {"fileID": b"\x6f\x05"})],
            [("filePath", b"\x7f\x10"), ("createFCP", {"fileID": b"\x6f\x3a"})],
        ])
        ctx = G.get_df_context(pe)
        self.assertEqual(ctx["df_path_hex"], "")
        self.assertEqual(ctx["extra_filepath_count"], 1)
        self.assertEqual(len(ctx["warnings"]), 1)


class SetDfContextTests(unittest.TestCase):

    def test_collapses_into_single_transaction(self) -> None:
        pe = _pe_with([
            [("filePath", b""), ("createFCP", {"fileID": b"\x6f\x05"})],
            [("filePath", b"\x7f\x10"), ("createFCP", {"fileID": b"\x6f\x3a"})],
            [("filePath", b"\x7f\x10"), ("createFCP", {"fileID": b"\x6f\x40"})],
        ])
        result = G.set_df_context(pe, df_path="7F10")
        self.assertEqual(result["df_path_hex"], "7F10")
        self.assertEqual(result["file_count"], 3)
        self.assertEqual(result["dropped_filepath_count"], 3)
        self.assertEqual(len(pe["fileManagementCMD"]), 1)
        first = pe["fileManagementCMD"][0]
        self.assertEqual(first[0][0], "filePath")
        self.assertEqual(sum(1 for op, _ in first[1:] if op == "createFCP"), 3)


class FileListAndReorderTests(unittest.TestCase):

    def setUp(self) -> None:
        self.pe = _pe_with([[
            ("filePath", b"\x7f\x10"),
            ("createFCP", {"fileID": b"\x6f\x05"}),
            ("createFCP", {"fileID": b"\x6f\x3a"}),
            ("createFCP", {"fileID": b"\x6f\x40"}),
        ]])

    def test_list_files(self) -> None:
        rows = G.list_files(self.pe)
        self.assertEqual([row["file_id_hex"] for row in rows], ["6F05", "6F3A", "6F40"])
        self.assertTrue(all(row["df_path_hex"] == "7F10" for row in rows))

    def test_reorder_first_to_last(self) -> None:
        G.reorder_files(self.pe, from_index=0, to_index=2)
        rows = G.list_files(self.pe)
        self.assertEqual([row["file_id_hex"] for row in rows], ["6F3A", "6F40", "6F05"])

    def test_reorder_out_of_range(self) -> None:
        with self.assertRaises(IndexError):
            G.reorder_files(self.pe, from_index=0, to_index=9)

    def test_remove_file(self) -> None:
        G.remove_file(self.pe, position=1)
        rows = G.list_files(self.pe)
        self.assertEqual([row["file_id_hex"] for row in rows], ["6F05", "6F40"])



def _df(fid: bytes) -> dict:
    return {"fileID": fid, "fileDescriptor": b"\x78\x21"}


def _ef(fid: bytes) -> dict:
    return {"fileID": fid, "fileDescriptor": b"\x41\x21", "efFileSize": b"\x0a"}


def _is_df(fcp: object) -> bool:
    return isinstance(fcp, dict) and fcp.get("fileDescriptor") == b"\x78\x21"


class RemoveFileBlockTests(unittest.TestCase):
    """TCA SAIP v3.4.1 §8.3.5: a file goes with the fill commands that write it."""

    def test_the_fill_commands_go_with_the_file(self) -> None:
        pe = _pe_with([[
            ("filePath", b"\x7f\x10"),
            ("createFCP", _ef(b"\x6f\x05")),
            ("fillFileOffset", 2),
            ("fillFileContent", b"\x01"),
            ("createFCP", _ef(b"\x6f\x3a")),
            ("fillFileContent", b"\x02"),
        ]])
        summary = G.remove_file_at(pe, transaction_index=0, command_index=1)
        self.assertEqual((summary["removed_commands"], summary["removed_content_commands"]), (3, 2))
        self.assertEqual(
            pe["fileManagementCMD"][0],
            [("filePath", b"\x7f\x10"), ("createFCP", _ef(b"\x6f\x3a")), ("fillFileContent", b"\x02")],
        )

    def test_positions_count_across_transactions_like_list_files(self) -> None:
        pe = _pe_with([
            [("filePath", b""), ("createFCP", _ef(b"\x6f\x05"))],
            [("filePath", b"\x7f\x10"), ("createFCP", _ef(b"\x6f\x3a")), ("fillFileContent", b"\x01")],
        ])
        self.assertEqual(G.file_locations(pe), [(0, 1), (1, 1)])
        G.remove_file(pe, position=1)
        self.assertEqual([row["file_id_hex"] for row in G.list_files(pe)], ["6F05"])
        self.assertEqual(pe["fileManagementCMD"][1], [("filePath", b"\x7f\x10")])

    def test_an_emptied_transaction_is_dropped(self) -> None:
        pe = _pe_with([
            [("createFCP", _ef(b"\x6f\x05")), ("fillFileContent", b"\x01")],
            [("filePath", b"\x7f\x10"), ("createFCP", _ef(b"\x6f\x3a"))],
        ])
        summary = G.remove_file_at(pe, transaction_index=0, command_index=0)
        self.assertTrue(summary["dropped_transaction"])
        self.assertEqual(len(pe["fileManagementCMD"]), 1)

    def test_the_last_command_of_the_pe_is_refused(self) -> None:
        pe = _pe_with([[("createFCP", _ef(b"\x6f\x05")), ("fillFileContent", b"\x01")]])
        with self.assertRaises(ValueError):
            G.remove_file_at(pe, transaction_index=0, command_index=0)
        self.assertEqual(len(pe["fileManagementCMD"][0]), 2)

    def test_a_df_with_files_created_in_it_is_refused(self) -> None:
        pe = _pe_with([
            [("createFCP", _df(b"\x5f\x3a"))],
            [("createFCP", _ef(b"\x4f\x30"))],
        ])
        with self.assertRaises(ValueError):
            G.remove_file_at(pe, transaction_index=0, command_index=0, is_container=_is_df)

    def test_a_df_a_later_file_path_selects_through_is_refused(self) -> None:
        pe = _pe_with([[
            ("filePath", b"\x7f\x10"),
            ("createFCP", _df(b"\x5f\x3a")),
            ("filePath", b"\x7f\x10\x5f\x3a"),
            ("createFCP", _ef(b"\x4f\x30")),
        ]])
        with self.assertRaises(ValueError) as caught:
            G.remove_file_at(pe, transaction_index=0, command_index=1, is_container=_is_df)
        self.assertIn("7F105F3A", str(caught.exception))

    def test_a_df_nothing_is_created_in_goes(self) -> None:
        pe = _pe_with([[
            ("filePath", b"\x7f\x10"),
            ("createFCP", _df(b"\x5f\x3a")),
            ("filePath", b"\x7f\x10"),
            ("createFCP", _ef(b"\x6f\x40")),
        ]])
        G.remove_file_at(pe, transaction_index=0, command_index=1, is_container=_is_df)
        self.assertEqual([row["file_id_hex"] for row in G.list_files(pe)], ["6F40"])

    def test_a_command_that_is_no_file_is_refused(self) -> None:
        pe = _pe_with([[("filePath", b"\x7f\x10"), ("createFCP", _ef(b"\x6f\x05"))]])
        with self.assertRaises(ValueError):
            G.remove_file_at(pe, transaction_index=0, command_index=0)
        with self.assertRaises(IndexError):
            G.remove_file_at(pe, transaction_index=0, command_index=5)


if __name__ == "__main__":
    unittest.main()
