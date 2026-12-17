# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""MANAGE LSI in the dissector: P1 named from the one table, P2 the LSI.

TS 102 221 v18.4 §11.1.25.2 Table 11.34c gives P1; the card session
(yggdrasim_common/esim_ports.py) and the dissector's generated table both read
yggdrasim_common/apdu_tables.py MANAGE_LSI_OPERATIONS.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tests.apdu_dissector_support import (
    STANDARD_ATR,
    Exchange,
    decode_fields,
    require_working_tshark,
    write_capture,
)
from yggdrasim_common.apdu_tables import MANAGE_LSI_OPERATIONS
from yggdrasim_common.esim_ports import LSI_OPERATIONS

EXCHANGES = [
    Exchange(bytes.fromhex("807C0002"), bytes.fromhex("9000")),
    Exchange(bytes.fromhex("807C010100"), bytes.fromhex("803B9F96801FC78031E073FE211B63F100829000")),
    Exchange(bytes.fromhex("807C040009800102900101910102"), bytes.fromhex("610C")),
    Exchange(bytes.fromhex("807C0701"), bytes.fromhex("6A86")),
]


class OneTable(unittest.TestCase):
    def test_the_card_session_reads_the_dissector_s_table(self) -> None:
        self.assertIs(LSI_OPERATIONS, MANAGE_LSI_OPERATIONS)
        self.assertEqual(sorted(MANAGE_LSI_OPERATIONS), [0, 1, 2, 3, 4])

    def test_the_generated_lua_carries_it(self) -> None:
        lua = (
            Path(__file__).resolve().parent.parent
            / "Tools" / "ApduDissector" / "lua" / "yggdrasim_apdu" / "tables.lua"
        ).read_text(encoding="utf-8")
        for p1, name in MANAGE_LSI_OPERATIONS.items():
            self.assertIn(f'[0x{p1:02X}] = "{name}"', lua)


class InfoColumn(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._directory = tempfile.TemporaryDirectory()
        cls.capture = write_capture(Path(cls._directory.name) / "lsi.pcap", EXCHANGES, atr=STANDARD_ATR)
        require_working_tshark(cls.capture)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._directory.cleanup()

    def test_each_operation_and_the_lsi_are_named(self) -> None:
        rows = decode_fields(self.capture, ["yapdu.ins", "_ws.col.info"])
        infos = [row[1] for row in rows if len(row) > 1 and row[0] == "0x7c"]
        self.assertEqual(len(infos), 4, rows)
        self.assertIn("select LSI, LSI 2", infos[0])
        self.assertIn("reset LSE, LSI 1", infos[1])
        self.assertIn("configure LSIs, LSI 0", infos[2])
        self.assertIn("reserved P1 0x07, LSI 1", infos[3])


if __name__ == "__main__":
    unittest.main()
