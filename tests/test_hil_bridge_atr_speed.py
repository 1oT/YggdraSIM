# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The HIL bridge caps the speed TA1 offers the modem.

The modem negotiates PPS with the SIMtrace2 board, so TA1 of the ATR the
bridge hands the board sets the modem-to-board link only. A card offering
more than the cap reaches the board with the cap instead, at both places a
setAtrReq leaves the bridge and in the client's seed ATR. Vectors are built
from ETSI TS 102 221 V18.4.0 Annex D example 1 (TA1 '95', T=15, so TCK
present). Built from fakes: no reader, no sockets, no board.
"""
from __future__ import annotations

import argparse
import threading
import unittest
from functools import reduce
from unittest.mock import MagicMock

from Tools.HilBridge.atr_speed import (
    DEFAULT_MODEM_MAX_TA1,
    atr_layout,
    format_modem_max_ta1,
    offered_atr,
    parse_modem_max_ta1,
)
from Tools.HilBridge.main import add_bridge_runtime_arguments, build_bridge_config_from_args
from Tools.HilBridge.modem_diag import atr_expected_length
from Tools.HilBridge.protocol import build_rspro_pdu, get_pdu_message_body
from Tools.HilBridge.router import (
    BridgeConfig,
    BridgeSession,
    HilBridgeServer,
    MODEM_RESET_EDGE_RST_ASSERTED,
)
from Tools.HilBridge.supervisor import (
    HilBridgeSupervisor,
    HilBridgeSupervisorConfig,
    RemsimClientConfig,
)
from yggdrasim_common.iso7816_speed import DI_TABLE, FI_TABLE, ta1_clocks_per_etu


def _with_tck(body: bytes) -> bytes:
    return body + bytes([reduce(lambda left, right: left ^ right, body[1:], 0)])


def _annex_d_example_1(ta1: int) -> bytes:
    # TS, T0 '97' (TA1, TD1, 7 historical bytes), TA1, TD1 '80', TD2 '1F'
    # (TA3, T=15), TA3 '42', the seven historical bytes, TCK.
    return _with_tck(bytes([0x3B, 0x97, ta1, 0x80, 0x1F, 0x42, 0x80, 0x31, 0xA0, 0x73, 0xBE, 0x21, 0x15]))


ANNEX_D_95 = _annex_d_example_1(0x95)
FAST_97 = _annex_d_example_1(0x97)
FAST_97_AS_96 = _annex_d_example_1(0x96)
# T0 '90': TA1 and TD1, no historical bytes; TD1 '00' names T=0 only, so no TCK.
T0_ONLY_FAST = bytes([0x3B, 0x90, 0x97, 0x00])
NO_TA1 = _with_tck(bytes([0x3B, 0x87, 0x80, 0x1F, 0x42, 0x80, 0x31, 0xA0, 0x73, 0xBE, 0x21, 0x15]))


class TransmissionFactorTableTests(unittest.TestCase):
    def test_every_coded_nibble_reads_and_the_rest_are_rfu(self) -> None:
        self.assertEqual(sorted(FI_TABLE), [0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x9, 0xA, 0xB, 0xC, 0xD])
        self.assertEqual(sorted(DI_TABLE), list(range(0x1, 0xA)))
        for value in range(0x100):
            known = ((value >> 4) in FI_TABLE) and ((value & 0x0F) in DI_TABLE)
            self.assertEqual(ta1_clocks_per_etu(value) is not None, known, f"{value:02X}")

    def test_the_mandatory_speeds_of_clause_6_3_2(self) -> None:
        self.assertEqual(ta1_clocks_per_etu(0x11), 372)
        self.assertEqual(ta1_clocks_per_etu(0x94), 64)
        self.assertEqual(ta1_clocks_per_etu(0x95), 32)
        self.assertEqual(ta1_clocks_per_etu(0x96), 16)
        self.assertEqual(ta1_clocks_per_etu(0x97), 8)

    def test_out_of_range_values_are_unknown(self) -> None:
        self.assertIsNone(ta1_clocks_per_etu(-1))
        self.assertIsNone(ta1_clocks_per_etu(0x100))


class OfferedAtrTests(unittest.TestCase):
    def test_a_faster_ta1_is_lowered_and_tck_recomputed(self) -> None:
        self.assertEqual(offered_atr(FAST_97, 0x96), FAST_97_AS_96)

    def test_a_ta1_at_or_below_the_cap_is_kept(self) -> None:
        self.assertEqual(offered_atr(ANNEX_D_95, 0x96), ANNEX_D_95)
        self.assertEqual(offered_atr(FAST_97_AS_96, 0x96), FAST_97_AS_96)

    def test_an_atr_without_tck_gets_none(self) -> None:
        self.assertEqual(offered_atr(T0_ONLY_FAST, 0x96), bytes([0x3B, 0x90, 0x96, 0x00]))

    def test_an_atr_without_ta1_is_kept(self) -> None:
        self.assertEqual(offered_atr(NO_TA1, 0x96), NO_TA1)

    def test_an_rfu_ta1_is_kept(self) -> None:
        rfu = _annex_d_example_1(0x9A)
        self.assertEqual(offered_atr(rfu, 0x96), rfu)

    def test_off_hands_the_card_atr_over(self) -> None:
        self.assertEqual(offered_atr(FAST_97, None), FAST_97)

    def test_decode_boundaries_return_the_input(self) -> None:
        for data in (
            b"",
            b"\x3B",
            b"\x00\x97",
            FAST_97[:3],  # TA1 there, TD1 and the rest not
            FAST_97[:-1],  # TCK missing
            FAST_97 + b"\x00",  # one byte more than the ATR declares
        ):
            self.assertEqual(offered_atr(data, 0x96), data, data.hex())

    def test_the_layout_matches_the_capture_reassembler(self) -> None:
        for data in (ANNEX_D_95, T0_ONLY_FAST, NO_TA1):
            interface_end, historical, needs_tck = atr_layout(data)
            self.assertEqual(atr_expected_length(data), len(data))
            self.assertEqual(interface_end + historical + int(needs_tck), len(data))
        self.assertIsNone(atr_expected_length(b""))


class CapOptionTests(unittest.TestCase):
    def test_parse_and_format(self) -> None:
        self.assertEqual(parse_modem_max_ta1("96"), 0x96)
        self.assertEqual(parse_modem_max_ta1("off"), None)
        self.assertEqual(parse_modem_max_ta1("None"), None)
        self.assertEqual(format_modem_max_ta1(0x95), "95")
        self.assertEqual(format_modem_max_ta1(None), "off")
        for bad in ("9", "960", "zz", "9A", "07"):
            with self.assertRaises(ValueError):
                parse_modem_max_ta1(bad)

    def test_the_bridge_default_is_96(self) -> None:
        self.assertEqual(DEFAULT_MODEM_MAX_TA1, 0x96)
        parser = argparse.ArgumentParser()
        add_bridge_runtime_arguments(parser)
        self.assertEqual(build_bridge_config_from_args(parser.parse_args([])).modem_max_ta1, 0x96)
        self.assertIsNone(build_bridge_config_from_args(parser.parse_args(["--modem-max-ta1", "off"])).modem_max_ta1)
        self.assertEqual(BridgeConfig().modem_max_ta1, 0x96)


def _server(card_atr: bytes, *, config: BridgeConfig) -> tuple[HilBridgeServer, BridgeSession, MagicMock]:
    card = MagicMock()
    card.backend_name = "reader"
    card.reader_label = "PCSC test reader"
    card.reset_card.return_value = {"mode": "pcsc-reconnect-unpower"}
    card.get_atr.return_value = card_atr
    gsmtap = MagicMock()
    session = BridgeSession(config=config, card=card, gsmtap=gsmtap)
    server = object.__new__(HilBridgeServer)
    server._session = session
    server._card = card
    server._card_lock = threading.Lock()
    server._proactive_lock = threading.Lock()
    server._card_worker = MagicMock()
    server._queue_rspro_pdu = MagicMock()
    return server, session, gsmtap


class RouterSetAtrTests(unittest.TestCase):
    def test_the_first_atr_of_a_session_is_capped(self) -> None:
        server, session, gsmtap = _server(FAST_97, config=BridgeConfig())
        session.atr_sent = False

        server._handle_bankd_pdu(MagicMock(), build_rspro_pdu(7, "clientSlotStatusInd", {}))

        queued = server._queue_rspro_pdu.call_args.args[1]
        self.assertEqual(get_pdu_message_body(queued)["atr"], FAST_97_AS_96)
        gsmtap.send_atr.assert_called_once_with(FAST_97_AS_96)
        # The session keeps the card's own ATR.
        self.assertEqual(session.atr_bytes, FAST_97)

    def test_an_atr_that_changed_across_a_reset_is_capped(self) -> None:
        server, session, gsmtap = _server(FAST_97, config=BridgeConfig())
        session.atr_bytes = ANNEX_D_95
        session.atr_sent = True

        server._reset_card_for_modem_reset(MagicMock(), MODEM_RESET_EDGE_RST_ASSERTED)

        queued = server._queue_rspro_pdu.call_args.args[1]
        self.assertEqual(get_pdu_message_body(queued)["atr"], FAST_97_AS_96)
        # The board answered this activation with the ATR it held before.
        gsmtap.send_atr.assert_called_once_with(ANNEX_D_95)

    def test_the_replayed_atr_is_traced_as_capped(self) -> None:
        server, session, gsmtap = _server(FAST_97, config=BridgeConfig())
        session.atr_bytes = FAST_97
        session.atr_sent = True

        server._reset_card_for_modem_reset(MagicMock(), MODEM_RESET_EDGE_RST_ASSERTED)

        gsmtap.send_atr.assert_called_once_with(FAST_97_AS_96)
        server._queue_rspro_pdu.assert_not_called()

    def test_off_sends_the_card_atr(self) -> None:
        server, session, gsmtap = _server(FAST_97, config=BridgeConfig(modem_max_ta1=None))
        session.atr_sent = False

        server._handle_bankd_pdu(MagicMock(), build_rspro_pdu(7, "clientSlotStatusInd", {}))

        queued = server._queue_rspro_pdu.call_args.args[1]
        self.assertEqual(get_pdu_message_body(queued)["atr"], FAST_97)


class _IdleMonitor:
    def snapshot(self):
        raise AssertionError("snapshot is not needed for command construction")

    def wait_for_change(self, timeout_seconds: float) -> None:
        del timeout_seconds


class SupervisorTests(unittest.TestCase):
    def _supervisor(self, bridge: BridgeConfig, extra_args: tuple[str, ...] = ()) -> HilBridgeSupervisor:
        return HilBridgeSupervisor(
            config=HilBridgeSupervisorConfig(bridge=bridge, remsim_client=RemsimClientConfig(extra_args=extra_args)),
            usb_monitor=_IdleMonitor(),
        )

    def test_the_client_seed_is_capped(self) -> None:
        supervisor = self._supervisor(BridgeConfig())
        supervisor._client_seed_atr_hex = FAST_97.hex().upper()
        command = supervisor._build_remsim_command()
        self.assertEqual(command[command.index("-a") + 1], FAST_97_AS_96.hex().upper())

    def test_a_seed_within_the_cap_is_unchanged(self) -> None:
        supervisor = self._supervisor(BridgeConfig())
        supervisor._client_seed_atr_hex = ANNEX_D_95.hex().upper()
        command = supervisor._build_remsim_command()
        self.assertEqual(command[command.index("-a") + 1], ANNEX_D_95.hex().upper())

    def test_the_bridge_child_is_given_the_cap(self) -> None:
        for value, spelled in ((0x96, "96"), (0x95, "95"), (None, "off")):
            command = self._supervisor(BridgeConfig(modem_max_ta1=value))._build_bridge_command()
            self.assertEqual(command[command.index("--modem-max-ta1") + 1], spelled)


if __name__ == "__main__":
    unittest.main()
