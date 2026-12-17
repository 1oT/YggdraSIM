# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""The card session of a card with LSIs and its port views (yggdrasim_common/esim_ports.py).

ETSI TS 102 221 v18.4 §11.1.25 (MANAGE LSI), §12.1.1 (GET RESPONSE "equally applies for
LSIs"), Table 6.7 (the ATR's LSI bits); SGP.22 v3.1 §3.4.1.1 (configure LSIs' MEP TLVs).
The fakes below play a card that offers LSIs; the simulator's own MANAGE LSI is held in
tests/test_simcard_manage_lsi.py.
"""
from __future__ import annotations

import contextlib
import io
import threading
import time
import unittest
from unittest import mock

from SCP03.transport.card import atr_lsi_supported
from yggdrasim_common import apdu_recorder, esim_ports, reader_claims
from yggdrasim_common.esim_ports import (
    EsimCardReset,
    EsimCardSession,
    EsimPortError,
    configure_lsis_apdu,
    connection_for_port,
    parse_configure_lsis_answer,
    parse_preagreed,
    register_session,
)

# TS, T0 (TD1), TD1 (TD2, T=0), TD2 (TB3, T=15), TB3, TCK. TB3 '83': eUICC functions and LSIs.
LSI_ATR = bytes.fromhex("3B80802F83AC")
# The same with TB3 '82': an eUICC without LSIs.
SINGLE_ATR = bytes.fromhex("3B80802F82AD")
LSE_ATR = bytes.fromhex("3B9F96801FC7")
# SGP.22 v3.1 §3.4.1.1 example 1's answer: MEP-A1 agreed, highest LSI 2, two enabled profiles.
EXAMPLE_1_ANSWER = bytes.fromhex("80010290030102019101" "02")


class _PcscError(Exception):
    def __init__(self, hresult: int) -> None:
        super().__init__(f"Failed to transmit with protocol T0. Card was reset.: 0x{hresult:08X}")
        self.hresult = hresult


class FakeLsiCard:
    """A raw connection to a card that offers LSIs; every APDU is recorded with the LSI it reached."""

    def __init__(self, atr: bytes = LSI_ATR, *, configure_answer: bytes = EXAMPLE_1_ANSWER,
                 configure_sw: tuple[int, int] = (0x90, 0x00), t0: str = "") -> None:
        self.atr = bytes(atr)
        self.configure_answer = bytes(configure_answer)
        self.configure_sw = configure_sw
        self.t0 = t0
        self.sent: list[tuple[int, bytes]] = []
        self.selected = 0
        self.reset_counter = 0
        self.connects = 0
        self.disconnects = 0
        self.pending = b""
        self.raise_next: Exception | None = None
        self.handlers: dict[int, object] = {}
        self.ports_seen: list[object] = []

    # PC/SC shape
    def getATR(self):
        return list(self.atr)

    def getResetCounter(self) -> int:
        return self.reset_counter

    def getProtocol(self):
        return 1

    def connect(self, *_args, **_kwargs) -> None:
        self.connects += 1
        self.reset_counter += 1
        self.selected = 0

    def disconnect(self, *_args, **_kwargs) -> None:
        self.disconnects += 1

    def _answer(self, apdu: bytes, data: bytes):
        if self.t0 == "61":
            self.pending = bytes(data)
            return [], 0x61, len(data)
        if self.t0 == "6C" and apdu[-1] != len(data):
            return [], 0x6C, len(data)
        return list(data), 0x90, 0x00

    def transmit(self, apdu):
        command = bytes(apdu)
        self.sent.append((self.selected, command))
        self.ports_seen.append(getattr(self, "_yggdrasim_esim_port", "unset"))
        if self.raise_next is not None:
            error, self.raise_next = self.raise_next, None
            raise error
        if command[1] == 0xC0:
            data, self.pending = self.pending[:command[4]], self.pending[command[4]:]
            return list(data), 0x90, 0x00
        if command[:2] == b"\x80\x7C":
            p1, p2 = command[2], command[3]
            if p1 == 0x04:
                if self.configure_sw != (0x90, 0x00):
                    return [], *self.configure_sw
                return self._answer(command, self.configure_answer)
            if p1 == 0x00:
                self.selected = p2
                return [], 0x90, 0x00
            if p1 == 0x01:
                self.selected = p2
                return self._answer(command, bytes([0x80, len(LSE_ATR)]) + LSE_ATR)
            return [], 0x6A, 0x86
        handler = self.handlers.get(command[1])
        if handler is not None:
            return handler(self.selected, command)
        return [], 0x90, 0x00

    def apdus(self, ins: int | None = None) -> list[tuple[int, bytes]]:
        return [(lsi, apdu) for lsi, apdu in self.sent if ins is None or apdu[1] == ins]

    def manage_lsi(self, p1: int) -> list[tuple[int, bytes]]:
        return [(lsi, apdu) for lsi, apdu in self.sent if apdu[:3] == bytes([0x80, 0x7C, p1])]


def _session(card: FakeLsiCard, **kwargs) -> EsimCardSession:
    session = EsimCardSession(card, "Fake Reader 00", **kwargs)
    session.ensure_begun()
    return session


class AtrAndConfigureTests(unittest.TestCase):
    def test_the_atr_bits_are_read_as_table_6_7_codes_them(self) -> None:
        self.assertTrue(atr_lsi_supported(LSI_ATR))
        self.assertFalse(atr_lsi_supported(SINGLE_ATR))
        # b1 without b8 is RFU coding, not an offer.
        self.assertFalse(atr_lsi_supported(bytes.fromhex("3B80802F012E")))
        for atr in (b"", b"\x3B", bytes.fromhex("3B8080"), bytes.fromhex("3B80802F"), bytes.fromhex("3B00")):
            with self.subTest(atr=atr.hex()):
                self.assertFalse(atr_lsi_supported(atr))
        # A TB after T = 1 is the block waiting integer, not the global byte.
        self.assertFalse(atr_lsi_supported(bytes.fromhex("3B8080218381")))

    def test_the_proposal_is_example_1_of_sgp22_3_4_1_1(self) -> None:
        # Example 1: MEP-B preferred, then MEP-A1, two enabled profiles, highest LSI 2.
        self.assertEqual(
            configure_lsis_apdu((0x03, 0x01), 2),
            bytes.fromhex("807C04000A" "80010290020301910102" "00"),
        )
        # MEP-B alone: no port 0 for the ISD-R, highest LSI one below the profile count.
        self.assertEqual(configure_lsis_apdu((0x03,), 2)[5:8], bytes.fromhex("800101"))
        for modes, enabled_max in (((), 2), ((0x04,), 2), ((1, 2, 3, 1), 2), ((1,), 0), ((1,), 32)):
            with self.subTest(modes=modes, enabled_max=enabled_max):
                with self.assertRaises(ValueError):
                    configure_lsis_apdu(modes, enabled_max)

    def test_the_answers_of_the_worked_examples(self) -> None:
        one = parse_configure_lsis_answer(EXAMPLE_1_ANSWER, 2)
        self.assertEqual((one.status, one.mode, one.highest_lsi, one.enabled_max, one.card_modes),
                         ("agreed", 0x01, 2, 2, (0x02, 0x01)))
        two = parse_configure_lsis_answer(bytes.fromhex("8001019004030102039101" "02"), 2)
        self.assertEqual((two.status, two.mode, two.highest_lsi), ("agreed", 0x03, 1))
        three = parse_configure_lsis_answer(bytes.fromhex("80010290020002910102"), 2)
        self.assertEqual(three.status, "refused")
        self.assertIn("no jointly supported MEP mode", three.reason)
        # The card's highest LSI never exceeds the proposal's.
        self.assertEqual(parse_configure_lsis_answer(bytes.fromhex("8001059002010191010" "2"), 2).highest_lsi, 2)
        for data in (b"", b"\x80", b"\x80\x01", bytes.fromhex("8002"), bytes.fromhex("80010290")):
            with self.subTest(data=data.hex()):
                self.assertEqual(parse_configure_lsis_answer(data, 2).status, "refused")

    def test_the_pre_agreement(self) -> None:
        a1 = parse_preagreed("A1:3")
        self.assertEqual((a1.mode, a1.highest_lsi, a1.enabled_max, a1.status), (0x01, 2, 2, "pre-agreed"))
        b = parse_preagreed("mep-b:2")
        self.assertEqual((b.mode, b.highest_lsi, b.enabled_max), (0x03, 1, 2))
        for text in ("", "C:2", "A1", "A1:x", "A1:1", "B:0", "B:33"):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    parse_preagreed(text)


class ProbeTests(unittest.TestCase):
    def tearDown(self) -> None:
        esim_ports.close_all_sessions()

    def test_a_card_without_lsi_bits_gets_no_session_and_no_apdu(self) -> None:
        card = FakeLsiCard(SINGLE_ATR)
        self.assertIs(connection_for_port(lambda: card, "Fake Reader 00", 0), card)
        self.assertIs(connection_for_port(lambda: card, "Fake Reader 00", "isdr"), card)
        with self.assertRaises(EsimPortError) as refused:
            connection_for_port(lambda: card, "Fake Reader 00", 1)
        self.assertIn("offers no LSIs", str(refused.exception))
        self.assertIn("single-interface card", str(refused.exception))
        self.assertEqual(card.sent, [])
        self.assertEqual(esim_ports.esim_card_sessions(), {})

    def test_a_refused_configure_leaves_port_0_as_a_single_interface(self) -> None:
        for status in ((0x69, 0x85), (0x6D, 0x00)):
            with self.subTest(status=status):
                card = FakeLsiCard(configure_sw=status)
                view = connection_for_port(lambda card=card: card, "Fake Reader 00", 0)
                session = view.esim_session
                self.assertEqual(session.config.status, "refused")
                self.assertIn(f"answered {status[0]:02X}{status[1]:02X}", session.config.reason)
                self.assertIn("PPS2", session.config.reason)
                view.transmit(bytes.fromhex("00A40004023F00"))
                self.assertEqual(len(card.manage_lsi(0x04)), 1)
                self.assertEqual(card.manage_lsi(0x00) + card.manage_lsi(0x01), [])
                with self.assertRaises(EsimPortError) as refused:
                    connection_for_port(lambda card=card: card, "Fake Reader 00", 1)
                self.assertIn("Only port 0 is reachable", str(refused.exception))
                # The one configure of the card session is not sent again.
                self.assertEqual(len(card.manage_lsi(0x04)), 1)
                esim_ports.close_all_sessions()

    def test_configure_and_reset_lse_answered_61xx_and_6cxx_are_fetched_in_the_same_turn(self) -> None:
        for style in ("61", "6C"):
            with self.subTest(style=style):
                card = FakeLsiCard(t0=style)
                session = _session(card)
                self.assertEqual(session.config.status, "agreed")
                self.assertEqual(session.config.mode, 0x01)
                atr = session.view(1)
                atr.connect()
                self.assertEqual(bytes(atr.getATR()), LSE_ATR)
                follow = [apdu for _, apdu in card.sent if apdu[1] in (0xC0,) or apdu[:3] in (b"\x80\x7C\x04", b"\x80\x7C\x01")]
                if style == "61":
                    self.assertEqual([apdu[1] for apdu in follow], [0x7C, 0xC0, 0x7C, 0xC0])
                else:
                    self.assertEqual([apdu[1] for apdu in follow], [0x7C, 0x7C, 0x7C, 0x7C])
                    self.assertEqual(follow[1][-1], len(EXAMPLE_1_ANSWER))

    def test_a_pre_agreement_sends_no_configure(self) -> None:
        card = FakeLsiCard()
        session = _session(card, preagreed=parse_preagreed("A1:3"))
        view = session.view(2)
        view.connect()
        view.transmit(bytes.fromhex("80F2000C00"))
        self.assertEqual(card.manage_lsi(0x04), [])
        self.assertEqual(session.config.status, "pre-agreed")
        self.assertEqual(card.sent[-1][0], 2)


class TurnTests(unittest.TestCase):
    def _views(self, card: FakeLsiCard, *ports: int, **kwargs):
        session = _session(card, **kwargs)
        views = []
        for port in ports:
            view = session.view(port)
            view.connect()
            views.append(view)
        return session, views

    def test_select_is_sent_only_on_a_port_change(self) -> None:
        card = FakeLsiCard()
        session, (one, two) = self._views(card, 1, 2)
        start = len(card.sent)
        one.transmit(bytes.fromhex("80F2000C00"))
        one.transmit(bytes.fromhex("80F2000C00"))
        two.transmit(bytes.fromhex("80F2000C00"))
        one.transmit(bytes.fromhex("80F2000C00"))
        ops = [apdu[:4].hex().upper() for _, apdu in card.sent[start:]]
        self.assertEqual(ops, ["807C0001", "80F2000C", "80F2000C", "807C0002", "80F2000C", "807C0001", "80F2000C"])
        self.assertEqual(len(card.manage_lsi(0x04)), 1)

    def test_a_raw_manage_lsi_is_refused(self) -> None:
        card = FakeLsiCard()
        _session_, (view,) = self._views(card, 1)
        before = len(card.sent)
        for apdu in ("807C000200", "807C01020000", "807C0400"):
            with self.subTest(apdu=apdu):
                with self.assertRaises(EsimPortError) as refused:
                    view.transmit(bytes.fromhex(apdu))
                self.assertIn("card session's", str(refused.exception))
        self.assertEqual(len(card.sent), before)

    def test_reset_lse_selects_the_port_and_leaves_the_others(self) -> None:
        card = FakeLsiCard()
        session, (one, two) = self._views(card, 1, 2)
        one.transmit(bytes.fromhex("80F2000C00"))
        generation_one = session.ports[1].generation
        atr = two.esim_port_reset()
        self.assertEqual(bytes(atr), LSE_ATR)
        self.assertEqual(session.selected_lsi, 2)
        before = len(card.sent)
        two.transmit(bytes.fromhex("80F2000C00"))
        self.assertEqual(card.sent[before:], [(2, bytes.fromhex("80F2000C00"))])
        self.assertEqual(session.ports[1].generation, generation_one)

    def test_a_second_view_of_a_reset_port_is_told_once(self) -> None:
        card = FakeLsiCard()
        session, (first, second) = self._views(card, 1, 1)
        second.esim_port_reset()
        with self.assertRaises(EsimCardReset) as told:
            first.transmit(bytes.fromhex("80F2000C00"))
        self.assertIn("port state is gone", str(told.exception))
        self.assertEqual(first.transmit(bytes.fromhex("80F2000C00"))[1:], (0x90, 0x00))
        second.transmit(bytes.fromhex("80F2000C00"))

    def test_a_61xx_pins_the_wire_until_the_get_response(self) -> None:
        card = FakeLsiCard()
        card.handlers[0xB0] = lambda lsi, apdu: ([], 0x61, 0x04)
        card.pending = b"\x01\x02\x03\x04"
        session, (one, two) = self._views(card, 1, 2)
        one.transmit(bytes.fromhex("00B0000000"))
        done = threading.Event()

        def other_port() -> None:
            two.transmit(bytes.fromhex("80F2000C00"))
            done.set()

        thread = threading.Thread(target=other_port)
        thread.start()
        time.sleep(0.2)
        self.assertFalse(done.is_set())
        data, sw1, sw2 = one.transmit(bytes.fromhex("00C0000004"))
        thread.join(5)
        self.assertTrue(done.is_set())
        self.assertEqual(bytes(data), b"\x01\x02\x03\x04")
        order = [(lsi, apdu[1]) for lsi, apdu in card.sent[-4:]]
        self.assertEqual(order, [(1, 0xB0), (1, 0xC0), (1, 0x7C), (2, 0xF2)])

    def test_a_pin_left_open_is_dropped_and_logged(self) -> None:
        card = FakeLsiCard()
        card.handlers[0xB0] = lambda lsi, apdu: ([], 0x61, 0x04)
        session, (one, two) = self._views(card, 1, 2, pin_timeout_s=0.2)
        one.transmit(bytes.fromhex("00B0000000"))
        start = time.monotonic()
        two.transmit(bytes.fromhex("80F2000C00"))
        self.assertGreaterEqual(time.monotonic() - start, 0.15)
        self.assertTrue(any("response is lost" in notice for notice in session.ports[1].notices))
        self.assertTrue(any("12.1.1" in line for line in session.log))

    def test_91xx_pins_until_the_fetch_and_the_terminal_response_may_follow_another_port(self) -> None:
        card = FakeLsiCard()
        card.handlers[0xC2] = lambda lsi, apdu: ([], 0x91, 0x0B)
        card.handlers[0x12] = lambda lsi, apdu: (list(bytes.fromhex("D009810301250082028182")), 0x90, 0x00)
        session, (one, two) = self._views(card, 1, 2)
        one.transmit(bytes.fromhex("80C2000003D30100"))
        self.assertEqual(session.ports[1].proactive_pending, 0x0B)
        done = threading.Event()
        thread = threading.Thread(target=lambda: (two.transmit(bytes.fromhex("80F2000C00")), done.set()))
        thread.start()
        time.sleep(0.2)
        self.assertFalse(done.is_set())
        one.transmit(bytes.fromhex("801200000B"))
        thread.join(5)
        self.assertTrue(done.is_set())
        self.assertGreater(len(session.ports[1].open_command), 0)
        one.transmit(bytes.fromhex("801400000C810301250082028281830100"))
        self.assertEqual(session.ports[1].open_command, b"")
        tail = [(lsi, apdu[:4].hex().upper()) for lsi, apdu in card.sent[-6:]]
        # The fake records each APDU with the LSI selected when it arrived.
        self.assertEqual(tail, [(1, "80C20000"), (1, "80120000"), (1, "807C0002"), (2, "80F2000C"),
                                (2, "807C0001"), (1, "80140000")])

    def test_a_terminal_profile_marks_cat_initialised(self) -> None:
        card = FakeLsiCard()
        session, (one,) = self._views(card, 1)
        self.assertFalse(session.ports[1].cat_initialised)
        session.initialise_cat(1)
        self.assertTrue(session.ports[1].cat_initialised)
        session.initialise_cat(1)
        self.assertEqual(len(card.apdus(0x10)), 1)


class ResetTests(unittest.TestCase):
    def test_a_foreign_reset_ends_the_card_session_and_the_next_turn_configures_again(self) -> None:
        card = FakeLsiCard()
        session = _session(card)
        view = session.view(1)
        view.connect()
        card.reset_counter += 1
        card.selected = 0
        with self.assertRaises(EsimCardReset):
            view.transmit(bytes.fromhex("80F2000C00"))
        self.assertEqual(len(card.manage_lsi(0x04)), 1)
        view.transmit(bytes.fromhex("80F2000C00"))
        self.assertEqual(len(card.manage_lsi(0x04)), 2)
        self.assertEqual(card.sent[-1][0], 1)

    def test_a_pcsc_reset_status_ends_the_card_session(self) -> None:
        card = FakeLsiCard()
        session = _session(card)
        view = session.view(1)
        view.connect()
        generation = session.generation
        card.raise_next = _PcscError(0x80100068)
        with self.assertRaises(EsimCardReset):
            view.transmit(bytes.fromhex("80F2000C00"))
        self.assertEqual(session.generation, generation + 1)
        self.assertEqual(session.ports, {})

    def test_a_physical_reset_configures_again(self) -> None:
        card = FakeLsiCard()
        session = _session(card)
        view = session.view(2)
        view.connect()
        session.physical_reset()
        self.assertEqual(card.connects, 1)
        self.assertEqual(len(card.manage_lsi(0x04)), 2)
        with self.assertRaises(EsimCardReset):
            view.transmit(bytes.fromhex("80F2000C00"))
        view.transmit(bytes.fromhex("80F2000C00"))
        self.assertEqual(card.sent[-1][0], 2)


def _lsi_command(numbers: bytes) -> bytes:
    body = bytes.fromhex("8103017900" "82028182") + bytes([0x92, len(numbers)]) + numbers
    return bytes([0xD0, len(body)]) + body


class LsiCommandTests(unittest.TestCase):
    def test_a_proactive_session_request_is_followed_on_the_port_it_names(self) -> None:
        # SGP.22 v3.1 §3.2.1 step 7 for MEP-A1: the LSI COMMAND on port 0, the REFRESH on port 2.
        card = FakeLsiCard()
        refresh = bytes.fromhex("D009810301010982028182")

        def fetch(lsi, apdu):
            return list(_lsi_command(b"\x02") if lsi == 0 else refresh), 0x90, 0x00

        card.handlers[0x12] = fetch
        card.handlers[0xF2] = lambda lsi, apdu: ([], 0x91, len(refresh)) if lsi == 2 else ([], 0x90, 0x00)
        session = _session(card)
        for port in (0, 2):
            session.view(port).connect()
        port0 = session.view(0)
        port0.connect()
        from yggdrasim_common.stk_terminal import drain_proactive_commands

        def exchange(apdu, _label):
            data, sw1, sw2 = port0.transmit(apdu)
            return bytes(data), sw1, sw2

        with contextlib.redirect_stdout(io.StringIO()):
            drain_proactive_commands(
                exchange, 0x91, 0x0F, "TEST",
                on_lsi_session_request=port0.on_lsi_session_request,
                on_platform_reset=port0.on_platform_reset,
                lsi_reachable=port0.lsi_reachable,
            )
        trace = [(lsi, apdu[:2].hex().upper()) for lsi, apdu in card.sent if apdu[1] in (0x12, 0x14, 0xF2)]
        self.assertEqual(trace, [(0, "8012"), (0, "8014"), (2, "80F2"), (2, "8012"), (2, "8014")])
        tr_port0 = [apdu for lsi, apdu in card.apdus(0x14) if lsi == 0][0]
        self.assertEqual(tr_port0[-3:], bytes.fromhex("830100"))

    def test_a_port_not_open_is_answered_unable(self) -> None:
        card = FakeLsiCard()
        card.handlers[0x12] = lambda lsi, apdu: (list(_lsi_command(b"\x02")), 0x90, 0x00)
        session = _session(card)
        port0 = session.view(0)
        port0.connect()
        from yggdrasim_common.stk_terminal import drain_proactive_commands

        def exchange(apdu, _label):
            data, sw1, sw2 = port0.transmit(apdu)
            return bytes(data), sw1, sw2

        drain_proactive_commands(
            exchange, 0x91, 0x0F, "TEST",
            on_lsi_session_request=port0.on_lsi_session_request, lsi_reachable=port0.lsi_reachable,
        )
        self.assertEqual(card.apdus(0x14)[0][1][-4:], bytes.fromhex("83022000"))
        self.assertEqual(card.apdus(0xF2), [])


class ClaimsAndRecorderTests(unittest.TestCase):
    def test_port_keys(self) -> None:
        with mock.patch("yggdrasim_common.card_backend.virtual_reader_name", return_value=""):
            self.assertEqual(reader_claims.reader_key("Reader A"), "Reader A")
            self.assertEqual(reader_claims.reader_key("Reader A", 2), "Reader A#P2")
            self.assertEqual(reader_claims.reader_key("Reader A", "isdr"), "Reader A#ISDR")
            self.assertTrue(reader_claims.is_port_key("Reader A#P2"))
            self.assertFalse(reader_claims.is_port_key("Reader A"))

    def test_two_ports_of_one_reader_are_claimed_side_by_side_without_a_process_lock(self) -> None:
        with mock.patch("yggdrasim_common.reader_claims.reader_locks.acquire") as acquire:
            first = reader_claims.claim("Reader A#P1", "one", long_running=True)
            second = reader_claims.claim("Reader A#P2", "two", long_running=True)
            try:
                acquire.assert_not_called()
                with self.assertRaises(reader_claims.ReaderBusyError):
                    reader_claims.claim("Reader A#P1", "three", wait_s=0)
            finally:
                reader_claims.release("Reader A#P1", first)
                reader_claims.release("Reader A#P2", second)

    def test_every_row_carries_its_port_and_the_session_rows_their_operation(self) -> None:
        recorder = apdu_recorder.get_recorder()
        seen: list[apdu_recorder.ApduExchange] = []
        unsubscribe = recorder.subscribe(seen.append)
        try:
            card = apdu_recorder.wrap_connection(FakeLsiCard(), source="fake")
            session = _session(card)
            view = session.view(2)
            view.connect()
            view.transmit(bytes.fromhex("80F2000C00"))
        finally:
            unsubscribe()
        rows = [(row.port, row.lsi_op, row.apdu_hex[:4]) for row in seen]
        self.assertEqual(rows, [(0, "configure LSIs", "807C"), (2, "reset LSE", "807C"), (2, "", "80F2")])
        self.assertEqual(seen[-1].to_json()["port"], 2)
        self.assertEqual(seen[0].to_json()["lsi_op"], "configure LSIs")
        # A plain connection's rows carry no port.
        plain = apdu_recorder.wrap_connection(FakeLsiCard(SINGLE_ATR), source="plain")
        seen.clear()
        unsubscribe = recorder.subscribe(seen.append)
        try:
            plain.transmit([0x80, 0xF2, 0x00, 0x0C, 0x00])
        finally:
            unsubscribe()
        self.assertIsNone(seen[-1].port)


class ShellResetTests(unittest.TestCase):
    def test_the_scp03_transporter_resets_its_port_only(self) -> None:
        from SCP03.transport.card import CardTransporter

        card = FakeLsiCard()
        session = _session(card)
        view = session.view(1)
        view.connect()
        transporter = CardTransporter.__new__(CardTransporter)
        transporter._connection = None
        transporter.connection = view
        with mock.patch.object(CardTransporter, "_reset_session_state"):
            self.assertTrue(transporter._reset_unlocked())
        self.assertEqual(card.connects, 0)
        self.assertEqual(len(card.manage_lsi(0x01)), 2)
        self.assertEqual(card.manage_lsi(0x01)[-1][1][3], 1)


class PcscChannelUnderASessionTests(unittest.TestCase):
    def tearDown(self) -> None:
        esim_ports.close_all_sessions()

    def test_one_configure_for_several_commands_and_no_power_cycle(self) -> None:
        from SCP11.transport import PcscApduChannel

        card = FakeLsiCard()
        card.handlers[0xE2] = lambda lsi, apdu: (list(bytes.fromhex("BF2D00")), 0x90, 0x00)
        with mock.patch("yggdrasim_common.card_backend.virtual_reader_name", return_value="Fake Reader 00"), \
                mock.patch("yggdrasim_common.card_backend._create_raw_card_connection", return_value=card):
            channel = PcscApduChannel(esim_port=1, quiet_apdu_logging=True)
            with contextlib.redirect_stdout(io.StringIO()):
                channel.send(bytes.fromhex("80E2910003BF2D00"), "TEST")
                channel.send(bytes.fromhex("80E2910003BF2D00"), "TEST")
                channel.reset()
                channel.send(bytes.fromhex("80E2910003BF2D00"), "TEST")
            channel.disconnect()
            # A channel opened later without a port gets port 0 of the open session.
            other = PcscApduChannel(quiet_apdu_logging=True)
            with contextlib.redirect_stdout(io.StringIO()):
                other.send(bytes.fromhex("80E2910003BF2D00"), "TEST")
        self.assertEqual(len(card.manage_lsi(0x04)), 1)
        self.assertEqual(card.connects, 0)
        self.assertEqual(card.disconnects, 0)
        self.assertEqual([apdu[3] for _, apdu in card.manage_lsi(0x01)], [1, 1, 0])
        self.assertEqual([lsi for lsi, _ in card.apdus(0xE2)], [1, 1, 1, 0])
        self.assertIsNotNone(channel.on_lsi_session_request)

    def test_without_a_session_the_channel_connects_as_before(self) -> None:
        from SCP11.transport import PcscApduChannel

        with mock.patch("SCP11.transport.is_simulated_card_backend", return_value=True), \
                mock.patch("SCP11.transport.create_card_connection") as create:
            PcscApduChannel(quiet_apdu_logging=True)
        create.assert_called_once_with(reader_index=0)


class RegistryTests(unittest.TestCase):
    def tearDown(self) -> None:
        esim_ports.close_all_sessions()

    def test_one_session_per_reader_and_the_reader_lock_for_its_life(self) -> None:
        hold = mock.Mock()
        with mock.patch("yggdrasim_common.reader_locks.acquire", return_value=hold) as acquire:
            session = register_session(EsimCardSession(FakeLsiCard(), "Fake Reader 00", hold_reader_lock=True))
            acquire.assert_called_once()
            self.assertIn("eSIM card session", acquire.call_args.args[1])
            self.assertTrue(acquire.call_args.kwargs["long_running"])
            with self.assertRaises(EsimPortError):
                register_session(EsimCardSession(FakeLsiCard(), "Fake Reader 00"))
            session.close()
        hold.release.assert_called_once()
        self.assertEqual(esim_ports.esim_card_sessions(), {})


def _simulator(tmp_path, modes=(0x01, 0x02, 0x03), highest=2, enabled_max=2):
    """A simulated-card facade over a private engine with the MEP capability on (SIMCARD/lse_base.py)."""
    from SIMCARD.connection import SimulatedCardConnection
    from SIMCARD.engine import SimulatedSimCardEngine
    from SIMCARD.state import SimMepConfig

    engine = SimulatedSimCardEngine(euicc_store_root=str(tmp_path / "euicc"), private=True)
    if modes:
        engine.state.mep = SimMepConfig(modes=list(modes), highest_lsi=highest, enabled_max=enabled_max)
    connection = SimulatedCardConnection.__new__(SimulatedCardConnection)
    connection._engine = engine
    connection._connected = False
    connection._protocol = None
    connection._owns_validation_lease = False
    connection.connect()
    return engine, connection


class SimulatorSessionTests(unittest.TestCase):
    """The card session against the simulator's own MANAGE LSI, in each mode it can agree."""

    def setUp(self) -> None:
        import tempfile

        self._tmp = tempfile.TemporaryDirectory()
        from pathlib import Path

        self.tmp_path = Path(self._tmp.name)

    def tearDown(self) -> None:
        esim_ports.close_all_sessions()
        self._tmp.cleanup()

    def test_each_mode_is_agreed_from_the_proposal(self) -> None:
        for card_modes, proposal, expected in (
            ((0x01, 0x02, 0x03), (0x01, 0x02, 0x03), 0x01),
            ((0x02, 0x03), (0x01, 0x02, 0x03), 0x02),
            ((0x03,), (0x01, 0x02, 0x03), 0x03),
            ((0x02,), (0x03,), None),
        ):
            with self.subTest(card_modes=card_modes, proposal=proposal):
                _engine, raw = _simulator(self.tmp_path, modes=card_modes)
                session = _session(raw, modes=proposal, enabled_max=2)
                self.assertEqual(session.config.mode, expected)
                self.assertEqual(session.config.status, "agreed" if expected else "refused")

    def test_a_single_interface_simulator_gets_no_session(self) -> None:
        _engine, raw = _simulator(self.tmp_path, modes=())
        self.assertIs(connection_for_port(lambda: raw, "YggdraSIM Simulator", 0), raw)
        with self.assertRaises(EsimPortError):
            connection_for_port(lambda: raw, "YggdraSIM Simulator", 1)
        self.assertEqual(esim_ports.esim_card_sessions(), {})

    def test_ports_keep_their_own_file_selection(self) -> None:
        _engine, raw = _simulator(self.tmp_path)
        session = _session(raw, enabled_max=2)
        one, two = session.view(1), session.view(2)
        one.connect()
        two.connect()
        self.assertEqual(one.transmit(bytes.fromhex("00A40004023F00"))[1:], (0x90, 0x00))
        self.assertEqual(one.transmit(bytes.fromhex("00A40004022FE2"))[1:], (0x90, 0x00))
        self.assertEqual(two.transmit(bytes.fromhex("00A40004023F00"))[1:], (0x90, 0x00))
        # EF.ICCID is current on port 1 only: READ BINARY answers there, not on port 2 (the MF).
        self.assertEqual(one.transmit(bytes.fromhex("00B000000A"))[1:], (0x90, 0x00))
        self.assertNotEqual(two.transmit(bytes.fromhex("00B000000A"))[1:], (0x90, 0x00))
        self.assertEqual(len(bytes(one.getATR())) > 0, True)

    def test_a_foreign_reset_of_the_simulator_is_seen(self) -> None:
        engine, raw = _simulator(self.tmp_path)
        session = _session(raw, enabled_max=2)
        view = session.view(1)
        view.connect()
        view.transmit(bytes.fromhex("80F2000C00"))
        engine.reset()
        with self.assertRaises(EsimCardReset):
            view.transmit(bytes.fromhex("80F2000C00"))
        self.assertEqual(view.transmit(bytes.fromhex("80F2000C00"))[1:], (0x90, 0x00))
        self.assertEqual(session.config.status, "agreed")

    def test_the_session_s_own_resets_are_not_foreign(self) -> None:
        _engine, raw = _simulator(self.tmp_path)
        session = _session(raw, enabled_max=2)
        view = session.view(2)
        view.connect()
        view.esim_port_reset()
        self.assertEqual(view.transmit(bytes.fromhex("80F2000C00"))[1:], (0x90, 0x00))
        session.physical_reset()
        with self.assertRaises(EsimCardReset):
            view.transmit(bytes.fromhex("80F2000C00"))
        self.assertEqual(view.transmit(bytes.fromhex("80F2000C00"))[1:], (0x90, 0x00))

    def test_the_pcsc_channel_reaches_a_port_through_create_card_connection(self) -> None:
        from SCP11.transport import PcscApduChannel

        _engine, raw = _simulator(self.tmp_path)
        with mock.patch("yggdrasim_common.card_backend.virtual_reader_name", return_value="YggdraSIM Simulator"), \
                mock.patch("yggdrasim_common.card_backend._create_raw_card_connection", return_value=raw):
            channel = PcscApduChannel(esim_port=2, quiet_apdu_logging=True)
            data, sw1, sw2 = channel.exchange(bytes.fromhex("80F2000C00"), "TEST")
            session = esim_ports.esim_card_sessions()["YggdraSIM Simulator"]
            self.assertEqual(session.selected_lsi, 2)
            self.assertEqual((sw1, sw2), (0x90, 0x00))


if __name__ == "__main__":
    unittest.main()
