# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""The ISD-R view and the ES10c Enable and Disable rules per MEP mode.

SGP.22 v3.1 §3.2.1 (Enable Profile: Command Port, Target Port, refreshFlag per mode),
§3.2.2 (Disable Profile), §5.7.16 and §5.7.17 (the requests' fields), §3.0.3 (one RSP
session, the ISD-R does not move during it), §5.7.15 (enabledOnEsimPort '9F24').
"""
from __future__ import annotations

import unittest

from yggdrasim_common import esim_ports
from yggdrasim_common.esim_ports import (
    ES10C_DISABLE,
    ES10C_ENABLE,
    MEP_A1,
    MEP_A2,
    MEP_B,
    EsimCardSession,
    EsimPortError,
    Es10cPortFields,
    IsdrView,
    es10c_port_fields,
    parse_preagreed,
    profile_state_request,
)
from tests.test_esim_ports import FakeLsiCard

ICCID_TLV = bytes.fromhex("5A0A98880200000000000010")


class Es10cPortFieldsTableTests(unittest.TestCase):
    """Every (mode, operation) row of the rule, read against the clauses."""

    def test_every_row(self) -> None:
        rows = {
            # SEP: the interface, no targetEsimPort, the refreshFlag as before (not set).
            (None, ES10C_ENABLE, None, None, True): Es10cPortFields(None, None, False),
            (None, ES10C_DISABLE, None, None, True): Es10cPortFields(None, None, False),
            # MEP-A1: port 0, targetEsimPort on Enable, refreshFlag the user's (default set),
            # CAT on port 0 (the LSI COMMAND) and the Target Port (the REFRESH).
            (MEP_A1, ES10C_ENABLE, 2, None, True): Es10cPortFields(0, 2, True, (0, 2)),
            (MEP_A1, ES10C_ENABLE, 2, False, True): Es10cPortFields(0, 2, False, ()),
            (MEP_A1, ES10C_DISABLE, 2, None, True): Es10cPortFields(0, None, True, (0,)),
            (MEP_A1, ES10C_DISABLE, 2, None, False): Es10cPortFields(0, None, True, ()),
            # MEP-A2: port 0, no targetEsimPort, never the refreshFlag.
            (MEP_A2, ES10C_ENABLE, None, None, True): Es10cPortFields(0, None, False),
            (MEP_A2, ES10C_DISABLE, 1, None, True): Es10cPortFields(0, None, False),
            # MEP-B: the Target Port, always the refreshFlag; Disable on the Target Port
            # when CAT is initialised there, else on the current port.
            (MEP_B, ES10C_ENABLE, 1, None, True): Es10cPortFields(1, None, True, (1,)),
            (MEP_B, ES10C_DISABLE, 1, None, True): Es10cPortFields(1, None, True, (1,)),
            (MEP_B, ES10C_DISABLE, 1, None, False): Es10cPortFields(0, None, True),
        }
        for (mode, operation, target, refresh, cat), expected in rows.items():
            with self.subTest(mode=mode, operation=operation, target=target, refresh=refresh, cat=cat):
                self.assertEqual(
                    es10c_port_fields(mode, operation, target, refresh, cat_on_target=cat, current_port=0), expected
                )

    def test_requests_against_the_rules_are_refused(self) -> None:
        for args, clause in (
            ((MEP_A2, ES10C_ENABLE, None, True), "SHALL NOT set the refreshFlag"),
            ((MEP_A2, ES10C_DISABLE, 1, True), "SHALL NOT set the refreshFlag"),
            ((MEP_B, ES10C_ENABLE, 1, False), "SHALL set the refreshFlag"),
            ((MEP_B, ES10C_DISABLE, 1, False), "SHALL set the refreshFlag"),
            ((MEP_A1, ES10C_ENABLE, None, None), "Target Port above 0"),
            ((MEP_A1, ES10C_ENABLE, 0, None), "Target Port above 0"),
            ((MEP_B, ES10C_ENABLE, None, None), "Target Port"),
            ((0x04, ES10C_ENABLE, 1, None), "Table 6d"),
            ((MEP_A1, "delete", 1, None), "no port rule"),
        ):
            with self.subTest(args=args):
                with self.assertRaises(ValueError) as refused:
                    es10c_port_fields(*args)
                self.assertIn(clause, str(refused.exception))

    def test_the_request_bytes(self) -> None:
        # Automatic tags: profileIdentifier 'A0', refreshFlag '81', targetEsimPort '82'.
        self.assertEqual(
            profile_state_request(ES10C_ENABLE, ICCID_TLV, Es10cPortFields(0, 2, True)),
            bytes.fromhex("BF3114" "A00C" "5A0A98880200000000000010" "8101FF" "820102"),
        )
        self.assertEqual(
            profile_state_request(ES10C_ENABLE, ICCID_TLV, Es10cPortFields(0, None, False)),
            bytes.fromhex("BF3111" "A00C" "5A0A98880200000000000010" "810100"),
        )
        # DisableProfileRequest has no targetEsimPort.
        self.assertEqual(
            profile_state_request(ES10C_DISABLE, ICCID_TLV, Es10cPortFields(0, 2, True)),
            bytes.fromhex("BF3211" "A00C" "5A0A98880200000000000010" "8101FF"),
        )


def _isdr_session(mode_text: str) -> tuple[FakeLsiCard, EsimCardSession]:
    card = FakeLsiCard()
    session = EsimCardSession(card, "Fake Reader 00", preagreed=parse_preagreed(mode_text))
    session.ensure_begun()
    return card, session


class IsdrViewTests(unittest.TestCase):
    def test_mep_a_keeps_the_isdr_on_port_0(self) -> None:
        for mode_text in ("A1:3", "A2:3"):
            with self.subTest(mode=mode_text):
                _card, session = _isdr_session(mode_text)
                view = session.view("isdr")
                view.connect()
                self.assertIsInstance(view, IsdrView)
                self.assertEqual(view.command_port, 0)
                with self.assertRaises(EsimPortError) as refused:
                    view.move_to(1)
                self.assertIn("eSIM Port 0 only", str(refused.exception))

    def test_mep_b_starts_on_the_lowest_port_with_cat_and_moves(self) -> None:
        card, session = _isdr_session("B:3")
        session.open_port(1)
        session.initialise_cat(1)
        view = session.view("isdr")
        view.connect()
        self.assertEqual(view.command_port, 1)
        view.transmit(bytes.fromhex("00A4040010A0000005591010FFFFFFFF8900000100"))
        self.assertTrue(view.isdr_selected)
        view.move_to(2)
        self.assertEqual(view.command_port, 2)
        # The ISD-R was left on port 1 (MF selected on its basic channel) before the move.
        tail = [(lsi, apdu.hex().upper()) for lsi, apdu in card.sent[-3:]]
        self.assertEqual(tail[1], (1, "00A40004023F00"))
        self.assertEqual(tail[2][1], "807C010200")
        self.assertFalse(view.isdr_selected)

    def test_mep_b_does_not_move_during_an_rsp_session(self) -> None:
        card, session = _isdr_session("B:3")
        card.handlers[0xE2] = lambda lsi, apdu: (list(bytes.fromhex("BF2E1280100102030405060708090A0B0C0D0E0F10")), 0x90, 0x00)
        view = session.view("isdr")
        view.connect()
        view.transmit(bytes.fromhex("80E2910003BF2E0000"))
        self.assertEqual(view.rsp_session_port, 0)
        with self.assertRaises(EsimPortError) as refused:
            view.move_to(1)
        self.assertIn("RSP session open on port 0 (SGP.22 v3.1 clause 3.0.3)", str(refused.exception))
        card.handlers[0xE2] = lambda lsi, apdu: (list(bytes.fromhex("BF41038001" "00")), 0x90, 0x00)
        view.transmit(bytes.fromhex("80E2910003BF4100"))
        self.assertIsNone(view.rsp_session_port)
        view.move_to(1)
        self.assertEqual(view.command_port, 1)

    def test_the_port_list_bumps_a_port_whose_profile_changed(self) -> None:
        _card, session = _isdr_session("A1:3")
        session.open_port(1)
        session.open_port(2)
        self.assertEqual(session.set_port_list({1: ("89882000000000000010", "one")}), [1])
        generation = session.ports[1].generation
        self.assertEqual(session.set_port_list({1: ("89882000000000000010", "one"), 2: ("89882000000000000028", "two")}), [2])
        self.assertEqual(session.ports[1].generation, generation)
        self.assertEqual(session.set_port_list({2: ("89882000000000000028", "two")}), [1])
        self.assertEqual(session.ports[1].generation, generation + 1)
        listed = {row["port"]: row["iccid"] for row in session.status()["ports"]}
        self.assertEqual(listed, {1: "", 2: "89882000000000000028"})


class LocalSessionRequestBytesTests(unittest.TestCase):
    """LocalIsdrSession's Enable and Disable bytes per mode, on a fake card session."""

    def tearDown(self) -> None:
        esim_ports.close_all_sessions()

    def _session(self, mode_text: str, profiles_answer: bytes):
        from SCP11.local_access.session import LocalIsdrSession
        from SCP11.transport import PcscApduChannel

        card = FakeLsiCard()
        sent_payloads: list[tuple[int, bytes]] = []

        def store_data(lsi, apdu):
            payload = apdu[5:5 + apdu[4]]
            sent_payloads.append((lsi, payload))
            if payload[:2] == b"\xBF\x2D":
                return list(profiles_answer), 0x90, 0x00
            if payload[:2] == b"\xBF\x31":
                return list(bytes.fromhex("BF3103800100")), 0x90, 0x00
            if payload[:2] == b"\xBF\x32":
                return list(bytes.fromhex("BF3203800100")), 0x90, 0x00
            return [], 0x90, 0x00

        card.handlers[0xE2] = store_data
        card.handlers[0xA4] = lambda lsi, apdu: ([], 0x90, 0x00)
        session = EsimCardSession(card, "Fake Reader 00", preagreed=parse_preagreed(mode_text))
        session.ensure_begun()
        esim_ports.register_session(session)
        view = session.view("isdr")
        view.connect()
        channel = PcscApduChannel.__new__(PcscApduChannel)
        channel._conn = view
        channel._reader_index = 0
        channel._raw_apdu_logging = False
        channel._quiet_apdu_logging = True
        channel._milestone_apdu_logging = False
        channel._last_milestone_label = ""
        local = LocalIsdrSession(apdu_channel=channel)
        local._declare_ipad = lambda: None
        local._sync_pending_notifications = lambda response: None
        return card, session, local, sent_payloads

    def _profiles(self, *rows: tuple[str, int | None, int]) -> bytes:
        body = b""
        for iccid_hex, port, state in rows:
            item = bytes.fromhex("5A0A") + bytes.fromhex(iccid_hex) + bytes([0x9F, 0x70, 0x01, state])
            if port is not None:
                item += bytes([0x9F, 0x24, 0x01, port])
            body += bytes([0xE3, len(item)]) + item
        inner = bytes([0xA0, len(body)]) + body
        return bytes([0xBF, 0x2D, len(inner)]) + inner

    def test_mep_a1_enable_carries_the_target_port_and_initialises_cat(self) -> None:
        import contextlib
        import io

        answer = self._profiles(("98880200000000000010", 1, 1), ("98880200000000000028", None, 0))
        card, session, local, payloads = self._session("A1:3", answer)
        with contextlib.redirect_stdout(io.StringIO()):
            local.enable_profile("89882000000000000082", target_port=2)
        enables = [(lsi, payload) for lsi, payload in payloads if payload[:2] == b"\xBF\x31"]
        self.assertEqual(len(enables), 1)
        self.assertEqual(enables[0][0], 0)
        self.assertEqual(enables[0][1][-6:], bytes.fromhex("8101FF820102"))
        self.assertTrue(session.ports[0].cat_initialised)
        self.assertTrue(session.ports[2].cat_initialised)
        # The profile list is asked with '9F24' after the change.
        self.assertIn(bytes.fromhex("9F24"), [p for _lsi, p in payloads if p[:2] == b"\xBF\x2D"][-1])

    def test_mep_a2_enable_sends_no_refresh_flag_and_no_target_port(self) -> None:
        import contextlib
        import io

        answer = self._profiles(("98880200000000000010", 1, 1))
        card, session, local, payloads = self._session("A2:3", answer)
        with contextlib.redirect_stdout(io.StringIO()):
            local.enable_profile("89882000000000000082")
            with self.assertRaises(ValueError):
                local.enable_profile("89882000000000000082", refresh=True)
        enables = [payload for _lsi, payload in payloads if payload[:2] == b"\xBF\x31"]
        self.assertEqual(len(enables), 1)
        self.assertTrue(enables[0].endswith(bytes.fromhex("810100")))
        self.assertEqual(card.apdus(0x10), [])

    def test_sep_bytes_are_unchanged_without_a_card_session(self) -> None:
        from SCP11.local_access.session import LocalIsdrSession

        local = LocalIsdrSession.__new__(LocalIsdrSession)
        local._esim_fields = None
        self.assertEqual(
            local._build_profile_state_payload(LocalIsdrSession.TAG_ENABLE_PROFILE, b"\x5A", "98880200000000000010"),
            bytes.fromhex("BF3111A00C5A0A98880200000000000010810100"),
        )


class LiveConsoleMepTests(unittest.TestCase):
    """The eSIM Live console builds the same requests and applies the same auto-disable rule."""

    def _console(self, mode_text: str):
        from SCP11.live.console import ProfileMetadataView, SCP11Console

        card = FakeLsiCard()
        session = EsimCardSession(card, "Fake Reader 00", preagreed=parse_preagreed(mode_text))
        session.ensure_begun()
        view = session.view("isdr")
        view.connect()
        console = SCP11Console.__new__(SCP11Console)
        console.apdu_channel = type("Channel", (), {"_conn": view})()

        def row(iccid: str, state: str, port):
            return ProfileMetadataView(iccid, "", state, "OPER", "", "", "", "", esim_port=port)

        rows = [
            row("89882000000000000010", "ENABLED", 1),
            row("89882000000000000028", "ENABLED", 2),
            row("89882000000000000036", "DISABLED", None),
        ]
        return console, rows

    def test_the_payload_follows_the_mode_and_sep_is_unchanged(self) -> None:
        from SCP11.live.console import SCP11Console

        console, _rows = self._console("A1:3")
        self.assertEqual(
            console._build_profile_command_payload(SCP11Console.TAG_ENABLE_PROFILE, 0x5A, "98880200000000000010"),
            bytes.fromhex("BF3111A00C5A0A98880200000000000010810100"),
        )
        console._esim_fields = Es10cPortFields(0, 2, True)
        self.assertEqual(
            console._build_profile_command_payload(SCP11Console.TAG_ENABLE_PROFILE, 0x5A, "98880200000000000010"),
            bytes.fromhex("BF3114A00C5A0A988802000000000000108101FF820102"),
        )

    def test_auto_disable_looks_at_the_target_port_only(self) -> None:
        console, rows = self._console("A1:3")
        console.esim_target_port = 2
        self.assertEqual(console._active_profile_for_enable(rows, rows[2]).iccid, "89882000000000000028")
        console.esim_target_port = None
        self.assertIsNone(console._active_profile_for_enable(rows, rows[2]))
        console, rows = self._console("A2:3")
        console.esim_target_port = 2
        self.assertIsNone(console._active_profile_for_enable(rows, rows[2]))


def _iccids(session: EsimCardSession) -> dict[int, str]:
    return {port: iccid for port, (iccid, _name) in session.port_profiles.items()}


class SimulatorEndToEndTests(unittest.TestCase):
    """Enable and Disable through the ISD-R view on the simulator, in each mode (design section 10)."""

    def setUp(self) -> None:
        import tempfile
        from pathlib import Path

        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)

    def tearDown(self) -> None:
        esim_ports.close_all_sessions()
        self._tmp.cleanup()

    def _run(self, mode: int, ports: dict[int, int], **config):
        """The card, its session, the local ES10 session on the ISD-R view, and the APDU trace (LSI, APDU)."""
        from SCP11.local_access.session import LocalIsdrSession
        from SCP11.transport import PcscApduChannel
        from SIMCARD.connection import SimulatedCardConnection
        from tests.test_simcard_mep_modes import Card

        card = Card(self.tmp_path, mode, ports, **config)
        raw = SimulatedCardConnection.__new__(SimulatedCardConnection)
        raw._engine = card.engine
        raw._connected = False
        raw._protocol = None
        raw._owns_validation_lease = False
        raw.connect()
        trace: list[tuple[int, str]] = []
        transmit = raw.transmit

        def traced(apdu, *args, **kwargs):
            answer = transmit(apdu, *args, **kwargs)
            trace.append((card.engine.lse.selected, bytes(apdu).hex().upper()))
            return answer

        raw.transmit = traced
        session = EsimCardSession(raw, "YggdraSIM Simulator", modes=(mode,), enabled_max=card.enabled_max)
        session.ensure_begun()
        esim_ports.register_session(session)
        self.assertEqual(session.config.mode, mode)
        view = session.view("isdr")
        view.connect()
        channel = PcscApduChannel.__new__(PcscApduChannel)
        channel._conn = view
        channel._reader_index = 0
        channel._raw_apdu_logging = False
        channel._quiet_apdu_logging = True
        channel._milestone_apdu_logging = False
        channel._last_milestone_label = ""
        channel._bind_esim_hooks(view)
        local = LocalIsdrSession(apdu_channel=channel)
        local._declare_ipad = lambda: None
        return card, session, local, trace

    @staticmethod
    def _quiet(call, *args, **kwargs):
        import contextlib
        import io

        with contextlib.redirect_stdout(io.StringIO()):
            return call(*args, **kwargs)

    def test_mep_a1_enable_takes_the_lsi_command_path_and_fills_the_port_list(self) -> None:
        from tests.test_simcard_mep_modes import ICCIDS

        card, session, local, trace = self._run(0x01, {0: 1})
        self._quiet(local.enable_profile, ICCIDS[1], target_port=2)
        self.assertEqual(card.state(1), ("enabled", 2))
        self.assertEqual(card.state(0), ("enabled", 1))
        self.assertEqual(_iccids(session), {1: ICCIDS[0], 2: ICCIDS[1]})
        steps = [(lsi, apdu[:4]) for lsi, apdu in trace]
        # TERMINAL PROFILE on port 0 and on the Target Port before the Enable (S10a).
        enable_at = next(i for i, (_lsi, apdu) in enumerate(trace) if apdu.startswith("80E29100") and "BF31" in apdu)
        self.assertIn((0, "8010"), steps[:enable_at])
        self.assertIn((2, "8010"), steps[:enable_at])
        self.assertIn("8101FF820102", trace[enable_at][1])
        self.assertEqual(trace[enable_at][0], 0)
        after = steps[enable_at + 1:]
        # LSI COMMAND fetched on port 0, then STATUS, FETCH (the REFRESH) and its TERMINAL RESPONSE on port 2.
        self.assertEqual(after[0], (0, "8012"))
        self.assertEqual(after[1], (0, "8014"))
        port2 = [step for step in after if step[0] == 2 and step[1] != "807C"]
        self.assertEqual(port2[:3], [(2, "80F2"), (2, "8012"), (2, "8014")])

    def test_mep_a1_enable_onto_an_occupied_port_and_disable(self) -> None:
        from SCP11.shared import profile_actions
        from tests.test_simcard_mep_modes import ICCIDS

        card, session, local, _trace = self._run(0x01, {0: 1, 1: 2})
        self._quiet(local.enable_profile, ICCIDS[2], target_port=1)
        self.assertEqual(card.state(2), ("enabled", 1))
        self.assertEqual(card.state(0)[0], "disabled")
        self.assertEqual(card.state(1), ("enabled", 2))
        self._quiet(local.disable_profile, ICCIDS[1])
        self.assertEqual(card.state(1)[0], "disabled")
        self.assertEqual(_iccids(session), {1: ICCIDS[2]})
        self.assertIsNotNone(profile_actions)

    def test_mep_a2_enable_offers_no_proactive_command_and_names_the_port(self) -> None:
        from tests.test_simcard_mep_modes import ICCIDS

        card, session, local, trace = self._run(0x02, {0: 1})
        self._quiet(local.enable_profile, ICCIDS[1])
        self.assertEqual(card.state(1), ("enabled", 2))
        self.assertEqual(local.last_esim_target_port, 2)
        self.assertFalse(any(apdu.startswith("8012") for _lsi, apdu in trace))
        enables = [apdu for _lsi, apdu in trace if apdu.startswith("80E29100") and "BF31" in apdu]
        self.assertIn("5A0A98880200000000000020810100", enables[0])
        self.assertNotIn("8201", enables[0])
        self.assertEqual(_iccids(session).get(2), ICCIDS[1])

    def test_mep_b_enable_runs_on_the_target_port_and_the_isdr_moves(self) -> None:
        from tests.test_simcard_mep_modes import ICCIDS

        card, session, local, trace = self._run(0x03, {0: 0})
        view = local.apdu_channel._conn
        self._quiet(local.enable_profile, ICCIDS[1], target_port=1)
        self.assertEqual(card.state(1), ("enabled", 1))
        self.assertEqual(view.command_port, 1)
        enable = next((lsi, apdu) for lsi, apdu in trace if apdu.startswith("80E29100") and "BF31" in apdu)
        self.assertEqual(enable[0], 1)
        self.assertIn("8101FF", enable[1])
        self.assertNotIn("8201", enable[1])
        with self.assertRaises(ValueError):
            local.enable_profile(ICCIDS[2], target_port=0, refresh=False)

    def test_mep_b_refuses_to_move_during_an_rsp_session(self) -> None:
        card, session, local, _trace = self._run(0x03, {0: 0})
        view = local.apdu_channel._conn
        session.initialise_cat(0)
        self._quiet(local.select_isdr)
        self._quiet(local.get_euicc_challenge)
        self.assertEqual(view.rsp_session_port, 0)
        with self.assertRaises(EsimPortError):
            view.move_to(1)


if __name__ == "__main__":
    unittest.main()
