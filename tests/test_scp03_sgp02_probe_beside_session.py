# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The SGP.22 report paths leave an open SCP03 session alone.

The SGP.02 domain probe behind the eUICC export (EXPORT-EUICC SGP.02) and
the ECASD issuer read selected the ECASD and the ISD-R on the basic channel,
the session's own channel: a SELECT there ends the session (GPC v2.3.1
clause 10.2.3), and the GET DATA went wrapped to the session's domain. Its
logical channel mode sent MANAGE CHANNEL through the session as well. With a
session open the probe now runs plain on a logical channel of its own in
either mode, as ES10 does since the MANAGE-PROFILE fix; the GUI's MF restore
after an action no longer falls back to a card reset inside the session.
"""

from __future__ import annotations

import contextlib
import io
import unittest
from unittest import mock

from SCP03.crypto.session import Scp03Session
from SCP03.logic.sgp22 import Sgp22Manager
from SCP03.transport.card import CardTransporter
from yggdrasim_common.apdu_chunking import logical_channel_from_cla
from yggdrasim_common.gui_server.actions.scp03 import _restore_fs_root_best_effort

# SGP.26 test EID.
EID = "89049032123451234512345678901235"
ISD_R = "A0000005591010FFFFFFFF8900000100"
ECASD = "A0000005591010FFFFFFFF8900000200"
PROTOCOL_T1 = 0x02


class _CardWithIsdASession:
    """Channel 0 holds an SCP03 session to an ISD-A; the ECASD and the ISD-R answer on channel 1."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.selected: dict[int, str] = {0: "ISD-A"}

    def getProtocol(self):
        return PROTOCOL_T1

    def transmit(self, command):
        apdu = bytes(command)
        self.calls.append(apdu.hex().upper())
        cla, ins, p1, p2 = apdu[0], apdu[1], apdu[2], apdu[3]
        channel = 4 + (cla & 0x0F) if cla & 0x40 else cla & 0x03
        if ins == 0x70 and cla == 0x00 and p1 == 0x00:
            self.selected[1] = ""
            return [0x01], 0x90, 0x00
        if ins == 0x70 and cla == 0x00 and p1 == 0x80:
            self.selected.pop(p2, None)
            return [], 0x90, 0x00
        if channel == 0:
            # A command inside the session: the ISD-A has nothing the probe asks for.
            return [], 0x6A, 0x88
        if ins == 0xA4:
            aid = apdu[5:5 + apdu[4]].hex().upper()
            self.selected[channel] = {ISD_R: "ISD-R", ECASD: "ECASD"}.get(aid, "")
            return ([], 0x90, 0x00) if self.selected[channel] else ([], 0x6A, 0x82)
        if ins == 0xCA and self.selected.get(channel) == "ECASD":
            if (p1, p2) == (0x00, 0x5A):
                return list(bytes.fromhex("5A10" + EID)), 0x90, 0x00
            if (p1, p2) == (0x00, 0x42):
                return list(bytes.fromhex("420489049032")), 0x90, 0x00
        return [], 0x6A, 0x88


def _session() -> Scp03Session:
    session = Scp03Session({"kenc": bytes(16), "kmac": bytes(16), "dek": bytes(16)})
    session.s_enc = bytes(range(16))
    session.s_mac = bytes(range(16, 32))
    session.s_rmac = bytes(range(32, 48))
    session.i_parameter = 0x60
    session.sec_level = 0x01
    session.chaining_value = bytes(range(48, 64))
    session.bind_logical_channel(0)
    session.is_authenticated = True
    session.ssc = 3
    return session


def _transporter(card) -> CardTransporter:
    transporter = CardTransporter.__new__(CardTransporter)
    transporter.connection = card
    transporter.session = _session()
    transporter.verbose = False
    transporter.debug = False
    transporter.last_trace = ()
    transporter.last_error = None
    transporter.last_session_invalidation = None
    return transporter


def _quiet(call):
    with contextlib.redirect_stdout(io.StringIO()):
        return call()


class Sgp02ProbeBesideSessionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.card = _CardWithIsdASession()
        self.tp = _transporter(self.card)
        self.session = self.tp.session
        self.chain = self.session.chaining_value
        reset = mock.patch.object(CardTransporter, "reset", side_effect=AssertionError("card reset"))
        reset.start()
        self.addCleanup(reset.stop)

    def _assert_nothing_on_the_session_channel(self) -> None:
        # MANAGE CHANNEL is the OPEN's (GPC v2.3.1 clause 11.7.1); nothing else reaches channel 0.
        on_channel_0 = [call for call in self.card.calls
                        if call[2:4] != "70" and logical_channel_from_cla(int(call[:2], 16)) == 0]
        self.assertEqual(on_channel_0, [])
        self.assertFalse(any(call.startswith("84") for call in self.card.calls))
        self.assertIs(self.tp.session, self.session)
        self.assertTrue(self.session.is_authenticated)
        self.assertEqual(self.session.authenticated_channel, 0)
        self.assertEqual(self.session.chaining_value, self.chain)
        self.assertEqual(self.session.ssc, 3)

    def test_the_sgp02_export_probes_beside_the_session_in_both_modes(self) -> None:
        report = _quiet(lambda: Sgp22Manager(self.tp).get_euicc_report_extended(standard="SGP.02"))
        for mode in ("basic", "logical_channel_01"):
            probe = report["probe_modes"][mode]
            self.assertEqual(probe["secure_session_channel"], 0, mode)
            self.assertEqual(probe["channel_id"], 1, mode)
            self.assertTrue(probe["uses_logical_channel"], mode)
            ecasd = probe["domains"]["ecasd"]
            self.assertEqual(ecasd["select_apdu"], "01A4040010" + ECASD)
            self.assertEqual(ecasd["tags"]["eid"]["result"]["status"], "9000")
            self.assertEqual(probe["close_channel_status"], "9000")
        self.assertIn("basic_channel_skipped", report["probe_modes"]["basic"])
        self._assert_nothing_on_the_session_channel()

    def test_the_ecasd_issuer_read_reaches_the_ecasd_at_the_first_try(self) -> None:
        identity = _quiet(lambda: Sgp22Manager(self.tp).get_ecasd_issuer_identity())
        self.assertEqual(identity["issuer_number"], "89049032")
        self.assertEqual(self.card.calls[0], "0070000001")
        self.assertEqual(self.card.calls.count("0070000001"), 1)
        self._assert_nothing_on_the_session_channel()

    def test_the_sgp32_export_and_the_session_s_next_command(self) -> None:
        report = _quiet(lambda: Sgp22Manager(self.tp).get_euicc_report_extended(standard="SGP.32"))
        self.assertEqual(report["standard"], "SGP.32")
        self._assert_nothing_on_the_session_channel()
        self.tp.transmit("80F24002024F0000", silent=True)
        self.assertTrue(self.card.calls[-1].startswith("84F2400"))

    def test_a_transport_that_cannot_send_beside_the_session_sends_nothing(self) -> None:
        sent: list[str] = []

        class _Bare:
            session = _session()

            def transmit(self, apdu_hex, silent=False):
                sent.append(apdu_hex)
                return b"", 0x90, 0x00

        probe = _quiet(lambda: Sgp22Manager(_Bare())._run_sgp02_domain_probe("basic", False))
        self.assertEqual(sent, [])
        self.assertIn("LOGOUT", probe["refused"])
        self.assertEqual(probe["domains"], {})

    def test_the_gui_mf_restore_does_not_reset_the_card_inside_the_session(self) -> None:
        # The ISD-A refuses SELECT MF; outside a session the helper would reset the card (patched to raise here).
        result = _restore_fs_root_best_effort(self.tp)
        self.assertNotIn("reset", result)
        self.assertNotIn("error", result)
        self.assertIn("channel 0", result["skipped"])
        self.assertFalse(result["ok"])
        self.assertIs(self.tp.session, self.session)
        self.assertTrue(self.session.is_authenticated)
        # The SELECTs went as commands of the session; the session's next command is still accepted as one.
        self.assertTrue(all(call.startswith("04A4") for call in self.card.calls))
        self.tp.transmit("80F24002024F0000", silent=True)
        self.assertTrue(self.card.calls[-1].startswith("84F2400"))


if __name__ == "__main__":
    unittest.main()
