# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""MANAGE-PROFILE while an SCP03 session to another domain is open.

`AUTH-SD; APPS; MANAGE-PROFILE` sent the wizard's STORE DATA wrapped
('84 E2 91 00 ...') in the session to the ISD-A, which was still selected;
the ISD-A answered without an EID. ES10 goes to the ISD-R without secure
messaging (GSMA SGP.22 v3.1 clause 5.7.2), so the wizard now reaches it
plain on a logical channel of its own: MANAGE CHANNEL is processed by the
OPEN (GPC v2.3.1 clauses 6.4.2.3 and 11.7.1) and a session ends only by a
SELECT on its own channel, the close of that channel or a reset (clause
10.2.3), none of which is sent. The session keeps its channel, its MAC
chain and its counter.
"""

from __future__ import annotations

import contextlib
import io
import unittest
from unittest import mock

from SCP03.crypto.session import Scp03Session
from SCP03.interface.shell import ShellDispatcher
from SCP03.interface.shell_wizards import ShellInteractiveWizards
from SCP03.logic.sgp22 import Sgp22Manager
from SCP03.transport.card import CardTransporter

EID = "89049032123451234512345678901235"
GET_EID_RESPONSE = bytes.fromhex("BF3E125A10" + EID)
ISD_R = "A0000005591010FFFFFFFF8900000100"
PROTOCOL_T1 = 0x02


class _CardWithIsdASession:
    """Channel 0 holds an SCP03 session to an ISD-A; the ISD-R answers ES10 on a supplementary channel."""

    def __init__(self, *, open_status=(0x90, 0x00)) -> None:
        self.calls: list[str] = []
        self.open_status = open_status
        self.selected: dict[int, str] = {0: "ISD-A"}

    def getProtocol(self):
        return PROTOCOL_T1

    def transmit(self, command):
        apdu = bytes(command)
        wire = apdu.hex().upper()
        self.calls.append(wire)
        cla, ins = apdu[0], apdu[1]
        channel = 4 + (cla & 0x0F) if cla & 0x40 else cla & 0x03
        if ins == 0x70 and apdu[2] == 0x00:
            if self.open_status != (0x90, 0x00):
                return [], self.open_status[0], self.open_status[1]
            self.selected[1] = ""
            return [0x01], 0x90, 0x00
        if ins == 0x70 and apdu[2] == 0x80:
            self.selected.pop(apdu[3], None)
            return [], 0x90, 0x00
        if ins == 0xA4 and apdu[5:].hex().upper() == ISD_R:
            self.selected[channel] = "ISD-R"
            return [], 0x90, 0x00
        if ins == 0xE2 and self.selected.get(channel) == "ISD-R" and cla & 0x04 == 0:
            return list(GET_EID_RESPONSE), 0x90, 0x00
        if ins == 0xF2 and channel == 0:
            return [], 0x90, 0x00
        if ins == 0xE2:
            # The ISD-A inside the session: a STORE DATA it takes, no EID.
            return [], 0x90, 0x00
        raise AssertionError(f"Unexpected APDU: {wire}")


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
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        result = call()
    return result, buffer.getvalue()


class Es10BesideSessionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.card = _CardWithIsdASession()
        self.tp = _transporter(self.card)
        self.session = self.tp.session
        self.chain = self.session.chaining_value
        reset = mock.patch.object(CardTransporter, "reset", side_effect=AssertionError("card reset"))
        reset.start()
        self.addCleanup(reset.stop)

    def _assert_session_untouched(self) -> None:
        self.assertIs(self.tp.session, self.session)
        self.assertTrue(self.session.is_authenticated)
        self.assertEqual(self.session.authenticated_channel, 0)
        self.assertEqual(self.session.chaining_value, self.chain)
        self.assertEqual(self.session.ssc, 3)

    def test_get_eid_reaches_the_isd_r_plain_on_its_own_channel(self) -> None:
        _result, output = _quiet(Sgp22Manager(self.tp).get_eid)
        self.assertIn(EID, output)
        self.assertNotIn("No EID", output)
        self.assertEqual(
            self.card.calls,
            [
                "0070000001",
                "01A4040010" + ISD_R,
                "81E2910006BF3E035C015A00",
                "0070800100",
            ],
        )
        self.assertFalse(any(call.startswith("84") for call in self.card.calls))
        self._assert_session_untouched()

    def test_the_session_still_wraps_its_own_commands_afterwards(self) -> None:
        _quiet(Sgp22Manager(self.tp).get_eid)
        self.tp.transmit("80F24002024F0000", silent=True)
        self.assertTrue(self.card.calls[-1].startswith("84F2400"))

    def test_no_channel_refuses_with_a_message_and_sends_nothing_inside(self) -> None:
        card = _CardWithIsdASession(open_status=(0x68, 0x81))
        tp = _transporter(card)
        (data, sw1, sw2), output = _quiet(lambda: Sgp22Manager(tp)._send_store_data_with_retry_ladder("BF3E035C015A"))
        self.assertEqual((data, sw1, sw2), (b"", 0x68, 0x81))
        self.assertIn("opened no logical channel", output)
        self.assertIn("LOGOUT", output)
        self.assertEqual(card.calls, ["0070000001"])
        self.assertTrue(tp.session.is_authenticated)

    def test_beside_session_refuses_the_session_channel(self) -> None:
        with self.assertRaises(ValueError):
            self.tp.transmit_beside_session("00A4040010" + ISD_R)
        with self.assertRaises(ValueError):
            self.tp.transmit_beside_session("0070800000")
        self.assertEqual(self.card.calls, [])

    def test_wizard_get_eid_leaves_the_session_and_the_prompt(self) -> None:
        shell = ShellDispatcher.__new__(ShellDispatcher)
        shell.transport = self.tp
        shell.gp_ctrl = mock.Mock()
        shell.gp_ctrl.sgp22 = Sgp22Manager(self.tp)
        shell._prompt_context_label = "ISD-A"
        with mock.patch(
            "SCP03.interface.shell_wizards.InteractiveWizard.run",
            return_value={"spec": "1", "action22": "8"},
        ):
            _result, output = _quiet(lambda: ShellInteractiveWizards.run_manage_profile_wizard(shell))
        self.assertIn(EID, output)
        self.assertEqual(self.card.calls[2], "81E2910006BF3E035C015A00")
        self.assertEqual(shell._prompt_context_label, "ISD-A")
        self._assert_session_untouched()


if __name__ == "__main__":
    unittest.main()
