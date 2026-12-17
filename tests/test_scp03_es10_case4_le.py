# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""ES10 STORE DATA is a case 4 command: Le '00' (SGP.22 v3.1 clause 5.7.2 Table 47).

Without Le the command is case 3 (TS 102 221 v18.4 Table 10.2), and over
T=1 a card is right to return its status alone (clause 7.3.2): GetEID then
printed "No EID in response". Over T=0 the reader cuts Le off (clause
7.3.1.1.4) and the data comes by '61xx' and GET RESPONSE, as before; a
warning or application status ('62xx', '63xx', '9xxx' other than '9000')
to the case 4 command draws a GET RESPONSE with Le '00' (step 4b).
"""

from __future__ import annotations

import contextlib
import io
import unittest

from SCP03.crypto.session import Scp03Session, parse_command_apdu
from SCP03.logic.sgp22 import Sgp22Manager
from SCP03.transport.card import CardTransporter

# SGP.26 test EID.
EID = "89049032123451234512345678901235"
GET_EID_RESPONSE = bytes.fromhex("BF3E125A10" + EID)
# pyscard's protocol masks (CardConnection.T0_protocol, T1_protocol).
PROTOCOL_T0 = 0x01
PROTOCOL_T1 = 0x02


class _CaseAwareCard:
    """A scripted card that tells case 3 from case 4 the way a T=1 card does.

    STORE DATA without Le is case 3: status only. With Le it is case 4 and
    the GetEuiccData response comes with the status (T=1), or by '61xx' and
    GET RESPONSE when *t0* is set.
    """

    def __init__(self, *, protocol: int, t0: bool = False, status=(0x90, 0x00)) -> None:
        self.protocol = protocol
        self.t0 = t0
        self.status = status
        self.calls: list[str] = []
        self.pending = b""

    def getProtocol(self):
        return self.protocol

    def getATR(self):
        return list(bytes.fromhex("3B9F96801FC78031A073BE21136743200718000001A5"))

    def transmit(self, command):
        apdu = bytes(command)
        self.calls.append(apdu.hex().upper())
        if apdu[1] == 0xC0:
            data, self.pending = self.pending, b""
            if not data:
                return [], 0x6F, 0x00
            le = apdu[4] or 256
            return list(data[:le]), 0x90, 0x00
        if apdu[1] != 0xE2:
            raise AssertionError(f"Unexpected APDU: {apdu.hex().upper()}")
        case = CardTransporter._apdu_case(apdu)
        if case != 4:
            return [], 0x90, 0x00
        if self.status != (0x90, 0x00):
            self.pending = GET_EID_RESPONSE
            return [], self.status[0], self.status[1]
        if self.t0:
            self.pending = GET_EID_RESPONSE
            return [], 0x61, len(GET_EID_RESPONSE)
        return list(GET_EID_RESPONSE), 0x90, 0x00


def _transporter(connection) -> CardTransporter:
    transporter = CardTransporter.__new__(CardTransporter)
    transporter.connection = connection
    transporter.session = None
    transporter.verbose = False
    transporter.debug = False
    transporter.last_trace = ()
    transporter.last_error = None
    transporter.last_session_invalidation = None
    return transporter


def _get_eid(manager: Sgp22Manager) -> str:
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        manager.get_eid()
    return buffer.getvalue()


class StoreDataCarriesLeTests(unittest.TestCase):
    def test_store_data_apdu_is_case_4_with_le_00(self) -> None:
        apdu = bytes.fromhex(Sgp22Manager._store_data_apdu(0x80, "BF3E035C015A"))
        self.assertEqual(apdu.hex().upper(), "80E2910006BF3E035C015A00")
        parsed = parse_command_apdu(apdu)
        self.assertEqual((parsed.case, parsed.le), (4, 256))

    def test_every_ladder_rung_sends_le(self) -> None:
        self.assertEqual(Sgp22Manager._store_data_apdu(0x81, "BF2D00"), "81E2910003BF2D0000")
        for apdu_hex, desc in Sgp22Manager.SEQUENCE_SGP22:
            if apdu_hex[2:4] == "E2":
                self.assertEqual(CardTransporter._apdu_case(bytes.fromhex(apdu_hex)), 4, desc)
        for apdu_hex, desc in Sgp22Manager.SEQUENCE_SGP02:
            command = bytes.fromhex(apdu_hex)
            if command[1] == 0xCA and len(command) > 5:
                self.assertEqual(CardTransporter._apdu_case(command), 4, desc)

    def test_get_eid_over_t1_shows_the_eid(self) -> None:
        card = _CaseAwareCard(protocol=PROTOCOL_T1)
        output = _get_eid(Sgp22Manager(_transporter(card)))
        self.assertIn(EID, output)
        self.assertNotIn("No EID in response", output)
        self.assertEqual(card.calls, ["80E2910006BF3E035C015A00"])

    def test_get_eid_over_t0_still_takes_61xx_and_get_response(self) -> None:
        card = _CaseAwareCard(protocol=PROTOCOL_T0, t0=True)
        output = _get_eid(Sgp22Manager(_transporter(card)))
        self.assertIn(EID, output)
        self.assertEqual(
            card.calls,
            ["80E2910006BF3E035C015A00", f"00C00000{len(GET_EID_RESPONSE):02X}"],
        )

    def test_t0_application_status_draws_get_response_le_00(self) -> None:
        # TS 102 221 v18.4 clause 7.3.1.1.4 step 4b: '9xxx' other than '9000'
        # to a case 4 command over T=0; the command's own status is kept.
        card = _CaseAwareCard(protocol=PROTOCOL_T0, t0=True, status=(0x91, 0x10))
        apdu = Sgp22Manager._store_data_apdu(0x80, "BF3E035C015A")
        data, sw1, sw2 = _transporter(card).transmit(apdu, silent=True)
        self.assertEqual((sw1, sw2), (0x91, 0x10))
        self.assertEqual(data, GET_EID_RESPONSE)
        self.assertEqual(card.calls, ["80E2910006BF3E035C015A00", "00C0000000"])

    def test_wrapped_store_data_keeps_le_outside_the_mac(self) -> None:
        session = Scp03Session({"kenc": bytes(16), "kmac": bytes(16), "dek": bytes(16)})
        session.s_enc = bytes(range(16))
        session.s_mac = bytes(range(16, 32))
        session.s_rmac = bytes(range(32, 48))
        session.sec_level = 0x01
        session.bind_logical_channel(0)
        session.is_authenticated = True
        wire = bytes(session.wrap_apdu(list(bytes.fromhex(Sgp22Manager._store_data_apdu(0x80, "BF3E035C015A")))))
        self.assertEqual(wire[:5].hex().upper(), "84E291000E")
        self.assertEqual(wire[5:11].hex().upper(), "BF3E035C015A")
        self.assertEqual(len(wire), 5 + 6 + 8 + 1)
        self.assertEqual(wire[-1], 0x00)


if __name__ == "__main__":
    unittest.main()
