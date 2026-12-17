# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""SCP11 local access and the eIM script: ES10 STORE DATA is a case 4 command, Le '00'.

GSMA SGP.22 v3.1 clause 5.7.2 Table 47 codes Le '00' for every ES10x STORE
DATA, the more-blocks P1 '11' and the last-block '91' alike (P1 b1: case 4).
Without Le the command is case 3 (ETSI TS 102 221 v18.4 Table 10.2), and a
T=1 card is right to return its status alone. The extended form carries a
two-octet Le after its three-octet Lc (ISO/IEC 7816-4 clause 5.1), and a
command read back by its Lc and split into blocks keeps the Le on each.
"""

from __future__ import annotations

import contextlib
import io

import pytest

from SCP11 import transport
from SCP11.local_access.session import LocalIsdrSession
from SCP11.shared.eim_configuration_data import add_initial_eim_script, add_initial_eim_single_apdu
from yggdrasim_common.apdu_chunking import plan_oversized_command

# SGP.26 test EID.
EID = "89049032123451234512345678901235"
ANSWERS = {
    "BF20": bytes.fromhex("BF2003820103"),
    "BF22": bytes.fromhex("BF2203820103"),
    "BF2D": bytes.fromhex("BF2D02A000"),
    "BF3C": bytes.fromhex("BF3C00"),
    "BF3E": bytes.fromhex("BF3E125A10" + EID),
    "BF43": bytes.fromhex("BF4302A000"),
    "BF2B": bytes.fromhex("BF2B02A000"),
    "BF28": bytes.fromhex("BF2802A000"),
    "BF55": bytes.fromhex("BF5502A000"),
    "BF56": bytes.fromhex("BF5602A000"),
    "BF2E": bytes.fromhex("BF2E1280" + "10" + "11" * 16),
}


def _apdu_case(apdu: bytes) -> str:
    """ISO/IEC 7816-4 clause 5.1: case 1, 2, 3 or 4, short or extended (E)."""
    if len(apdu) == 4:
        return "1"
    if len(apdu) == 5:
        return "2"
    if apdu[4] == 0x00 and len(apdu) >= 7:
        lc = int.from_bytes(apdu[5:7], "big")
        if len(apdu) == 7 + lc:
            return "3E"
        if len(apdu) == 9 + lc:
            return "4E"
    lc = apdu[4]
    if len(apdu) == 5 + lc:
        return "3"
    if len(apdu) == 6 + lc:
        return "4"
    raise AssertionError(f"malformed command {apdu.hex().upper()}")


class _T1Euicc:
    """A scripted eUICC behind a T=1 reader: response data only to a case 4 command.

    ES10 STORE DATA blocks are gathered until the last ('91'); every block
    whose P1 b1 declares case 4 but arrives as case 3 is recorded.
    """

    def __init__(self) -> None:
        self.sent: list[bytes] = []
        self.case3_store_data: list[str] = []
        self.blocks = b""
        self.requests: list[bytes] = []

    def getProtocol(self) -> int:
        return transport._CARD_PROTOCOL_T1

    def transmit(self, command: list[int]):
        apdu = bytes(command)
        self.sent.append(apdu)
        case = _apdu_case(apdu)
        data, sw = self._answer(apdu, case)
        if case not in ("2", "4", "4E"):
            data = b""
        return list(data), sw >> 8, sw & 0xFF

    def _answer(self, apdu: bytes, case: str) -> tuple[bytes, int]:
        ins, p1 = apdu[1], apdu[2]
        if ins in (0xAA, 0xA4):
            return b"", 0x9000
        if ins == 0xCA and apdu[2:4] == b"\x00\x42":
            return bytes.fromhex("420489049032"), 0x9000
        if ins == 0xCA:
            return b"", 0x6A88
        if ins != 0xE2:
            raise AssertionError(f"unexpected command {apdu.hex().upper()}")
        if p1 & 0x01 and case in ("3", "3E"):
            self.case3_store_data.append(apdu.hex().upper())
        if case in ("3E", "4E"):
            lc = int.from_bytes(apdu[5:7], "big")
            self.blocks += apdu[7:7 + lc]
        else:
            self.blocks += apdu[5:5 + apdu[4]]
        if p1 & 0x80 == 0:
            return b"", 0x9000
        request, self.blocks = self.blocks, b""
        self.requests.append(request)
        return ANSWERS.get(request[:2].hex().upper(), bytes.fromhex("BF0000")), 0x9000


def _channel(card: _T1Euicc) -> transport.PcscApduChannel:
    channel = transport.PcscApduChannel.__new__(transport.PcscApduChannel)
    channel._conn = card
    channel._raw_apdu_logging = False
    channel._quiet_apdu_logging = True
    channel._milestone_apdu_logging = False
    channel._last_milestone_label = ""
    return channel


def _quiet(call):
    with contextlib.redirect_stdout(io.StringIO()):
        return call()


def test_get_eid_over_t1_reads_the_eid() -> None:
    card = _T1Euicc()
    session = LocalIsdrSession(apdu_channel=_channel(card))
    assert _quiet(session.get_eid) == EID
    assert card.case3_store_data == []
    assert bytes.fromhex("80E2910006BF3E035C015A00") in card.sent


def test_discover_over_t1_sends_every_es10_command_as_case_4() -> None:
    card = _T1Euicc()
    session = LocalIsdrSession(apdu_channel=_channel(card))
    snapshot = _quiet(session.discover_card)
    assert card.case3_store_data == []
    assert snapshot["eid"] == EID
    assert snapshot["euicc_info1"] == ANSWERS["BF20"]
    assert snapshot["euicc_info2"] == ANSWERS["BF22"]
    assert snapshot["notifications"] == ANSWERS["BF2B"]
    assert snapshot["eim_configuration"] == ANSWERS["BF55"]
    assert snapshot["certs"] == ANSWERS["BF56"]
    tags = [request[:2].hex().upper() for request in card.requests]
    assert {"BF2D", "BF3C", "BF3E", "BF20", "BF22", "BF43", "BF2B", "BF55", "BF56"} <= set(tags)


def test_the_challenge_and_the_notification_list_are_case_4() -> None:
    card = _T1Euicc()
    session = LocalIsdrSession(apdu_channel=_channel(card))
    _quiet(session.select_isdr)
    assert _quiet(session.get_euicc_challenge) == b"\x11" * 16
    _quiet(session._sync_pending_notifications)
    assert card.case3_store_data == []
    assert bytes.fromhex("80E2910003BF2E0000") in card.sent
    assert bytes.fromhex("80E2910003BF280000") in card.sent


def test_a_chunked_store_data_carries_le_on_every_block() -> None:
    card = _T1Euicc()
    channel = _channel(card)
    payload = bytes.fromhex("BF22") + b"\x82\x01\x2C" + bytes(300)
    response = _quiet(lambda: channel.send_chunked(0x80, 0xE2, 0x91, 0x00, payload, "LOCAL: chunked", 250))
    assert response == ANSWERS["BF22"]
    blocks = [apdu for apdu in card.sent if apdu[1] == 0xE2]
    assert [apdu[2] for apdu in blocks] == [0x11, 0x91]
    assert all(_apdu_case(apdu) == "4" and apdu[-1] == 0x00 for apdu in blocks)
    assert card.requests == [payload]


def test_the_personalisation_blocks_carry_le() -> None:
    card = _T1Euicc()
    session = LocalIsdrSession(apdu_channel=_channel(card))
    payload = bytes.fromhex("BF2D") + b"\x82\x01\x2C" + bytes(300)
    _quiet(lambda: session._send_personalization_store_data(payload, "LOCAL: blocks"))
    blocks = [apdu for apdu in card.sent if apdu[1] == 0xE2]
    assert len(blocks) == 2 and card.case3_store_data == []
    assert card.requests == [payload]


def test_the_session_builder_short_and_extended() -> None:
    short = LocalIsdrSession._build_store_data_apdu(bytes.fromhex("BF2000"))
    assert short.hex().upper() == "80E2910003BF200000"
    extended = LocalIsdrSession._build_store_data_apdu(bytes(300))
    assert extended[:7].hex().upper() == "80E2910000012C"
    assert extended[-2:] == b"\x00\x00" and len(extended) == 7 + 300 + 2
    assert _apdu_case(extended) == "4E"


def test_the_eim_script_and_its_single_apdu_carry_le() -> None:
    request = bytes.fromhex("BF57") + b"\x82\x01\x2C" + bytes.fromhex("A0") + b"\x82\x01\x28" + bytes(296)
    script = add_initial_eim_script(request)
    store_data = [step.apdu for step in script if step.apdu[1] == 0xE2]
    assert store_data and all(_apdu_case(apdu) == "4" and apdu[-1] == 0x00 for apdu in store_data)
    single = add_initial_eim_single_apdu(request).apdu
    assert _apdu_case(single) == "4E" and single[-2:] == b"\x00\x00"
    # Read back by its Lc, the single APDU splits into the script's blocks, Le included.
    blocks = [block.apdu for block in plan_oversized_command(single)]
    assert blocks == store_data[-len(blocks):]


@pytest.mark.parametrize(
    ("trailer", "block_le"),
    [(b"", None), (b"\x00\x00", 0x00), (b"\x01\x00", 0x00), (b"\x00\x10", 0x10)],
)
def test_an_extended_command_s_le_reaches_every_block(trailer: bytes, block_le) -> None:
    data = bytes(300)
    command = bytes.fromhex("80E2910000012C") + data + trailer
    plan = plan_oversized_command(command)
    assert b"".join(block.data for block in plan) == data
    for block in plan:
        if block_le is None:
            assert _apdu_case(block.apdu) == "3"
        else:
            assert _apdu_case(block.apdu) == "4" and block.apdu[-1] == block_le
