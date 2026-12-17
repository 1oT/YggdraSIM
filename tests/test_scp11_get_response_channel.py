# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""SCP11 transport: GET RESPONSE goes out on the command's own logical channel.

ETSI TS 102 221 v18.4 clause 10.1.1 codes channels 0 to 3 in b2-b1 of a
'0X'/'8X' class and channels 4 to 19 as '4X'/'CX' (Table 10.4a), X the
channel minus 4. Table 10.5 gives GET RESPONSE the classes '0X', '4X' and
'6X'. A '61xx' to a command on channel 4 or above is collected on that
channel, not on the basic channel. The SCP11 and SCP03 transports share one
implementation, ``yggdrasim_common.apdu_chunking.get_response_cla``.
"""

from __future__ import annotations

import pytest

from SCP03.transport.card import CardTransporter
from SCP11 import transport
from yggdrasim_common.apdu_chunking import get_response_cla, logical_channel_from_cla

# Channel, command class, the GET RESPONSE class clause 10.1.1 and Table 10.5 give.
CASES = (
    (0, 0x00, 0x00),
    (0, 0x80, 0x00),
    (1, 0x81, 0x01),
    (3, 0x83, 0x03),
    (3, 0x03, 0x03),
    (4, 0x40, 0x40),
    (4, 0xC0, 0x40),
    (11, 0xC7, 0x47),
    (19, 0xCF, 0x4F),
    (19, 0x4F, 0x4F),
)


def _expected(cla: int) -> int:
    """Second transcription of the rule, from the clause rather than the module."""
    if cla >> 5 == 0b101:
        return 0xA0 | (cla & 0x03)
    if (cla >> 6) & 0x01:
        return 0x40 | (cla & 0x0F)
    return cla & 0x03


@pytest.mark.parametrize("cla", range(0x100))
def test_one_rule_for_scp03_and_scp11(cla: int) -> None:
    assert get_response_cla(cla) == _expected(cla)
    assert CardTransporter._get_response_cla(cla) == get_response_cla(cla)


@pytest.mark.parametrize(("channel", "command_cla", "expected"), CASES)
def test_complete_response_data_collects_on_the_command_s_channel(
    channel: int, command_cla: int, expected: int
) -> None:
    sent: list[bytes] = []

    def exchange(apdu: bytes, log_name: str):
        sent.append(apdu)
        if len(sent) == 1:
            return b"\x01\x02", 0x61, 0x02
        return b"\x03\x04", 0x90, 0x00

    command = bytes([command_cla, 0xE2, 0x91, 0x00, 0x03, 0xBF, 0x3E, 0x00, 0x00])
    data, sw1, sw2 = transport.complete_response_data(exchange, command, b"", 0x61, 0x04, "T")
    assert (data, sw1, sw2) == (b"\x01\x02\x03\x04", 0x90, 0x00)
    assert [apdu[1] for apdu in sent] == [0xC0, 0xC0]
    for apdu in sent:
        assert apdu[0] == expected
        assert logical_channel_from_cla(apdu[0]) == channel


def test_channel_4_is_never_collected_on_the_basic_channel() -> None:
    sent: list[bytes] = []

    def exchange(apdu: bytes, log_name: str):
        sent.append(apdu)
        return b"\x90", 0x90, 0x00

    transport.complete_response_data(exchange, bytes.fromhex("C0E2910003BF3E0000"), b"", 0x61, 0x01, "T")
    assert sent == [bytes.fromhex("40C0000001")]


def test_a_gsm_class_9fxx_is_collected_in_class_a0() -> None:
    # TS 51.011 v4.15 clause 9.4.1: the SIM's GET RESPONSE has class 'A0'.
    sent: list[bytes] = []

    def exchange(apdu: bytes, log_name: str):
        sent.append(apdu)
        return b"\x00" * 0x0F, 0x90, 0x00

    transport.complete_response_data(
        exchange,
        bytes.fromhex("A0A40000023F00"),
        b"",
        0x9F,
        0x0F,
        "T",
        continuation_sw1=(0x61, 0x9F),
    )
    assert sent == [bytes.fromhex("A0C000000F")]


class _T0Euicc:
    """A T=0 eUICC: a case 4 STORE DATA answers '9110' and keeps its data for a GET RESPONSE."""

    def __init__(self) -> None:
        self.sent: list[bytes] = []

    def getProtocol(self) -> int:
        return 1

    def transmit(self, command: list[int]):
        apdu = bytes(command)
        self.sent.append(apdu)
        if apdu[1] == 0xE2:
            return [], 0x91, 0x10
        if apdu[1] == 0xC0:
            return list(bytes.fromhex("BF3E035A0100")), 0x91, 0x10
        if apdu[1] == 0x12:
            return list(bytes.fromhex("D0098103010100820281820B00")), 0x90, 0x00
        return [], 0x90, 0x00


def _channel(card: _T0Euicc) -> transport.PcscApduChannel:
    channel = transport.PcscApduChannel.__new__(transport.PcscApduChannel)
    channel._conn = card
    channel._raw_apdu_logging = False
    channel._quiet_apdu_logging = True
    channel._milestone_apdu_logging = False
    channel._last_milestone_label = ""
    return channel


@pytest.mark.parametrize(("channel", "command_cla", "expected"), [case for case in CASES if case[1] & 0x80])
def test_the_get_response_after_91xx_keeps_the_channel(channel: int, command_cla: int, expected: int) -> None:
    card = _T0Euicc()
    pcsc = _channel(card)
    pcsc._handle_proactive_refresh = lambda *args, **kwargs: None
    response = pcsc.send(bytes([command_cla, 0xE2, 0x91, 0x00, 0x03, 0xBF, 0x3E, 0x00, 0x00]), "LOCAL: GetEID")
    assert response == bytes.fromhex("BF3E035A0100")
    get_responses = [apdu for apdu in card.sent if apdu[1] == 0xC0]
    assert get_responses == [bytes([expected, 0xC0, 0x00, 0x00, 0x00])]
    assert logical_channel_from_cla(get_responses[0][0]) == channel
