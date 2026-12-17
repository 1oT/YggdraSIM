# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The ES10 retry ladder and the SGP.02 probe code a logical channel above 3 as '4X'/'CX'.

TS 102 221 v18.4 clause 10.1.1 codes channels 1 to 3 in b2-b1 of the class
byte and channels 4 to 19 as '4X'/'CX', X the channel minus 4: channel 4 is
'40' (ISO) and 'C0' (proprietary), channel 19 '4F' and 'CF'. The channel number written into the low bits
gave '04'/'84' for channel 4, a command on the basic channel instead.
"""

from __future__ import annotations

import contextlib
import io

import pytest

from SCP03.logic.sgp22 import Sgp22Manager
from yggdrasim_common.apdu_chunking import cla_for_logical_channel, logical_channel_from_cla

# SGP.26 test EID.
EID = "89049032123451234512345678901235"
GET_EID_RESPONSE = bytes.fromhex("BF3E125A10" + EID)
ISD_R = "A0000005591010FFFFFFFF8900000100"
ECASD = "A0000005591010FFFFFFFF8900000200"


class _ChannelCard:
    """A scripted transport whose card refuses ES10 on the basic channel and opens *channel*.

    A command reaches the channel its class byte codes (clause 10.1.1); the
    card answers only on the channel it opened, and '6881' (logical channel
    not supported) on any other channel but the basic one.
    """

    def __init__(self, channel: int) -> None:
        self.channel = channel
        self.calls: list[str] = []
        self.selected: dict[int, str] = {}
        self.resets = 0

    def reset(self) -> bool:
        self.resets += 1
        self.selected.clear()
        return True

    def transmit(self, apdu_hex: str, silent: bool = False):
        apdu = bytes.fromhex(apdu_hex)
        self.calls.append(apdu.hex().upper())
        cla, ins, p1, p2 = apdu[0], apdu[1], apdu[2], apdu[3]
        if ins == 0x70 and cla == 0x00:
            if p1 == 0x00:
                return bytes([self.channel]), 0x90, 0x00
            return b"", 0x90, 0x00
        on = logical_channel_from_cla(cla)
        if on not in (0, self.channel):
            return b"", 0x68, 0x81
        if ins == 0xA4:
            aid = apdu[5:5 + apdu[4]].hex().upper()
            self.selected[on] = aid
            return b"", 0x90, 0x00
        if on == 0:
            return b"", 0x69, 0x85
        if ins == 0xE2 and self.selected.get(on) == ISD_R:
            return GET_EID_RESPONSE, 0x90, 0x00
        if ins == 0xCA and (p1, p2) == (0x00, 0x5A) and self.selected.get(on) == ECASD:
            return bytes.fromhex("5A10" + EID), 0x90, 0x00
        return b"", 0x6A, 0x88


def _quiet(call):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        result = call()
    return result, out.getvalue()


@pytest.mark.parametrize(
    ("channel", "iso", "proprietary"),
    [(1, "01", "81"), (3, "03", "83"), (4, "40", "C0"), (11, "47", "C7"), (19, "4F", "CF")],
)
def test_the_ladder_s_logical_channel_rung_codes_the_channel(channel: int, iso: str, proprietary: str) -> None:
    assert (cla_for_logical_channel(channel, base=0x00), cla_for_logical_channel(channel)) == (
        int(iso, 16), int(proprietary, 16))
    card = _ChannelCard(channel)
    _result, output = _quiet(Sgp22Manager(card).get_eid)
    assert EID in output
    assert f"{iso}A4040010{ISD_R}" in card.calls
    assert f"{proprietary}E2910006BF3E035C015A00" in card.calls
    assert f"007080{channel:02X}00" in card.calls


def test_channel_4_is_40_and_c0_not_04_and_84() -> None:
    card = _ChannelCard(4)
    _quiet(Sgp22Manager(card).get_eid)
    assert "40A4040010" + ISD_R in card.calls
    assert "C0E2910006BF3E035C015A00" in card.calls
    assert not any(call.startswith(("04", "84")) for call in card.calls)
    assert card.calls[-1] == "0070800400"


def test_the_sgp02_probe_codes_channel_4() -> None:
    card = _ChannelCard(4)
    report, _output = _quiet(lambda: Sgp22Manager(card)._run_sgp02_domain_probe("logical_channel_01", True))
    assert report["channel_id"] == 4
    ecasd = report["domains"]["ecasd"]
    assert ecasd["select_apdu"] == "40A4040010" + ECASD
    assert ecasd["select_status"] == "9000"
    eid_attempts = [attempt["apdu"] for attempt in ecasd["tags"]["eid"]["attempts"]]
    assert eid_attempts == ["40CA005A00"]
    assert ecasd["tags"]["eid"]["result"]["status"] == "9000"
    # The list of Applications ('2F00') is tried with 'CB' under the ISO class, then 'CA' under both.
    isdr = report["domains"]["isdr"]
    assert isdr["select_apdu"] == "40A4040010" + ISD_R
    tried = [attempt["apdu"][:4] for attempt in isdr["tags"]["applications_in_sd"]["attempts"]]
    assert tried == ["40CB", "40CA", "C0CA"]
    assert report["close_channel_status"] == "9000"
    assert not any(call.startswith(("04", "84")) for call in card.calls)


def test_the_basic_probe_keeps_class_00_and_80() -> None:
    card = _ChannelCard(4)
    report, _output = _quiet(lambda: Sgp22Manager(card)._run_sgp02_domain_probe("basic", False))
    assert report["domains"]["ecasd"]["select_apdu"] == "00A4040010" + ECASD
    tried = [attempt["apdu"][:4] for attempt in report["domains"]["ecasd"]["tags"]["eid"]["attempts"]]
    assert tried == ["00CA", "80CA"]
    assert "0070000001" not in card.calls


def test_t0_get_response_stays_on_channel_4() -> None:
    # Over T=0 a '61xx' answer to the 'C0' STORE DATA is collected by a GET
    # RESPONSE on the same channel: '40', an ISO class (TS 102 221 v18.4 Table 10.5).
    from SCP03.transport.card import CardTransporter

    assert CardTransporter._get_response_cla(0xC0) == 0x40
    assert CardTransporter._get_response_cla(0xCF) == 0x4F
