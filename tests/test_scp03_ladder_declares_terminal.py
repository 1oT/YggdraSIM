# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The ES10 ladder's logical-channel rung declares the terminal before it opens a channel.

The rung (``Sgp22Manager._send_store_data_on_logical_channel``) runs after the
ladder's card reset, in a new card session, and sent MANAGE CHANNEL, SELECT
ISD-R and STORE DATA with no TERMINAL CAPABILITY. A card that holds to GSMA
SGP.32 v1.3 clause 3.8.2 refuses that STORE DATA ('6985'), and one that holds
to ETSI TS 102 221 v18.4 clause 11.1.17.1 gives no channel while 1 to 3 are
held. The declaration (TERMINAL_CAPABILITY_LPAD_IPAD) now carries '81' too.
"""

from __future__ import annotations

from SCP03.logic.sgp22 import Sgp22Manager
from SCP11.shared.eim_configuration_data import TERMINAL_CAPABILITY_LPAD_IPAD
from tests.strict_declaration_card import EID, StrictDeclarationCard


class _Transport:
    def __init__(self, card: StrictDeclarationCard) -> None:
        self.card = card

    def transmit(self, apdu_hex: str, silent: bool = False):
        del silent
        data, status = self.card.exchange(bytes.fromhex(apdu_hex))
        return data, status >> 8, status & 0xFF


def test_the_declaration_carries_extended_logical_channels() -> None:
    template = TERMINAL_CAPABILITY_LPAD_IPAD[5:]
    assert template[:2] == bytes([0xA9, len(template) - 2])
    assert bytes.fromhex("8100") in template[2:]


def test_the_logical_channel_rung_reads_es10_on_a_card_that_holds_to_the_declaration() -> None:
    card = StrictDeclarationCard()
    data, sw1, sw2 = Sgp22Manager(_Transport(card))._send_store_data_on_logical_channel("BF3E035C015A")
    assert (sw1, sw2) == (0x90, 0x00)
    assert EID in data.hex().upper()
    assert card.sent[0] == TERMINAL_CAPABILITY_LPAD_IPAD


def test_the_rung_gets_channel_4_beside_three_held_channels() -> None:
    card = StrictDeclarationCard(held=3)
    data, sw1, sw2 = Sgp22Manager(_Transport(card))._send_store_data_on_logical_channel("BF3E035C015A")
    assert (sw1, sw2) == (0x90, 0x00)
    assert EID in data.hex().upper()
    # Channel 4 is '4X'/'CX' (TS 102 221 v18.4 clause 10.1.1): SELECT '40', STORE DATA 'C0', CLOSE of channel 4.
    assert [apdu[0] for apdu in card.sent if apdu[1] in (0xA4, 0xE2)] == [0x40, 0xC0]
    assert card.sent[-1] == bytes.fromhex("0070800400")
