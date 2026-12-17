# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The ES10 ladder's STK rung sends nothing on a logical channel it has not opened.

``Sgp22Manager._send_store_data_with_stk_mode`` runs after a card reset and
opens no channel, but tried STORE DATA with class '81' (channel 1) before '80'.
ETSI TS 102 221 v18.4 Table 10.12 gives '6881' (logical channel not supported)
for a command on a channel that is not open; a card that ran it anyway would run
ES10 on a channel with no ISD-R selected. The rung now sends its STORE DATA on
the basic channel, after SELECT ISD-R there.
"""

from __future__ import annotations

import contextlib
import io

from SCP03.logic.sgp22 import Sgp22Manager
from tests.strict_declaration_card import EID, StrictDeclarationCard
from yggdrasim_common.apdu_chunking import logical_channel_from_cla


class _Transport:
    def __init__(self, card: StrictDeclarationCard) -> None:
        self.card = card

    def reset(self) -> bool:
        return True

    def transmit(self, apdu_hex: str, silent: bool = False):
        del silent
        data, status = self.card.exchange(bytes.fromhex(apdu_hex))
        return data, status >> 8, status & 0xFF


def test_the_stk_rung_reads_on_the_basic_channel_only() -> None:
    card = StrictDeclarationCard()
    with contextlib.redirect_stdout(io.StringIO()):
        data, sw1, sw2 = Sgp22Manager(_Transport(card))._send_store_data_with_stk_mode("BF3E035C015A")
    assert (sw1, sw2) == (0x90, 0x00)
    assert EID in data.hex().upper()
    assert card.open == set()
    named = [apdu for apdu in card.sent if apdu[1] != 0x70]
    assert [apdu.hex().upper() for apdu in named if logical_channel_from_cla(apdu[0]) != 0] == []
    # SELECT ISD-R on the basic channel comes before the STORE DATA that reads.
    store = [index for index, apdu in enumerate(card.sent) if apdu[1] == 0xE2]
    assert len(store) == 1
    assert card.sent[store[0] - 1][:2] == bytes.fromhex("00A4")
