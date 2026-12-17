# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""A card that holds to the terminal's declaration: ES10 only for a declared IPAd, channels above 3 only after '81'.

GSMA SGP.32 v1.3 clause 3.8.2: "The eUICC SHALL only enable the ES10 functions
if the IoT Device indicates support for IPAd" (TERMINAL CAPABILITY tag '84',
b1). ETSI TS 102 221 v18.4 clause 11.1.17.1: "If the TERMINAL CAPABILITY
command with the tag '81' (Extended logical channels terminal support) is not
sent by the terminal then the UICC shall not open more than 3 logical channels
in addition to the basic channel." Shared by the tests that
hold a path to the declaration.
"""

from __future__ import annotations

from yggdrasim_common.apdu_chunking import logical_channel_from_cla

EID = "89049032123451234512345678901235"
GET_EID_ANSWER = bytes.fromhex("BF3E125A10" + EID)


class StrictDeclarationCard:
    def __init__(self, held: int = 0) -> None:
        self.extended = False
        self.ipad = False
        self.open = set(range(1, held + 1))
        self.sent: list[bytes] = []

    def _declare(self, data: bytes) -> None:
        if len(data) < 2 or data[0] != 0xA9:
            return
        body, at = data[2:2 + data[1]], 0
        while at + 2 <= len(body):
            tag, length = body[at], body[at + 1]
            value = body[at + 2:at + 2 + length]
            if tag == 0x81:
                self.extended = True
            elif tag == 0x84 and len(value) > 0:
                self.ipad = bool(value[0] & 0x01)
            at += 2 + length

    def exchange(self, apdu: bytes) -> tuple[bytes, int]:
        apdu = bytes(apdu)
        self.sent.append(apdu)
        ins = apdu[1]
        if ins == 0xAA:
            self._declare(apdu[5:5 + apdu[4]])
            return b"", 0x9000
        if ins == 0x70 and apdu[2] == 0x00:
            limit = 19 if self.extended else 3
            free = next((number for number in range(1, limit + 1) if number not in self.open), None)
            if free is None:
                return b"", 0x6A81
            self.open.add(free)
            return bytes([free]), 0x9000
        if ins == 0x70 and apdu[2] == 0x80:
            self.open.discard(apdu[3])
            return b"", 0x9000
        channel = logical_channel_from_cla(apdu[0])
        if channel != 0 and channel not in self.open:
            return b"", 0x6881
        if ins == 0xA4:
            return b"", 0x9000
        if ins == 0xE2:
            if not self.ipad:
                return b"", 0x6985
            return GET_EID_ANSWER, 0x9000
        return b"", 0x6D00
