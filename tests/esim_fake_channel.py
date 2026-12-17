# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""A bridge card channel to a card with LSIs, for the relay and HIL bridge tests (no reader, no socket).

The channel has the shape the bridges hold (``transmit(bytes) -> (data, sw1, sw2)``,
``get_atr``, ``reset_card``). The card follows ETSI TS 102 221 v18.4 clause 11.1.25:
LSI 0 is selected at the start of a card session, configure LSIs comes first, select
LSI and reset LSE select, reset LSE answers the LSE's ATR in tag '80'. Every other
command is answered with one byte, 'E0' plus the LSI it reached, so a test sees
which LSI ran it; ``record`` lists every command with that LSI.
"""

from __future__ import annotations

# TS, T0, TD1, TD2 (T=15), TB3 '83': eUICC functions and LSIs (as tests/test_esim_ports.py).
LSI_ATR = bytes.fromhex("3B80802F83AC")
# TB3 '82': an eUICC without LSIs.
SINGLE_ATR = bytes.fromhex("3B80802F82AD")
# SGP.22 v3.1 clause 3.4.1.1 example 1's answer: MEP-A1, highest LSI 2, two enabled profiles.
EXAMPLE_1_ANSWER = bytes.fromhex("8001029003010201910102")


def lse_atr(lsi: int) -> bytes:
    """The fake's LSE ATR for *lsi*: distinct per LSI so a test can tell them apart."""
    return bytes.fromhex("3B9F96801F") + bytes([0xC0 | lsi])


def configure_apdu(highest: int = 2) -> bytes:
    """A modem's MANAGE LSI (configure LSIs): '80' highest, '90' MEP-A1, '91' two enabled."""
    body = bytes([0x80, 0x01, highest, 0x90, 0x01, 0x01, 0x91, 0x01, 0x02])
    return bytes([0x80, 0x7C, 0x04, 0x00, len(body)]) + body + b"\x00"


def select_apdu(lsi: int) -> bytes:
    return bytes([0x80, 0x7C, 0x00, lsi])


def reset_lse_apdu(lsi: int) -> bytes:
    return bytes([0x80, 0x7C, 0x01, lsi, 0x00])


READ_BINARY = bytes.fromhex("00B0000001")


class FakeLsiChannel:
    def __init__(self, *, atr: bytes = LSI_ATR, highest: int = 2, t0_answers: bool = False) -> None:
        self.atr = bytes(atr)
        self.highest = int(highest)
        self.t0_answers = bool(t0_answers)
        self.reader_label = "Fake LSI reader"
        self.backend_name = "reader"
        self.selected = 0
        self.configured = False
        self.record: list[tuple[int, bytes]] = []
        self.physical_resets = 0
        self.connected = False
        self._pending = b""

    # -- the bridge channel's shape ------------------------------------------------
    def connect(self) -> None:
        self.connected = True

    def disconnect(self) -> None:
        self.connected = False

    def get_atr(self) -> bytes:
        return self.atr

    def reset_card(self) -> dict:
        self.physical_resets += 1
        self.selected = 0
        self.configured = False
        self._pending = b""
        return {"mode": "fake-power-cycle"}

    def _answer(self, data: bytes) -> tuple[bytes, int, int]:
        if self.t0_answers and len(data) > 0:
            self._pending = bytes(data)
            return b"", 0x61, len(data)
        return bytes(data), 0x90, 0x00

    def transmit(self, apdu: bytes, *, timeout_ms: int | None = None) -> tuple[bytes, int, int]:
        del timeout_ms
        command = bytes(apdu)
        self.record.append((self.selected, command))
        if command[1] == 0xC0:
            data, self._pending = self._pending[:command[4] or 256], b""
            return data, 0x90, 0x00
        if command[:2] == b"\x80\x7C" and self.atr == LSI_ATR:
            p1, p2 = command[2], command[3]
            if p1 == 0x04:
                if self.configured:
                    return b"", 0x69, 0x85
                self.configured = True
                return self._answer(EXAMPLE_1_ANSWER)
            if self.configured is False:
                return b"", 0x69, 0x85
            if p2 > self.highest:
                return b"", 0x6A, 0x86
            if p1 == 0x00:
                self.selected = p2
                return b"", 0x90, 0x00
            if p1 == 0x01:
                self.selected = p2
                atr = lse_atr(p2)
                return self._answer(bytes([0x80, len(atr)]) + atr)
            return b"", 0x6A, 0x86
        if command[:2] == b"\x80\x7C":
            return b"", 0x6D, 0x00
        return self._answer(bytes([0xE0 | self.selected]))

    # -- what the test reads -------------------------------------------------------
    def commands(self) -> list[bytes]:
        return [command for _lsi, command in self.record]

    def lsi_of(self, command: bytes) -> list[int]:
        return [lsi for lsi, sent in self.record if sent == bytes(command)]
