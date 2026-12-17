# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""Speed the HIL bridge offers the modem in the emulated ATR.

The modem negotiates PPS with the SIMtrace2 card emulator, never with the
card in the reader, so TA1 of the ATR handed to the board only sets the
speed of the modem-to-board link. A card that offers Di = 64 draws the
modem to 8 clock cycles per bit, where ETSI TS 102 221 V18.4.0 Table 6.6
asks for rise and fall times of at most 400 ns. In some sessions at that
speed the modem's command bytes arrived corrupted and the modem reset the
SIM every few seconds; other sessions held for hours, and the cause (board,
wiring or modem) is not located. (512,32) has not looped so far. The bridge
therefore lowers a faster TA1 to a cap before the ATR reaches the board;
the card keeps its own speed with the reader.
"""

from __future__ import annotations

from functools import reduce

from yggdrasim_common.iso7816_speed import ta1_clocks_per_etu

ATR_START_BYTES = (0x3B, 0x3F)
# (512,32): the speed the cards that never looped on the board link offered. TS 102 221
# V18.4.0 clause 6.3.2 makes (512,8) and (512,16) mandatory for both ends,
# so a cap of 95 or 94 is always a speed the modem must accept.
DEFAULT_MODEM_MAX_TA1 = 0x96
MODEM_MAX_TA1_OFF = "off"


def atr_layout(atr: bytes) -> tuple[int, int, bool] | None:
    """Where the interface bytes end, how many historical bytes follow, and whether TCK closes the ATR.

    TS and T0, the interface bytes each TDi announces, the historical bytes T0
    counts, and TCK when a TDi indicates a protocol other than T=0. None while
    the bytes so far cannot tell.
    """
    data = bytes(atr)
    if len(data) < 2 or data[0] not in ATR_START_BYTES:
        return None
    historical = data[1] & 0x0F
    indicator = data[1] >> 4
    offset = 2
    needs_tck = False
    while True:
        interface_count = bin(indicator & 0x0F).count("1")
        if len(data) < offset + interface_count:
            return None
        offset += interface_count
        if indicator & 0x08 == 0:
            break
        td = data[offset - 1]
        if td & 0x0F != 0:
            needs_tck = True
        indicator = td >> 4
    return offset, historical, needs_tck


def parse_modem_max_ta1(text: str | int | None) -> int | None:
    """The cap as a TA1 byte, or None for "off".

    Raises ValueError for anything that is not one hex byte whose F and D
    both read.
    """
    if text is None:
        return None
    if isinstance(text, int):
        value = text
    else:
        word = str(text).strip()
        if word.lower() in (MODEM_MAX_TA1_OFF, "none"):
            return None
        if len(word) != 2:
            raise ValueError(f"modem TA1 cap {word!r}: expected one hex byte such as 96, or 'off'")
        try:
            value = int(word, 16)
        except ValueError:
            raise ValueError(f"modem TA1 cap {word!r}: not a hex byte") from None
    if ta1_clocks_per_etu(value) is None:
        raise ValueError(f"modem TA1 cap {value:02X}: F or D is RFU")
    return value


def format_modem_max_ta1(value: int | None) -> str:
    """The command-line spelling of a cap."""
    if value is None:
        return MODEM_MAX_TA1_OFF
    return f"{int(value):02X}"


def offered_atr(atr: bytes, max_ta1: int | None) -> bytes:
    """The ATR to hand the board: *atr* with TA1 lowered to *max_ta1* when TA1 asks for more speed.

    Speed is compared as F / D. TCK is recomputed when the ATR carries one.
    An ATR without TA1, with an RFU TA1, or that does not read whole is
    returned unchanged.
    """
    data = bytes(atr)
    if max_ta1 is None:
        return data
    layout = atr_layout(data)
    if layout is None:
        return data
    interface_end, historical, needs_tck = layout
    if len(data) != interface_end + historical + (1 if needs_tck else 0):
        return data
    if data[1] & 0x10 == 0:
        return data
    card_speed = ta1_clocks_per_etu(data[2])
    cap_speed = ta1_clocks_per_etu(max_ta1)
    if card_speed is None or cap_speed is None or card_speed >= cap_speed:
        return data
    capped = bytearray(data)
    capped[2] = int(max_ta1)
    if needs_tck:
        capped[-1] = reduce(lambda left, right: left ^ right, capped[1:-1], 0)
    return bytes(capped)
