# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""Transmission factors F and D coded in TA1 of an ATR.

ETSI TS 102 221 V18.4.0 clause 6.3.2 has the UICC give F and D in TA1 and
makes (372,1), (512,8) and (512,16) mandatory; the remaining codings come
from ISO/IEC 7816-3, which the specification library does not carry. A
nibble missing from these tables is RFU there and reads as unknown.
"""

from __future__ import annotations

# Fi nibble -> (F, maximum clock frequency in MHz).
FI_TABLE: dict[int, tuple[int, float]] = {
    0x1: (372, 5),
    0x2: (558, 6),
    0x3: (744, 8),
    0x4: (1116, 12),
    0x5: (1488, 16),
    0x6: (1860, 20),
    0x9: (512, 5),
    0xA: (768, 7.5),
    0xB: (1024, 10),
    0xC: (1536, 15),
    0xD: (2048, 20),
}

# Di nibble -> D.
DI_TABLE: dict[int, int] = {
    0x1: 1,
    0x2: 2,
    0x3: 4,
    0x4: 8,
    0x5: 16,
    0x6: 32,
    0x7: 64,
    0x8: 12,
    0x9: 20,
}


def ta1_clocks_per_etu(ta1: int) -> float | None:
    """F / D for a TA1 value (clock cycles per elementary time unit), or None for an RFU nibble."""
    value = int(ta1)
    if value < 0 or value > 0xFF:
        return None
    fi_entry = FI_TABLE.get((value >> 4) & 0x0F)
    di = DI_TABLE.get(value & 0x0F)
    if fi_entry is None or di is None:
        return None
    return fi_entry[0] / di
