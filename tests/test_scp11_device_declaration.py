# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The TERMINAL CAPABILITY every ES10 session sends: one template with the LPAd and the IPAd declared.

ETSI TS 102 221 v18.4 §11.1.19.2.4 carries the two eUICC objects in template 'A9': tag '83' for
GSMA SGP.22 (v2.7 §3.4.2 Table 7: LUId, LPDd and LDSd, set together by an LPAd) and tag '84'
for GSMA SGP.32 (v1.3 §3.8.2 Table 6: the IPAd). A card session is declared once, whichever
session reaches it first, so every session site sends the same command.
"""

from __future__ import annotations

import pathlib
import re

from SCP11.shared.eim_configuration_data import TERMINAL_CAPABILITY_IPAD, TERMINAL_CAPABILITY_LPAD_IPAD
from tests.local_smdp_card_support import declares_ipad

REPO = pathlib.Path(__file__).resolve().parents[1]
# The sites that open a card session for ES10. The AddInitialEim script keeps the IPAd alone: it
# runs one IPA function and is written for a device to replay.
SESSION_SITES = (
    "SCP11/live/console.py",
    "SCP11/live/orchestrator.py",
    "SCP11/shared/ipad_declaration.py",
    "SCP03/logic/sgp22.py",
)


def _objects(template: bytes) -> dict[int, bytes]:
    found: dict[int, bytes] = {}
    at = 0
    while at < len(template):
        tag, length = template[at], template[at + 1]
        found[tag] = template[at + 2 : at + 2 + length]
        at += 2 + length
    assert at == len(template)
    return found


def test_the_declaration_is_one_template_with_both_tags() -> None:
    command = TERMINAL_CAPABILITY_LPAD_IPAD
    assert command[:4] == bytes.fromhex("80AA0000")
    assert command[4] == len(command) - 5
    data = command[5:]
    assert data[0] == 0xA9 and data[1] == len(data) - 2
    objects = _objects(data[2:])
    assert sorted(objects) == [0x81, 0x83, 0x84]
    # TS 102 221 v18.4 clause 11.1.19.2.2: extended logical channels, zero length; without it the UICC opens
    # no more than 3 logical channels besides the basic channel (clause 11.1.17.1).
    assert objects[0x81] == b""
    # SGP.22 v2.7 Table 7: b1 LUId, b2 LPDd, b3 LDSd, all three or none for an LPAd; the rest RFU.
    assert objects[0x83] == bytes([0x07])
    # SGP.32 v1.3 Table 6: b1 IPAd supported.
    assert objects[0x84] == bytes([0x01])
    assert declares_ipad(data)


def test_the_ipad_alone_is_the_script_s_and_no_session_s() -> None:
    assert _objects(TERMINAL_CAPABILITY_IPAD[7:]) == {0x84: bytes([0x01])}
    literal = re.compile(r"80AA000005A903840101", re.IGNORECASE)
    for site in SESSION_SITES:
        text = (REPO / site).read_text(encoding="utf-8")
        assert not literal.search(text), f"{site} still sends the IPAd alone"
        assert "TERMINAL_CAPABILITY_LPAD_IPAD" in text, f"{site} does not send the declaration"
