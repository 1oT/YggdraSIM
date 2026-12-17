# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Local OTA platform: remote management scripts, the SCP81 parameters and the Response Packet reader.

The expected octets are written from the clauses, not produced by the code under test.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ota_local_support import KEY_ENC, KEY_MAC, FakeOtaCard  # noqa: E402

from SCP80.ota_local import por, scripts  # noqa: E402

SCRIPT = "@chain 01\n00A40004022FE2\n@immediate 01\n00B000000A\n@error-action 0102"


def test_compact_is_the_tpdus_one_after_the_other():
    """TS 102 226 v19 clause 5.1.1: case 1 gets P3 '00', case 4 loses its Le."""
    parsed = scripts.parse_script("00A40004022FE200\n0070000000\n00B000000A")
    assert scripts.build_secured_data(parsed, "compact").hex().upper() == "00A40004022FE20070000000" "00B000000A"


def test_expanded_definite_and_indefinite():
    """TS 102 226 v19 clause 5.2.1: 'AA' with a length, or 'AE' '80' ... '00 00'; '83' first, '81', '82' in place."""
    parsed = scripts.parse_script(SCRIPT)
    body = "830101" "220700A40004022FE2" "810101" "220500B000000A" "82020102"
    assert scripts.build_secured_data(parsed, "expanded").hex().upper() == "AA1A" + body
    assert scripts.build_secured_data(parsed, "expanded-indefinite").hex().upper() == "AE80" + body + "0000"


@pytest.mark.parametrize("text, reason", [
    ("00B000000A\n00A40004022FE2", "case 2 command or GET RESPONSE may only be the last"),
    (SCRIPT, "expanded format only"),
    ("00A4", "shorter than its header"),
])
def test_compact_refusals(text, reason):
    with pytest.raises(scripts.ScriptError, match=reason):
        scripts.build_secured_data(scripts.parse_script(text), "compact")


def test_script_chaining_only_first():
    with pytest.raises(scripts.ScriptError, match="only be the first Command TLV"):
        scripts.parse_script("00A40004022FE2\n@chain 01")


def test_timer_value_is_semi_octets():
    """GP Amendment B v1.2 clause 3.8.3: '25' 03 hh mm ss as in TP-SCTS (TS 23.040 v19 clause 9.2.3.11)."""
    assert scripts.timer_value(3725).hex().upper() == "2503102050"
    assert scripts.timer_seconds(scripts.timer_value(3725)) == 3725


def test_session_parameters_trigger_and_store_data():
    """Clause 3.7 Table 3-3 ('81' { '83' { '84', '85', '86', '89' } }) and clause 3.8 (STORE DATA '85', P1 '90')."""
    parameters = scripts.SessionParameters(ras_host="192.0.2.10", ras_port=8443, psk_identity="PSKID1", kvn=0x40,
                                           kid=1, retry_counter=3, retry_delay=60, http_host="ras.example.test",
                                           uri="/ota/admin")
    objects = ("840C" "3C030220FB" "3E0521C000020A"            # RAS: TCP to port 8443, IPv4 192.0.2.10
               "850A" "06" "50534B494431" "02" "40" "01"       # PSK Identity, key KVN '40' KID '01'
               "8607" "0003" "2503001000"                      # 3 retries, 1 minute apart
               "891E" "8A10" "7261732E6578616D706C652E74657374" "8C0A" "2F6F74612F61646D696E")
    assert scripts.trigger_message(parameters).hex().upper() == "81458343" + objects
    assert scripts.store_session_parameters_apdu(parameters).hex().upper() == "80E2900045" "8543" + objects


@pytest.mark.parametrize("spi2, security", [(0x21, por.UNSECURED), (0x29, por.VERIFIED), (0x39, por.VERIFIED), (0x19, por.VERIFIED)])
def test_a_response_packet_of_the_tests_card_opens(spi2, security):
    """TS 102 225 v19 clause 5.2 and TS 31.115 v19 clause 4.4, against the tests' own card."""
    card = FakeOtaCard()
    packet, _ = card._respond(spi2, bytes.fromhex("B00120"), bytes.fromhex("0000000007"), 0x00, b"\x01\x90\x00")
    spi = bytes([0x16, spi2]).hex()
    if spi2 & 0x20:
        packet = _submit_ud(card.pending)
    assert packet[:3] == bytes.fromhex("027100")  # TS 31.115 v19 clause 4.4: the UDH, read off before the packet
    opened = por.open_response_packet(packet[3:], spi=spi, kic_indicator="12", kid_indicator="12", kic=KEY_ENC.hex(),
                                      kid=KEY_MAC.hex())
    assert opened["security"] == security
    assert opened["cntr"] == "0000000007" and opened["status_code"] == "00"


def test_a_ciphered_response_packet_with_a_wrong_checksum_fails():
    card = FakeOtaCard(tamper_por=True)
    card._respond(0x39, bytes.fromhex("B00120"), bytes.fromhex("0000000007"), 0x00, b"")
    opened = por.open_response_packet(_submit_ud(card.pending)[3:], spi="1639", kic_indicator="12", kid_indicator="12",
                                      kic=KEY_ENC.hex(), kid=KEY_MAC.hex())
    assert opened["security"] == por.FAILED


def _submit_ud(proactive: bytes) -> bytes:
    """The user data of the SMS-SUBMIT in a SEND SHORT MESSAGE (the card's own framing, read back by offset)."""
    tpdu = proactive[proactive.index(b"\x8B") + 2:]
    return tpdu[10:]
