# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.

"""The OTA shell's PoR deciphered and verified before it is read, and the counter store fed only from one that holds.

Under SPI2 b5 the CNTR, PCNTR, status, checksum and data of a Response
Packet are ciphertext, and a checksum sits between the status and the data
(TS 102 225 v19 clause 5.2 Table 4; TS 31.115 v19 clauses 4.4 and 4.5, the
checksum over '02 71 00', RPL and RHL). SGP.02 v4.3 clause 2.4.3 asks for
SPI2 '39'. The PoRs come from ``tests/ota_local_support.FakeOtaCard``
(AES from ``cryptography``, no code of ``SCP80``) and, concatenated over two
SEND SHORT MESSAGEs, from the simulated card.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ota_local_support import EID, ICCID, KEY_ENC, KEY_MAC, FakeOtaCard, iccid_bytes  # noqa: E402

from SCP80.builder import OtaPacketBuilder  # noqa: E402
from SCP80.config import ConfigManager  # noqa: E402
from SCP80.counters import keyset_ref  # noqa: E402
from SCP80.transport import Transport  # noqa: E402

READ_ICCID = "00A40004022FE2" "00B000000A"


@pytest.fixture(autouse=True)
def _demo_keys_quiet(monkeypatch):
    monkeypatch.setenv("YGGDRASIM_ALLOW_DEMO_KEYS", "1")


class _Config:
    def __init__(self, **values: str) -> None:
        self.values = dict(ConfigManager.DEFAULTS)
        self.values.update({
            "kic": KEY_ENC.hex().upper(),
            "kid": KEY_MAC.hex().upper(),
            "kic_indicator": "12",
            "kid_indicator": "12",
            "tar": "B00120",
            "cntr": "0000000001",
            "transport": "reader",
            "concat_sms": "ON",
            "reader_concat": "segments",
        })
        self.values.update(values)

    def get(self, key: str) -> str:
        return str(self.values.get(key, ""))

    def get_int(self, key: str) -> int:
        return int(self.values.get(key, "0"), 10)

    def increment_counter(self) -> None:
        return None


def _send(card, cfg, payload: str = READ_ICCID) -> dict:
    plan = OtaPacketBuilder(cfg).build_plan(override_payload=payload)
    transport = Transport(cfg)
    transport.conn = card
    return transport.send_ota_sequence(plan.reader_apdus, payload_hex=payload)


@pytest.mark.parametrize("spi", ["1619", "1639"])
def test_a_ciphered_por_with_a_cc_is_deciphered_and_verified(spi):
    """'19': ciphered, with a CC, in the ENVELOPE's response; '39': the same by SMS-SUBMIT."""
    result = _send(FakeOtaCard(), _Config(spi=spi))
    por = result["por_decoded"]
    assert (por["status_code"], por["tar"], por["cntr"]) == ("00", "B00120", "0000000001")
    assert (por["valid"], por["security"], por["counter_admitted"]) == (True, "verified", True)
    assert (por["command_count"], por["command_sw"]) == (2, "9000")
    assert por["command_response"] == iccid_bytes(ICCID).hex().upper()


def test_without_the_keys_a_por_is_not_checked_and_not_admitted():
    card = FakeOtaCard()
    result = _send(card, _Config(spi="1619"))
    raw = bytes.fromhex(result["por"])
    plain_read = Transport.decode_por(raw, 0x9000)
    assert (plain_read["security"], plain_read["counter_admitted"]) == ("not checked", False)


def test_a_por_whose_cc_fails_is_failed_and_not_admitted():
    por = _send(FakeOtaCard(tamper_por=True), _Config(spi="1639"))["por_decoded"]
    assert (por["security"], por["counter_admitted"]) == ("failed", False)
    assert por["status_code"] == "00"


def test_success_without_the_asked_checksum_is_not_admitted():
    por = _send(FakeOtaCard(strip_por_security=True), _Config(spi="1639"))["por_decoded"]
    assert (por["security"], por["status_code"], por["counter_admitted"]) == ("unsecured", "00", False)


def test_a_por_asked_without_security_is_admitted():
    # SPI2 '21': PoR by SMS-SUBMIT, no checksum, not ciphered (the shell's default).
    por = _send(FakeOtaCard(), _Config(spi="1621"))["por_decoded"]
    assert (por["security"], por["status_code"], por["counter_admitted"]) == ("unsecured", "00", True)


@pytest.fixture()
def config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ConfigManager:
    monkeypatch.setenv("YGGDRASIM_RUNTIME_ROOT", str(tmp_path))
    manager = ConfigManager()
    for key, value in (("spi", "1639"), ("kic_indicator", "12"), ("kid_indicator", "12"), ("tar", "B00120"),
                       ("kic", KEY_ENC.hex().upper()), ("kid", KEY_MAC.hex().upper())):
        manager.set(key, value)
    manager.bind_counter({"eid": EID, "iccid": ICCID})
    return manager


def test_the_counter_store_takes_a_por_that_verifies(config):
    sent = config.get("cntr")
    por = _send(FakeOtaCard(), _Config(spi="1639", cntr=sent))["por_decoded"]
    assert config.record_response(sent, por) is None
    entry = config.counter_store().entry(EID, ICCID, keyset_ref("12", "12"), "B00120")
    assert (entry["card_cntr"], entry["status"]) == (sent, "00")


@pytest.mark.parametrize("card", [FakeOtaCard(tamper_por=True), FakeOtaCard(strip_por_security=True)])
def test_the_counter_store_takes_nothing_from_a_por_that_does_not(config, card):
    sent = config.get("cntr")
    por = _send(card, _Config(spi="1639", cntr=sent))["por_decoded"]
    line = config.record_response(sent, por)
    assert "is not logged" in line
    entry = config.counter_store().entry(EID, ICCID, keyset_ref("12", "12"), "B00120")
    assert (entry["card_cntr"], entry["status"]) == (None, None)


def test_a_concatenated_ciphered_por_from_the_simulated_card():
    """A 200-octet READ BINARY answered under SPI '16 39': two SEND SHORT MESSAGEs, deciphered whole (clause 4.5)."""
    from SIMCARD.engine import SimulatedSimCardEngine

    key = bytes.fromhex("0123456789ABCDEFFEDCBA9876543210")
    engine = SimulatedSimCardEngine()
    engine.state.scp80_security.key_enc = key
    engine.state.scp80_security.key_mac = key
    engine.state.scp80_security.tar = "B00001"
    original = engine.scp80._transmit

    def transmit(apdu: bytes):
        if bytes(apdu) == bytes.fromhex("00B0000000"):
            return bytes(range(200)), 0x90, 0x00
        return original(apdu)

    engine.scp80._transmit = transmit

    class _Connection:
        def transmit(self, apdu):
            data, sw1, sw2 = engine.transmit(bytes(apdu))
            return list(data), sw1, sw2

    cfg = _Config(spi="1639", kic=key.hex(), kid=key.hex(), kic_indicator="22", kid_indicator="22",
                  tar="B00001", cntr="0000000040")
    por = _send(_Connection(), cfg, "00A40004023F00" "00B0000000")["por_decoded"]
    assert por["sms_segments"] == 2
    assert (por["security"], por["counter_admitted"], por["status_code"]) == ("verified", True, "00")
    assert por["cntr"] == "0000000040"
    assert por["command_response"] == bytes(range(200)).hex().upper()
