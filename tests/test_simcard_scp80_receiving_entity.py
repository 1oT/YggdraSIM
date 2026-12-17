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

"""The simulated card's Receiving Entity: RC, DS, the TAR and the expanded format.

TS 102 225 v19 clause 5.1: a redundancy check (CRC 16 or CRC 32, clause
5.1.3.2) is verified and a packet whose check fails is discarded; a DS,
reserved in clause 5.1.1, is a header the card cannot interpret (clause 4.1
rule 5). TS 31.115 v19 clause 4.2: only a CC authenticates over SMS-PP, so a
packet asking for a PoR without one is discarded unprocessed. Table 5: an
authenticated packet to a TAR the card does not hold is answered '09'. TS
102 226 v19 clauses 5.2 and 5.3: 'AA' and 'AE' scripts run and are answered
with the Response Scripting templates of Tables 5.10 and 5.10a, an unknown
tag or a wrong length with the Bad format TLV of Table 5.12.
"""

from __future__ import annotations

import unittest

from SCP80.builder import OtaPacketBuilder
from SCP80.config import ConfigManager
from SCP80.transport import Transport
from SIMCARD.engine import SimulatedSimCardEngine
from SIMCARD.state import (
    SimProfileApplicationInstance,
    SimProfileEntry,
    SimProfileImage,
    SimProfileRfmInstance,
    SimProfileSecurityDomain,
)

_KEY = bytes.fromhex("0123456789ABCDEFFEDCBA9876543210")
_TAR = "B00001"
_SELECT_ICCID = "00A40004022FE2"
_READ_ALL = "00B0000000"


class _Config:
    def __init__(self, **values: str) -> None:
        self.values = dict(ConfigManager.DEFAULTS)
        self.values.update({
            "kic": _KEY.hex().upper(),
            "kid": _KEY.hex().upper(),
            "kic_indicator": "22",
            "kid_indicator": "22",
            "tar": _TAR,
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


class _Connection:
    def __init__(self, engine: SimulatedSimCardEngine) -> None:
        self.engine = engine

    def transmit(self, apdu: list[int]):
        data, sw1, sw2 = self.engine.transmit(bytes(apdu))
        return list(data), sw1, sw2


def _engine() -> tuple[SimulatedSimCardEngine, list[bytes]]:
    engine = SimulatedSimCardEngine()
    engine.state.scp80_security.key_enc = _KEY
    engine.state.scp80_security.key_mac = _KEY
    engine.state.scp80_security.tar = _TAR
    seen: list[bytes] = []
    original = engine.scp80._transmit
    engine.scp80._transmit = lambda apdu: (seen.append(bytes(apdu)), original(apdu))[1]
    return engine, seen


def _plan(cfg: _Config, payload: str):
    return OtaPacketBuilder(cfg).build_plan(override_payload=payload)


def _send(engine: SimulatedSimCardEngine, cfg: _Config, payload: str) -> dict:
    transport = Transport(cfg)
    transport.conn = _Connection(engine)
    return transport.send_ota_sequence(_plan(cfg, payload).reader_apdus, payload_hex=payload)


def _envelope_only(engine: SimulatedSimCardEngine, apdu_hex: str) -> tuple[bytes, int, int]:
    return engine.transmit(bytes.fromhex(apdu_hex))


class RedundancyCheckTests(unittest.TestCase):
    def test_a_crc16_packet_without_a_por_runs(self) -> None:
        # SPI '11 00': counter higher, RC, no PoR; KID '01': CRC 16.
        engine, seen = _engine()
        plan = _plan(_Config(spi="1100", kid_indicator="01", cntr="0000000005"), _SELECT_ICCID)
        self.assertEqual(_envelope_only(engine, plan.reader_apdus[0]), (b"", 0x90, 0x00))
        self.assertEqual(seen, [bytes.fromhex(_SELECT_ICCID)])
        self.assertEqual(engine.state.scp80_security.counter, 5)

    def test_a_crc32_packet_ciphered_runs(self) -> None:
        engine, seen = _engine()
        plan = _plan(_Config(spi="1500", kid_indicator="25", cntr="0000000006"), _SELECT_ICCID)
        self.assertEqual(_envelope_only(engine, plan.reader_apdus[0]), (b"", 0x90, 0x00))
        self.assertEqual(seen, [bytes.fromhex(_SELECT_ICCID)])

    def test_a_failed_redundancy_check_runs_nothing(self) -> None:
        engine, seen = _engine()
        plan = _plan(_Config(spi="1100", kid_indicator="05", cntr="0000000007"), _SELECT_ICCID)
        apdu = bytearray.fromhex(plan.reader_apdus[0])
        apdu[-1] ^= 0x01
        self.assertEqual(engine.transmit(bytes(apdu)), (b"", 0x90, 0x00))
        self.assertEqual(seen, [])
        self.assertEqual(engine.state.scp80_security.counter, 0)

    def test_a_por_asked_without_a_cc_is_discarded_unprocessed(self) -> None:
        # TS 31.115 v19 clause 4.2: RC '11 21' and no checksum '10 21' both ask for a PoR by SMS-SUBMIT.
        for spi, kid in (("1121", "05"), ("1021", "22"), ("1421", "22")):
            with self.subTest(spi=spi):
                engine, seen = _engine()
                plan = _plan(_Config(spi=spi, kid_indicator=kid, cntr="0000000008"), _SELECT_ICCID)
                self.assertEqual(_envelope_only(engine, plan.reader_apdus[0]), (b"", 0x90, 0x00))
                self.assertEqual(seen, [])
                self.assertEqual(engine.state.pending_fetch_queue, [])

    def test_no_checksum_and_no_por_runs(self) -> None:
        engine, seen = _engine()
        plan = _plan(_Config(spi="1000", cntr="0000000009"), _SELECT_ICCID)
        self.assertEqual(_envelope_only(engine, plan.reader_apdus[0]), (b"", 0x90, 0x00))
        self.assertEqual(seen, [bytes.fromhex(_SELECT_ICCID)])

    def test_a_digital_signature_is_a_header_the_card_cannot_interpret(self) -> None:
        engine, seen = _engine()
        plan = _plan(_Config(spi="1000", cntr="000000000A"), _SELECT_ICCID)
        apdu = bytearray.fromhex(plan.reader_apdus[0])
        # SPI1 sits right after the CPL and CHL of the Command Packet.
        at = apdu.index(bytes.fromhex("1000" "0000" + _TAR))
        apdu[at] = 0x13
        self.assertEqual(engine.transmit(bytes(apdu)), (b"", 0x90, 0x00))
        self.assertEqual(seen, [])


class TarTests(unittest.TestCase):
    def test_an_unknown_tar_is_answered_09_and_runs_nothing(self) -> None:
        engine, seen = _engine()
        result = _send(engine, _Config(spi="1621", tar="B00099", cntr="0000000011"), _SELECT_ICCID)
        por = result["por_decoded"]
        self.assertEqual((por["status_code"], por["tar"], por["cntr"]), ("09", "B00099", "0000000011"))
        self.assertEqual(seen, [])
        self.assertEqual(engine.state.scp80_security.counter, 0)

    def test_an_unknown_tar_answered_secured_as_asked(self) -> None:
        # SPI '16 39': the sender is authenticated by its CC, so '09' goes back ciphered with a CC.
        engine, _ = _engine()
        cfg = _Config(spi="1639", tar="B00099", cntr="0000000012")
        transport = Transport(cfg)
        transport.conn = _Connection(engine)
        result = transport.send_ota_sequence(_plan(cfg, _SELECT_ICCID).reader_apdus, payload_hex=_SELECT_ICCID)
        por = result["por_decoded"]
        self.assertEqual((por["status_code"], por["security"]), ("09", "verified"))

    def test_the_held_tars_come_from_the_card_state(self) -> None:
        engine, _ = _engine()
        self.assertEqual(engine.scp80.held_tars(), {_TAR})
        engine.state.rfm_instances.append(SimProfileRfmInstance(tar_list=[bytes.fromhex("B00010")]))
        # UICC toolkit parameters, TS 102 226 v19 clause 8.2.1.3.2.2.1: priority, timers, text length, no
        # menu entry, channels, an empty minimum security level, then the TAR Value(s); no access domain.
        toolkit = bytes.fromhex("011000" "00" "00" "00" "06" "B20101" "B20102")
        image = SimProfileImage(
            security_domains=[SimProfileSecurityDomain(uicc_toolkit_parameters=bytes.fromhex("011000000000" "03B00120"))],
            application_instances=[SimProfileApplicationInstance(uicc_toolkit_parameters=toolkit)],
            rfm_instances=[SimProfileRfmInstance(tar_list=[bytes.fromhex("B00130")])],
        )
        for entry in engine.state.profiles:
            entry.state = "disabled"
        engine.state.profiles.append(SimProfileEntry(aid="A0000005591010FFFFFFFF8900001100",
                                                     iccid="8988201234567890123", state="enabled",
                                                     profile_image=image))
        self.assertEqual(
            engine.scp80.held_tars(),
            {_TAR, "B00010", "B00120", "B00130", "B20101", "B20102"},
        )

    def test_a_tar_of_an_rfm_instance_is_taken(self) -> None:
        engine, seen = _engine()
        engine.state.rfm_instances.append(SimProfileRfmInstance(tar_list=[bytes.fromhex("B00010")]))
        por = _send(engine, _Config(spi="1621", tar="B00010", cntr="0000000013"), _SELECT_ICCID)["por_decoded"]
        self.assertEqual(por["status_code"], "00")
        self.assertEqual(seen, [bytes.fromhex(_SELECT_ICCID)])


def _c_apdu(hex_apdu: str) -> bytes:
    apdu = bytes.fromhex(hex_apdu)
    return bytes([0x22, len(apdu)]) + apdu


class ExpandedFormatTests(unittest.TestCase):
    def _run(self, secured: bytes, cntr: str) -> tuple[dict, list[bytes]]:
        engine, seen = _engine()
        result = _send(engine, _Config(spi="1621", cntr=cntr), secured.hex().upper())
        return result["por_decoded"], seen

    def test_a_definite_script_runs_and_answers_ab(self) -> None:
        commands = _c_apdu(_SELECT_ICCID) + _c_apdu(_READ_ALL)
        por, seen = self._run(bytes([0xAA, len(commands)]) + commands, "0000000021")
        self.assertEqual(seen[0], bytes.fromhex(_SELECT_ICCID))
        self.assertEqual((por["status_code"], por["response_format"], por["response_coding"]), ("00", "expanded", "definite"))
        self.assertEqual(por["command_count"], 2)
        # Table 5.10: the SELECT has no Le and is not last, so only the READ BINARY's R-APDU is there.
        self.assertEqual(len(por["r_apdus"]), 1)
        self.assertEqual(por["r_apdus"][0]["sw"], "9000")
        self.assertEqual(len(bytes.fromhex(por["r_apdus"][0]["data"])), 10)

    def test_an_indefinite_script_answers_af_with_every_r_apdu(self) -> None:
        commands = _c_apdu(_SELECT_ICCID) + _c_apdu(_READ_ALL)
        por, _ = self._run(bytes([0xAE, 0x80]) + commands + b"\x00\x00", "0000000022")
        self.assertEqual(por["response_coding"], "indefinite")
        self.assertEqual([item["sw"] for item in por["r_apdus"]], ["9000", "9000"])

    def test_an_error_status_ends_the_script(self) -> None:
        commands = _c_apdu("00A40004026F99") + _c_apdu(_READ_ALL)
        por, seen = self._run(bytes([0xAA, len(commands)]) + commands, "0000000023")
        self.assertEqual(len(seen), 1)
        self.assertEqual((por["command_count"], por["command_sw"]), (1, "6A82"))

    def test_an_unknown_tag_is_a_bad_format_tlv_counted(self) -> None:
        commands = _c_apdu(_SELECT_ICCID) + bytes.fromhex("990100") + _c_apdu(_READ_ALL)
        por, seen = self._run(bytes([0xAA, len(commands)]) + commands, "0000000024")
        self.assertEqual(len(seen), 1)
        self.assertEqual((por["command_count"], por["bad_format"]), (2, "01"))

    def test_a_c_apdu_shorter_than_four_octets_is_a_wrong_length(self) -> None:
        commands = bytes.fromhex("2203" "00A400")
        por, seen = self._run(bytes([0xAA, len(commands)]) + commands, "0000000025")
        self.assertEqual(seen, [])
        self.assertEqual((por["command_count"], por["bad_format"]), (1, "02"))

    def test_actions_and_chaining_are_counted(self) -> None:
        commands = bytes.fromhex("830101") + bytes.fromhex("8200") + _c_apdu(_SELECT_ICCID)
        por, seen = self._run(bytes([0xAA, len(commands)]) + commands, "0000000026")
        self.assertEqual(seen, [bytes.fromhex(_SELECT_ICCID)])
        self.assertEqual((por["command_count"], por["command_sw"]), (3, "9000"))

    def test_a_compact_string_is_still_compact(self) -> None:
        por, _ = self._run(bytes.fromhex(_SELECT_ICCID + _READ_ALL), "0000000027")
        self.assertEqual((por["response_format"], por["command_count"], por["command_sw"]), ("compact", 2, "9000"))


if __name__ == "__main__":
    unittest.main()
