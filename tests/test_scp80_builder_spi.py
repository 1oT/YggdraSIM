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

"""The OTA builder's Command Packet as SPI1 describes it (TS 102 225 v19 clause 5.1.1).

b3 says whether the packet is ciphered and b2-b1 whether it carries no
checksum, a redundancy check (CRC 16 or CRC 32 as the KID names, clause
5.1.3.2) or a cryptographic checksum; CHL counts the checksum it carries
(Table 1), PCNTR counts ciphering padding only, and a field the SPI leaves
unused is zero (clause 5.1). A digital signature is reserved and refused.
The CRCs are held to Annex B's examples and to zlib's CRC 32.
"""

from __future__ import annotations

import unittest
import zlib

from SCP80.builder import OtaPacketBuilder
from SCP80.config import ConfigManager
from SCP80.crypto import CryptoEngine, compute_rc, rc_length

_KEY = bytes.fromhex("0123456789ABCDEFFEDCBA9876543210")
_PAYLOAD = "00A40004023F00"


class _Config:
    def __init__(self, **values: str) -> None:
        self.values = dict(ConfigManager.DEFAULTS)
        self.values.update({
            "kic": _KEY.hex().upper(),
            "kid": _KEY.hex().upper(),
            "kic_indicator": "22",
            "kid_indicator": "22",
            "tar": "B00001",
            "cntr": "0000000007",
            "concat_sms": "ON",
        })
        self.values.update(values)

    def get(self, key: str) -> str:
        return str(self.values.get(key, ""))

    def get_int(self, key: str) -> int:
        return int(self.values.get(key, "0"), 10)


def _block(**values: str) -> bytes:
    return OtaPacketBuilder(_Config(**values)).build_plan(override_payload=_PAYLOAD).block_0348


class CrcTests(unittest.TestCase):
    def test_annex_b_examples(self) -> None:
        data = bytes.fromhex("0102030405")
        self.assertEqual(compute_rc(0x01, data), bytes.fromhex("22EC"))
        self.assertEqual(compute_rc(0x05, data), bytes.fromhex("470B99F4"))

    def test_crc32_is_zlibs(self) -> None:
        for data in (b"", b"\x00", bytes(range(200))):
            self.assertEqual(compute_rc(0x15, data), (zlib.crc32(data) & 0xFFFFFFFF).to_bytes(4, "big"))

    def test_a_kid_that_names_no_crc_is_refused(self) -> None:
        for kid in (0x00, 0x02, 0x03, 0x09, 0x0D, 0x12):
            with self.subTest(kid=f"{kid:02X}"), self.assertRaises(ValueError):
                rc_length(kid)


class CommandPacketTests(unittest.TestCase):
    def test_no_ciphering_with_a_cc_leaves_the_data_in_clear(self) -> None:
        # SPI '12 21': counter higher, no ciphering, CC; PoR by SMS-SUBMIT.
        block = _block(spi="1221")
        self.assertEqual(block[2], 0x15)
        self.assertEqual(block[5], 0x00, "KIc unused, set to zero")
        self.assertEqual(block[6], 0x22)
        self.assertEqual(block[10:15], bytes.fromhex("0000000007"))
        self.assertEqual(block[15], 0x00, "PCNTR: no ciphering, no padding")
        self.assertEqual(block[24:], bytes.fromhex(_PAYLOAD))
        expected = CryptoEngine.compute_cc("AES", _KEY, block[0:16] + block[24:])
        self.assertEqual(block[16:24], expected)
        self.assertEqual(int.from_bytes(block[0:2], "big"), len(block) - 2)

    def test_a_crc16_redundancy_check_in_clear(self) -> None:
        # SPI '11 01': counter higher, no ciphering, RC; KID '01' CRC 16.
        block = _block(spi="1101", kid_indicator="01")
        self.assertEqual(block[2], 0x0F, "CHL: 13 octets and a 2-octet CRC")
        self.assertEqual(block[3:7], bytes.fromhex("11010001"))
        self.assertEqual(block[16:18], compute_rc(0x01, block[0:16] + block[18:]))
        self.assertEqual(block[18:], bytes.fromhex(_PAYLOAD))

    def test_a_crc32_redundancy_check_ciphered(self) -> None:
        # SPI '15 21': RC, ciphering; KID '25' CRC 32. The CRC is over the
        # data in clear and ciphered with it (Table 2).
        block = _block(spi="1521", kid_indicator="25")
        self.assertEqual(block[2], 0x11)
        plain = CryptoEngine.decrypt_ct("AES", _KEY, block[10:])
        pcntr = plain[5]
        self.assertEqual(len(plain), 5 + 1 + 4 + 7 + pcntr)
        self.assertEqual(len(plain) % 16, 0)
        covered = block[0:10] + plain[0:6] + plain[10:]
        self.assertEqual(plain[6:10], (zlib.crc32(covered) & 0xFFFFFFFF).to_bytes(4, "big"))
        self.assertEqual(plain[10:len(plain) - pcntr], bytes.fromhex(_PAYLOAD))

    def test_no_checksum_and_no_ciphering(self) -> None:
        # SPI '00 00': nothing but the header, both indicators zero.
        block = _block(spi="0000")
        self.assertEqual(block[2], 0x0D)
        self.assertEqual(block[5:7], b"\x00\x00")
        self.assertEqual(block[15], 0x00)
        self.assertEqual(block[16:], bytes.fromhex(_PAYLOAD))
        self.assertEqual(len(block), 3 + 13 + 7)

    def test_ciphering_without_a_checksum_pads_for_the_cipher_only(self) -> None:
        block = _block(spi="1421")
        self.assertEqual(block[2], 0x0D)
        self.assertEqual(block[6], 0x00, "KID unused, set to zero")
        plain = CryptoEngine.decrypt_ct("AES", _KEY, block[10:])
        self.assertEqual(len(plain) % 16, 0)
        self.assertEqual(plain[5], len(plain) - 6 - 7)

    def test_the_default_spi_is_unchanged(self) -> None:
        # SPI '16 21' (the shell's default): ciphering and an 8-octet CC, as before.
        block = _block(spi="1621")
        self.assertEqual(block[2], 0x15)
        self.assertEqual(block[5:7], bytes.fromhex("2222"))
        self.assertEqual((len(block) - 10) % 16, 0)

    def test_the_sizing_helpers_follow_the_spi(self) -> None:
        for spi, kid, length, ciphered in (("1221", "22", 8, False), ("1101", "01", 2, False), ("1521", "25", 4, True)):
            with self.subTest(spi=spi):
                limit = OtaPacketBuilder.single_sms_payload_limit("AES", checksum_length=length, ciphered=ciphered)
                for size, segments in ((limit, 1), (limit + 1, 2)):
                    plan = OtaPacketBuilder(_Config(spi=spi, kid_indicator=kid)).build_plan(override_payload="AA" * size)
                    self.assertEqual(len(plan.apdus), segments)
                    self.assertEqual(
                        OtaPacketBuilder.estimate_segment_count(size, "AES", checksum_length=length, ciphered=ciphered),
                        segments,
                    )

    def test_a_digital_signature_is_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "digital signature"):
            _block(spi="1321")

    def test_a_redundancy_check_with_a_kid_that_names_no_crc_is_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "names no CRC"):
            _block(spi="1121", kid_indicator="22")


if __name__ == "__main__":
    unittest.main()
