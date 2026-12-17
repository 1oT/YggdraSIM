# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""SCP80 cryptographic engine: DES/AES OTA session key derivation and MAC/ENC computation (ETSI TS 102 225 §5)."""
# -----------------------------------------------------------------------------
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
#
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
# -----------------------------------------------------------------------------

# TS 102 225 §5.1 / §5.2 cipher and CC primitives are routed through
# pySim.ota so the spec citations (DES/3DES2/3DES3/AES algorithms,
# CMAC truncation rules) live in one upstream place. The SMS-PP command
# packet ``OtaPacketBuilder`` emits (TS 31.115 §4.2 table 1: 2-octet
# CPL, null CHI, 1-octet CHL) is byte-identical to pySim's
# ``OtaDialectSms.encode_cmd`` for a cryptographic-checksum SPI and for a
# CRC 32 redundancy check; see tests/test_scp80_pysim_parity.py. The CRCs
# of a redundancy check are computed here (pySim has CRC 32 only).
from pySim.ota import (
    OtaAlgoAuthAES as _PysimAuthAES,
    OtaAlgoAuthDES3 as _PysimAuthDES3,
    OtaAlgoCryptAES as _PysimCryptAES,
    OtaAlgoCryptDES3 as _PysimCryptDES3,
    OtaKeyset as _PysimOtaKeyset,
)

if __package__:
    from .utils import Utils
else:
    from utils import Utils


def _build_pysim_otak(algo_crypt: str, algo_auth: str, key: bytes) -> "_PysimOtaKeyset":
    # pySim's OtaAlgo* classes resolve their ``enum_name`` against the
    # paired ``OtaKeyset``. We construct one keyset per call: the cost
    # is a couple of attribute writes, well below CMAC.new() / AES.new().
    return _PysimOtaKeyset(
        algo_crypt=algo_crypt,
        kic_idx=1,
        kic=key,
        algo_auth=algo_auth,
        kid_idx=1,
        kid=key,
    )


# TS 102 225 v19 clause 5.1.1, SPI first octet b2-b1: the RC/CC/DS the packet carries.
CHECKSUM_NONE = 0
CHECKSUM_RC = 1
CHECKSUM_CC = 2
CHECKSUM_DS = 3
# The 8-octet cryptographic checksum of the triple DES MAC and the AES CMAC
# (clause 5.1.3.1; pySim's ``OtaAlgoAuth*`` truncate to it).
CC_LENGTH = 8


def _crc(data: bytes, wide: bool) -> bytes:
    """CRC 16 or CRC 32 of TS 102 225 v19 clause 5.1.3.2 (ISO/IEC 13239).

    The least significant bit of each octet is the most significant term,
    the register starts at all ones and is inverted at the end, and the
    register's highest octet is the first of the field (Annex B: '01 02 03
    04 05' gives '22 EC' and '47 0B 99 F4').
    """
    width = 32 if wide else 16
    poly = 0xEDB88320 if wide else 0x8408
    mask = (1 << width) - 1
    value = mask
    for octet in bytes(data):
        value ^= octet
        for _ in range(8):
            if value & 1:
                value = (value >> 1) ^ poly
            else:
                value >>= 1
    return (value ^ mask).to_bytes(width // 8, "big")


def rc_length(kid_indicator: int) -> int:
    """Octets of the redundancy check a KID names (clause 5.1.3.2): 2 for CRC 16, 4 for CRC 32.

    b2-b1 '01' names a CRC and b4-b3 '00' CRC 16, '01' CRC 32. An algorithm
    known implicitly, a proprietary one or a reserved coding is refused:
    the sender cannot compute what it does not know.
    """
    if kid_indicator & 0x03 != 0x01:
        raise ValueError(
            f"KID {kid_indicator:02X} names no CRC (b2-b1 '01', TS 102 225 v19 clause 5.1.3.2); "
            "a redundancy check needs CRC 16 ('x1') or CRC 32 ('x5')."
        )
    algorithm = (kid_indicator >> 2) & 0x03
    if algorithm == 0:
        return 2
    if algorithm == 1:
        return 4
    raise ValueError(f"KID {kid_indicator:02X}: b4-b3 '{algorithm:02b}' is a reserved CRC (TS 102 225 v19 clause 5.1.3.2).")


def checksum_length(kind: int, kid_indicator: int) -> int:
    """Octets of the RC/CC/DS *kind* (SPI1 b2-b1 or SPI2 b4-b3) with the KID's algorithm (clauses 5.1.1, 5.1.3).

    A digital signature ('11') is reserved in clause 5.1.1 and has no KID
    coding, so none is made or checked here.
    """
    if kind == CHECKSUM_NONE:
        return 0
    if kind == CHECKSUM_RC:
        return rc_length(kid_indicator)
    if kind == CHECKSUM_CC:
        return CC_LENGTH
    raise ValueError(
        "RC/CC/DS '11' is reserved for a digital signature (TS 102 225 v19 clause 5.1.1); none is made or checked here."
    )


def compute_rc(kid_indicator: int, data: bytes) -> bytes:
    """The redundancy check a KID names over *data* (TS 102 225 v19 clause 5.1.3.2)."""
    return _crc(data, rc_length(kid_indicator) == 4)


def spi1_checksum(spi1: int) -> int:
    """SPI first octet b2-b1 (clause 5.1.1): CHECKSUM_NONE, _RC, _CC or _DS."""
    return spi1 & 0x03


def spi1_ciphered(spi1: int) -> bool:
    """SPI first octet b3 (clause 5.1.1): the Command Packet is ciphered."""
    return bool(spi1 & 0x04)


class CryptoEngine:
    @staticmethod
    def get_algo_type(byte_hex: str) -> str:
        """Map a keyset algo nibble to a cipher name string (TS 102 225 §5.2)."""
        try:
            val = int(byte_hex, 16) & 0x0F
            if val == 0x02:
                return "AES"
            if val == 0x05:
                return "3DES2"
            if val == 0x09:
                return "3DES3"
            return "3DES2"
        except Exception:
            return "3DES2"

    @staticmethod
    def describe_keyset(byte_hex: str) -> str:
        """Return a human-readable keyset description for a single algo byte (TS 102 225 §5.2)."""
        try:
            val = int(byte_hex, 16)
            algo = val & 0x0F
            keyset = (val >> 4) & 0x0F

            algo_name = "Unknown"
            if algo == 0x00:
                algo_name = "Implicit"
            elif algo == 0x01:
                algo_name = "DES"
            elif algo == 0x02:
                algo_name = "AES"
            elif algo == 0x05:
                algo_name = "3DES (2-key)"
            elif algo == 0x09:
                algo_name = "3DES (3-key)"

            return f"{byte_hex} ({algo_name}, Keyset {keyset})"
        except Exception:
            return byte_hex

    @staticmethod
    def compute_pcntr(payload_len: int, block_size: int, cc_len: int = 8) -> int:
        base_len = 5 + 1 + cc_len + payload_len
        limit = 16 if block_size == 16 else 8
        for p in range(limit):
            if (base_len + p) % block_size == 0:
                return p
        raise ValueError("PCNTR alignment failed")

    @staticmethod
    def compute_cc(algo: str, key: bytes, data: bytes) -> bytes:
        """Compute a Cryptographic Checksum over *data* using *algo* and *key* (TS 102 225 §5.1.1)."""
        # TS 102 225 §5.1.1 -- CC truncation to 8 octets is enforced by
        # pySim's ``OtaAlgoAuth*._sign``. We match the upstream rule.
        if algo == "AES":
            otak = _build_pysim_otak("aes_cbc", "aes_cmac", key)
            return _PysimAuthAES(otak)._sign(data)
        key_eff = Utils.pad_key_3des(key)
        pad_len = (-len(data)) % 8
        if pad_len:
            data += b"\x00" * pad_len
        otak = _build_pysim_otak("triple_des_cbc2", "triple_des_cbc2", key_eff)
        return _PysimAuthDES3(otak)._sign(data)

    @staticmethod
    def encrypt_ct(algo: str, key: bytes, data: bytes) -> bytes:
        """Encrypt *data* with *algo* and *key* for the OTA Ciphered Text field (TS 102 225 §5.1.2)."""
        if algo == "AES":
            pad_len = (-len(data)) % 16
            if pad_len:
                data += b"\x00" * pad_len
            otak = _build_pysim_otak("aes_cbc", "aes_cmac", key)
            return _PysimCryptAES(otak)._encrypt(data)
        key_eff = Utils.pad_key_3des(key)
        pad_len = (-len(data)) % 8
        if pad_len:
            data += b"\x00" * pad_len
        otak = _build_pysim_otak("triple_des_cbc2", "triple_des_cbc2", key_eff)
        return _PysimCryptDES3(otak)._encrypt(data)

    @staticmethod
    def decrypt_ct(algo: str, key: bytes, data: bytes) -> bytes:
        """Decrypt the OTA Ciphered Text field using *algo* and *key* (TS 102 225 §5.1.2)."""
        if algo == "AES":
            otak = _build_pysim_otak("aes_cbc", "aes_cmac", key)
            return _PysimCryptAES(otak)._decrypt(data)
        key_eff = Utils.pad_key_3des(key)
        otak = _build_pysim_otak("triple_des_cbc2", "triple_des_cbc2", key_eff)
        return _PysimCryptDES3(otak)._decrypt(data)

    @staticmethod
    def decrypt_0348_command_block(
        block: bytes,
        k_enc: bytes,
        k_mac: bytes,
    ) -> tuple[bytes, bytes, bytes]:
        """Unpack a §5.1 Command Packet built by ``OtaPacketBuilder`` / TS 102 225.

        Returns ``(inner_command_bytes, param_data, cntr_bytes)`` where
        *param_data* is SPI, KIc, KID, TAR (7 octets).
        """
        raw = bytes(block or b"")
        if len(raw) < 10:
            raise ValueError("secured packet shorter than header+cipher stub")
        header_blob = raw[0:3]
        param_data = raw[3:10]
        ct = raw[10:]
        kic_b = param_data[2]
        kid_b = param_data[3]
        cipher_mode = CryptoEngine.get_algo_type(f"{kic_b:02X}")
        mac_mode = CryptoEngine.get_algo_type(f"{kid_b:02X}")
        pt = CryptoEngine.decrypt_ct(cipher_mode, k_enc, ct)
        if len(pt) < 14:
            raise ValueError("decrypted payload shorter than CNTR+PCNTR+CC")
        cntr_bytes = pt[0:5]
        pcntr = pt[5] & 0xFF
        if pcntr < 0 or pcntr > 15:
            raise ValueError("invalid PCNTR")
        cc_recv = pt[6:14]
        secured_tail = pt[14:]
        if len(secured_tail) < pcntr:
            raise ValueError("truncated secured application data")
        payload_padded = secured_tail
        inner = payload_padded[:-pcntr] if pcntr else payload_padded
        mac_input = (
            header_blob + param_data + cntr_bytes + bytes([pcntr]) + payload_padded
        )
        cc_calc = CryptoEngine.compute_cc(mac_mode, k_mac, mac_input)
        if cc_calc != cc_recv:
            raise ValueError("secured packet cryptographic checksum mismatch")
        return inner, param_data, cntr_bytes

    @staticmethod
    def build_0348_response_block(
        response_plain: bytes,
        *,
        param_data: bytes,
        cntr_bytes: bytes,
        k_enc: bytes,
        k_mac: bytes,
    ) -> bytes:
        """Build a §5.2 Response Packet using the same shell layout as ``OtaPacketBuilder``."""
        body = bytes(response_plain or b"")
        kic_b = param_data[2]
        kid_b = param_data[3]
        cipher_mode = CryptoEngine.get_algo_type(f"{kic_b:02X}")
        mac_mode = CryptoEngine.get_algo_type(f"{kid_b:02X}")
        block_size = 16 if cipher_mode == "AES" else 8
        # TS 23.048 table 8: on SMS-PP the RPI is the UDH element IEIa='71',
        # not a body octet, and the SM opens with RPL over two octets
        # followed by a null RHI and a one-octet RHL.
        chl_byte = b"\x15"
        pcntr = CryptoEngine.compute_pcntr(len(body), block_size, 8)
        body_padded = body + b"\x00" * pcntr
        ct_len = 5 + 1 + 8 + len(body_padded)
        cpl_val = len(chl_byte) + len(param_data) + ct_len
        header_blob = cpl_val.to_bytes(2, "big") + chl_byte
        mac_input = header_blob + param_data + cntr_bytes + bytes([pcntr]) + body_padded
        cc = CryptoEngine.compute_cc(mac_mode, k_mac, mac_input)
        enc_input = cntr_bytes + bytes([pcntr]) + cc + body_padded
        ct = CryptoEngine.encrypt_ct(cipher_mode, k_enc, enc_input)
        return header_blob + param_data + ct
