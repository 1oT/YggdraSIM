# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Proof of Receipt over SMS: the Response Packet deciphered and its checksum verified.

TS 102 225 v19 clause 5.2 (Table 4): when the Command Packet's SPI asks for a
ciphered PoR (SPI2 b5), CNTR, PCNTR, the status code, the RC/CC/DS and the
additional data are ciphered, and the RC/CC/DS covers TAR to the end of the
data. TS 31.115 v19 clause 4.4 adds the three octets of the user data header
('02' '71' '00'), RPL and RHL to the checksum; they stay in clear. A
Response Packet the card could not secure (clause 4.1 rule 4) carries no
checksum and CNTR zero, and is read as such. The OTA shell's reader
(``SCP80.transport.Transport.decode_por``) opens a PoR here when it is given
the keys, and reads the deciphered packet for the additional data (compact
or expanded); ``counter_admitted`` is the one rule by which the shell and the
platform let a PoR feed the counter store.
"""

from __future__ import annotations

from typing import Any

from SCP80.crypto import CHECKSUM_CC, CHECKSUM_DS, CHECKSUM_RC, CryptoEngine, checksum_length, compute_rc

# TS 31.115 v19 clause 4.4: UDHL, IEIa (RPI '71') and IEIDLa of a single short message.
RESPONSE_UDH = bytes.fromhex("027100")
CC_LENGTH = 8
VERIFIED = "verified"
FAILED = "failed"
UNSECURED = "unsecured"
NOT_CHECKED = "not checked"


def spi2_checksum(spi2: int) -> int:
    """SPI second octet b4-b3 (TS 102 225 v19 clause 5.1.1): 0 none, 1 RC, 2 CC, 3 DS."""
    return (spi2 >> 2) & 0x03


def spi2_ciphered(spi2: int) -> bool:
    return bool(spi2 & 0x10)


def counter_admitted(security: str | None, spi: str, status_code: str | None) -> bool:
    """Whether a PoR may feed the counter store (SCP80/counters.py), for the OTA shell and the platform alike.

    A PoR whose checksum verifies, or one asked without a checksum (SPI2
    b4-b3 '00') whose header carries none. A PoR without the checksum asked
    for is the unsecured answer of TS 102 225 v19 clause 4.1 rule 4 only when
    it reports an error, with CNTR zero, and then says nothing of the
    counter; one that reports success without it proves nothing (clause 5.2
    gives the PoR the security SPI2 asks for). A failed or unchecked one is
    never taken.
    """
    try:
        asked = spi2_checksum(bytes.fromhex(spi)[1]) != 0
    except (TypeError, ValueError, IndexError):
        return False
    if security == VERIFIED:
        return True
    if security == UNSECURED:
        return asked is False or str(status_code or "").upper() not in ("", "00")
    return False


def open_response_packet(packet: bytes, *, spi: str, kic_indicator: str, kid_indicator: str,
                         kic: str, kid: str) -> dict[str, Any]:
    """Decipher and check a Response Packet (RPL onwards, the user data header taken off).

    Returns ``security`` (verified, failed, unsecured, not checked), the
    header fields, and ``plain``: the packet with CNTR to the data in clear
    and the padding taken off, which ``Transport.decode_por`` reads.
    """
    raw = bytes(packet or b"")
    answer: dict[str, Any] = {"security": NOT_CHECKED, "plain": None, "error": None}
    if len(raw) < 13:
        answer["error"] = "Response Packet shorter than RPL, RHL, TAR, CNTR, PCNTR and status."
        return answer
    try:
        spi2 = bytes.fromhex(spi)[1]
    except (ValueError, IndexError):
        answer["error"] = f"SPI {spi!r} does not read."
        return answer
    rpl = int.from_bytes(raw[0:2], "big")
    rhl = raw[2]
    tar = raw[3:6]
    secured = raw[6:]
    answer.update({"rpl": rpl, "rhl": rhl, "tar": tar.hex().upper()})
    if rpl != len(raw) - 2:
        answer["error"] = f"RPL {rpl} does not count the {len(raw) - 2} octets after it."
        return answer
    checksum = spi2_checksum(spi2)
    # A packet whose header holds no checksum is the unsecured answer of clause 4.1 rule 4 (or a PoR asked
    # without one); its CNTR is then zero when it reports a security error.
    if rhl == 10 and (checksum != 0 or spi2_ciphered(spi2)):
        return _plain_answer(answer, raw, rhl, UNSECURED)
    if checksum == CHECKSUM_DS:
        answer["error"] = "the PoR's DS is not checked here (TS 102 225 v19 clause 5.1.1 reserves it)."
        return _plain_answer(answer, raw, rhl, NOT_CHECKED)
    try:
        cc_length = checksum_length(checksum, bytes.fromhex(kid_indicator)[0])
    except (ValueError, IndexError) as error:
        answer["error"] = f"the PoR's checksum cannot be checked: {error}"
        return _plain_answer(answer, raw, rhl, NOT_CHECKED)
    if rhl != 10 + cc_length:
        answer["error"] = f"RHL {rhl} does not fit TAR to a {cc_length}-octet checksum."
        return answer
    if spi2_ciphered(spi2):
        algorithm = CryptoEngine.get_algo_type(kic_indicator)
        block = 16 if algorithm == "AES" else 8
        if len(secured) % block:
            answer["error"] = f"the ciphered part is {len(secured)} octets, not whole {block}-octet blocks."
            return answer
        secured = CryptoEngine.decrypt_ct(algorithm, bytes.fromhex(kic), secured)
    cntr, pcntr, status = secured[0:5], secured[5], secured[6]
    cc = secured[7:7 + cc_length]
    data = secured[7 + cc_length:]
    if pcntr > len(data):
        answer["error"] = f"PCNTR {pcntr} is longer than the {len(data)} octets of data."
        return answer
    covered = RESPONSE_UDH + raw[0:3] + tar + cntr + bytes([pcntr, status]) + data
    if checksum == CHECKSUM_CC:
        expected = CryptoEngine.compute_cc(CryptoEngine.get_algo_type(kid_indicator), bytes.fromhex(kid), covered)
        answer["security"] = VERIFIED if expected[:cc_length] == cc else FAILED
    elif checksum == CHECKSUM_RC:
        # A redundancy check of clause 5.1.3.2: the CRC the KID names.
        answer["security"] = VERIFIED if compute_rc(bytes.fromhex(kid_indicator)[0], covered) == cc else FAILED
    else:
        answer["security"] = UNSECURED
    body = data[:len(data) - pcntr] if pcntr else data
    plain = tar + cntr + bytes([0, status]) + cc + body
    plain = (len(plain) + 1).to_bytes(2, "big") + bytes([rhl]) + plain
    answer.update({"cntr": cntr.hex().upper(), "pcntr": pcntr, "status_code": f"{status:02X}", "plain": plain})
    return answer


def _plain_answer(answer: dict[str, Any], raw: bytes, rhl: int, security: str) -> dict[str, Any]:
    answer.update({
        "security": security,
        "cntr": raw[6:11].hex().upper(),
        "pcntr": raw[11],
        "status_code": f"{raw[12]:02X}",
        "plain": raw,
    })
    return answer


def read_response(open_answer: dict[str, Any], command_format: str | None) -> dict[str, Any]:
    """The OTA shell's reading of the deciphered packet (status meaning, compact or expanded additional data)."""
    from SCP80.transport import Transport

    plain = open_answer.get("plain")
    if not plain:
        return {"valid": False, "error": open_answer.get("error") or "no Response Packet."}
    decoded = Transport.decode_por(RESPONSE_UDH + bytes(plain), None, command_format=command_format)
    decoded["security"] = open_answer.get("security")
    if open_answer.get("error"):
        decoded["security_error"] = open_answer["error"]
    return decoded
