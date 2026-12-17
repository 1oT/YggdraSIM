# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Test support for the Local OTA platform: a receiving entity that shares no code with ``SCP80``.

``FakeOtaCard`` answers TERMINAL PROFILE, the ICCID read and SMS-PP ENVELOPEs
(TS 31.111 v19.4 clause 7.1.1.2) the way a card does: it puts concatenated
short messages together (TS 31.115 v19 clause 4.3), opens the Command Packet
with AES-CBC and AES-CMAC from ``cryptography`` (TS 102 225 v19 clauses 5.1,
B.2), holds the counter per TAR (clause 5.1.1), runs a compact or expanded
script (TS 102 226 v19 clause 5) against a few files, and answers the
Response Packet (TS 102 225 v19 clause 5.2, TS 31.115 v19 clause 4.4) in the
ENVELOPE's response data or by SEND SHORT MESSAGE, as SPI2 b6 asks.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from cryptography.hazmat.primitives import cmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

EID = "89049032123451234512345678901235"
ICCID = "89882012345678901230"
KEY_ENC = bytes(range(16))
KEY_MAC = bytes(range(16, 32))
TAR_RFM = bytes.fromhex("B00120")
TAR_RAM = bytes.fromhex("000000")


def aes_cbc(key: bytes, data: bytes, *, decrypt: bool = False) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(bytes(16)))
    worker = cipher.decryptor() if decrypt else cipher.encryptor()
    return worker.update(data) + worker.finalize()


def aes_cmac8(key: bytes, data: bytes) -> bytes:
    mac = cmac.CMAC(algorithms.AES(key))
    mac.update(data)
    return mac.finalize()[:8]


def _ber(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    if length < 0x100:
        return bytes([0x81, length])
    return bytes([0x82]) + length.to_bytes(2, "big")


def _tlvs(data: bytes) -> list[tuple[int, bytes]]:
    out = []
    at = 0
    while at < len(data):
        tag = data[at]
        length = data[at + 1]
        at += 2
        if length == 0x81:
            length = data[at]
            at += 1
        elif length == 0x82:
            length = int.from_bytes(data[at:at + 2], "big")
            at += 2
        out.append((tag, data[at:at + length]))
        at += length
    return out


def iccid_bytes(digits: str) -> bytes:
    swapped = "".join(digits[i + 1] + digits[i] for i in range(0, len(digits), 2))
    return bytes.fromhex(swapped)


@dataclass
class FakeOtaCard:
    eid: str = EID
    iccid: str = ICCID
    key_enc: bytes = KEY_ENC
    key_mac: bytes = KEY_MAC
    counters: dict[bytes, int] = field(default_factory=dict)
    parts: dict[int, bytes] = field(default_factory=dict)
    pending: bytes = b""
    selected: str = "3F00"
    files: dict[str, bytes] = field(default_factory=dict)
    envelopes: int = 0
    scripts_run: list[list[bytes]] = field(default_factory=list)
    tamper_por: bool = False
    # Answer success without the checksum SPI2 asks for (a PoR that cannot be relied on).
    strip_por_security: bool = False
    # Answer with this CNTR instead of the command's.
    echo_cntr: bytes = b""
    # Answer a low counter as a card that cannot secure the PoR as SPI2 asks: the general '06' (Unidentified
    # security error) in clear, CNTR zero (TS 102 225 v19 clause 4.1 rule 4), where '02' would be.
    low_counter_unsecured_06: bool = False

    def __post_init__(self) -> None:
        self.files.setdefault("2FE2", iccid_bytes(self.iccid))
        self.files.setdefault("6F07", bytes.fromhex("080910100000000010"))

    # pyscard's CardConnection surface the Transport reads.
    def transmit(self, apdu: list[int]) -> tuple[list[int], int, int]:
        data, sw = self._answer(bytes(apdu))
        return list(data), sw >> 8, sw & 0xFF

    def getProtocol(self) -> int:
        return 0

    def disconnect(self) -> None:
        return None

    def _answer(self, apdu: bytes) -> tuple[bytes, int]:
        cla, ins = apdu[0], apdu[1]
        if ins == 0x10 and cla == 0x80:
            return b"", 0x9000
        if ins == 0x70:
            return b"", 0x6D00
        if ins == 0xC2:
            self.envelopes += 1
            return self._envelope(apdu[5:5 + apdu[4]])
        if ins == 0x12:
            body, self.pending = self.pending, b""
            return body, 0x9000
        if ins == 0x14:
            return b"", 0x9000
        return self._command(apdu)

    def _command(self, apdu: bytes) -> tuple[bytes, int]:
        ins = apdu[1]
        if ins == 0xA4:
            fid = apdu[5:5 + apdu[4]].hex().upper()
            if fid in ("3F00", "7FFF") or fid in self.files:
                self.selected = fid
                return b"", 0x9000
            return b"", 0x6A82
        if ins == 0xB0:
            content = self.files.get(self.selected, b"")
            le = apdu[4] if len(apdu) > 4 else 0
            return (content if le == 0 else content[:le]), 0x9000
        if ins == 0xD6:
            if self.selected not in self.files:
                return b"", 0x6986
            offset = (apdu[2] << 8) | apdu[3]
            data = apdu[5:5 + apdu[4]]
            content = bytearray(self.files[self.selected])
            content[offset:offset + len(data)] = data
            self.files[self.selected] = bytes(content)
            return b"", 0x9000
        if ins == 0xCA:
            return bytes.fromhex("6603730100"), 0x9000
        return b"", 0x6D00

    def _envelope(self, value: bytes) -> tuple[bytes, int]:
        objects = {tag & 0x7F: item for tag, item in _tlvs(value[_ber_skip(value):])}
        tpdu = objects[0x0B]
        # SMS-DELIVER: first octet, TP-OA, PID, DCS, SCTS (7), UDL, UD.
        oa_digits = tpdu[1]
        at = 3 + (oa_digits + 1) // 2
        ud = tpdu[at + 2 + 7 + 1:]
        udh = ud[1:1 + ud[0]]
        body = ud[1 + ud[0]:]
        elements = _tlvs(udh)
        concat = next((v for t, v in elements if t == 0x00), None)
        if concat is not None:
            reference, total, number = concat
            self.parts[number] = body
            if len(self.parts) < total:
                return b"", 0x9000
            body = b"".join(self.parts[n] for n in range(1, total + 1))
            self.parts = {}
        return self._command_packet(body)

    def _command_packet(self, packet: bytes) -> tuple[bytes, int]:
        head = packet[:3]
        spi1, spi2 = packet[3], packet[4]  # KIc and KID (packet[5], packet[6]): the one AES key pair it holds
        tar = packet[7:10]
        plain = aes_cbc(self.key_enc, packet[10:], decrypt=True)
        cntr, pcntr, cc = plain[0:5], plain[5], plain[6:14]
        secured = plain[14:]
        if aes_cmac8(self.key_mac, head + packet[3:10] + cntr + bytes([pcntr]) + secured) != cc:
            return self._respond(spi2, tar, bytes(5), 0x01, b"", secure=False)
        message = secured[:len(secured) - pcntr] if pcntr else secured
        value = int.from_bytes(cntr, "big")
        mode = (spi1 >> 3) & 0x03
        held = self.counters.get(tar, 0)
        if (mode == 2 and value <= held) or (mode == 3 and value != held + 1):
            if value <= held and self.low_counter_unsecured_06:
                return self._respond(spi2, tar, bytes(5), 0x06, b"", secure=False)
            return self._respond(spi2, tar, cntr, 0x02 if value <= held else 0x03, b"")
        self.counters[tar] = value
        if message[:1] == b"\x81":
            return self._respond(spi2, tar, cntr, 0x00, b"")
        if message[:1] in (b"\xAA", b"\xAE"):
            return self._respond(spi2, tar, cntr, 0x00, self._expanded(message))
        return self._respond(spi2, tar, cntr, 0x00, self._compact(message))

    def _compact(self, message: bytes) -> bytes:
        commands = []
        at = 0
        while at < len(message):
            length = message[at + 4] if message[at + 1] not in (0xB0, 0xB2, 0xC0, 0xCA) else 0
            commands.append(message[at:at + 5 + length])
            at += 5 + length
        self.scripts_run.append(commands)
        count, data, sw = 0, b"", 0x9000
        for command in commands:
            data, sw = self._command(command)
            count += 1
            if sw >> 8 not in (0x90, 0x91, 0x61, 0x62, 0x63):
                break
        return bytes([count]) + sw.to_bytes(2, "big") + data

    def _expanded(self, message: bytes) -> bytes:
        if message[0] == 0xAE:
            body = message[2:message.rindex(b"\x00\x00")] if message.endswith(b"\x00\x00") else message[2:]
        else:
            body = _tlvs(message)[0][1]
        commands = [value for tag, value in _tlvs(body) if tag == 0x22]
        self.scripts_run.append(commands)
        count, out = 0, b""
        for command in commands:
            data, sw = self._command(command)
            count += 1
            out += bytes([0x23]) + _ber(len(data) + 2) + data + sw.to_bytes(2, "big")
            if sw >> 8 not in (0x90, 0x91, 0x61, 0x62, 0x63):
                break
        if message[0] == 0xAE:
            # TS 102 226 v19 Table 5.10a: R-APDUs between '80' and '00 00', no count.
            return bytes([0xAF, 0x80]) + out + bytes(2)
        inner = bytes([0x80, 0x01, count]) + out
        return bytes([0xAB]) + _ber(len(inner)) + inner

    def _respond(self, spi2: int, tar: bytes, cntr: bytes, status: int, data: bytes,
                 *, secure: bool = True) -> tuple[bytes, int]:
        if spi2 & 0x03 == 0:
            return b"", 0x9000
        if self.strip_por_security:
            secure = False
        if self.echo_cntr:
            cntr = self.echo_cntr
        checksum = (spi2 >> 2) & 0x03 == 2 and secure
        cipher = bool(spi2 & 0x10) and secure
        length = 8 if checksum else 0
        pad = (-(5 + 1 + 1 + length + len(data))) % 16 if cipher else 0
        rhl = 10 + length
        rpl = 1 + rhl + len(data) + pad
        udh = bytes([0x02, 0x71, 0x00])
        head = rpl.to_bytes(2, "big") + bytes([rhl]) + tar
        middle = cntr + bytes([pad, status])
        tail = data + bytes(pad)
        cc = aes_cmac8(self.key_mac, udh + head + middle + tail) if checksum else b""
        if self.tamper_por and cc:
            cc = bytes([cc[0] ^ 1]) + cc[1:]
        body = middle + cc + tail
        if cipher:
            body = aes_cbc(self.key_enc, body)
        response = udh + head + body
        if spi2 & 0x20:
            tpdu = bytes([0x41, 0x00, 0x05, 0x81, 0x12, 0x50, 0xF3, 0x7F, 0xF6, len(response)]) + response
            objects = (bytes.fromhex("8103011300" "82028183" "8500") + bytes([0x8B]) + _ber(len(tpdu)) + tpdu)
            self.pending = bytes([0xD0]) + _ber(len(objects)) + objects
            return b"", 0x9100 | len(self.pending)
        return response, 0x9000


def _ber_skip(value: bytes) -> int:
    """Offset of the first object in an ENVELOPE's data (after 'D1' and its length)."""
    if value[1] == 0x81:
        return 3
    if value[1] == 0x82:
        return 4
    return 2
