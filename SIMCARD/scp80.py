# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.


"""The simulated card's Receiving Entity for secured packets in SMS-PP (ENVELOPE 'D1').

An SMS-DELIVER is read field by field (TS 23.040 v19 clause 9.2.2.1), its
user data header element by element: a single short message carries the
Command Packet Identifier '70', a concatenated Command Packet the
concatenation element in every segment and the CPI in the first only (TS
31.115 v19 clauses 4.2, 4.3). The Command Packet is unpacked by its SPI (TS
102 225 v19 clause 5.1): ciphering, and a CC or a redundancy check (CRC 16
or CRC 32, clause 5.1.3.2) verified; a DS, reserved in clause 5.1.1, makes
the header one the card cannot interpret. Over SMS-PP only a CC
authenticates the sender, and a packet that asks for a Proof of Receipt
from a sender not authenticated is discarded (TS 31.115 v19 clause 4.2).
The TAR is held against the card's own (its OTA TAR, the RFM instances and
the toolkit parameters of the enabled profile's domains and applications):
an authenticated packet to another is answered '09' (TAR unknown, Table 5).
Then the counter (clause 5.1.4), and the secured data run as TS 102 226 v19
clause 5.3 detects it: compact (clause 5.1) or expanded ('AA' or 'AE',
clause 5.2). The Response Packet (clause 5.2, TS 31.115 v19 clauses 4.4,
4.5) goes back as the SPI asks: in the ENVELOPE's response data
(SMS-DELIVER-REPORT) or in SEND SHORT MESSAGE commands (SMS-SUBMIT),
concatenated when it does not fit one.

The simulated card holds one key set for every TAR, so it authenticates a
packet before it looks at the TAR and can answer '09' secured; a card whose
keys belong to the receiving application (an external card OS does) finds no key for an
unknown TAR and sends nothing.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Callable
from dataclasses import dataclass

from SIMCARD.state import SimCardState
from SIMCARD.utils import read_tlv, split_apdu_sequence, tlv

_LOGGER = logging.getLogger(__name__)

ApduResult = tuple[bytes, int, int]
TransmitFn = Callable[[bytes], ApduResult]

_GET_RESPONSE_MAX_ROUNDS = 64

# TS 31.115 v19 clause 4.2 and 4.4: CPI '70' and RPI '71', each with a null IED.
_CPI = 0x70
_RPI = 0x71
# TS 23.040 v19 clause 9.2.3.24.1 and 9.2.3.24.8: concatenation, 8-bit and 16-bit reference.
_CONCAT_8 = 0x00
_CONCAT_16 = 0x08
# TS 23.040 v19 clause 3.1: a short message carries up to 140 octets of user data.
_MAX_TP_UD = 140
# TS 31.111 v19.4 clause 7.1.1.2: the UICC Acknowledgement holds at most 128 octets.
_MAX_ACKNOWLEDGEMENT = 128
# One concatenated Command Packet is reassembled at a time; TS 23.040 caps a
# series at 255 segments of 140 octets.
_MAX_SEGMENTS = 255
# TS 102 225 v19 clause 5.1: SPI (2), KIc, KID, TAR (3), CNTR (5), PCNTR.
_HEADER_FIXED = 13
# The cryptographic checksum is 8 octets for both the triple DES and the AES
# CMAC of SCP80.crypto (TS 102 225 v19 clause 5.1.3.1).
_CC_LENGTH = 8
_COUNTER_MAX = (1 << 40) - 1

# TS 102 225 v19 Table 5 and TS 31.115 v19 clause 7.
STATUS_OK = 0x00
STATUS_CNTR_LOW = 0x02
STATUS_CNTR_HIGH = 0x03
STATUS_CNTR_BLOCKED = 0x04
STATUS_SECURITY_UNIDENTIFIED = 0x06
STATUS_TAR_UNKNOWN = 0x09
STATUS_SUBMIT_FOLLOWS = 0x0B

# TS 101 220 v19 Tables 7.18 to 7.20 (TS 102 226 v19 Annex A): the Command
# and Response Scripting templates and the TLVs inside them.
_COMMAND_DEFINITE = 0xAA
_COMMAND_INDEFINITE = 0xAE
_RESPONSE_DEFINITE = 0xAB
_RESPONSE_INDEFINITE = 0xAF
_C_APDU = 0x22
_R_APDU = 0x23
_IMMEDIATE_ACTION = 0x81
_ERROR_ACTION = 0x82
_SCRIPT_CHAINING = 0x83
_EXECUTED_COUNT = 0x80
_BAD_FORMAT = 0x90
# TS 102 226 v19 Table 5.12: the error types of a Bad format TLV.
_BAD_UNKNOWN_TAG = 0x01
_BAD_WRONG_LENGTH = 0x02
_BAD_NO_LENGTH = 0x03

# TS 102 226 v19 clause 4 item 3: an error (SW1) halts the command string;
# warnings and procedure bytes do not.
_CONTINUING_SW1 = frozenset({0x90, 0x91, 0x92, 0x61, 0x62, 0x63, 0x9F})


class _Discard(Exception):
    """A Command Packet that the Receiving Entity drops with no Response Packet (TS 102 225 v19 clause 4.1)."""


@dataclass
class _ShortMessage:
    originating_address: bytes
    pid: int
    dcs: int
    elements: list[tuple[int, bytes]]
    data: bytes


@dataclass
class _CommandHeader:
    spi1: int
    spi2: int
    kic: int
    kid: int
    tar: bytes
    cntr: bytes


class Scp80Logic:
    """TS 102 225 secured packets carried inside SMS-PP (ENVELOPE D1)."""

    def __init__(self, state: SimCardState, transmit: TransmitFn, *, follow_environment: bool = False) -> None:
        self.state = state
        self._transmit = transmit
        # The process's card reads YGGDRASIM_SIM_OTA_LOW_COUNTER_06 at each
        # packet; a private engine keeps to its own state.
        self._follow_environment = follow_environment
        self._concat_asm_key: tuple[int, int, bytes] | None = None
        self._concat_asm_parts: dict[int, bytes] = {}
        self._concat_first: _ShortMessage | None = None

    def handle_envelope(self, payload: bytes) -> ApduResult:
        """ENVELOPE (SMS-PP DOWNLOAD), 3GPP TS 31.111 v19.4 clause 7.1.1.2: (UICC Acknowledgement, SW1, SW2).

        '91 xx' when the Response Packet waits in SEND SHORT MESSAGE; '90 00'
        with no data for a segment that is not the last, for a packet without
        a PoR and for one the Receiving Entity discards.
        """
        self.state.ota_count += 1
        try:
            address, tpdu = self._d1_fields(bytes(payload or b""))
            message = self._sms_deliver(tpdu)
            packet, first = self._command_packet(message)
            if packet is None:
                return b"", 0x90, 0x00
            return self._process(packet, first, address)
        except _Discard as reason:
            _LOGGER.warning("scp80: secured short message discarded, no PoR: %s", reason)
            return b"", 0x90, 0x00

    # -- transport -----------------------------------------------------

    @staticmethod
    def _d1_fields(envelope: bytes) -> tuple[bytes, bytes]:
        """The address object (TS 102 223 v18.3 clause 8.1) and the SMS TPDU (clause 8.13) of a 'D1'."""
        try:
            tag, value, _raw, end = read_tlv(envelope, 0)
        except ValueError as error:
            raise _Discard(f"ENVELOPE does not read: {error}") from error
        if tag != b"\xD1" or end != len(envelope):
            raise _Discard("ENVELOPE is not one SMS-PP download 'D1'")
        address = b""
        tpdu = None
        offset = 0
        while offset < len(value):
            try:
                inner_tag, inner, raw, offset = read_tlv(value, offset)
            except ValueError as error:
                raise _Discard(f"ENVELOPE object does not read: {error}") from error
            # Comprehension-required bit either way (TS 102 223 v18.3 clause 7.1).
            if len(inner_tag) == 1 and inner_tag[0] & 0x7F == 0x06 and len(address) == 0:
                address = raw
            elif len(inner_tag) == 1 and inner_tag[0] & 0x7F == 0x0B and tpdu is None:
                tpdu = inner
        if tpdu is None:
            raise _Discard("ENVELOPE carries no SMS TPDU '8B'")
        return address, tpdu

    @staticmethod
    def _sms_deliver(tpdu: bytes) -> _ShortMessage:
        """The fields of an SMS-DELIVER, TS 23.040 v19 clause 9.2.2.1, with its user data header split."""
        if len(tpdu) < 2:
            raise _Discard("SMS TPDU shorter than an SMS-DELIVER")
        first = tpdu[0]
        if first & 0x03 != 0x00:
            raise _Discard(f"SMS TPDU is not an SMS-DELIVER (TP-MTI {first & 0x03})")
        # TP-OA: length in semi-octets, type of address, then the digits.
        address_end = 3 + (tpdu[1] + 1) // 2
        cursor = address_end
        if cursor + 2 + 7 + 1 > len(tpdu):
            raise _Discard("SMS-DELIVER ends before its TP-UDL")
        originating = tpdu[1:address_end]
        pid, dcs = tpdu[cursor], tpdu[cursor + 1]
        cursor += 2 + 7
        udl = tpdu[cursor]
        user_data = tpdu[cursor + 1:]
        # TS 31.115 v19 clause 4.1: binary (8 bit) data and the UDHI set.
        if _dcs_alphabet(dcs) != "8bit":
            raise _Discard(f"TP-DCS {dcs:02X} does not say 8-bit data")
        if udl != len(user_data):
            raise _Discard(f"TP-UDL {udl} disagrees with the {len(user_data)} octets of user data")
        if first & 0x40 == 0:
            raise _Discard("TP-UDHI is not set: no user data header")
        split = _user_data_header(user_data)
        if split is None:
            raise _Discard("the user data header does not read")
        elements, data = split
        return _ShortMessage(originating, pid, dcs, elements, data)

    def _command_packet(self, message: _ShortMessage) -> tuple[bytes | None, _ShortMessage]:
        """The whole Command Packet, or None while a concatenated one waits for segments."""
        has_cpi = any(iei == _CPI for iei, _ in message.elements)
        concat = _concatenation(message.elements)
        if concat is None:
            self._reset_sms_reassembly()
            if has_cpi is False:
                raise _Discard("no Command Packet Identifier '70' in the user data header")
            return message.data, message
        reference, total, sequence = concat
        key = (reference, total, message.originating_address)
        if self._concat_asm_key != key:
            self._reset_sms_reassembly()
            self._concat_asm_key = key
        if total > _MAX_SEGMENTS:
            raise _Discard(f"a series of {total} segments")
        self._concat_asm_parts[sequence] = message.data
        if sequence == 1:
            # TS 31.115 v19 clause 4.3: the CPI is in the first segment; a later one's is ignored.
            if has_cpi is False:
                self._reset_sms_reassembly()
                raise _Discard("segment 1 of a concatenated message carries no CPI '70'")
            self._concat_first = message
        if len(self._concat_asm_parts) < total or self._concat_first is None:
            return None, message
        packet = b"".join(self._concat_asm_parts[number] for number in range(1, total + 1))
        first = self._concat_first
        self._reset_sms_reassembly()
        return packet, first

    def _reset_sms_reassembly(self) -> None:
        self._concat_asm_key = None
        self._concat_asm_parts.clear()
        self._concat_first = None

    # -- secured packet ------------------------------------------------

    def _process(self, packet: bytes, message: _ShortMessage, address: bytes) -> ApduResult:
        header, data, authenticated = self._unpack(packet)
        if header.tar.hex().upper() not in self.held_tars():
            # Nothing is run and the counter stays (clause 5.1.4 moves it
            # only for a packet taken).
            status = STATUS_TAR_UNKNOWN
        else:
            status = self._check_counter(header)
        response_data = b""
        if status == STATUS_OK:
            response_data = self._run_secured_data(data)
        unsecured = False
        if status == STATUS_CNTR_LOW and self.low_counter_unsecured_06():
            # The answer a card gives when it cannot secure the PoR as SPI2
            # asks (clause 4.1 rule 4): '06' in clear, CNTR zero, no CC.
            status, unsecured = STATUS_SECURITY_UNIDENTIFIED, True
        por_mode = header.spi2 & 0x03
        if por_mode == 0 or (por_mode == 2 and status == STATUS_OK):
            return b"", 0x90, 0x00
        response = self._response_packet(header, status, response_data, authenticated, unsecured=unsecured)
        if header.spi2 & 0x20:
            self._queue_submit(response, header, message, address)
            return b"", 0x91, len(self.state.pending_fetch_queue[0])
        # SMS-DELIVER-REPORT: the UICC Acknowledgement is the TP-UD, RPI first.
        acknowledgement = bytes([0x02, _RPI, 0x00]) + response
        if len(acknowledgement) <= _MAX_ACKNOWLEDGEMENT:
            return acknowledgement, 0x90, 0x00
        # TS 31.115 v19 clause 4.1: a Response Packet with no additional data
        # and status '0B' in the report, the whole one by SMS-SUBMIT after it.
        short = self._response_packet(header, STATUS_SUBMIT_FOLLOWS, b"", authenticated, unsecured=unsecured)
        self._queue_submit(response, header, message, address)
        return bytes([0x02, _RPI, 0x00]) + short, 0x90, 0x00

    def _unpack(self, packet: bytes) -> tuple[_CommandHeader, bytes, bool]:
        """Header, Secured Data without padding, and whether a CC authenticated the sender (TS 102 225 v19 clause 5.1)."""
        if len(packet) < 3 + _HEADER_FIXED:
            raise _Discard("Command Packet shorter than its fixed header")
        cpl = int.from_bytes(packet[0:2], "big")
        if cpl != len(packet) - 2:
            raise _Discard(f"CPL {cpl} disagrees with the {len(packet) - 2} octets behind it")
        chl = packet[2]
        if chl < _HEADER_FIXED or 3 + chl > len(packet):
            raise _Discard(f"CHL {chl} does not fit the Command Packet")
        spi1, spi2, kic, kid = packet[3], packet[4], packet[5], packet[6]
        tar = packet[7:10]
        integrity = spi1 & 0x03
        ciphered = bool(spi1 & 0x04)
        check_length = chl - _HEADER_FIXED
        # Clause 4.1 rule 5: an inconsistent Command Header is discarded.
        if integrity == 0 and check_length != 0:
            raise _Discard("the SPI asks for no RC/CC/DS, the CHL has room for one")
        if integrity == 2 and check_length != _CC_LENGTH:
            raise _Discard(f"a CC of {check_length} octets; this Receiving Entity computes {_CC_LENGTH}")
        if integrity == 3:
            # Clause 5.1.1 reserves b2-b1 '11' for a DS and codes no KID for
            # it: a header the card cannot interpret (clause 4.1 rule 5).
            raise _Discard("SPI1 asks for a digital signature, reserved in TS 102 225 v19 clause 5.1.1")
        if integrity == 1:
            from SCP80.crypto import rc_length

            try:
                expected_length = rc_length(kid)
            except ValueError as error:
                raise _Discard(f"a redundancy check the KID does not name: {error}") from error
            if check_length != expected_length:
                raise _Discard(f"an RC of {check_length} octets where the KID names {expected_length}")
        if spi2 & 0x03 == 3 or (spi2 >> 2) & 0x03 == 3:
            raise _Discard("the SPI's second octet holds a reserved value")
        # TS 31.115 v19 clause 4.2: a sender that asks for a PoR is
        # authenticated or gets nothing; only a CC authenticates. Checked
        # before anything is opened, so nothing of the packet is processed.
        if spi2 & 0x03 != 0 and integrity != 2:
            raise _Discard("a PoR is asked by a sender no CC authenticates (TS 31.115 v19 clause 4.2)")
        secured = packet[10:]
        k_enc = bytes(self.state.scp80_security.key_enc)
        k_mac = bytes(self.state.scp80_security.key_mac)
        if ciphered:
            cipher = _algorithm(kic)
            block = 16 if cipher == "AES" else 8
            if len(secured) == 0 or len(secured) % block != 0:
                raise _Discard(f"ciphered part of {len(secured)} octets is no multiple of {block}")
            from SCP80.crypto import CryptoEngine

            secured = CryptoEngine.decrypt_ct(cipher, k_enc, secured)
        cntr, pcntr = secured[0:5], secured[5]
        check = secured[6:6 + check_length]
        padded = secured[6 + check_length:]
        authenticated = False
        if integrity == 2:
            from SCP80.crypto import CryptoEngine

            # TS 31.115 v19 clause 4.2: CPL and CHL are in the checksum.
            mac_input = packet[0:10] + cntr + bytes([pcntr]) + padded
            if CryptoEngine.compute_cc(_algorithm(kid), k_mac, mac_input) != check:
                raise _Discard("RC/CC/DS failed: the sender is not authenticated")
            authenticated = True
        elif integrity == 1:
            from SCP80.crypto import compute_rc

            # Over the same octets as a CC (TS 31.115 v19 clause 4.2); it
            # proves the packet whole, not who sent it. A failed one asked
            # for no PoR (checked above), so it is discarded (clause 4.1 rule 2).
            if compute_rc(kid, packet[0:10] + cntr + bytes([pcntr]) + padded) != check:
                raise _Discard("the redundancy check fails")
        if pcntr > len(padded):
            raise _Discard(f"PCNTR {pcntr} exceeds the {len(padded)} octets of secured data")
        # TS 102 225 v19 clause 5.1.1, the rules for the Response Packet: the
        # PoR's RC/CC is the command's, and a ciphered PoR needs an
        # authenticated, ciphered command; otherwise as a sender that cannot be
        # authenticated (clause 4.1 rule 4), which on SMS sends nothing.
        por_integrity = (spi2 >> 2) & 0x03
        if por_integrity != 0 and por_integrity != integrity:
            raise _Discard("the SPI asks for a PoR checksum other than the command's")
        if spi2 & 0x10 and (authenticated is False or ciphered is False):
            raise _Discard("a ciphered PoR is asked for a command that was not authenticated and ciphered")
        data = padded[: len(padded) - pcntr]
        header = _CommandHeader(spi1, spi2, kic, kid, bytes(tar), bytes(cntr))
        return header, data, authenticated

    def _check_counter(self, header: _CommandHeader) -> int:
        """TS 102 225 v19 clause 5.1.4: the counter against the one the Receiving Entity holds."""
        mode = (header.spi1 >> 3) & 0x03
        if mode in (0, 1):
            return STATUS_OK
        stored = int(self.state.scp80_security.counter)
        received = int.from_bytes(header.cntr, "big")
        if stored >= _COUNTER_MAX:
            return STATUS_CNTR_BLOCKED
        if received <= stored:
            return STATUS_CNTR_LOW
        if mode == 3 and received != stored + 1:
            return STATUS_CNTR_HIGH
        self.state.scp80_security.counter = received
        return STATUS_OK

    def low_counter_unsecured_06(self) -> bool:
        """Whether a low counter draws the unsecured '06' instead of Table 5's '02' (CNTR low)."""
        if self.state.scp80_security.low_counter_unsecured_06:
            return True
        if not self._follow_environment:
            return False
        value = str(os.environ.get("YGGDRASIM_SIM_OTA_LOW_COUNTER_06", "") or "").strip().lower()
        return value in ("1", "true", "yes", "on")

    def held_tars(self) -> set[str]:
        """The TARs this card answers: its OTA TAR, the enabled profile's RFM instances and toolkit TARs.

        TS 102 226 v19 clause 8.2.1.3.2.7 gives an application's TAR Value(s)
        in its UICC toolkit parameters; TCA SAIP v3.4.1 clause 8.8 gives an
        RFM instance's TAR list.
        """
        tars = {str(self.state.scp80_security.tar or "").replace(" ", "").upper()}
        for instance in self.state.rfm_instances:
            tars.update(bytes(tar).hex().upper() for tar in instance.tar_list)
        enabled = next((entry for entry in self.state.profiles if entry.state == "enabled"), None)
        image = getattr(enabled, "profile_image", None)
        if image is not None:
            from SCP80.counters import toolkit_parameter_tars

            for instance in image.rfm_instances:
                tars.update(bytes(tar).hex().upper() for tar in instance.tar_list)
            for holder in list(image.security_domains) + list(image.application_instances):
                tars.update(toolkit_parameter_tars(holder.uicc_toolkit_parameters))
        tars.discard("")
        return tars

    def _run_secured_data(self, data: bytes) -> bytes:
        """The application data run as TS 102 226 v19 clause 5.3 detects its format.

        b2-b1 of the first octet '00' is the compact format (a CLA on the
        basic channel); otherwise the first octet is the tag of an expanded
        Command Scripting template, and one that is not 'AA' or 'AE' is an
        unknown tag (Table 5.12).
        """
        if len(data) == 0 or data[0] & 0x03 == 0:
            return self._run_command_string(data)
        return self._run_expanded(data)

    def _run_expanded(self, data: bytes) -> bytes:
        """An expanded command script, TS 102 226 v19 clause 5.2: the Response Scripting template of Table 5.10 or 5.10a.

        C-APDUs run in order; a C-APDU whose status is an error ends the
        script. The R-APDU of every C-APDU goes into an indefinite template;
        a definite one carries those with Le and the last one run (Table
        5.10). Immediate Action, Error Action and Script Chaining TLVs are
        counted and not acted on. An unknown tag or a length that does not
        read ends the script with a Bad format TLV, counted (Table 5.12).
        """
        indefinite = data[0] == _COMMAND_INDEFINITE
        body = b""
        bad = None
        if data[0] == _COMMAND_DEFINITE:
            length = _ber_length(data, 1)
            if length is None:
                bad = _BAD_NO_LENGTH
            elif length[0] + length[1] > len(data):
                bad = _BAD_WRONG_LENGTH
            else:
                body = data[length[0]:length[0] + length[1]]
        elif indefinite:
            if data[1:2] != b"\x80":
                bad = _BAD_NO_LENGTH
            else:
                body = data[2:]
        else:
            bad = _BAD_UNKNOWN_TAG
        executed = 0
        answers: list[tuple[bytes, bool]] = []
        offset = 0
        while bad is None and offset < len(body):
            tag = body[offset]
            if indefinite and body[offset:offset + 2] == b"\x00\x00":
                break
            length = _ber_length(body, offset + 1)
            if length is None:
                bad = _BAD_NO_LENGTH
                executed += 1
                break
            start, size = length
            if start + size > len(body):
                bad = _BAD_WRONG_LENGTH
                executed += 1
                break
            value = body[start:start + size]
            offset = start + size
            executed += 1
            if tag & 0x7F == _C_APDU:
                if size < 4:
                    bad = _BAD_WRONG_LENGTH
                    break
                answer, has_le = self._run_c_apdu(value)
                answers.append((answer, has_le))
                if answer[-2] not in _CONTINUING_SW1 or answer[-2:] == b"\x62\xF1":
                    break
            elif tag not in (_IMMEDIATE_ACTION, _ERROR_ACTION, _SCRIPT_CHAINING):
                bad = _BAD_UNKNOWN_TAG
                break
        objects = b""
        for index, (answer, has_le) in enumerate(answers):
            if indefinite or has_le or index == len(answers) - 1:
                objects += tlv(bytes([_R_APDU]), answer)
        if bad is not None:
            objects += tlv(bytes([_BAD_FORMAT]), bytes([bad]))
        if indefinite:
            return bytes([_RESPONSE_INDEFINITE, 0x80]) + objects + b"\x00\x00"
        count = executed.to_bytes(max(1, (executed.bit_length() + 7) // 8), "big")
        if count[0] & 0x80:
            count = b"\x00" + count
        return tlv(bytes([_RESPONSE_DEFINITE]), tlv(bytes([_EXECUTED_COUNT]), count) + objects)

    def _run_c_apdu(self, c_apdu: bytes) -> tuple[bytes, bool]:
        """One C-APDU of the expanded format (TS 102 223 v18.3 clause 8.35): its R-APDU, and whether it had an Le.

        Le '00' asks for everything the command has (TS 102 226 v19 clause
        5.2.1.1): a '61 xx' is fetched by GET RESPONSE and a '6C xx' sent again
        with that Le.
        """
        header = bytes(c_apdu[:4])
        rest = bytes(c_apdu[4:])
        has_le = False
        if len(rest) == 1:
            has_le = True
        elif len(rest) > 1 and len(rest) == 1 + rest[0] + 1:
            has_le = True
        answer = self._transmit_with_get_response_chain(bytes(c_apdu))
        if answer[-2] == 0x6C and has_le:
            answer = self._transmit_with_get_response_chain(header + rest[:-1] + answer[-1:])
        return answer, has_le

    def _run_command_string(self, data: bytes) -> bytes:
        """Compact remote command string, TS 102 226 v19 clause 5.1: Table 5.1 of the last command run."""
        try:
            commands = split_apdu_sequence(data)
        except (ValueError, IndexError) as error:
            raise _Discard(f"the command string does not read: {error}") from error
        executed = 0
        last = b"\x6F\x00"
        for command in commands:
            answer = self._transmit_with_get_response_chain(command)
            executed += 1
            last = answer
            if answer[-2] not in _CONTINUING_SW1:
                break
        if executed == 0:
            return b""
        # Table 5.1: the count, the status of the last command, then its data.
        return bytes([executed & 0xFF]) + last[-2:] + last[:-2]

    def _response_packet(self, header: _CommandHeader, status: int, data: bytes, authenticated: bool,
                         *, unsecured: bool = False) -> bytes:
        """RPL, RHL, TAR, CNTR, PCNTR, status, RC/CC/DS, additional data (TS 102 225 v19 clause 5.2, Table 3).

        ``unsecured``: in clear with CNTR zero and no checksum, whatever SPI2 asks.
        """
        por_integrity = (header.spi2 >> 2) & 0x03
        ciphered = bool(header.spi2 & 0x10) and not unsecured
        check_length = _CC_LENGTH if por_integrity == 2 and authenticated and not unsecured else 0
        cipher = _algorithm(header.kic)
        block = 16 if cipher == "AES" else 8
        pcntr = 0
        if ciphered:
            pcntr = (-(5 + 1 + 1 + check_length + len(data))) % block
        padded = bytes(data) + bytes(pcntr)
        rhl = 3 + 5 + 1 + 1 + check_length
        rpl = 1 + rhl + len(padded)
        head = rpl.to_bytes(2, "big") + bytes([rhl]) + header.tar
        body = (bytes(5) if unsecured else header.cntr) + bytes([pcntr, status])
        check = b""
        if check_length:
            from SCP80.crypto import CryptoEngine

            # TS 31.115 v19 clauses 4.4 and 4.5: '02 71 00', RPL and RHL are in the checksum.
            mac_input = bytes([0x02, _RPI, 0x00]) + head + body + padded
            check = CryptoEngine.compute_cc(_algorithm(header.kid), bytes(self.state.scp80_security.key_mac), mac_input)
        secured = body + check + padded
        if ciphered:
            from SCP80.crypto import CryptoEngine

            secured = CryptoEngine.encrypt_ct(cipher, bytes(self.state.scp80_security.key_enc), secured)
        return head + secured

    def _queue_submit(self, response: bytes, header: _CommandHeader, message: _ShortMessage, address: bytes) -> None:
        """One SEND SHORT MESSAGE per SMS-SUBMIT of the Response Packet (TS 31.115 v19 clauses 4.4, 4.5)."""
        single = bytes([0x02, _RPI, 0x00]) + response
        if len(single) <= _MAX_TP_UD:
            user_data = [single]
        else:
            # First segment: concatenation element and RPI (UDHL '07'); later: the element alone (UDHL '05').
            reference = header.cntr[-1]
            first_room = _MAX_TP_UD - 8
            later_room = _MAX_TP_UD - 6
            parts = [response[:first_room]]
            rest = response[first_room:]
            while rest:
                parts.append(rest[:later_room])
                rest = rest[later_room:]
            total = len(parts)
            user_data = [bytes([0x07, _CONCAT_8, 0x03, reference, total, 1, _RPI, 0x00]) + parts[0]]
            for number, part in enumerate(parts[1:], start=2):
                user_data.append(bytes([0x05, _CONCAT_8, 0x03, reference, total, number]) + part)
        for tp_ud in user_data:
            # SMS-SUBMIT, TS 23.040 v19 clause 9.2.2.2: UDHI set, no validity
            # period, TP-MR 0, to the address the command came from, with its
            # TP-PID and TP-DCS.
            submit = (
                bytes([0x41, 0x00])
                + message.originating_address
                + bytes([message.pid, message.dcs, len(tp_ud)])
                + tp_ud
            )
            # TS 102 223 v18.3 clause 6.6.9: command details (SEND SHORT
            # MESSAGE, packing not required), UICC to network, a null alpha
            # identifier, the service centre address of the ENVELOPE, the TPDU.
            body = (
                bytes.fromhex("810301130082028183") + bytes.fromhex("0500") + address
                + tlv(b"\x8B", submit)
            )
            self.state.pending_fetch_queue.append(tlv(b"\xD0", body))

    def _transmit_with_get_response_chain(self, apdu: bytes) -> bytes:
        apdu_b = bytes(apdu or b"")
        data, sw1, sw2 = self._transmit(apdu_b)
        out = bytes(data or b"")
        rounds = 0
        while int(sw1) == 0x61:
            rounds += 1
            if rounds > _GET_RESPONSE_MAX_ROUNDS:
                raise RuntimeError("GET RESPONSE chain exceeded configured maximum")
            le_byte = int(sw2) & 0xFF
            if le_byte == 0:
                le_byte = 256
            gr_le = min(le_byte, 256)
            if gr_le == 256:
                encoded_le = 0x00
            else:
                encoded_le = gr_le & 0xFF
            cla = apdu_b[0] & 0xFF if len(apdu_b) > 0 else 0x00
            gr_cmd = bytes([cla, 0xC0, 0x00, 0x00, encoded_le])
            chunk, sw1, sw2 = self._transmit(gr_cmd)
            out += bytes(chunk or b"")
        out += bytes((int(sw1) & 0xFF, int(sw2) & 0xFF))
        return out


def _algorithm(indicator: int) -> str:
    from SCP80.crypto import CryptoEngine

    return CryptoEngine.get_algo_type(f"{indicator:02X}")


def _dcs_alphabet(dcs: int) -> str:
    """The alphabet a TP-DCS names, TS 23.038 clause 4: "7bit", "8bit", "ucs2" or "other"."""
    group = dcs >> 4
    if group <= 0x7:
        if dcs & 0x20:
            return "other"  # compressed
        return ("7bit", "8bit", "ucs2", "other")[(dcs >> 2) & 0x03]
    if group == 0xF:
        return "8bit" if dcs & 0x04 else "7bit"
    return "other"


def _user_data_header(user_data: bytes) -> tuple[list[tuple[int, bytes]], bytes] | None:
    """UDHL, then IEI, IEIDL and IED per element (TS 23.040 v19 clause 9.2.3.24); None if it does not read."""
    if len(user_data) == 0:
        return None
    end = 1 + user_data[0]
    if end > len(user_data):
        return None
    elements: list[tuple[int, bytes]] = []
    offset = 1
    while offset < end:
        if offset + 2 > end:
            return None
        start = offset + 2
        stop = start + user_data[offset + 1]
        if stop > end:
            return None
        elements.append((user_data[offset], bytes(user_data[start:stop])))
        offset = stop
    return elements, bytes(user_data[end:])


def _concatenation(elements: list[tuple[int, bytes]]) -> tuple[int, int, int] | None:
    for iei, data in elements:
        if iei == _CONCAT_8 and len(data) == 3:
            reference, total, sequence = data[0], data[1], data[2]
        elif iei == _CONCAT_16 and len(data) == 4:
            reference, total, sequence = (data[0] << 8) | data[1], data[2], data[3]
        else:
            continue
        # TS 23.040 v19 clause 9.2.3.24.1: a zero total, or a sequence of zero
        # or above the total, makes the element one to ignore.
        if total == 0 or sequence == 0 or sequence > total:
            return None
        return reference, total, sequence
    return None


def _ber_length(data: bytes, offset: int) -> tuple[int, int] | None:
    """(start of the value, its length) of the BER length at *offset* (one to three octets), or None."""
    if offset >= len(data):
        return None
    first = data[offset]
    if first < 0x80:
        return offset + 1, first
    count = first & 0x7F
    if count == 0 or count > 2 or offset + 1 + count > len(data):
        return None
    return offset + 1 + count, int.from_bytes(data[offset + 1:offset + 1 + count], "big")
