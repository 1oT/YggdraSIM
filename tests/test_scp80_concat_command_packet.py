# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""A Command Packet over concatenated short messages, as a card takes it.

TS 31.115 v19 clause 4.3: the first short message carries the concatenation
element and the Command Packet Identifier '70' in its user data header; each
later one the concatenation element alone ("The CPI, CPL and Command Header
shall not be present"). The receiver below reads each header by its UDHL and
refuses a CPI in a later segment, so a builder that wrote the CPI into every
segment fails here. The reader transport delivers the segments one ENVELOPE
each, as a modem does (TS 31.111 v19.4 clause 7.1.1.2), and reads the PoR
back whole when the card returns it over several SEND SHORT MESSAGEs
(TS 31.115 v19 clause 4.5).
"""

from __future__ import annotations

import unittest

from SCP80 import builder as scp80_builder
from SCP80 import transport as scp80_transport
from SCP80.config import ConfigManager

COMMAND_PACKET_IEI = 0x70
CONCATENATION_IEI = 0x00
#: Payload sizes whose command packets take 2, 3, 4 and 5 short messages
#: with the default triple-DES indicators.
PAYLOAD_SIZES = {150: 2, 290: 3, 420: 4, 560: 5}


class _Config:
    def __init__(self, values: dict[str, str] | None = None) -> None:
        self.values = dict(ConfigManager.DEFAULTS)
        self.values["kic"] = "0123456789ABCDEFFEDCBA9876543210"
        self.values["kid"] = "00112233445566778899AABBCCDDEEFF"
        self.values["transport"] = "reader"
        if values:
            self.values.update(values)
        self.increments = 0

    def get(self, key: str) -> str:
        return str(self.values.get(key, ""))

    def get_int(self, key: str) -> int:
        return int(self.values.get(key, "0"), 10)

    def increment_counter(self) -> None:
        self.increments += 1


def _tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    tag = data[offset]
    length = data[offset + 1]
    start = offset + 2
    if length == 0x81:
        length = data[offset + 2]
        start = offset + 3
    end = start + length
    if end > len(data):
        raise ValueError("TLV runs past its container")
    return tag, data[start:end], end


def _envelope_tp_ud(apdu_hex: str) -> bytes:
    """TP-UD of the SMS-DELIVER inside one ENVELOPE (SMS-PP DOWNLOAD)."""
    apdu = bytes.fromhex(apdu_hex)
    if apdu[1] != 0xC2 or len(apdu) != 5 + apdu[4]:
        raise ValueError("not a short ENVELOPE")
    tag, d1, _ = _tlv(apdu, 5)
    if tag != 0xD1:
        raise ValueError("not an SMS-PP download")
    offset = 0
    while offset < len(d1):
        tag, value, offset = _tlv(d1, offset)
        if tag == 0x8B:
            tpdu = value
            break
    else:
        raise ValueError("no SMS TPDU")
    if not tpdu[0] & 0x40:
        raise ValueError("TP-UDHI not set")
    # TP-MTI, TP-OA of five semi-octets, TP-PID, TP-DCS, TP-SCTS, TP-UDL.
    tp_udl = tpdu[15]
    tp_ud = tpdu[16:]
    if len(tp_ud) != tp_udl:
        raise ValueError("TP-UDL disagrees with the user data")
    return tp_ud


def _header_elements(tp_ud: bytes) -> tuple[list[tuple[int, bytes]], bytes]:
    udhl = tp_ud[0]
    offset = 1
    elements: list[tuple[int, bytes]] = []
    while offset < 1 + udhl:
        iei, iedl = tp_ud[offset], tp_ud[offset + 1]
        elements.append((iei, tp_ud[offset + 2 : offset + 2 + iedl]))
        offset += 2 + iedl
    if offset != 1 + udhl:
        raise ValueError("UDHL disagrees with the elements")
    return elements, tp_ud[1 + udhl :]


def _card_reassembles(envelopes: list[str]) -> bytes:
    """Rebuild the Command Packet as a receiver held to clause 4.3 does."""
    parts: dict[int, bytes] = {}
    announced = None
    for envelope in envelopes:
        tp_ud = _envelope_tp_ud(envelope)
        if len(tp_ud) > 140:
            raise ValueError("a short message carries at most 140 octets")
        elements, data = _header_elements(tp_ud)
        concatenation = [value for iei, value in elements if iei == CONCATENATION_IEI]
        if len(concatenation) != 1 or len(concatenation[0]) != 3:
            raise ValueError("every segment carries one concatenation element")
        reference, total, sequence = concatenation[0]
        if announced is None:
            announced = (reference, total)
        if (reference, total) != announced:
            raise ValueError("segments of two messages")
        has_cpi = any(iei == COMMAND_PACKET_IEI for iei, _ in elements)
        if sequence == 1 and not has_cpi:
            raise ValueError("the first segment lacks the CPI")
        if sequence != 1 and has_cpi:
            raise ValueError(f"segment {sequence} carries a CPI")
        parts[sequence] = data
    assert announced is not None
    if sorted(parts) != list(range(1, announced[1] + 1)):
        raise ValueError("segments missing")
    packet = b"".join(parts[index] for index in sorted(parts))
    if int.from_bytes(packet[0:2], "big") != len(packet) - 2:
        raise ValueError("CPL disagrees with the reassembled packet")
    return packet


class ConcatenatedCommandPacket(unittest.TestCase):
    def test_the_cpi_is_in_the_first_segment_only(self) -> None:
        for size, segments in PAYLOAD_SIZES.items():
            with self.subTest(payload=size):
                config = _Config({"payload": "AA" * size})
                plan = scp80_builder.OtaPacketBuilder(config).build_plan()
                self.assertEqual(len(plan.apdus), segments)
                envelopes = [apdu.apdu_hex for apdu in plan.apdus]
                self.assertEqual(_card_reassembles(envelopes), plan.block_0348)
                first, _ = _header_elements(_envelope_tp_ud(envelopes[0]))
                self.assertEqual(
                    _envelope_tp_ud(envelopes[0])[0:8],
                    bytes([0x07, 0x00, 0x03, plan.apdus[0].concat_ref, segments, 1, 0x70, 0x00]),
                )
                for index, envelope in enumerate(envelopes[1:], start=2):
                    self.assertEqual(
                        _envelope_tp_ud(envelope)[0:6],
                        bytes([0x05, 0x00, 0x03, plan.apdus[0].concat_ref, segments, index]),
                    )

    def test_every_segment_but_the_last_is_full(self) -> None:
        config = _Config({"payload": "AA" * 420})
        plan = scp80_builder.OtaPacketBuilder(config).build_plan()
        for apdu in plan.apdus[:-1]:
            self.assertEqual(apdu.tp_ud_length, 140)

    def test_the_estimate_agrees_with_the_plan(self) -> None:
        builder_cls = scp80_builder.OtaPacketBuilder
        for size in range(90, 700, 7):
            with self.subTest(payload=size):
                plan = builder_cls(_Config({"payload": "AA" * size})).build_plan()
                self.assertEqual(builder_cls.estimate_segment_count(size, plan.cipher_mode), len(plan.apdus))

    def test_a_reader_gets_the_segments_as_a_modem_delivers_them(self) -> None:
        from SCP80.cli import OtaShell
        from yggdrasim_common.gui_server.actions import scp80 as scp80_actions

        config = _Config({"payload": "AA" * 290})
        plan = scp80_builder.OtaPacketBuilder(config).build_plan()
        segments = [apdu.apdu_hex for apdu in plan.apdus]
        self.assertEqual(plan.reader_apdus, segments)
        shell = OtaShell.__new__(OtaShell)
        shell.config = config
        self.assertEqual(shell._plan_apdu_list_for_transport(plan), segments)
        self.assertEqual(scp80_actions._plan_apdu_list_for_transport(plan, config), segments)

    def test_the_reassembled_envelope_stays_an_explicit_choice(self) -> None:
        config = _Config({"payload": "AA" * 150, "reader_concat": "reassembled"})
        plan = scp80_builder.OtaPacketBuilder(config).build_plan()
        self.assertEqual(len(plan.apdus), 2)
        self.assertEqual(len(plan.reader_apdus), 1)
        # One SMS-DELIVER whose single-message header '02 70 00' leads the
        # whole packet.
        self.assertIn("027000" + plan.block_0348.hex().upper(), plan.reader_apdus[0])


def _send_short_message(user_data: bytes) -> bytes:
    tpdu = bytes.fromhex("410005811250F300F6") + bytes([len(user_data)]) + user_data
    body = bytes.fromhex("8103011300" "82028183" "0500" "86028001") + b"\x8b"
    body += (bytes([0x81, len(tpdu)]) if len(tpdu) > 0x7F else bytes([len(tpdu)])) + tpdu
    return b"\xd0" + (bytes([0x81, len(body)]) if len(body) > 0x7F else bytes([len(body)])) + body


#: RPL, RHL '0A', TAR, CNTR, PCNTR, status '00', then one command's '9000'
#: and 200 octets of its data: too long for one SMS-SUBMIT.
_RESPONSE_BODY = bytes.fromhex("0AB000000000000001000001" "9000") + bytes(range(200))
RESPONSE_PACKET = len(_RESPONSE_BODY).to_bytes(2, "big") + _RESPONSE_BODY


def _por_segments() -> list[bytes]:
    first = bytes.fromhex("0700034102017100") + RESPONSE_PACKET[:120]
    second = bytes.fromhex("0500034102 02".replace(" ", "")) + RESPONSE_PACKET[120:]
    return [_send_short_message(first), _send_short_message(second)]


class ConcatenatedSendAndPor(unittest.TestCase):
    def _run(self, size: int) -> tuple[dict, list[str], list[str]]:
        config = _Config({"payload": "AA" * size, "spi": "1621"})
        plan = scp80_builder.OtaPacketBuilder(config).build_plan()
        transport = scp80_transport.Transport.__new__(scp80_transport.Transport)
        transport.cfg = config
        transport.conn = object()
        transport.active_protocol = 0
        transport._stk_bootstrap_trace = []
        transport._stk_bootstrap_trace_printed = False
        segments = plan.reader_apdus
        por = _por_segments()
        calls: list[str] = []
        answers: list[tuple[bytes, int]] = [(b"", 0x9000)] * (len(segments) - 1)
        # The last segment completes the packet: the PoR comes as two SEND
        # SHORT MESSAGEs, each fetched and answered with TERMINAL RESPONSE.
        answers += [
            (b"", 0x9100 | len(por[0])),
            (por[0], 0x9000),
            (b"", 0x9100 | len(por[1])),
            (por[1], 0x9000),
            (b"", 0x9000),
        ]

        def fake_transmit(apdu_hex: str, **kwargs):
            del kwargs
            calls.append(apdu_hex)
            return answers.pop(0) if answers else (b"", 0x9000)

        transport.transmit = fake_transmit
        result = transport.send_ota_sequence(segments)
        return result, calls, [apdu.apdu_hex for apdu in plan.apdus]

    def test_two_to_five_segments_reach_the_card_and_the_por_comes_back_whole(self) -> None:
        for size, segments in PAYLOAD_SIZES.items():
            with self.subTest(payload=size):
                result, calls, planned = self._run(size)
                envelopes = [call for call in calls if call[2:4] == "C2"]
                self.assertEqual(envelopes, planned)
                self.assertEqual(len(envelopes), segments)
                _card_reassembles(envelopes)
                self.assertIsNone(result["error"])
                self.assertTrue(result["delivered"])
                decoded = result["por_decoded"]
                self.assertTrue(decoded["valid"])
                self.assertEqual(decoded["sms_segments"], 2)
                self.assertEqual(decoded["response_packet"], RESPONSE_PACKET.hex().upper())
                self.assertEqual(decoded["command_sw"], "9000")


if __name__ == "__main__":
    unittest.main()
