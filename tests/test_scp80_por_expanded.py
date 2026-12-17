# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""A Proof of Receipt in the expanded remote format.

TS 102 226 v19 clause 5.2.2: a command sent in the expanded format (a Command
Scripting template, 'AA' definite or 'AE' indefinite, TS 101 220 v19 Table
7.18) is answered with a Response Scripting template ('AB' or 'AF'), whose
objects (Table 7.20) are the number of executed command TLV objects '80', the
R-APDUs '23' (TS 102 223 v18.3 clause 8.36: data, then SW1 SW2), the
Immediate Action Response '81', the Script Chaining Response '83' and the Bad
format TLV '90'. The compact reading (a count, then the last status, then
its data, Table 5.1) used to be applied to it, so 'AB' read as 171 commands.
"""

from __future__ import annotations

import unittest

from SCP80 import transport as scp80_transport
from SCP80.cli import OtaShell, SmartDecoder

Transport = scp80_transport.Transport
#: RHL '0A', TAR, CNTR, PCNTR, status '00'.
_HEADER = bytes.fromhex("0AB00010000000000300" "00")


def _response_packet(response_data: bytes) -> bytes:
    body = _HEADER + response_data
    return len(body).to_bytes(2, "big") + body


def _acknowledgement(response_data: bytes) -> bytes:
    """The UICC Acknowledgement of an SMS-PP ENVELOPE: RPI header, then the packet."""
    return bytes.fromhex("027100") + _response_packet(response_data)


def _decode(response_data: bytes, command_format=None) -> dict:
    return Transport.decode_por(_acknowledgement(response_data), 0x9000, command_format=command_format)


READ_DATA = bytes.fromhex("0102030405")
#: Table 5.10: '80' one executed command, then one R-APDU, padded with zeros.
DEFINITE = bytes.fromhex("AB0C" "800101" "2307") + READ_DATA + bytes.fromhex("9000") + bytes(3)
#: Table 5.10a: no count; two R-APDUs; end of content '00 00'; padding.
INDEFINITE = (
    bytes.fromhex("AF80" "23029000" "2307")
    + READ_DATA
    + bytes.fromhex("6A82" "0000")
    + bytes(2)
)


class ExpandedPor(unittest.TestCase):
    def test_definite_template(self) -> None:
        decoded = _decode(DEFINITE, "expanded")
        self.assertTrue(decoded["valid"])
        self.assertEqual(decoded["response_format"], "expanded")
        self.assertEqual(decoded["response_coding"], "definite")
        self.assertEqual(decoded["command_count"], 1)
        self.assertEqual(decoded["command_sw"], "9000")
        self.assertEqual(decoded["command_response"], READ_DATA.hex().upper())
        self.assertEqual(decoded["r_apdus"], [{"data": READ_DATA.hex().upper(), "sw": "9000"}])
        self.assertIsNone(decoded["response_data_error"])
        self.assertEqual(SmartDecoder.last_reply(decoded), (READ_DATA.hex().upper(), "9000"))

    def test_indefinite_template(self) -> None:
        decoded = _decode(INDEFINITE, "expanded")
        self.assertEqual(decoded["response_coding"], "indefinite")
        self.assertIsNone(decoded["command_count"])
        self.assertEqual(len(decoded["r_apdus"]), 2)
        self.assertEqual(decoded["command_sw"], "6A82")
        self.assertEqual(decoded["command_response"], READ_DATA.hex().upper())
        self.assertIsNone(decoded["response_data_error"])

    def test_the_response_tag_decides_when_the_command_is_not_known(self) -> None:
        for data in (DEFINITE, INDEFINITE):
            with self.subTest(tag=data[:1].hex()):
                self.assertEqual(_decode(data)["response_format"], "expanded")

    def test_a_compact_command_keeps_the_compact_reading(self) -> None:
        """Table 5.1: a count of 171 is a count, however unlikely, when the command was compact."""
        decoded = _decode(DEFINITE, "compact")
        self.assertEqual(decoded["response_format"], "compact")
        self.assertEqual(decoded["command_count"], 0xAB)

    def test_every_object_of_table_7_20(self) -> None:
        cases = {
            "80": (bytes.fromhex("AB03800102"), "command_count", 2),
            "23": (bytes.fromhex("AB0423026985"), "command_sw", "6985"),
            "81": (bytes.fromhex("AB06800101810101"), "immediate_action_response", "01"),
            "83": (bytes.fromhex("AB06800100830102"), "script_chaining_response", "02"),
            "90": (bytes.fromhex("AB06800102900101"), "bad_format", "01"),
        }
        for tag, (data, field, expected) in cases.items():
            with self.subTest(tag=tag):
                decoded = _decode(data, "expanded")
                self.assertIsNone(decoded["response_data_error"])
                self.assertEqual(decoded[field], expected)

    def test_an_r_apdu_with_a_two_octet_length(self) -> None:
        """Clause 5.2.2: for Le '00' the R-APDU's length may take more than one octet."""
        data = bytes(range(200))
        r_apdu = bytes.fromhex("2381CA") + data + bytes.fromhex("9000")
        template = bytes.fromhex("AB81D0" "800101") + r_apdu
        decoded = _decode(template, "expanded")
        self.assertIsNone(decoded["response_data_error"])
        self.assertEqual(decoded["command_response"], data.hex().upper())

    def test_unreadable_response_data_is_reported_not_guessed(self) -> None:
        cases = {
            "one octet": bytes.fromhex("AB"),
            "truncated header": bytes.fromhex("AB82"),
            "over-claiming length": bytes.fromhex("AB20800101"),
            "over-claiming object": bytes.fromhex("AB05800101230A"),
            "indefinite without end": bytes.fromhex("AF8023029000"),
            "R-APDU without status": bytes.fromhex("AB03230190"),
            "unknown object": bytes.fromhex("AB03990100"),
        }
        for name, data in cases.items():
            with self.subTest(case=name):
                decoded = _decode(data, "expanded")
                self.assertTrue(decoded["valid"])
                self.assertEqual(decoded["response_format"], "expanded")
                self.assertTrue(decoded["response_data_error"])
                self.assertIsNone(decoded["command_sw"])


    def test_no_additional_data_is_no_error(self) -> None:
        decoded = _decode(b"", "expanded")
        self.assertTrue(decoded["valid"])
        self.assertIsNone(decoded["response_data_error"])
        self.assertIsNone(decoded["command_sw"])


class CommandFormat(unittest.TestCase):
    def test_clause_5_3_reads_the_first_octet(self) -> None:
        self.assertEqual(Transport.remote_command_format("AA0A220500A40004023F00"), "expanded")
        self.assertEqual(Transport.remote_command_format("AE80220500A40004023F000000"), "expanded")
        self.assertEqual(Transport.remote_command_format("00A40004023F00"), "compact")
        self.assertEqual(Transport.remote_command_format("80E60C00"), "compact")
        self.assertIsNone(Transport.remote_command_format(""))
        self.assertIsNone(Transport.remote_command_format("01A4"))

    def test_send_hands_the_format_to_the_decoder(self) -> None:
        transport = Transport.__new__(Transport)
        transport.cfg = type("Cfg", (), {"get": staticmethod(lambda key: "reader" if key == "transport" else "1621"),
                                         "increment_counter": staticmethod(lambda: None)})()
        transport.conn = object()
        transport.active_protocol = 0
        transport._stk_bootstrap_trace = []
        transport._stk_bootstrap_trace_printed = False
        ack = _acknowledgement(bytes.fromhex("AB03800105"))
        transport.transmit = lambda apdu_hex, **kwargs: (ack, 0x9000)
        compact = transport.send_ota_sequence(["80C2000001D1"], payload_hex="00B0000000")
        self.assertEqual(compact["por_decoded"]["response_format"], "compact")
        expanded = transport.send_ota_sequence(["80C2000001D1"], payload_hex="AA07220500B0000000")
        self.assertEqual(expanded["por_decoded"]["response_format"], "expanded")
        self.assertEqual(expanded["por_decoded"]["command_count"], 5)


class ShellOnExpandedPayload(unittest.TestCase):
    def test_the_compact_helpers_leave_an_expanded_payload_alone(self) -> None:
        decoder = SmartDecoder.__new__(SmartDecoder)
        self.assertEqual(decoder.sniff_context("AA0A220800A40004026F07"), (None, 0))

    def test_the_por_line_does_not_count_compact_commands_in_an_expanded_payload(self) -> None:
        import contextlib
        import io

        shell = OtaShell.__new__(OtaShell)
        decoded = _decode(bytes.fromhex("AB0A800101" "2305") + bytes.fromhex("0102039000"), "expanded")
        # Three octets of '80' reading as compact commands would make "1 of N".
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink):
            shell._print_por_decoded(decoded, payload_hex="AA0A220800B0000003" + "00" * 2, verbose=True)
        self.assertIn("commands 1", sink.getvalue())
        self.assertNotIn(" of ", sink.getvalue())


if __name__ == "__main__":
    unittest.main()
