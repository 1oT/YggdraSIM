# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The simulated card's SCP80 Receiving Entity against senders and readers it does not share code with.

Command Packets come from the OTA shell's builder (TS 31.115 v19 clause 4.2,
and clause 4.3 for 3 and 5 segments, one ENVELOPE per short message) and
from pySim's ``OtaDialectSms.encode_cmd``; Response Packets are read by the
OTA shell's ``Transport`` (its own PoR collection, '91 xx', FETCH and
TERMINAL RESPONSE) and by pySim's ``decode_resp``, which checks the CC over
'02 71 00', RPL and RHL and deciphers (TS 31.115 v19 clauses 4.4, 4.5; TS
102 225 v19 clause 5.2). The answers: compact additional data (TS 102 226 v19
Table 5.1), the counter rules of TS 102 225 v19 clause 5.1.4, and no
Response Packet for a sender that is not authenticated (TS 31.115 v19 clause
4.2).
"""

from __future__ import annotations

import unittest

from pySim.ota import SPI, OtaDialectSms, OtaKeyset

from SCP80.builder import OtaPacketBuilder, sms_deliver_tpdu, sms_pp_download_apdu
from SCP80.config import ConfigManager
from SCP80.transport import Transport
from SIMCARD.engine import SimulatedSimCardEngine

_KEY = bytes.fromhex("0123456789ABCDEFFEDCBA9876543210")
_SELECT_MF = "00A40004023F00"


class _Config:
    """The shell's settings from the defaults, the reader transport; nothing read from or written to the workspace."""

    def __init__(self, values: dict[str, str]) -> None:
        self.values = dict(ConfigManager.DEFAULTS)
        self.values.update({
            "kic": _KEY.hex().upper(),
            "kid": _KEY.hex().upper(),
            "kic_indicator": "22",
            "kid_indicator": "22",
            "tar": "B00001",
            "transport": "reader",
            "concat_sms": "ON",
            "reader_concat": "segments",
        })
        self.values.update(values)
        self.increments = 0

    def get(self, key: str) -> str:
        return str(self.values.get(key, ""))

    def get_int(self, key: str) -> int:
        return int(self.values.get(key, "0"), 10)

    def increment_counter(self) -> None:
        self.increments += 1


class _EngineConnection:
    """A pyscard-shaped connection onto the simulated card, so the shell's transport drives it unchanged."""

    def __init__(self, engine: SimulatedSimCardEngine) -> None:
        self.engine = engine
        self.sent: list[bytes] = []

    def transmit(self, apdu: list[int]):
        self.sent.append(bytes(apdu))
        data, sw1, sw2 = self.engine.transmit(bytes(apdu))
        return list(data), sw1, sw2


def _engine() -> SimulatedSimCardEngine:
    engine = SimulatedSimCardEngine()
    engine.state.scp80_security.key_enc = _KEY
    engine.state.scp80_security.key_mac = _KEY
    # The TAR the packets go to is the card's own (a packet to another is '09', TAR unknown).
    engine.state.scp80_security.tar = "B00001"
    return engine


def _long_read(engine: SimulatedSimCardEngine, length: int) -> None:
    """READ BINARY '00 B0 00 00 00' answers *length* octets: a response longer than the card's own EFs give."""
    original = engine.scp80._transmit

    def transmit(apdu: bytes):
        if bytes(apdu) == bytes.fromhex("00B0000000"):
            return bytes(range(length)), 0x90, 0x00
        return original(apdu)

    engine.scp80._transmit = transmit


def _send(engine: SimulatedSimCardEngine, cfg: _Config, payload: str) -> tuple[dict, _EngineConnection]:
    plan = OtaPacketBuilder(cfg).build_plan(override_payload=payload)
    transport = Transport(cfg)
    connection = _EngineConnection(engine)
    transport.conn = connection
    result = transport.send_ota_sequence(plan.reader_apdus, payload_hex=payload)
    return result, connection


def _envelope(command_packet: bytes, udh: bytes = bytes.fromhex("027000")) -> bytes:
    return sms_pp_download_apdu(sms_deliver_tpdu(udh + command_packet))


def _pysim(spi_hex: str, cntr: int):
    otak = OtaKeyset(algo_crypt="aes_cbc", kic_idx=2, kic=_KEY, algo_auth="aes_cmac", kid_idx=2, kid=_KEY, cntr=cntr)
    spi = dict(SPI.parse(bytes.fromhex(spi_hex)))
    spi.pop("_io", None)
    return otak, spi


class BuilderToShellTests(unittest.TestCase):
    def test_a_single_message_runs_and_the_shell_reads_the_por(self) -> None:
        engine = _engine()
        result, _ = _send(engine, _Config({"spi": "1621", "cntr": "0000000010"}), _SELECT_MF)

        self.assertIsNone(result["error"])
        por = result["por_decoded"]
        self.assertTrue(por["valid"])
        self.assertEqual(por["por_carrier"], "SEND SHORT MESSAGE")
        self.assertEqual((por["status_code"], por["tar"], por["cntr"]), ("00", "B00001", "0000000010"))
        self.assertTrue(por["rpl_matches"])
        # TS 102 226 v19 Table 5.1: one command, its status, then its data.
        self.assertEqual((por["command_count"], por["command_sw"]), (1, "9000"))

    def test_three_and_five_segments_one_envelope_each(self) -> None:
        for count, segments in ((40, 3), (75, 5)):
            with self.subTest(segments=segments):
                engine = _engine()
                result, _ = _send(engine, _Config({"spi": "1621", "cntr": "0000000020"}), _SELECT_MF * count)

                self.assertEqual(result["segment_count"], segments)
                self.assertIsNone(result["error"])
                # Every segment but the last is taken without an answer.
                self.assertEqual([item["sw"] for item in result["segment_results"][:-1]], ["9000"] * (segments - 1))
                por = result["por_decoded"]
                self.assertEqual((por["status_code"], por["command_count"], por["command_sw"]), ("00", count, "9000"))

    def test_a_por_by_sms_deliver_report_is_the_envelope_response(self) -> None:
        engine = _engine()
        result, _ = _send(engine, _Config({"spi": "1601", "cntr": "0000000030"}), "80F2000000")

        por = result["por_decoded"]
        self.assertEqual(por["por_carrier"], "ENVELOPE response")
        self.assertEqual((por["status_code"], por["cntr"]), ("00", "0000000030"))

    def test_a_report_too_long_says_0b_and_the_whole_por_follows_by_sms_submit(self) -> None:
        engine = _engine()
        # 140 octets of data: with the header they pass the 128 octets of a UICC Acknowledgement.
        _long_read(engine, 140)
        acknowledgements: list[bytes] = []
        original = engine.transmit

        def transmit(apdu: bytes):
            answer = original(apdu)
            if bytes(apdu)[1] == 0xC2:
                acknowledgements.append(bytes(answer[0]))
            return answer

        engine.transmit = transmit
        result, _ = _send(engine, _Config({"spi": "1601", "cntr": "0000000031"}), "00B0000000")

        self.assertEqual(Transport._acknowledgement_status(acknowledgements[0]), 0x0B)
        por = result["por_decoded"]
        self.assertEqual((por["por_carrier"], por["status_code"]), ("SEND SHORT MESSAGE", "00"))
        self.assertEqual(por["command_response"], bytes(range(140)).hex().upper())


    def test_a_long_por_is_concatenated_over_several_send_short_messages(self) -> None:
        engine = _engine()
        _long_read(engine, 200)
        result, connection = _send(engine, _Config({"spi": "1621", "cntr": "0000000040"}), _SELECT_MF + "00B0000000")

        por = result["por_decoded"]
        self.assertEqual(por.get("sms_segments"), 2)
        self.assertEqual((por["status_code"], por["command_count"]), ("00", 2))
        self.assertEqual(por["command_response"], bytes(range(200)).hex().upper())
        self.assertEqual(sum(1 for apdu in connection.sent if apdu[1] == 0x12), por["sms_segments"])


class PysimTests(unittest.TestCase):
    def test_a_ciphered_por_with_cc_reads_with_pysim(self) -> None:
        # SPI '16 39': ciphered command with CC, counter higher; PoR with CC, ciphered, by SMS-SUBMIT.
        otak, spi = _pysim("1639", 0x51)
        packet = OtaDialectSms().encode_cmd(otak, bytes.fromhex("B00001"), spi, bytes.fromhex(_SELECT_MF))
        engine = _engine()

        _data, sw1, sw2 = engine.transmit(_envelope(packet))

        self.assertEqual(sw1, 0x91)
        fetched, _, _ = engine.transmit(bytes([0x80, 0x12, 0x00, 0x00, sw2]))
        tpdu = Transport._proactive_sms_tpdu(bytes(fetched))
        tp_ud = Transport._sms_tpdu_user_data(tpdu)
        response, compact = OtaDialectSms().decode_resp(otak, spi, tp_ud)
        self.assertEqual(str(response["response_status"]), "por_ok")
        self.assertEqual(bytes(response["tar"]), bytes.fromhex("B00001"))
        self.assertEqual(response["cntr"], (0x51).to_bytes(5, "big"))
        self.assertEqual(compact["number_of_commands"], 1)
        self.assertEqual(str(compact["last_status_word"]), "9000")

    def test_a_ciphered_por_with_cc_in_the_report(self) -> None:
        # SPI '16 19': ciphered command with CC, counter higher; PoR with CC, ciphered, in the SMS-DELIVER-REPORT.
        otak, spi = _pysim("1619", 0x52)
        packet = OtaDialectSms().encode_cmd(otak, bytes.fromhex("B00001"), spi, bytes.fromhex("80F2000000"))
        data, sw1, sw2 = _engine().transmit(_envelope(packet))

        self.assertEqual((sw1, sw2), (0x90, 0x00))
        response, compact = OtaDialectSms().decode_resp(otak, spi, bytes(data))
        self.assertEqual(str(response["response_status"]), "por_ok")
        self.assertEqual(str(compact["last_status_word"]), "9000")


class SecurityTests(unittest.TestCase):
    def _packet(self, cntr: int, spi: str = "1621") -> bytes:
        otak, spi_fields = _pysim(spi, cntr)
        return OtaDialectSms().encode_cmd(otak, bytes.fromhex("B00001"), spi_fields, bytes.fromhex("80F2000000"))

    def test_a_wrong_cc_draws_no_por_and_runs_nothing(self) -> None:
        engine = _engine()
        seen: list[bytes] = []
        original = engine.scp80._transmit
        engine.scp80._transmit = lambda apdu: (seen.append(apdu), original(apdu))[1]
        packet = bytearray(self._packet(0x60))
        packet[-1] ^= 0x01

        self.assertEqual(engine.transmit(_envelope(bytes(packet))), (b"", 0x90, 0x00))
        self.assertEqual(seen, [])
        self.assertEqual(engine.state.pending_fetch_queue, [])

    def test_a_counter_not_higher_is_cntr_low_and_runs_nothing(self) -> None:
        engine = _engine()
        engine.transmit(_envelope(self._packet(0x70)))
        engine.state.pending_fetch_queue.clear()
        engine.state.toolkit.active_proactive_command = b""
        seen: list[bytes] = []
        original = engine.scp80._transmit
        engine.scp80._transmit = lambda apdu: (seen.append(apdu), original(apdu))[1]

        _data, sw1, sw2 = engine.transmit(_envelope(self._packet(0x70)))

        fetched, _, _ = engine.transmit(bytes([0x80, 0x12, 0x00, 0x00, sw2]))
        self.assertEqual(Transport.decode_por(bytes(fetched))["status_code"], "02")
        self.assertEqual(seen, [])

    def test_a_later_segment_without_the_first_is_not_run(self) -> None:
        engine = _engine()
        packet = self._packet(0x80)
        later = bytes.fromhex("050003210202") + packet[:20]
        self.assertEqual(engine.transmit(sms_pp_download_apdu(sms_deliver_tpdu(later))), (b"", 0x90, 0x00))
        self.assertEqual(engine.state.pending_fetch_queue, [])


if __name__ == "__main__":
    unittest.main()
