# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The simulated card reads TERMINAL CAPABILITY as ETSI TS 102 221 v18.4 clause 11.1.19.2 codes it.

Clause 11.1.19.2.0 puts the terminal's capabilities inside the constructed
template 'A9': '80' terminal power supply, '81' extended logical channels
terminal support, '82' additional interfaces, '83' and '84' the eUICC
capabilities of GSMA SGP.22 and SGP.32 (clause 11.1.19.2.4). Clause
11.1.19.2.2 allows only a zero-length '81' ('8100') and has the UICC read any
'81' as if it had zero length. The parser walked the command data flat: it
kept 'A9' whole as a keyset hint, so a terminal's '80', '81' and '83' were
never decoded, and it latched '81' only with a value byte, so '8100' was
skipped. The MANAGE CHANNEL switch read the declaration from the raw blobs
on its own; it reads the parser's latch now.
"""

from __future__ import annotations

from SIMCARD.engine import SimulatedSimCardEngine

# A modem's whole TERMINAL CAPABILITY:
# 'A9' with '80' (class 04, 10 mA, 2.0 MHz), '8100', '82' 00, '83' 30, '84' 00.
MODEM_TEMPLATE = bytes.fromhex("A9108003040A1481008201008301308401" "00")
OPEN = bytes.fromhex("0070000001")


def _engine(tmp_path, *, switch: bool = False) -> SimulatedSimCardEngine:
    engine = SimulatedSimCardEngine(euicc_store_root=str(tmp_path / "euicc"), private=True)
    engine.state.extended_logical_channels = switch
    engine.reset()
    return engine


def _terminal_capability(engine: SimulatedSimCardEngine, body: bytes) -> tuple[int, int]:
    _data, sw1, sw2 = engine.transmit(bytes([0x80, 0xAA, 0x00, 0x00, len(body)]) + body)
    return sw1, sw2


def _declared(engine: SimulatedSimCardEngine) -> bool:
    return bool(getattr(engine.state.toolkit, "terminal_extended_logical_channels_declared", False))


def test_the_objects_inside_a9_are_decoded(tmp_path) -> None:
    engine = _engine(tmp_path)
    assert _terminal_capability(engine, MODEM_TEMPLATE) == (0x90, 0x00)
    toolkit = engine.state.toolkit
    assert toolkit.terminal_power_supply == 0x04
    assert toolkit.terminal_additional_interfaces == b"\x00"
    assert toolkit.terminal_euicc_capabilities == b"\x30"
    assert getattr(toolkit, "terminal_sgp32_euicc_capabilities", None) == b"\x00"
    assert _declared(engine)
    assert toolkit.terminal_capability == MODEM_TEMPLATE


def test_a_zero_length_81_inside_a9_is_the_declaration(tmp_path) -> None:
    engine = _engine(tmp_path)
    assert _terminal_capability(engine, bytes.fromhex("A9028100")) == (0x90, 0x00)
    assert _declared(engine)


def test_a_bare_zero_length_81_is_the_declaration(tmp_path) -> None:
    engine = _engine(tmp_path)
    assert _terminal_capability(engine, bytes.fromhex("8100")) == (0x90, 0x00)
    assert _declared(engine)


def test_an_81_with_a_value_reads_as_zero_length_and_the_walk_goes_on(tmp_path) -> None:
    """Clause 11.1.19.2.2: any '81' as if zero length; the objects after it still count."""
    engine = _engine(tmp_path)
    body = bytes.fromhex("A90A" "8102FFFF" "8003020AFF" "C000")
    assert _terminal_capability(engine, body) == (0x90, 0x00)
    assert engine.state.toolkit.terminal_power_supply == 0x02
    assert _declared(engine)
    assert engine.state.toolkit.terminal_extended_logical_channels == 0


def test_no_81_is_no_declaration(tmp_path) -> None:
    engine = _engine(tmp_path)
    assert _terminal_capability(engine, bytes.fromhex("A9058003040A14")) == (0x90, 0x00)
    assert engine.state.toolkit.terminal_power_supply == 0x04
    assert _declared(engine) is False


def test_a_truncated_template_answers_and_keeps_what_came_before(tmp_path) -> None:
    engine = _engine(tmp_path)
    assert _terminal_capability(engine, bytes.fromhex("A9108003040A14")) == (0x90, 0x00)
    assert _declared(engine) is False
    assert _terminal_capability(engine, bytes.fromhex("A9058003040A148105")) == (0x90, 0x00)
    assert engine.state.toolkit.terminal_power_supply == 0x04


def test_the_decoded_capabilities_end_with_the_card_session(tmp_path) -> None:
    engine = _engine(tmp_path)
    _terminal_capability(engine, MODEM_TEMPLATE)
    assert engine.state.toolkit.terminal_power_supply == 0x04
    engine.reset()
    toolkit = engine.state.toolkit
    assert toolkit.terminal_power_supply == 0
    assert toolkit.terminal_additional_interfaces == b""
    assert toolkit.terminal_euicc_capabilities == b""
    assert _declared(engine) is False


def test_the_extended_channel_switch_follows_the_modem_template(tmp_path) -> None:
    """The extended channel switch with the terminal's whole template: channel 4 after 1 to 3."""
    engine = _engine(tmp_path, switch=True)
    _terminal_capability(engine, MODEM_TEMPLATE)
    for expected in (1, 2, 3, 4):
        assert engine.transmit(OPEN) == (bytes([expected]), 0x90, 0x00)
