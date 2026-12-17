# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The HIL bridge's simulated modem keeps logical channels 4 to 19 apart.

ETSI TS 102 221 v18.4 clause 10.1.1, Table 10.4a: a '4X'/'CX' class names
channel X plus four. The modem channel took the low nibble alone, so channel
4 shared the basic channel's selection, channel 5 channel 1's, and so on.
Table 11.20 codes P2 '01' to '13' for closing channel 1 to 19; the close took
P2 & '03', so closing channel 5 closed channel 1. The modem channel now
offers channels 4 to 19 when the simulated card behind it does (its switch
and a terminal's tag '81', clause 11.1.17.1 and clause 11.1.19.2.2), and keeps
to 1 to 3 otherwise.
"""

from __future__ import annotations

from SIMCARD.engine import SimulatedSimCardEngine
from Tools.HilBridge.sim_modem import SimulatedModemCardChannel

OPEN = bytes.fromhex("0070000001")
# TERMINAL CAPABILITY, clause 11.1.19.2: the 'A9' template with a zero-length '81'.
DECLARE_EXTENDED = bytes.fromhex("80AA000004A9028100")
SELECT_MF = bytes.fromhex("A4000402") + bytes.fromhex("3F00")
SELECT_DF_TELECOM = bytes.fromhex("A4000402") + bytes.fromhex("7F10")


class _Connection:
    """The pyscard face the modem channel expects, over a simulated card engine."""

    def __init__(self, engine: SimulatedSimCardEngine) -> None:
        self._engine = engine

    def disconnect(self) -> None:
        return None

    def getATR(self) -> list[int]:
        return list(self._engine.state.atr)

    def transmit(self, apdu) -> tuple[list[int], int, int]:
        data, sw1, sw2 = self._engine.transmit(bytes(apdu))
        return list(data), int(sw1), int(sw2)


def _modem(tmp_path, *, switch: bool) -> SimulatedModemCardChannel:
    engine = SimulatedSimCardEngine(euicc_store_root=str(tmp_path / "euicc"), private=True)
    engine.state.extended_logical_channels = switch
    engine.reset()
    return SimulatedModemCardChannel(_Connection(engine))


def _second_channel_rule(cla: int) -> int:
    """Table 10.4a and Table 10.3, transcribed apart from the code under test."""
    if (cla >> 6) & 1:
        return 4 + cla % 16
    return cla % 4


def _open(modem: SimulatedModemCardChannel) -> int:
    data, sw1, sw2 = modem.transmit(OPEN)
    assert (sw1, sw2) == (0x90, 0x00)
    return data[0]


def _select(modem: SimulatedModemCardChannel, cla: int, command: bytes) -> None:
    data, sw1, sw2 = modem.transmit(bytes([cla]) + command)
    assert sw1 in (0x61, 0x90), (bytes([cla]) + command).hex().upper()
    if sw1 == 0x61:
        modem.transmit(bytes([cla & 0x4F if cla & 0x40 else cla & 0x03, 0xC0, 0x00, 0x00, sw2]))


def test_every_class_names_the_channel_of_table_10_4a(tmp_path) -> None:
    modem = _modem(tmp_path, switch=False)
    for cla in range(256):
        assert modem._logical_channel(cla) == _second_channel_rule(cla), f"{cla:02X}"
    assert [modem._logical_channel(cla) for cla in (0x40, 0x45, 0x4F, 0xC0, 0xCF, 0x60)] == [4, 9, 19, 4, 19, 4]


def test_a_command_on_channel_4_leaves_the_basic_channel_where_it_was(tmp_path) -> None:
    # Channel 4 is opened first: a command on a channel not open is refused
    # (Table 10.12 '6881', tests/test_hil_bridge_sim_modem_manage_channel.py).
    modem = _modem(tmp_path, switch=True)
    assert modem.transmit(DECLARE_EXTENDED)[1:] == (0x90, 0x00)
    assert [_open(modem) for _ in range(4)] == [1, 2, 3, 4]
    _select(modem, 0x00, SELECT_MF)
    basic = modem._current_node_by_channel[0]
    _select(modem, 0x40, SELECT_DF_TELECOM)
    assert modem._current_node_by_channel[0] == basic
    assert modem._current_node_by_channel[4] != basic


def test_closing_channel_5_leaves_channel_1_open(tmp_path) -> None:
    modem = _modem(tmp_path, switch=False)
    assert [_open(modem) for _ in range(3)] == [1, 2, 3]
    # Channel 5 is not open: the close is refused as the card behind refuses
    # it (tests/test_hil_bridge_sim_modem_manage_channel.py), and P2 is not
    # masked onto channel 1.
    assert modem.transmit(bytes.fromhex("0070800500")) == (b"", 0x6A, 0x86)
    assert modem._open_channels == {1, 2, 3}
    assert modem.transmit(bytes.fromhex("0070800100")) == (b"", 0x90, 0x00)
    assert modem._open_channels == {2, 3}


def test_a_close_beyond_channel_19_is_refused(tmp_path) -> None:
    modem = _modem(tmp_path, switch=False)
    _open(modem)
    assert modem.transmit(bytes.fromhex("0070801400")) == (b"", 0x6A, 0x86)
    assert modem._open_channels == {1}


def test_without_the_card_s_offer_the_modem_keeps_to_three_channels(tmp_path) -> None:
    for switch, declare in ((False, True), (True, False)):
        modem = _modem(tmp_path / f"{switch}-{declare}", switch=switch)
        if declare:
            modem.transmit(DECLARE_EXTENDED)
        assert [_open(modem) for _ in range(3)] == [1, 2, 3]
        assert modem.transmit(OPEN) == (b"", 0x6A, 0x81)


def test_with_the_card_s_offer_channels_4_to_19_open_select_and_close_apart(tmp_path) -> None:
    modem = _modem(tmp_path, switch=True)
    assert modem.transmit(DECLARE_EXTENDED)[1:] == (0x90, 0x00)
    assert [_open(modem) for _ in range(19)] == list(range(1, 20))
    assert modem.transmit(OPEN) == (b"", 0x6A, 0x81)

    _select(modem, 0x00, SELECT_MF)
    basic = modem._current_node_by_channel[0]
    _select(modem, 0x4F, SELECT_DF_TELECOM)
    assert modem._current_node_by_channel[0] == basic
    assert modem._current_node_by_channel[19] != basic
    assert modem._current_node_by_channel[3] == "3F00"
    # A proprietary command on channel 4 reaches the card in its 'CX' class.
    assert modem.transmit(bytes.fromhex("C0F2000000"))[1] in (0x90, 0x91)

    assert modem.transmit(bytes.fromhex("0070801300")) == (b"", 0x90, 0x00)
    assert 19 not in modem._open_channels and 3 in modem._open_channels
    assert 19 not in modem._current_node_by_channel
    assert _open(modem) == 19
