# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The HIL bridge's simulated modem: MANAGE CHANNEL by Table 11.20, and no command on a closed channel.

ETSI TS 102 221 v18.4 clause 11.1.17.2, Table 11.20: with P1 '00' (open) only
P2 '00' is coded, the channel assigned by the UICC; NOTE 2 gives P2 '01' to
'13' with P1 '80' only, and P2 '00' with P1 other than '00' is reserved. The
assigned channel number is the response data, so the open carries an Le; the
simulated card behind the modem answers '6C01' without one. Clause 11.1.17.1:
a channel other than the basic channel exists between its open and its close;
a command on a channel that is not open is answered '6881' (Table 10.12,
logical channel not supported). The modem channel assigned a channel for any
P2 and without an Le, closed the command's own channel on P2 '00', and carried
out a command on a channel that was never opened.
"""

from __future__ import annotations

import pytest

from SIMCARD.engine import SimulatedSimCardEngine
from Tools.HilBridge.sim_modem import SimulatedModemCardChannel

OPEN = bytes.fromhex("0070000001")
READ_BINARY_ICCID_ON_2 = bytes.fromhex("02B000000A")


class _Connection:
    """The pyscard face the modem channel expects, over a simulated card engine."""

    def __init__(self, engine: SimulatedSimCardEngine) -> None:
        self._engine = engine
        self.sent: list[bytes] = []

    def disconnect(self) -> None:
        return None

    def getATR(self) -> list[int]:
        return list(self._engine.state.atr)

    def transmit(self, apdu) -> tuple[list[int], int, int]:
        self.sent.append(bytes(apdu))
        data, sw1, sw2 = self._engine.transmit(bytes(apdu))
        return list(data), int(sw1), int(sw2)


def _modem(tmp_path) -> tuple[SimulatedModemCardChannel, _Connection, SimulatedSimCardEngine]:
    engine = SimulatedSimCardEngine(euicc_store_root=str(tmp_path / "euicc"), private=True)
    engine.reset()
    connection = _Connection(engine)
    return SimulatedModemCardChannel(connection), connection, engine


@pytest.mark.parametrize("p2", (0x01, 0x02, 0x03, 0x13, 0x14, 0xFF))
def test_an_open_with_p2_other_than_00_is_refused(tmp_path, p2: int) -> None:
    modem, _connection, _engine = _modem(tmp_path)
    assert modem.transmit(bytes([0x00, 0x70, 0x00, p2, 0x01])) == (b"", 0x6A, 0x86)
    assert modem._open_channels == set()
    assert modem.transmit(OPEN) == (b"\x01", 0x90, 0x00)


def test_an_open_without_le_asks_for_it_as_the_card_behind_does(tmp_path) -> None:
    modem, connection, engine = _modem(tmp_path)
    assert modem.transmit(bytes.fromhex("00700000")) == (b"", 0x6C, 0x01)
    assert modem._open_channels == set()
    # The simulated card behind answers the same command alike.
    assert tuple(engine.transmit(bytes.fromhex("00700000"))) == (b"", 0x6C, 0x01)
    assert connection.sent == []
    # Le '01' and Le '00' (256) both carry the Le the open needs.
    assert modem.transmit(OPEN) == (b"\x01", 0x90, 0x00)
    assert modem.transmit(bytes.fromhex("0070000000")) == (b"\x02", 0x90, 0x00)


@pytest.mark.parametrize("cla", (0x00, 0x01))
def test_a_close_with_p2_00_is_refused_and_closes_nothing(tmp_path, cla: int) -> None:
    modem, _connection, _engine = _modem(tmp_path)
    assert modem.transmit(OPEN) == (b"\x01", 0x90, 0x00)
    assert modem.transmit(bytes([cla, 0x70, 0x80, 0x00])) == (b"", 0x6A, 0x86)
    assert modem._open_channels == {1}
    # The close by number still works, sent on the channel it closes.
    assert modem.transmit(bytes.fromhex("01708001")) == (b"", 0x90, 0x00)
    assert modem._open_channels == set()


@pytest.mark.parametrize(
    "command",
    (
        READ_BINARY_ICCID_ON_2,                       # '0X' class, channel 2
        bytes.fromhex("02A40004023F00"),             # SELECT on channel 2
        bytes.fromhex("02C0000010"),                 # GET RESPONSE on channel 2
        bytes.fromhex("82F2000000"),                 # STATUS, '8X' class, channel 2
        bytes.fromhex("0270000001"),                 # MANAGE CHANNEL sent on channel 2
        bytes.fromhex("40A40004023F00"),             # '4X' class, channel 4
    ),
)
def test_a_command_on_a_channel_not_open_is_refused_with_6881(tmp_path, command: bytes) -> None:
    modem, connection, _engine = _modem(tmp_path)
    assert modem.transmit(OPEN) == (b"\x01", 0x90, 0x00)
    assert modem.transmit(command) == (b"", 0x68, 0x81)
    # Nothing reached the card, and no state was made for the closed channel.
    assert connection.sent == []
    assert modem._open_channels == {1}
    assert set(modem._current_node_by_channel) == {0, 1}
    assert modem._pending_responses == {}


def test_a_channel_answers_between_its_open_and_its_close_only(tmp_path) -> None:
    modem, connection, _engine = _modem(tmp_path)
    select_mf_on_1 = bytes.fromhex("01A40004023F00")
    assert modem.transmit(select_mf_on_1) == (b"", 0x68, 0x81)
    assert modem.transmit(OPEN) == (b"\x01", 0x90, 0x00)
    _data, sw1, _sw2 = modem.transmit(select_mf_on_1)
    assert sw1 == 0x61
    assert modem.transmit(bytes.fromhex("0070800100")) == (b"", 0x90, 0x00)
    assert modem.transmit(select_mf_on_1) == (b"", 0x68, 0x81)
    assert modem.transmit(bytes.fromhex("01C0000010")) == (b"", 0x68, 0x81)
    # The basic channel is always open (clause 11.1.17.1).
    _data, sw1, _sw2 = modem.transmit(bytes.fromhex("00A40004023F00"))
    assert sw1 == 0x61
    assert connection.sent == []


# ETSI TS 102 221 v18.4 Table 11.19 codes P1 '00' (open) and '80' (close);
# all other values are RFU.
RFU_P1 = (0x01, 0x40, 0x7F, 0x81, 0xC0, 0xFF)


@pytest.mark.parametrize("p1", RFU_P1)
def test_an_rfu_p1_is_refused_with_6a86_as_the_card_behind_refuses_it(tmp_path, p1: int) -> None:
    modem, connection, engine = _modem(tmp_path)
    assert modem.transmit(OPEN) == (b"\x01", 0x90, 0x00)
    assert tuple(engine.transmit(OPEN)) == (b"\x01", 0x90, 0x00)
    for p2 in (0x00, 0x01, 0x02):
        command = bytes([0x00, 0x70, p1, p2, 0x01])
        # '6A86' (incorrect parameters P1 to P2) is in MANAGE CHANNEL's
        # column of Table 10.16; '6881' names a class function (Table 10.12).
        assert modem.transmit(command) == (b"", 0x6A, 0x86)
        assert tuple(engine.transmit(command)) == (b"", 0x6A, 0x86)
    assert modem._open_channels == {1}
    assert connection.sent == []


@pytest.mark.parametrize("p2", (0x01, 0x02, 0x03, 0x04, 0x13))
def test_a_close_of_a_channel_not_open_is_refused_with_6a86(tmp_path, p2: int) -> None:
    modem, connection, engine = _modem(tmp_path)
    # Channel 1 is open in both simulators; channel 2 and higher are not.
    assert modem.transmit(OPEN) == (b"\x01", 0x90, 0x00)
    assert tuple(engine.transmit(OPEN)) == (b"\x01", 0x90, 0x00)
    if p2 == 0x01:
        assert modem.transmit(bytes.fromhex("0070800100")) == (b"", 0x90, 0x00)
        assert tuple(engine.transmit(bytes.fromhex("0070800100"))) == (b"", 0x90, 0x00)
    close = bytes([0x00, 0x70, 0x80, p2, 0x00])
    # Clause 11.1.17 names no word for it; the simulated card answers '6A86'
    # (in MANAGE CHANNEL's column of Table 10.16), and the modem agrees.
    assert tuple(engine.transmit(close)) == (b"", 0x6A, 0x86)
    assert modem.transmit(close) == (b"", 0x6A, 0x86)
    assert modem._open_channels == (set() if p2 == 0x01 else {1})
    assert connection.sent == []


# Rows of ETSI TS 102 221 v18.4 Table 10.16 starred in every one of its 30
# command columns, MANAGE CHANNEL's among them. '6C01' is the procedure byte
# of clause 7.3.1.1.0 for an open without Le, not a status word of the table.
TABLE_10_16_WORDS_SEEN = {(0x90, 0x00), (0x68, 0x81), (0x6A, 0x81), (0x6A, 0x86)}
PROCEDURE_BYTES = {(0x6C, 0x01)}


def test_the_modem_answers_manage_channel_as_the_simulated_card_does(tmp_path) -> None:
    """Every P1, P2 and Le of the grid, with none, one and all three channels open."""
    seen: set[tuple[int, int]] = set()
    for opened in (0, 1, 3):
        for p1 in (0x00, 0x80) + RFU_P1:
            for p2 in (0x00, 0x01, 0x02, 0x03, 0x04, 0x13, 0x14, 0xFF):
                for le in (None, 0x01):
                    case = tmp_path / f"{opened}-{p1:02X}-{p2:02X}-{le}"
                    modem, connection, engine = _modem(case)
                    for _ in range(opened):
                        modem.transmit(OPEN)
                        engine.transmit(OPEN)
                    command = bytes([0x00, 0x70, p1, p2]) + (b"" if le is None else bytes([le]))
                    card = tuple(engine.transmit(command))
                    answer = modem.transmit(command)
                    assert answer == card, (opened, command.hex().upper())
                    assert modem._open_channels == set(engine.state.open_logical_channels) - {0}
                    assert connection.sent == []
                    seen.add(answer[1:])
    assert seen <= TABLE_10_16_WORDS_SEEN | PROCEDURE_BYTES
    assert {(0x90, 0x00), (0x6A, 0x81), (0x6A, 0x86), (0x6C, 0x01)} <= seen
