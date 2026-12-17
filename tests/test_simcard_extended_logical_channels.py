# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The simulated card's switch for logical channels 4 to 19, and the paths that use them.

ETSI TS 102 221 v18.4 clause 11.1.17.1 lets a UICC open channels 4 to 19
(the extended logical channels) once channels 1 to 3 are taken, and only
when the terminal sent TERMINAL CAPABILITY with tag '81' (clause
11.1.19.2.2) in the card session. A command on such a channel has the class
'4X'/'CX' of clause 10.1.1 (Table 10.4a). The simulated card opened 1 to 3
only, so no end-to-end test reached the '4X'/'CX' paths of the SCP03 ES10
ladder and the SCP11 live orchestrator. Switched on
(``YGGDRASIM_SIM_EXTENDED_LOGICAL_CHANNELS`` or
``state.extended_logical_channels``), it opens up to 19 after the
declaration and takes the 'CX'/'EX' classes; off, it is the card it was.

The simulated card keeps one selection for every channel, so a command
written to the wrong channel would still be answered: the tests read the
class byte of every command on the wire.
"""

from __future__ import annotations

import contextlib
import io
from types import SimpleNamespace

import pytest

from SCP03.logic.sgp22 import Sgp22Manager
from SCP11 import transport
from SCP11.live.orchestrator import SGP22Orchestrator
from SCP11.shared.eim_configuration_data import TERMINAL_CAPABILITY_LPAD_IPAD
from SIMCARD.engine import SimulatedSimCardEngine
from yggdrasim_common.apdu_chunking import logical_channel_from_cla
from yggdrasim_common.env_flags import CATEGORY_SIM_BEHAVIOUR, KIND_BOOL_TOGGLE, get_flag

FLAG = "YGGDRASIM_SIM_EXTENDED_LOGICAL_CHANNELS"
ISD_R_AID = bytes.fromhex("A0000005591010FFFFFFFF8900000100")
# TERMINAL CAPABILITY, clause 11.1.19.2: the 'A9' template with a zero-length '81'.
DECLARE_EXTENDED = bytes.fromhex("80AA000004A9028100")
OPEN = bytes.fromhex("0070000001")
# Every channel the terminal may have is open: function not supported (Table 10.14).
FULL = (b"", 0x6A, 0x81)


class _Wire:
    """The simulated card behind a recorder; every interface the paths under test call."""

    def __init__(self, engine: SimulatedSimCardEngine) -> None:
        self.engine = engine
        self.sent: list[bytes] = []

    def raw(self, apdu: bytes) -> tuple[bytes, int, int]:
        self.sent.append(bytes(apdu))
        return self.engine.transmit(bytes(apdu))

    # SCP03 shell transport: hex in, (data, SW1, SW2) out.
    def transmit(self, apdu_hex: str, silent: bool = False):
        return self.raw(bytes.fromhex(apdu_hex))

    # PC/SC connection under the SCP11 transport.
    def getProtocol(self) -> int:
        return transport._CARD_PROTOCOL_T1

    def pcsc_transmit(self, command: list[int]):
        data, sw1, sw2 = self.raw(bytes(command))
        return list(data), sw1, sw2

    def since(self, mark: int) -> list[bytes]:
        return self.sent[mark:]


def _engine(tmp_path, *, switch: bool) -> SimulatedSimCardEngine:
    engine = SimulatedSimCardEngine(euicc_store_root=str(tmp_path / "euicc"), private=True)
    engine.state.extended_logical_channels = switch
    engine.reset()
    return engine


def _hold_channels_1_to_3(wire: _Wire) -> None:
    for expected in (1, 2, 3):
        data, sw1, sw2 = wire.raw(OPEN)
        assert (bytes(data), sw1, sw2) == (bytes([expected]), 0x90, 0x00)


def _assert_on_channel(apdus: list[bytes], channel: int) -> None:
    """Every command but MANAGE CHANNEL names *channel*, in the clause 10.1.1 form."""
    named = [apdu for apdu in apdus if apdu[1] != 0x70]
    assert named
    for apdu in named:
        assert logical_channel_from_cla(apdu[0]) == channel, apdu.hex().upper()
        assert apdu[0] & 0x40, apdu.hex().upper()


def _pcsc(wire: _Wire) -> transport.PcscApduChannel:
    channel = transport.PcscApduChannel.__new__(transport.PcscApduChannel)
    channel._conn = SimpleNamespace(transmit=wire.pcsc_transmit, getProtocol=wire.getProtocol)
    channel._raw_apdu_logging = False
    channel._quiet_apdu_logging = True
    channel._milestone_apdu_logging = False
    channel._last_milestone_label = ""
    return channel


def test_the_flag_is_registered_as_a_simulator_toggle() -> None:
    flag = get_flag(FLAG)
    assert flag is not None and flag.kind == KIND_BOOL_TOGGLE
    assert flag.category == CATEGORY_SIM_BEHAVIOUR


def test_switched_off_the_card_opens_three_channels_and_refuses_cx(tmp_path) -> None:
    engine = _engine(tmp_path, switch=False)
    assert engine.state.extended_logical_channels is False
    wire = _Wire(engine)
    wire.raw(DECLARE_EXTENDED)
    _hold_channels_1_to_3(wire)
    assert wire.raw(OPEN) == FULL
    assert wire.raw(bytes.fromhex("00700004"))[1:] == (0x6A, 0x86)
    assert wire.raw(bytes.fromhex("C0F2000C00"))[1:] == (0x6E, 0x00)


def test_switched_on_without_the_declaration_the_card_keeps_to_three(tmp_path) -> None:
    wire = _Wire(_engine(tmp_path, switch=True))
    _hold_channels_1_to_3(wire)
    assert wire.raw(OPEN) == FULL


def test_switched_on_the_card_assigns_4_to_19_then_refuses(tmp_path) -> None:
    wire = _Wire(_engine(tmp_path, switch=True))
    wire.raw(DECLARE_EXTENDED)
    _hold_channels_1_to_3(wire)
    for expected in range(4, 20):
        data, sw1, sw2 = wire.raw(OPEN)
        assert (bytes(data), sw1, sw2) == (bytes([expected]), 0x90, 0x00)
    assert wire.raw(OPEN) == FULL
    assert wire.raw(bytes.fromhex("0070801300"))[1:] == (0x90, 0x00)
    assert wire.raw(OPEN)[0] == bytes([19])


@pytest.mark.parametrize("switch", [False, True])
@pytest.mark.parametrize("p2", [0x01, 0x03, 0x04, 0x13])
def test_an_open_by_number_is_refused(tmp_path, switch: bool, p2: int) -> None:
    """Table 11.20 NOTE 2: P2 '01' to '13' only with P1 '80'; the card assigns the number."""
    engine = _engine(tmp_path, switch=switch)
    wire = _Wire(engine)
    wire.raw(DECLARE_EXTENDED)
    for apdu in (bytes([0x00, 0x70, 0x00, p2, 0x01]), bytes([0x00, 0x70, 0x00, p2])):
        assert wire.raw(apdu) == (b"", 0x6A, 0x86)
    assert engine.state.open_logical_channels == {0}
    assert wire.raw(OPEN) == (b"\x01", 0x90, 0x00)


@pytest.mark.parametrize("switch", [False, True])
def test_a_full_channel_table_and_a_close_of_a_closed_channel_are_no_secure_messaging_error(
    tmp_path, switch: bool
) -> None:
    """'6882' is "secure messaging not supported" (Table 10.12); neither case is one."""
    engine = _engine(tmp_path, switch=switch)
    wire = _Wire(engine)
    _hold_channels_1_to_3(wire)
    assert wire.raw(OPEN) == FULL
    assert engine.state.open_logical_channels == {0, 1, 2, 3}
    assert wire.raw(bytes.fromhex("0070800200")) == (b"", 0x90, 0x00)
    for p2 in (0x02, 0x04, 0x13, 0x14):
        assert wire.raw(bytes([0x00, 0x70, 0x80, p2, 0x00])) == (b"", 0x6A, 0x86)
    assert engine.state.open_logical_channels == {0, 1, 3}
    assert wire.raw(OPEN) == (b"\x02", 0x90, 0x00)


def test_the_declaration_ends_with_the_card_session(tmp_path) -> None:
    engine = _engine(tmp_path, switch=True)
    wire = _Wire(engine)
    wire.raw(DECLARE_EXTENDED)
    engine.reset()
    _hold_channels_1_to_3(wire)
    assert wire.raw(OPEN) == FULL


def test_the_shared_engine_follows_the_flag_and_a_private_one_does_not(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv(FLAG, "1")
    shared = SimulatedSimCardEngine(euicc_store_root=str(tmp_path / "shared"))
    private = SimulatedSimCardEngine(euicc_store_root=str(tmp_path / "private"), private=True)
    for engine, expected in ((shared, bytes([4])), (private, b"")):
        wire = _Wire(engine)
        wire.raw(DECLARE_EXTENDED)
        _hold_channels_1_to_3(wire)
        assert wire.raw(OPEN)[0] == expected


def test_end_to_end_on_channel_4_the_scp03_rung_and_the_es10b_channel(tmp_path) -> None:
    engine = _engine(tmp_path, switch=True)
    eid = str(engine.state.eid)
    wire = _Wire(engine)
    wire.raw(DECLARE_EXTENDED)
    _hold_channels_1_to_3(wire)

    # The SCP03 shell's ES10 ladder, its logical channel rung.
    mark = len(wire.sent)
    data, sw1, sw2 = Sgp22Manager(wire)._send_store_data_on_logical_channel("BF3E035C015A")
    assert (sw1, sw2) == (0x90, 0x00) and eid in bytes(data).hex().upper()
    used = wire.since(mark)
    # The rung declares the terminal first, on the basic channel.
    assert used[0] == TERMINAL_CAPABILITY_LPAD_IPAD
    used = used[1:]
    _assert_on_channel(used, 4)
    assert used[-1] == bytes.fromhex("0070800400")

    # The SCP11 live orchestrator's ES10b channel with Le '00'.
    mark = len(wire.sent)
    orchestrator = SGP22Orchestrator(
        cfg=SimpleNamespace(AID_ISD_R=ISD_R_AID, ES10B_USE_LOGICAL_CHANNEL=True),
        apdu_channel=_pcsc(wire),
        profile_provider=None,
    )
    with contextlib.redirect_stdout(io.StringIO()):
        orchestrator._bootstrap_es10b_logical_channel()
        response = orchestrator._send_es10b_store_data(bytes.fromhex("BF3E035C015A"), "EIM: GetEID")
    assert orchestrator._es10b_logical_channel == 4
    assert eid in response.hex().upper()
    used = [apdu for apdu in wire.since(mark) if apdu[1] != 0xF2]
    _assert_on_channel(used, 4)
    assert used[-1] == bytes.fromhex("C0E2910006BF3E035C015A00")
    with contextlib.redirect_stdout(io.StringIO()):
        orchestrator._close_es10b_logical_channel("TEST")
    assert wire.sent[-1] == bytes.fromhex("0070800400")
