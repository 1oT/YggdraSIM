# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The SCP11 live console and orchestrator on logical channels 4 to 19.

Masked with '03', channel 4 went out on the basic channel; the console's
logical channel rung, the ES10b bootstrap and both recovery rungs refused
a channel above 3.

ETSI TS 102 221 v18.4 clause 10.1.1 codes channels 0 to 3 in b2-b1 of a
'0X'/'8X' class and channels 4 to 19 as '4X'/'CX' (Table 10.4a), X the
channel minus 4. The class comes from ``cla_for_logical_channel`` now;
channels 1 and 3 go out exactly as before.
"""

from __future__ import annotations

import contextlib
import io
from types import SimpleNamespace

import pytest

from SCP11.live.console import ConsoleStyle, SCP11Console
from SCP11.live.orchestrator import SGP22Orchestrator
from yggdrasim_common.apdu_chunking import logical_channel_from_cla

ISD_R_AID = bytes.fromhex("A0000005591010FFFFFFFF8900000100")
# SGP.26 test EID.
EID = "89049032123451234512345678901235"
EID_ANSWER = bytes.fromhex("BF3E125A10" + EID)
# Channel, the ISO class ('0X'/'4X') and the proprietary class ('8X'/'CX').
CHANNELS = ((1, 0x01, 0x81), (3, 0x03, 0x83), (4, 0x40, 0xC0), (11, 0x47, 0xC7), (19, 0x4F, 0xCF))


def _on_channel(apdus: list[bytes], channel: int) -> None:
    """Every command but MANAGE CHANNEL names *channel*; MANAGE CHANNEL goes on the basic channel."""
    for apdu in apdus:
        if apdu[1] == 0x70:
            continue
        assert logical_channel_from_cla(apdu[0]) == channel, apdu.hex().upper()


class _RecordingChannel:
    def __init__(self, channel: int) -> None:
        self.channel = channel
        self.sent: list[tuple[str, bytes]] = []

    def send(self, apdu: bytes, log_name: str = "") -> bytes:
        self.sent.append((log_name, bytes(apdu)))
        if apdu[1] == 0x70 and apdu[2] == 0x00:
            return bytes([self.channel])
        if apdu[1] == 0xE2:
            return EID_ANSWER
        return b""

    def apdus(self) -> list[bytes]:
        return [apdu for _name, apdu in self.sent]


@pytest.mark.parametrize(("channel", "iso", "proprietary"), CHANNELS)
def test_console_store_data_on_a_logical_channel(channel: int, iso: int, proprietary: int) -> None:
    link = _RecordingChannel(channel)
    cfg = SimpleNamespace(
        RSP_SERVER_URL="rsp.default.example",
        ES9_BASE_URL="https://rsp.default.example",
        ES9_VERIFY_TLS=True,
        ES9_CA_BUNDLE_PATH="",
        AID_ISD_R=ISD_R_AID,
    )
    console = SCP11Console(SimpleNamespace(cfg=cfg, apdu_channel=link, orchestrator=SimpleNamespace()))
    console._style = ConsoleStyle("", "", "", "", "", "", "")
    assert console._send_store_data_on_logical_channel(bytes.fromhex("BF3E035C015A"), "GET: EID") == EID_ANSWER
    apdus = link.apdus()
    assert apdus[1] == bytes([iso, 0xA4, 0x04, 0x00, len(ISD_R_AID)]) + ISD_R_AID
    assert apdus[2][:5] == bytes([proprietary, 0xE2, 0x91, 0x00, 6])
    assert apdus[3] == bytes([0x00, 0x70, 0x80, channel, 0x00])
    _on_channel(apdus, channel)


def _orchestrator(link: _RecordingChannel) -> SGP22Orchestrator:
    return SGP22Orchestrator(
        cfg=SimpleNamespace(AID_ISD_R=ISD_R_AID, ES10B_USE_LOGICAL_CHANNEL=True),
        apdu_channel=link,
        profile_provider=None,
    )


@pytest.mark.parametrize(("channel", "iso", "proprietary"), CHANNELS)
def test_orchestrator_es10b_channel_carries_its_class(channel: int, iso: int, proprietary: int) -> None:
    link = _RecordingChannel(channel)
    orchestrator = _orchestrator(link)
    with contextlib.redirect_stdout(io.StringIO()):
        orchestrator._bootstrap_es10b_logical_channel()
    assert orchestrator._es10b_logical_channel == channel
    assert orchestrator._current_es10b_store_data_cla() == proprietary
    assert bytes([iso, 0xA4, 0x04, 0x00, len(ISD_R_AID)]) + ISD_R_AID in link.apdus()
    with contextlib.redirect_stdout(io.StringIO()):
        assert orchestrator._send_es10b_store_data(bytes.fromhex("BF3E035C015A"), "EIM: GetEID") == EID_ANSWER
    assert link.apdus()[-1][:5] == bytes([proprietary, 0xE2, 0x91, 0x00, 6])
    # STATUS stays on the basic channel by design; everything else names the channel.
    _on_channel([apdu for apdu in link.apdus() if apdu[1] != 0xF2], channel)


@pytest.mark.parametrize(("channel", "iso", "proprietary"), CHANNELS)
def test_orchestrator_recovery_channel_and_active_channel_rungs(channel: int, iso: int, proprietary: int) -> None:
    link = _RecordingChannel(channel)
    orchestrator = _orchestrator(link)
    orchestrator._prime_recovery_channel_for_es10b = lambda log_name: None
    with contextlib.redirect_stdout(io.StringIO()):
        orchestrator._send_es10b_store_data_on_recovery_channel(bytes.fromhex("BF2000"), "CMD: Probe")
    apdus = link.apdus()
    assert apdus[1] == bytes([iso, 0xA4, 0x04, 0x00, len(ISD_R_AID)]) + ISD_R_AID
    assert apdus[2][:3] == bytes([proprietary, 0xE2, 0x91])
    assert apdus[3] == bytes([0x00, 0x70, 0x80, channel, 0x00])
    _on_channel(apdus, channel)

    link.sent.clear()
    orchestrator._es10b_logical_channel = channel
    with contextlib.redirect_stdout(io.StringIO()):
        orchestrator._send_es10b_store_data_on_active_channel_after_stk_prime(bytes.fromhex("BF2000"), "CMD: Probe")
    assert link.apdus()[0][:3] == bytes([proprietary, 0xE2, 0x91])


@pytest.mark.parametrize(("channel", "iso", "proprietary"), CHANNELS)
def test_orchestrator_ecasd_eid_read_on_the_es10b_channel(channel: int, iso: int, proprietary: int) -> None:
    link = _RecordingChannel(channel)
    orchestrator = _orchestrator(link)
    orchestrator._es10b_logical_channel = channel
    with contextlib.redirect_stdout(io.StringIO()):
        orchestrator._read_eid_from_ecasd(reselect_isdr=True)
    apdus = link.apdus()
    assert apdus[0][:2] == bytes([iso, 0xA4])
    assert apdus[1] == bytes([proprietary, 0xCA, 0x00, 0x5A, 0x00])
    assert apdus[2] == bytes([iso, 0xA4, 0x04, 0x00, len(ISD_R_AID)]) + ISD_R_AID
    _on_channel(apdus, channel)


def test_channel_4_never_goes_out_as_the_basic_channel() -> None:
    link = _RecordingChannel(4)
    orchestrator = _orchestrator(link)
    with contextlib.redirect_stdout(io.StringIO()):
        orchestrator._bootstrap_es10b_logical_channel()
        orchestrator._send_es10b_store_data(bytes.fromhex("BF3E035C015A"), "EIM: GetEID")
    for apdu in link.apdus():
        assert apdu[0] not in (0x04, 0x84), apdu.hex().upper()
    # Neither does it fall back to the basic channel: the card's channel 4 is used.
    assert [apdu[0] for apdu in link.apdus() if apdu[1] == 0xE2] == [0xC0]
