# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""SCP11 live and the local eIM's export script: ES10 STORE DATA carries Le '00'.

GSMA SGP.22 v3.1 clause 5.7.2 Table 47 codes Le '00' for every ES10x STORE
DATA, the more-blocks P1 '11' and the last-block '91' alike (P1 b1: case 4).
Without Le the command is case 3 (ETSI TS 102 221 v18.4 Table 10.2), and a
T=1 card is right to return its status alone. Local access and the eIM
configuration script carry the Le already; the live orchestrator's single-block ES10b
builder and its personalisation blocks, the live console's builder and its
block sequence, and the local eIM's STORE DATA script are given it here.
"""

from __future__ import annotations

import contextlib
import io
from types import SimpleNamespace

import pytest

from SCP11.eim_local.engine.service import store_data_script
from SCP11.live.console import ConsoleStyle, SCP11Console
from SCP11.live.orchestrator import SGP22Orchestrator
from tests.test_scp11_es10_case4_le import EID, _apdu_case, _channel, _T1Euicc

ISD_R_AID = bytes.fromhex("A0000005591010FFFFFFFF8900000100")
GET_EID = bytes.fromhex("BF3E035C015A")
# A BF36 of 600 octets: three blocks of a TLV-aware split.
LONG_REQUEST = bytes.fromhex("BF368202540482025000") + bytes(592)


def _store_data(card: _T1Euicc) -> list[bytes]:
    return [apdu for apdu in card.sent if apdu[1] == 0xE2]


def _assert_case_4(apdus: list[bytes]) -> None:
    assert apdus
    for apdu in apdus:
        assert _apdu_case(apdu) == "4", apdu.hex().upper()
        assert apdu[-1] == 0x00


def _orchestrator(link) -> SGP22Orchestrator:
    return SGP22Orchestrator(
        cfg=SimpleNamespace(AID_ISD_R=ISD_R_AID),
        apdu_channel=link,
        profile_provider=None,
    )


def _console(link) -> SCP11Console:
    cfg = SimpleNamespace(
        RSP_SERVER_URL="rsp.default.example",
        ES9_BASE_URL="https://rsp.default.example",
        ES9_VERIFY_TLS=True,
        ES9_CA_BUNDLE_PATH="",
        AID_ISD_R=ISD_R_AID,
    )
    console = SCP11Console(SimpleNamespace(cfg=cfg, apdu_channel=link, orchestrator=SimpleNamespace()))
    console._style = ConsoleStyle("", "", "", "", "", "", "")
    return console


@pytest.mark.parametrize("cla", [0x80, 0x81, 0xC0])
def test_the_orchestrator_builder_gives_case_4(cla: int) -> None:
    apdu = SGP22Orchestrator._build_es10b_store_data_apdu(GET_EID, cla=cla)
    assert apdu == bytes([cla, 0xE2, 0x91, 0x00, len(GET_EID)]) + GET_EID + b"\x00"


def test_the_orchestrator_reads_the_eid_from_a_t1_card() -> None:
    card = _T1Euicc()
    orchestrator = _orchestrator(_channel(card))
    with contextlib.redirect_stdout(io.StringIO()):
        response = orchestrator._send_es10b_store_data(GET_EID, "EIM: GetEID")
    assert EID in response.hex().upper()
    _assert_case_4(_store_data(card))
    assert card.case3_store_data == []


def test_the_orchestrator_personalisation_blocks_carry_le() -> None:
    card = _T1Euicc()
    orchestrator = _orchestrator(_channel(card))
    with contextlib.redirect_stdout(io.StringIO()):
        orchestrator._send_personalization_store_data(LONG_REQUEST, "LOAD: BPP")
    blocks = _store_data(card)
    assert len(blocks) > 1
    _assert_case_4(blocks)
    assert [block[2] for block in blocks] == [0x11] * (len(blocks) - 1) + [0x91]
    assert card.requests == [LONG_REQUEST]


def test_the_console_builder_gives_case_4() -> None:
    console = _console(SimpleNamespace())
    assert console._build_store_data_apdu(GET_EID) == bytes.fromhex("80E2910006") + GET_EID + b"\x00"
    assert console._build_store_data_apdu(GET_EID, cla=0xC1)[0] == 0xC1


def test_the_console_reads_the_eid_from_a_t1_card_on_the_basic_channel() -> None:
    card = _T1Euicc()
    console = _console(_channel(card))
    console._force_basic_es10b_store_data = True
    with contextlib.redirect_stdout(io.StringIO()):
        response = console._send_store_data_with_logical_fallback(GET_EID, "GET: EID")
    assert EID in response.hex().upper()
    _assert_case_4(_store_data(card))


def test_the_console_block_sequence_carries_le() -> None:
    card = _T1Euicc()
    console = _console(_channel(card))
    with contextlib.redirect_stdout(io.StringIO()):
        console._send_store_data_blocks(bytes(300), "LOAD: long")
    blocks = _store_data(card)
    assert len(blocks) == 2
    _assert_case_4(blocks)
    assert card.case3_store_data == []


def test_the_local_eim_export_script_carries_le() -> None:
    package = bytes.fromhex("BF51820190") + bytes(400)
    steps = store_data_script(package)
    blocks = [step.apdu for step in steps if step.label.startswith("STORE DATA")]
    assert len(blocks) == 2
    _assert_case_4(blocks)
    assert b"".join(block[5:5 + block[4]] for block in blocks) == package
