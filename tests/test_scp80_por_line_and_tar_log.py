# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""The OTA shell's [POR] line after every send, and a counter entry only for a packet built or a PoR read.

(a) A single short message sent without -v printed no [POR] line when the
PoR said OK and the last command '90 00', compact or expanded (TS 102 226
v19 clauses 5.1.2, 5.2.2), while a concatenated send printed it: the status,
TAR and CNTR of the Response Packet (TS 102 225 v19 clause 5.2) are on no
other line. (b) 'set tar' logged an entry under the key set still in force,
so a TAR given before 'set kic_indicator' and 'set kid_indicator' left an
entry for a key set the session never sends with.
"""

from __future__ import annotations

import contextlib
import io
import re
from pathlib import Path

import pytest

from SCP80.cli import OtaShell
from SCP80.counters import keyset_ref
from SCP80.transport import Transport

EID = "89049032000000000000000000000017"
ICCID = "8988201234567890121"
ANSI = re.compile(r"\x1b\[[0-9;]*m")
# RHL '0A', TAR 'B0 00 10', CNTR, PCNTR, status '00'.
HEADER = bytes.fromhex("0AB00010000000000300" "00")


def _acknowledgement(additional: bytes) -> bytes:
    body = HEADER + additional
    return bytes.fromhex("027100") + len(body).to_bytes(2, "big") + body


def _quiet_output(por: bytes, payload_hex: str, command_format: str | None) -> str:
    decoded = Transport.decode_por(por, 0x9000, command_format=command_format)
    result = {"sw": "9000", "por": por.hex().upper(), "por_decoded": decoded, "segment_count": 1}
    shell = OtaShell.__new__(OtaShell)
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        shell._print_result(result, payload_hex=payload_hex, verbose=False)
    return ANSI.sub("", buffer.getvalue())


def test_a_single_message_with_a_compact_por_ok_prints_the_por_line() -> None:
    # Table 5.1: one command, '90 00', its data.
    output = _quiet_output(_acknowledgement(bytes.fromhex("0190000102")), "00B0000002", None)
    assert "[POR] PoR OK (00), TAR B00010, CNTR 0000000003" in output
    assert "commands 1 of 1" in output


def test_a_single_message_with_an_expanded_por_ok_prints_the_por_line() -> None:
    # Table 5.10: 'AB', one executed command, one R-APDU '90 00'.
    additional = bytes.fromhex("AB07" "800101" "23029000")
    output = _quiet_output(_acknowledgement(additional), "AA0A220800B0000002", "expanded")
    assert "[POR] PoR OK (00), TAR B00010, CNTR 0000000003" in output


@pytest.fixture()
def config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("YGGDRASIM_RUNTIME_ROOT", str(tmp_path))
    from SCP80.config import ConfigManager

    manager = ConfigManager()
    manager.set("spi", "1621")
    manager.set("kic_indicator", "32")
    manager.set("kid_indicator", "32")
    manager.set("card_eid", EID)
    manager.set("card_iccid", ICCID)
    return manager


def _shell(config) -> OtaShell:
    shell = OtaShell.__new__(OtaShell)
    shell.config = config
    shell.transport = None
    return shell


def test_a_tar_set_before_the_key_set_logs_no_entry_under_the_old_key_set(config) -> None:
    shell = _shell(config)
    with contextlib.redirect_stdout(io.StringIO()):
        shell.do_set("tar", "B00010")
        shell.do_set("kic_indicator", "22")
        shell.do_set("kid_indicator", "22")

    assert config.counter_store().entry(EID, ICCID, keyset_ref("32", "32"), "B00010") is None
    assert config.counter_store().entry(EID, ICCID, keyset_ref("22", "22"), "B00010") is None

    # The packet built for it binds the entry, under the key set it is sent with.
    with contextlib.redirect_stdout(io.StringIO()):
        shell._bind_counter()
    entry = config.counter_store().entry(EID, ICCID, keyset_ref("22", "22"), "B00010")
    assert entry is not None and entry["source"] == "parameters"
    assert config.counter_store().entry(EID, ICCID, keyset_ref("32", "32"), "B00010") is None
