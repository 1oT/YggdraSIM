# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Local OTA platform, SCP80, against an external card OS run in process (its host build, ``--stdin``).

The card OS is not part of this repository: the test runs only when the
environment names its executables and its package editor:

- ``CARD_OS_HOST``: the host build that runs a card image and reads one
  APDU a line on stdin (``--image <file> --stdin``);
- ``CARD_OS_MKIMAGE``: the image builder (``--package <der> <image>``);
- ``CARD_OS_TOOLS``: the directory with that project's ``saip_edit.py``.

The image follows that project's own recipe: the library's TS.48 v7.0
package with RAM and RFM, without the CSIM and the OS files, its DES keys
given the type AES, installed by the card. Key version 2 of the MNO-SD is
AES with the published keys 000102..0F; TAR 'B0 01 20' is the UICC's RFM
instance. The card is a process this test owns: no reader, no PC/SC (the
socket is cut off).
"""

from __future__ import annotations

import os
import select
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from SCP80.ota_local.service import OtaPlatform
from SCP80.ota_local.store import STATE_DONE, STATE_ERROR, OtaStore


def _named(variable: str) -> Path | None:
    value = os.environ.get(variable, "").strip()
    return Path(value) if value else None


HOST = _named("CARD_OS_HOST")
MKIMAGE = _named("CARD_OS_MKIMAGE")
TOOLS = _named("CARD_OS_TOOLS")
LIBRARY = _named("YGGDRASIM_TEL_DOCS") or Path(__file__).resolve().parents[1] / "docs" / "tel-docs" / "converted"
PACKAGE = LIBRARY / "_assets" / "TS.48-v7.1" / "eSIM_GTP_SAIP2.3" / "TS48 V7.0 eSIM_GTP_SAIP2.3_NoBERTLV.rename2der"
TS48_ICCID = "89000123456789012341"
EID = "89049032123451234512345678901235"
TS48_KEY = bytes(range(16)).hex().upper()
READ_ICCID = "00A40004022FE2\n00B000000A"

pytestmark = pytest.mark.skipif(
    not (HOST is not None and HOST.is_file() and MKIMAGE is not None and MKIMAGE.is_file() and TOOLS is not None
         and (TOOLS / "saip_edit.py").is_file() and PACKAGE.is_file()),
    reason="CARD_OS_HOST, CARD_OS_MKIMAGE and CARD_OS_TOOLS name no card OS build, or no TS.48 package in the library",
)


class HostedCard:
    """pyscard's CardConnection surface over the card OS host build's ``--stdin``: one APDU line in, one response line out."""

    def __init__(self, image: Path) -> None:
        self.process = subprocess.Popen([str(HOST), "--image", str(image), "--stdin"], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, text=True, bufsize=1)
        self._say("on")

    def _say(self, line: str) -> None:
        assert self.process.stdin is not None
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()

    def transmit(self, apdu: list[int]) -> tuple[list[int], int, int]:
        self._say(bytes(apdu).hex().upper())
        assert self.process.stdout is not None
        ready, _, _ = select.select([self.process.stdout], [], [], 30)
        if not ready:
            raise TimeoutError("the card OS host did not answer within 30 s")
        raw = bytes.fromhex(self.process.stdout.readline().strip().replace(" ", ""))
        return list(raw[:-2]), raw[-2], raw[-1]

    def getProtocol(self) -> int:
        return 1

    def disconnect(self) -> None:
        return None

    def close(self) -> None:
        try:
            self._say("off")
            assert self.process.stdin is not None
            self.process.stdin.close()
            self.process.wait(timeout=10)
        finally:
            if self.process.poll() is None:
                self.process.kill()


@pytest.fixture(scope="module")
def image(tmp_path_factory) -> Path:
    work = tmp_path_factory.mktemp("card-os")
    sys.path.insert(0, str(TOOLS))
    try:
        import saip_edit  # the card OS project's package editor (pySim)
    finally:
        sys.path.remove(str(TOOLS))
    parts = saip_edit.without_os_files(saip_edit.without_csim(saip_edit.split(PACKAGE.read_bytes())))
    copy = work / "ts48-aes.der"
    copy.write_bytes(saip_edit.join(saip_edit.des_as_aes(saip_edit.split(saip_edit.join(parts)))))
    made = subprocess.run([str(MKIMAGE), "--package", str(copy), str(work / "installed.img")], capture_output=True,
                          text=True, timeout=120)
    assert made.returncode == 0, made.stdout + made.stderr
    return work / "installed.img"


@pytest.fixture
def card(image: Path, tmp_path: Path, monkeypatch):
    monkeypatch.setenv("PCSCLITE_CSOCK_NAME", "/nonexistent/pcscd.comm")
    monkeypatch.setenv("YGGDRASIM_ALLOW_DEMO_KEYS", "1")
    own = tmp_path / "card.img"
    shutil.copy(image, own)
    connection = HostedCard(own)
    yield connection
    connection.close()


@pytest.fixture
def platform(tmp_path: Path) -> OtaPlatform:
    platform = OtaPlatform(OtaStore(tmp_path / "ota.sqlite3"), counter_path=tmp_path / "ota_counters.json")
    platform.add_card("ts48", eid=EID)
    return platform


def _keyset(platform: OtaPlatform, name: str, spi: str) -> None:
    platform.put_scp80_keyset("ts48", name, domain="MNO-SD", tar="B00120", kic=TS48_KEY, kid=TS48_KEY,
                              kic_indicator="22", kid_indicator="22", spi=spi)


@pytest.mark.parametrize("spi", ["1621", "1639", "1619"])
def test_card_os_runs_each_format_and_its_por_confirms_the_counter(platform, card, spi):
    """SPI2 '21' (PoR by SMS-SUBMIT, no security), '39' (ciphered with CC, by SMS-SUBMIT) and '19' (the same in
    the ENVELOPE's response): the platform verifies and deciphers what the card answers (TS 102 225 v19 clause 5.2)."""
    _keyset(platform, "rfm", spi)
    for k, fmt in enumerate(("compact", "expanded", "expanded-indefinite"), start=1):
        operation = platform.queue("ts48", "rfm", kind="rfm", fmt=fmt, script_text=READ_ICCID)
        done = platform.send(operation.id, connection=card).operation
        assert done.state == STATE_DONE, done.data
        assert done.data["result"] == "2 of 2 command(s) run, last status 9000."
        assert done.data["por"]["security"] == ("unsecured" if spi == "1621" else "verified")
        assert done.data["por"]["r_apdus" if fmt != "compact" else "command_response"]
        assert done.data["counter"] == f"{k:010X}"
    # The ICCID came from the card itself (EF.ICCID), and the counter is confirmed by the last verified PoR.
    assert platform.store.card("ts48").iccid == TS48_ICCID
    entry = platform.counters.entry(EID, TS48_ICCID, "22", "B00120")
    assert entry["cntr"] == "0000000004"
    if spi != "1621":
        assert entry["card_cntr"] == "0000000003"


def test_card_os_refuses_a_low_counter_and_a_correction_moves_past_it(platform, card, tmp_path):
    """SPI1 '16' asks for a counter higher than the card's (TS 102 225 v19 clause 5.1.1). Another platform with
    its own counter file has moved the card to 2, so this one's 1 is answered with status '02', CNTR low (Table 5);
    the counter store never goes below what a PoR confirmed, so the correction is a SET of the next counter."""
    other = OtaPlatform(platform.store, counter_path=tmp_path / "other_counters.json")
    _keyset(platform, "rfm", "1639")
    for _ in range(2):
        operation = other.queue("ts48", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
        assert other.send(operation.id, connection=card).operation.state == STATE_DONE
    low = platform.queue("ts48", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    outcome = platform.send(low.id, connection=card)
    refused = outcome.operation
    assert refused.state == STATE_ERROR and refused.data["por"]["status_code"] == "02"
    assert refused.data["por"]["security"] == "verified"
    assert any("CNTR low" in line for line in outcome.lines)
    platform.counters.set_counter(EID, TS48_ICCID, "22", "B00120", "0000000003")
    after = platform.queue("ts48", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    assert platform.send(after.id, connection=card).operation.state == STATE_DONE


def test_card_os_takes_an_update_and_the_file_holds_it(platform, card):
    """An UPDATE BINARY of EF.ICCID's neighbour EF.PL ('2F05') by RFM, then read back over the same route."""
    _keyset(platform, "rfm", "1639")
    update = platform.queue("ts48", "rfm", kind="rfm", fmt="expanded",
                            script_text="00A40004022F05\n00D6000002656E")
    assert platform.send(update.id, connection=card).operation.state == STATE_DONE
    read = platform.queue("ts48", "rfm", kind="rfm", fmt="expanded", script_text="00A40004022F05\n00B0000002")
    done = platform.send(read.id, connection=card).operation
    assert done.state == STATE_DONE
    assert done.data["por"]["r_apdus"][-1]["data"].replace(" ", "") == "656E"
