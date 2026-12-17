# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Local OTA platform against YggdraSIM's simulated card (``YGGDRASIM_CARD_BACKEND=sim``), the reader route.

The platform queues an expanded script ('AA', TS 102 226 v19 clause 5.2.1)
to the card's TAR; the simulated card's Receiving Entity runs it and answers
a Response Packet of TS 102 225 v19 clause 5.2 that the platform deciphers
and verifies.
"""

from __future__ import annotations

from pathlib import Path

from SCP80.ota_local.service import OtaPlatform
from SCP80.ota_local.store import STATE_DONE, OtaStore

AES_KEY = bytes(range(16))


def test_the_platform_sends_to_the_simulated_card_and_reads_its_por(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("YGGDRASIM_CARD_BACKEND", "sim")
    monkeypatch.setenv("YGGDRASIM_RUNTIME_ROOT", str(tmp_path / "runtime"))
    monkeypatch.setenv("PCSCLITE_CSOCK_NAME", "/nonexistent/pcscd.comm")
    monkeypatch.setenv("YGGDRASIM_ALLOW_DEMO_KEYS", "1")
    from SIMCARD.connection import get_shared_engine

    security = get_shared_engine().state.scp80_security
    monkeypatch.setattr(security, "spi", "1639")
    monkeypatch.setattr(security, "kic", "12")
    monkeypatch.setattr(security, "kid", "12")
    monkeypatch.setattr(security, "tar", "B00120")
    monkeypatch.setattr(security, "key_enc", AES_KEY)
    monkeypatch.setattr(security, "key_mac", AES_KEY)
    platform = OtaPlatform(OtaStore(tmp_path / "ota.sqlite3"), counter_path=tmp_path / "c.json")
    platform.add_card("sim", eid="89049032123451234512345678901235")
    platform.put_scp80_keyset("sim", "rfm", domain="MNO-SD", tar="B00120", kic=AES_KEY.hex(), kid=AES_KEY.hex(),
                              kic_indicator="12", kid_indicator="12", spi="1639")
    operation = platform.queue("sim", "rfm", kind="rfm", fmt="expanded", script_text="00A40004022FE2\n00B000000A")
    done = platform.send(operation.id).operation
    assert done.state == STATE_DONE, done.data
    assert done.data["por"]["security"] == "verified"
    assert done.data["result"] == "2 of 2 command(s) run, last status 9000."
