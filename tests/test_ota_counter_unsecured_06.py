# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""A low counter answered with an unsecured '06' (Unidentified security error), CNTR zero.

Found on a test eUICC: with SPI '16 39' (PoR ciphered with a CC, by
SMS-SUBMIT) a counter below the card's was answered '06' in clear with CNTR
zero, where SPI2 '21' (PoR in clear) drew '02' (CNTR low, TS 102 225 v19
clause 5.2 Table 5). A card that cannot secure the PoR as SPI2 asks sends the
unsecured answer of clause 4.1 rule 4. The platform and the OTA shell report
it as possibly the counter, with the last counter the card confirmed, and
offer the correction they offer for '02'; nothing moves until the operator
sets it, and a PoR that verifies confirms it.
"""

from __future__ import annotations

import contextlib
import io
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ota_local_support import EID, ICCID, KEY_ENC, KEY_MAC, FakeOtaCard  # noqa: E402

from SCP80.counters import CounterStore, counter_resync_suggested, unsecured_security_error  # noqa: E402
from SCP80.ota_local import por as por_module  # noqa: E402
from SCP80.ota_local.service import OtaPlatform  # noqa: E402
from SCP80.ota_local.shell import HELP  # noqa: E402
from SCP80.ota_local.store import STATE_DONE, STATE_ERROR, OtaStore  # noqa: E402

READ_ICCID = "00A40004022FE2\n00B000000A"
TAR = bytes.fromhex("B00120")


@pytest.fixture(autouse=True)
def _demo_keys_quiet(monkeypatch):
    monkeypatch.setenv("YGGDRASIM_ALLOW_DEMO_KEYS", "1")


@pytest.fixture
def platform(tmp_path: Path) -> OtaPlatform:
    platform = OtaPlatform(OtaStore(tmp_path / "ota.sqlite3"), counter_path=tmp_path / "ota_counters.json")
    platform.add_card("card", eid=EID, iccid=ICCID)
    platform.put_scp80_keyset("card", "rfm", domain="MNO-SD", tar="B00120", kic=KEY_ENC.hex(), kid=KEY_MAC.hex(),
                              kic_indicator="12", kid_indicator="12", spi="1639")
    return platform


def _send(platform: OtaPlatform, card: FakeOtaCard):
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    return platform.send(operation.id, connection=card)


def test_platform_reports_possibly_the_counter_and_moves_nothing(platform):
    card = FakeOtaCard(low_counter_unsecured_06=True)
    assert _send(platform, card).operation.state == STATE_DONE
    entry = platform.counters.entry(EID, ICCID, "11", "B00120")
    assert entry["card_cntr"] == "0000000001"
    # Another sender moved the card's counter on.
    card.counters[TAR] = 0x18
    outcome = _send(platform, card)
    operation = outcome.operation
    assert operation.state == STATE_ERROR
    assert operation.data["por"]["status_code"] == "06"
    assert operation.data["por"]["security"] == por_module.UNSECURED
    assert operation.data["por"]["cntr"] == "0000000000"
    text = "\n".join(outcome.lines)
    assert "possibly the counter" in text
    assert "last confirmed counter is 0000000001" in text
    assert "COUNTERS SET card rfm" in text
    assert "possibly the counter" in operation.data["error"]
    # The PoR moved nothing: the next counter is the one the delivery spent past, the confirmed one stays.
    entry = platform.counters.entry(EID, ICCID, "11", "B00120")
    assert entry["cntr"] == "0000000003"
    assert entry["card_cntr"] == "0000000001"
    assert entry["status"] == "06"
    # The operator's correction, then a PoR that verifies confirms it.
    platform.counters.set_counter(EID, ICCID, "11", "B00120", "0000000019")
    outcome = _send(platform, card)
    assert outcome.operation.state == STATE_DONE, outcome.lines
    assert outcome.operation.data["por"]["security"] == por_module.VERIFIED
    assert platform.counters.entry(EID, ICCID, "11", "B00120")["card_cntr"] == "0000000019"


def test_without_a_confirmed_counter_the_report_says_so(platform):
    card = FakeOtaCard(low_counter_unsecured_06=True, counters={TAR: 0x18})
    outcome = _send(platform, card)
    text = "\n".join(outcome.lines)
    assert outcome.operation.state == STATE_ERROR
    assert "possibly the counter" in text
    assert "no counter of the card is confirmed yet" in text
    assert "COUNTERS SET card rfm" in text


def test_a_low_counter_answered_02_offers_the_same_correction(platform):
    card = FakeOtaCard(counters={TAR: 0x18})
    outcome = _send(platform, card)
    text = "\n".join(outcome.lines)
    assert outcome.operation.data["por"]["status_code"] == "02"
    assert "CNTR low" in text and "COUNTERS SET card rfm" in text
    assert "possibly the counter" not in outcome.operation.data["error"]


def test_a_secured_06_or_one_with_a_counter_is_not_the_counter(tmp_path):
    store = CounterStore(tmp_path / "c.json")
    base = {"valid": True, "tar": "B00120", "status_code": "06"}
    unsecured = dict(base, cntr="0000000000", security="unsecured")
    assert unsecured_security_error(unsecured) and counter_resync_suggested(unsecured)
    assert not unsecured_security_error(dict(base, cntr="0000000000", security="verified"))
    assert not unsecured_security_error(dict(base, cntr="0000000005", security="unsecured"))
    assert not unsecured_security_error(dict(unsecured, status_code="01"))
    eid, iccid = EID, ICCID
    assert store.record_response(eid, iccid, "11", "0000000004", dict(base, cntr="0000000000",
                                                                       security="verified")) is None
    line = store.record_response(eid, iccid, "11", "0000000004", unsecured)
    assert "possibly the counter" in line and "0000000004 was sent" in line


def test_the_ota_shell_offers_the_resync_for_the_unsecured_06(tmp_path, monkeypatch):
    monkeypatch.setenv("YGGDRASIM_RUNTIME_ROOT", str(tmp_path))
    from SCP80.cli import OtaShell
    from SCP80.config import ConfigManager

    config = ConfigManager()
    config.set("spi", "1639")
    config.set("kic_indicator", "12")
    config.set("kid_indicator", "12")
    config.set("tar", "B00120")
    config.bind_counter({"eid": EID, "iccid": ICCID})
    shell = OtaShell.__new__(OtaShell)
    shell.config = config
    monkeypatch.setattr(OtaShell, "_interactive", staticmethod(lambda: True))
    answers = iter(["0000000019"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    sent = config.get("cntr")
    por = {"valid": True, "tar": "B00120", "cntr": "0000000000", "status_code": "06",
           "security": "unsecured", "counter_admitted": True}
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        shell._record_response(sent, por)
    assert "possibly the counter" in buffer.getvalue()
    assert config.counter_store().entry(EID, ICCID, "11", "B00120")["cntr"] == "0000000019"
    # A '06' whose PoR verifies is a security error of another kind: no offer, nothing asked.
    monkeypatch.setattr("builtins.input", lambda prompt="": pytest.fail("asked for a counter"))
    with contextlib.redirect_stdout(io.StringIO()):
        shell._record_response(sent, dict(por, security="verified", cntr=sent))


def test_the_help_names_the_unsecured_06():
    assert "unsecured '06'" in HELP
