# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The simulated card's switch for a low counter answered with the unsecured '06'.

A test eUICC answered a counter below its own with '06' (Unidentified
security error) in clear, CNTR zero and no CC, where TS 102 225 v19 clause
5.2 Table 5 gives '02' (CNTR low): a card that cannot secure the PoR as SPI2
asks sends the unsecured answer of clause 4.1 rule 4. The simulated card can
now give that answer, off by default (``YGGDRASIM_SIM_OTA_LOW_COUNTER_06`` or
``scp80_security.low_counter_unsecured_06``), so the Local OTA platform's
and the OTA shell's correction can be tried end to end. Off, it answers '02'.
The counter does not move either way.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ota_local_support import FakeOtaCard  # noqa: E402

from SCP80.ota_local import por as por_module  # noqa: E402
from SCP80.ota_local.service import OtaPlatform  # noqa: E402
from SCP80.ota_local.store import STATE_DONE, STATE_ERROR, OtaStore  # noqa: E402
from SIMCARD.engine import SimulatedSimCardEngine  # noqa: E402
from SIMCARD.etsi_fs import build_default_state  # noqa: E402
from SIMCARD.scp80 import Scp80Logic, _CommandHeader  # noqa: E402
from yggdrasim_common.env_flags import (  # noqa: E402
    CATEGORY_SIM_BEHAVIOUR,
    KIND_BOOL_TOGGLE,
    get_flag,
)
from yggdrasim_common.gui_server.actions.registry import (  # noqa: E402
    ActionContext,
    ensure_builtin_actions_loaded,
)

FLAG = "YGGDRASIM_SIM_OTA_LOW_COUNTER_06"
AES_KEY = bytes(range(16))
# SGP.26 test EID.
EID = "89049032123451234512345678901235"
TAR = bytes.fromhex("B00120")
READ_ICCID = "00A40004022FE2\n00B000000A"


def _logic(on: bool) -> Scp80Logic:
    state = build_default_state()
    state.scp80_security.key_enc = AES_KEY
    state.scp80_security.key_mac = AES_KEY
    state.scp80_security.low_counter_unsecured_06 = on
    return Scp80Logic(state, lambda apdu: (b"", 0x90, 0x00))


@pytest.mark.parametrize("spi2", [0x19, 0x39, 0x09, 0x21])
def test_the_unsecured_06_is_the_reference_card_s_answer_byte_for_byte(spi2: int) -> None:
    header = _CommandHeader(spi1=0x16, spi2=spi2, kic=0x12, kid=0x12, tar=TAR, cntr=bytes.fromhex("0000000003"))
    logic = _logic(True)
    assert logic.low_counter_unsecured_06()
    sim = logic._response_packet(header, 0x06, b"", True, unsecured=True)
    fake = FakeOtaCard()
    reference, _sw = fake._respond(spi2 & ~0x20, TAR, bytes(5), 0x06, b"", secure=False)
    # FakeOtaCard's answer carries the user data header '02 71 00'; the Response Packet follows it.
    assert sim == reference[3:]
    assert sim.hex().upper() == "000B0AB001200000000000" + "0006"


def test_off_by_default_and_table_5_s_02_stays() -> None:
    assert build_default_state().scp80_security.low_counter_unsecured_06 is False
    assert _logic(False).low_counter_unsecured_06() is False


def test_the_flag_is_registered_as_a_simulator_toggle() -> None:
    flag = get_flag(FLAG)
    assert flag is not None and flag.kind == KIND_BOOL_TOGGLE
    assert flag.category == CATEGORY_SIM_BEHAVIOUR


@pytest.fixture
def sim(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("YGGDRASIM_CARD_BACKEND", "sim")
    monkeypatch.setenv("YGGDRASIM_RUNTIME_ROOT", str(tmp_path / "runtime"))
    monkeypatch.setenv("YGGDRASIM_LOCAL_OTA_STORE", str(tmp_path / "store"))
    monkeypatch.setenv("PCSCLITE_CSOCK_NAME", "/nonexistent/pcscd.comm")
    monkeypatch.setenv("YGGDRASIM_ALLOW_DEMO_KEYS", "1")
    monkeypatch.delenv(FLAG, raising=False)
    from SIMCARD.connection import get_shared_engine

    engine = get_shared_engine()
    security = engine.state.scp80_security
    for name, value in (("spi", "1639"), ("kic", "12"), ("kid", "12"), ("tar", "B00120"),
                        ("key_enc", AES_KEY), ("key_mac", AES_KEY), ("counter", 0x18)):
        monkeypatch.setattr(security, name, value)
    platform = OtaPlatform(OtaStore.default())
    platform.add_card("sim", eid=EID)
    platform.put_scp80_keyset("sim", "rfm", domain="MNO-SD", tar="B00120", kic=AES_KEY.hex(), kid=AES_KEY.hex(),
                              kic_indicator="12", kid_indicator="12", spi="1639")
    return engine, platform


def _send(platform: OtaPlatform):
    operation = platform.queue("sim", "rfm", kind="rfm", fmt="expanded", script_text=READ_ICCID)
    return platform.send(operation.id)


def test_switched_off_the_simulated_card_answers_02(sim) -> None:
    engine, platform = sim
    outcome = _send(platform)
    assert outcome.operation.state == STATE_ERROR
    assert outcome.operation.data["por"]["status_code"] == "02"
    assert outcome.operation.data["por"]["security"] == por_module.VERIFIED
    assert engine.state.scp80_security.counter == 0x18


def test_switched_on_the_platform_sees_06_sets_the_counter_and_is_verified(sim, monkeypatch) -> None:
    engine, platform = sim
    monkeypatch.setenv(FLAG, "1")
    outcome = _send(platform)
    por = outcome.operation.data["por"]
    assert outcome.operation.state == STATE_ERROR
    assert (por["status_code"], por["cntr"], por["security"]) == ("06", "0000000000", por_module.UNSECURED)
    assert "possibly the counter" in outcome.operation.data["error"]
    assert "Counters -- set" in "\n".join(outcome.lines)
    assert engine.state.scp80_security.counter == 0x18
    # The correction, from the GUI's Queue tab.
    actions = {spec.id: spec for spec in ensure_builtin_actions_loaded().all() if spec.subsystem == "Local OTA"}
    actions["ota_local.cntr_set"].dispatcher(ActionContext(), card="sim", keyset="rfm", counter="0000000019")
    outcome = _send(platform)
    assert outcome.operation.state == STATE_DONE, outcome.lines
    assert outcome.operation.data["por"]["security"] == por_module.VERIFIED
    assert engine.state.scp80_security.counter == 0x19


def test_a_private_engine_keeps_to_its_own_state(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv(FLAG, "1")
    root = tmp_path / "simcard"
    (root / "profile_store").mkdir(parents=True)
    engine = SimulatedSimCardEngine(euicc_store_root=str(root), profile_store_path=str(root / "profile_store"),
                                    quirks_path="none", behaviour_profile_path="none", private=True)
    assert engine.scp80.low_counter_unsecured_06() is False
    engine.state.scp80_security.low_counter_unsecured_06 = True
    assert engine.scp80.low_counter_unsecured_06() is True
