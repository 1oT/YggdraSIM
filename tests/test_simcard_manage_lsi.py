# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""MANAGE LSI on the simulated card and the isolation of its logical secure elements.

ETSI TS 102 221 v18.4 §11.1.25 (MANAGE LSI, Table 11.34c), §7.5 (logical secure element
interfaces), §8.10 (each LSE its own file system, security status and CAT session) and
Table 6.7 (the ATR's LSI bits); SGP.22 v3.1 §3.4.1.1 (tags '90' and '91' of configure
LSIs, Tables 6d and 6e, and the four worked examples, used here as test vectors). Raw
APDUs only. With the MEP capability off the card is the single-interface card it was.
"""
from __future__ import annotations

import pytest

from SCP03.transport.card import CardTransporter
from SIMCARD.engine import SimulatedSimCardEngine
from SIMCARD.lse_base import (
    NOT_SUPPORTED_P1,
    TABLE_11_34C,
    atr_lsi_supported,
    atr_with_lsis,
    configure_lsis,
)
from SIMCARD.state import SimMepConfig

# Table 11.34c, transcribed again here: P1 -> meaning; every other value RFU.
TABLE_11_34C_TRANSCRIBED = {
    0x00: "Select LSI",
    0x01: "Reset LSE",
    0x02: "Assign SWP",
    0x03: "Retrieve SWP",
    0x04: "Configure LSIs",
}
# Configure LSIs of SGP.22 v3.1 §3.4.1.1 example 1's Device: highest LSI 2, MEP-B then MEP-A1, 2 Profiles.
DEVICE_EXAMPLE_1 = "80010290020301910102"
ICCID_FID = "2FE2"


def _engine(tmp_path, modes=(0x01, 0x02, 0x03), highest=2, enabled_max=2) -> SimulatedSimCardEngine:
    engine = SimulatedSimCardEngine(euicc_store_root=str(tmp_path / "euicc"), private=True)
    if modes:
        engine.state.mep = SimMepConfig(modes=list(modes), highest_lsi=highest, enabled_max=enabled_max)
    engine.reset()
    return engine


def _tx(engine: SimulatedSimCardEngine, apdu_hex: str) -> tuple[str, str]:
    data, sw1, sw2 = engine.transmit(bytes.fromhex(apdu_hex))
    return bytes(data).hex().upper(), f"{sw1:02X}{sw2:02X}"


def _configure(engine: SimulatedSimCardEngine, data_hex: str = DEVICE_EXAMPLE_1) -> tuple[str, str]:
    data = bytes.fromhex(data_hex)
    return _tx(engine, "807C0400" + f"{len(data):02X}" + data_hex + "00")


def _select_lsi(engine: SimulatedSimCardEngine, lsi: int) -> str:
    return _tx(engine, f"807C00{lsi:02X}")[1]


def _select_iccid(engine: SimulatedSimCardEngine) -> str:
    assert _tx(engine, "00A40004023F00")[1] == "9000"
    return _tx(engine, "00A4000402" + ICCID_FID)[1]


class TestTable1134c:
    def test_the_table_is_whole(self) -> None:
        assert TABLE_11_34C == TABLE_11_34C_TRANSCRIBED
        # The one row not carried out, with its reason.
        assert set(NOT_SUPPORTED_P1) == {0x02}

    @pytest.mark.parametrize("p1", [0x05, 0x10, 0x80, 0xFF])
    def test_rfu_p1_is_refused(self, tmp_path, p1: int) -> None:
        engine = _engine(tmp_path)
        assert _configure(engine)[1] == "9000"
        assert _tx(engine, f"807C{p1:02X}0000")[1] == "6A86"

    def test_each_row(self, tmp_path) -> None:
        engine = _engine(tmp_path)
        assert _configure(engine) == ("800102900403010203910102", "9000")
        # Select LSI: no data, empty answer.
        assert _tx(engine, "807C0001") == ("", "9000")
        # Reset LSE: the LSE's ATR under '80'.
        data, sw = _tx(engine, "807C010200")
        atr = engine.get_atr().hex().upper()
        assert (data, sw) == ("80" + f"{len(atr) // 2:02X}" + atr, "9000")
        assert engine.lse.selected == 2
        # Assign SWP: no UICC-CLF interface.
        assert _tx(engine, "807C020100")[1] == "6A81"
        # Retrieve SWP: 'FF', none assigned; P2 must be '00'.
        assert _tx(engine, "807C030000") == ("8001FF", "9000")
        assert _tx(engine, "807C030100")[1] == "6A86"

    def test_p2_above_the_agreed_highest_lsi_is_refused(self, tmp_path) -> None:
        engine = _engine(tmp_path)
        _configure(engine)
        assert _select_lsi(engine, 3) == "6A86"
        assert _tx(engine, "807C012000")[1] == "6A86"


class TestConfigureLsis:
    def test_configure_first(self, tmp_path) -> None:
        engine = _engine(tmp_path)
        # A command on an LSI other than 0, and any other MANAGE LSI, before configure.
        assert _select_lsi(engine, 1) == "6985"
        assert _select_lsi(engine, 0) == "6985"
        assert _tx(engine, "807C010000")[1] == "6985"
        assert _tx(engine, "807C030000")[1] == "6985"
        assert engine.lse.selected == 0

    def test_configure_once_per_card_session(self, tmp_path) -> None:
        engine = _engine(tmp_path)
        assert _configure(engine)[1] == "9000"
        assert _configure(engine)[1] == "6985"
        # A reset of the physical interface begins a new card session.
        engine.reset()
        assert _select_lsi(engine, 1) == "6985"
        assert _configure(engine)[1] == "9000"
        assert _select_lsi(engine, 1) == "9000"

    def test_configure_without_the_mandatory_tlv_is_refused(self, tmp_path) -> None:
        engine = _engine(tmp_path)
        assert _configure(engine, "810100")[1] == "6A80"
        assert _configure(engine, "8002")[1] == "6A80"
        # '90' without '91' (SGP.22 v3.1 Table 6d has both).
        assert _configure(engine, "800102900101")[1] == "6A80"
        assert _configure(engine, "800102")[1] == "9000"

    def test_the_highest_lsi_follows_the_terminal_and_the_card(self, tmp_path) -> None:
        engine = _engine(tmp_path, highest=2)
        # A value above '1F' is read as '1F'; the answer is not above the card's.
        assert _configure(engine, "80013F") == ("800102", "9000")
        other = _engine(tmp_path / "b", highest=5)
        assert _configure(other, "800103810101") == ("800103810100", "9000")

    @pytest.mark.parametrize(
        ("card_modes", "card_highest", "card_max", "command", "response"),
        [
            # Example 1: eUICC with MEP-A1 and MEP-A2, 3 or more LSIs, 2 or more Profiles.
            ((0x02, 0x01), 2, 2, DEVICE_EXAMPLE_1, "8001029003010201910102"),
            # Example 2: eUICC with all three modes, 2 LSIs and 2 Profiles.
            ((0x01, 0x02, 0x03), 1, 2, DEVICE_EXAMPLE_1, "800101900403010203910102"),
            # Example 3: eUICC with MEP-A2 only: no joint mode.
            ((0x02,), 2, 2, DEVICE_EXAMPLE_1, "80010290020002910102"),
            # Example 4: Device with 5 LSIs, MEP-A1 then MEP-A2, 4 Profiles; eUICC MEP-A2 and MEP-B,
            # 4 LSIs and 3 Profiles.
            ((0x02, 0x03), 3, 3, "80010490020102910104", "8001039003020203910103"),
        ],
    )
    def test_the_sgp22_examples(self, card_modes, card_highest, card_max, command, response) -> None:
        result = configure_lsis(
            bytes.fromhex(command), card_highest=card_highest, card_modes=list(card_modes), card_enabled_max=card_max
        )
        assert result is not None
        assert result.response.hex().upper() == response

    def test_the_agreement_is_recorded(self, tmp_path) -> None:
        engine = _engine(tmp_path, modes=(0x02, 0x01))
        assert _configure(engine)[1] == "9000"
        session = engine.state.lse_session
        assert (session.configured, session.highest, session.mode, session.enabled_max, session.nad) == (
            True, 2, 0x01, 2, False,
        )

    def test_other_tlvs_are_ignored(self, tmp_path) -> None:
        engine = _engine(tmp_path)
        assert _configure(engine, "800102A3020000") == ("800102", "9000")


class TestIsolation:
    def test_selection_and_pin_state_stay_with_their_lse(self, tmp_path) -> None:
        engine = _engine(tmp_path)
        _configure(engine)
        # LSI 1: EF.ICCID selected, PIN 1 enabled (and so verified).
        assert _select_lsi(engine, 1) == "9000"
        assert _select_iccid(engine) == "9000"
        assert _tx(engine, "002800010831323334FFFFFFFF")[1] == "9000"
        assert _tx(engine, "00200001")[1] == "9000"
        # LSI 2: its own MF, PIN 1 disabled there.
        assert _select_lsi(engine, 2) == "9000"
        assert _tx(engine, "00B000000A")[1] != "9000"
        assert engine.state.chv_references[0x01].enabled is False
        assert _tx(engine, "002800010831323334FFFFFFFF")[1] == "9000"
        # Reset LSE 2 ends LSI 2's verification only.
        assert _tx(engine, "807C010200")[1] == "9000"
        assert _tx(engine, "00200001")[1] == "63C3"
        assert _select_lsi(engine, 1) == "9000"
        assert _tx(engine, "00200001")[1] == "9000"
        iccid, sw = _tx(engine, "00B000000A")
        assert sw == "9000" and len(iccid) == 20

    def test_reset_lse_leaves_the_other_lse_alone_and_selects_its_lsi(self, tmp_path) -> None:
        engine = _engine(tmp_path)
        _configure(engine)
        assert _select_lsi(engine, 2) == "9000"
        assert _select_iccid(engine) == "9000"
        assert _select_lsi(engine, 1) == "9000"
        assert _select_iccid(engine) == "9000"
        counter = engine.state.reset_counter
        assert _tx(engine, "807C010100")[1] == "9000"
        assert engine.lse.selected == 1
        assert _tx(engine, "00B000000A")[1] != "9000"
        # The reset generation is the physical interface's.
        assert engine.state.reset_counter == counter
        assert _select_lsi(engine, 2) == "9000"
        assert _tx(engine, "00B000000A")[1] == "9000"

    def test_reset_lse_selects_an_lsi_that_was_not_selected(self, tmp_path) -> None:
        engine = _engine(tmp_path)
        _configure(engine)
        assert _tx(engine, "807C010200")[1] == "9000"
        assert engine.lse.selected == 2
        assert engine.state.lse_session.selected == 2

    def test_physical_reset_resets_every_lse(self, tmp_path) -> None:
        engine = _engine(tmp_path)
        _configure(engine)
        for lsi in (2, 1):
            assert _select_lsi(engine, lsi) == "9000"
            assert _select_iccid(engine) == "9000"
        counter = engine.state.reset_counter
        engine.reset()
        assert engine.state.reset_counter == counter + 1
        assert engine.lse.selected == 0
        assert engine.state.lse_session.configured is False
        _configure(engine)
        for lsi in (0, 1, 2):
            assert _select_lsi(engine, lsi) == "9000"
            assert _tx(engine, "00B000000A")[1] != "9000", f"LSI {lsi} kept its selection"

    def test_logical_channels_are_per_lse(self, tmp_path) -> None:
        engine = _engine(tmp_path)
        _configure(engine)
        assert _select_lsi(engine, 1) == "9000"
        assert _tx(engine, "0070000001") == ("01", "9000")
        assert _tx(engine, "0070000001") == ("02", "9000")
        assert _select_lsi(engine, 2) == "9000"
        assert _tx(engine, "0070000001") == ("01", "9000")
        assert _select_lsi(engine, 0) == "9000"
        assert _tx(engine, "0070000001") == ("01", "9000")
        assert _select_lsi(engine, 1) == "9000"
        assert _tx(engine, "0070000001") == ("03", "9000")


class TestAtr:
    def test_the_atr_offers_lsis_when_on(self, tmp_path) -> None:
        engine = _engine(tmp_path)
        atr = engine.get_atr()
        assert atr_lsi_supported(atr)
        transporter = CardTransporter.__new__(CardTransporter)
        transporter.get_atr_bytes = lambda: atr
        lines = "\n".join(transporter.describe_atr())
        assert "LSIs supported" in lines
        assert "correct checksum" in lines
        # The configured ATR is kept; only the answer to reset carries the bits.
        assert atr_lsi_supported(bytes(engine.state.atr)) is False

    def test_an_atr_without_global_bytes_gets_them(self) -> None:
        # TS, T0 with TD1 (T = 0) and no global interface bytes, two historical bytes.
        plain = bytes.fromhex("3B82" "00" "8031")
        offered = atr_with_lsis(plain)
        assert atr_lsi_supported(offered)
        check = 0
        for value in offered[1:]:
            check ^= value
        assert check == 0

    def test_a_tb_already_there_keeps_its_bits(self) -> None:
        # TD2 names T = 15 with TB3 '82' (eUICC-related functions): b1 joins b2.
        atr = bytes.fromhex("3B8080" "2F" "82" "00")
        atr = atr[:-1] + bytes([_xor(atr[1:-1])])
        offered = atr_with_lsis(atr)
        assert offered[4] == 0x83
        assert _xor(offered[1:]) == 0


def _xor(data: bytes) -> int:
    check = 0
    for value in data:
        check ^= value
    return check


class TestOff:
    def test_manage_lsi_is_unknown_and_the_atr_unchanged(self, tmp_path) -> None:
        engine = _engine(tmp_path, modes=())
        assert engine.state.mep.enabled() is False
        assert _configure(engine)[1] == "6D00"
        assert _tx(engine, "807C000000")[1] == "6D00"
        assert engine.get_atr() == bytes(engine.state.atr)
        assert atr_lsi_supported(engine.get_atr()) is False
        assert engine.lse.contexts == {}

    def test_the_configuration_is_persisted_while_on(self, tmp_path) -> None:
        from SIMCARD.euicc_store import _serialize_state, apply_mep_config_payload

        engine = _engine(tmp_path, modes=(0x01,))
        payload = _serialize_state(engine.state)
        assert payload["mep"]["modes"] == [1]
        engine.state.mep = SimMepConfig()
        assert "mep" not in _serialize_state(engine.state)
        apply_mep_config_payload(engine.state, payload["mep"])
        assert engine.state.mep.modes == [1]
        apply_mep_config_payload(engine.state, {"modes": [7, "x"], "highest_lsi": 99})
        assert engine.state.mep.enabled() is False
