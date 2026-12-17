# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""OTA counters kept per EID, ICCID, key set and TAR.

TS 102 225 v19 Annex A.1 lets a card keep a counter per key version, and a
card may keep one per TAR; a sender with one counter fails the "exactly one
higher" mode once it has addressed a second TAR or a second profile with the
same keys. The OTA shell keys every counter by the card's EID, the ICCID of
the profile the packet goes to, the key versions and the TAR, learns TARs
from its parameters, from Response Packets and from profile packages, and
keeps each EID and ICCID pair apart: a profile moved to another eUICC counts
anew.
"""

from __future__ import annotations

import contextlib
import io
from pathlib import Path

import pytest

from SCP80.counters import (
    COUNTER_MODE_HIGHER,
    COUNTER_MODE_ONE_HIGHER,
    CounterIdentityUnknown,
    CounterStore,
    counter_mode,
    keyset_ref,
    tars_from_profile_package,
    toolkit_parameter_tars,
)

EID_A = "89049032000000000000000000000017"
EID_B = "89049032000000000000000000000025"
ICCID_1 = "8988201234567890121"
ICCID_2 = "8988201234567890139"
KEYSET = "33"


@pytest.fixture()
def store(tmp_path: Path) -> CounterStore:
    return CounterStore(tmp_path / "ota_counters.json")


@pytest.fixture()
def config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("YGGDRASIM_RUNTIME_ROOT", str(tmp_path))
    from SCP80.config import ConfigManager

    manager = ConfigManager()
    manager.set("spi", "1621")
    manager.set("kic_indicator", "32")
    manager.set("kid_indicator", "32")
    manager.set("tar", "B20100")
    return manager


def _por(tar: str, cntr: str, status: str = "00") -> dict:
    return {"valid": True, "tar": tar, "cntr": cntr, "status_code": status, "counter_admitted": True}


# --- the pairs ------------------------------------------------------------------


def test_a_new_pair_is_recorded_and_reported(store: CounterStore) -> None:
    assert "new card and profile pair" in store.check_pair(EID_A, ICCID_1)
    assert store.check_pair(EID_A, ICCID_1) is None
    assert CounterStore(store.path).data["pairs"] == {ICCID_1: [EID_A]}


def test_the_same_iccid_on_two_eids_keeps_two_counters(store: CounterStore) -> None:
    """A profile moves between eUICCs: each EID and ICCID pair counts on its own."""
    store.check_pair(EID_A, ICCID_1)
    assert "new card and profile pair" in store.check_pair(EID_B, ICCID_1)
    assert store.eids_of(ICCID_1) == [EID_A, EID_B]
    store.set_counter(EID_A, ICCID_1, KEYSET, "B20100", "0000000030")
    assert store.next_counter(EID_B, ICCID_1, KEYSET, "B20100", COUNTER_MODE_ONE_HIGHER) == "0000000001"
    assert store.next_counter(EID_A, ICCID_1, KEYSET, "B20100", COUNTER_MODE_ONE_HIGHER) == "0000000030"


# --- the entries ----------------------------------------------------------------


def test_the_old_single_counter_seeds_the_first_entry_only(store: CounterStore) -> None:
    assert store.next_counter(EID_A, ICCID_1, KEYSET, "B20100", COUNTER_MODE_ONE_HIGHER, legacy="000000002A") == "000000002A"
    assert store.next_counter(EID_A, ICCID_1, KEYSET, "B20101", COUNTER_MODE_ONE_HIGHER, legacy="000000002A") == "0000000001"
    # The seeded entry keeps its value; the legacy value is not read again.
    assert store.next_counter(EID_A, ICCID_1, KEYSET, "B20100", COUNTER_MODE_ONE_HIGHER, legacy="00000000FF") == "000000002A"


def test_a_tar_in_a_response_packet_is_logged_with_its_counter(store: CounterStore) -> None:
    assert store.record_response(EID_A, ICCID_1, KEYSET, "0000000007", _por("B00010", "0000000007")) is None
    entry = store.entry(EID_A, ICCID_1, KEYSET, "B00010")
    assert entry["source"] == "response"
    assert entry["card_cntr"] == "0000000007"
    assert entry["cntr"] == "0000000008"
    assert entry["status"] == "00"


def test_the_counter_mode_decides_the_next_counter(store: CounterStore) -> None:
    store.set_counter(EID_A, ICCID_1, KEYSET, "B20100", "0000000010")
    store.record_response(EID_A, ICCID_1, KEYSET, "0000000004", _por("B20100", "0000000004"))
    # '11': exactly one above the counter the card took; '10': anything above.
    assert store.next_counter(EID_A, ICCID_1, KEYSET, "B20100", COUNTER_MODE_ONE_HIGHER) == "0000000005"
    assert store.next_counter(EID_A, ICCID_1, KEYSET, "B20100", COUNTER_MODE_HIGHER) == "0000000010"
    assert counter_mode("1621") == COUNTER_MODE_HIGHER
    assert counter_mode("1E21") == COUNTER_MODE_ONE_HIGHER


@pytest.mark.parametrize(
    ("status", "words"),
    [("02", "CNTR low"), ("03", "CNTR high"), ("04", "blocked")],
)
def test_a_counter_error_is_reported_and_confirms_nothing(store: CounterStore, status: str, words: str) -> None:
    line = store.record_response(EID_A, ICCID_1, KEYSET, "0000000003", _por("B20100", "0000000003", status))
    assert words in line
    assert store.entry(EID_A, ICCID_1, KEYSET, "B20100")["card_cntr"] is None


def test_an_unsecured_response_with_cntr_zero_confirms_nothing(store: CounterStore) -> None:
    """TS 102 225 v19 clause 4.1 rule 4: CNTR zero when the sender is not authenticated."""
    store.record_response(EID_A, ICCID_1, KEYSET, "0000000003", _por("B20100", "0000000000", "01"))
    assert store.entry(EID_A, ICCID_1, KEYSET, "B20100")["card_cntr"] is None


# --- through the configuration -----------------------------------------------------


def test_two_profiles_with_the_same_keys_and_tar_keep_apart_counters(config) -> None:
    config.bind_counter({"eid": EID_A, "iccid": ICCID_1})
    first = config.get("cntr")
    config.increment_counter()
    config.increment_counter()
    config.bind_counter({"eid": EID_A, "iccid": ICCID_2})
    assert config.get("cntr") == "0000000001"
    config.bind_counter({"eid": EID_A, "iccid": ICCID_1})
    assert int(config.get("cntr"), 16) == int(first, 16) + 2


def test_offline_building_takes_the_explicit_eid_and_iccid(config) -> None:
    with pytest.raises(CounterIdentityUnknown):
        config.bind_counter({})
    config.set("card_eid", EID_B)
    config.set("card_iccid", ICCID_2)
    assert config.bind_counter({}) == (EID_B, ICCID_2, keyset_ref("32", "32"), "B20100")


def test_a_set_counter_corrects_the_bound_entry(config) -> None:
    config.bind_counter({"eid": EID_A, "iccid": ICCID_1})
    config.set("cntr", "0000000099")
    assert config.counter_store().entry(EID_A, ICCID_1, "33", "B20100")["cntr"] == "0000000099"


def test_a_tar_set_in_the_parameters_waits_for_a_packet(config) -> None:
    from SCP80.cli import OtaShell

    config.set("card_eid", EID_A)
    config.set("card_iccid", ICCID_1)
    shell = OtaShell.__new__(OtaShell)
    shell.config = config
    shell.transport = None
    with contextlib.redirect_stdout(io.StringIO()):
        shell.do_set("tar", "B0", "00", "10")
    assert config.counter_store().entry(EID_A, ICCID_1, "33", "B00010") is None
    with contextlib.redirect_stdout(io.StringIO()):
        shell._bind_counter()
    entry = config.counter_store().entry(EID_A, ICCID_1, "33", "B00010")
    assert entry is not None and entry["source"] == "parameters"


def test_cntr_low_asks_before_the_stored_counter_moves(config, monkeypatch: pytest.MonkeyPatch) -> None:
    from SCP80.cli import OtaShell

    config.bind_counter({"eid": EID_A, "iccid": ICCID_1})
    shell = OtaShell.__new__(OtaShell)
    shell.config = config
    monkeypatch.setattr(OtaShell, "_interactive", staticmethod(lambda: True))
    answers = iter(["", "0000000040"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    sent = config.get("cntr")
    with contextlib.redirect_stdout(io.StringIO()):
        shell._record_response(sent, _por("B20100", sent, "02"))
        assert config.counter_store().entry(EID_A, ICCID_1, "33", "B20100")["cntr"] == sent
        shell._record_response(sent, _por("B20100", sent, "02"))
    assert config.counter_store().entry(EID_A, ICCID_1, "33", "B20100")["cntr"] == "0000000040"


# --- what the card and a package tell ------------------------------------------------


def test_the_eid_is_read_through_the_isd_r_on_a_channel_of_its_own() -> None:
    from SCP80 import transport as transport_module

    transport = transport_module.Transport.__new__(transport_module.Transport)
    transport.conn = object()
    transport._card_identities = None
    sent: list[str] = []
    eid_answer = bytes.fromhex("BF3E125A10") + bytes.fromhex(EID_A)
    answers = {
        "0070000001": (b"\x02", 0x9000),
        "02A4040010A0000005591010FFFFFFFF890000010000": (b"", 0x9000),
        "82E2910006BF3E035C015A00": (eid_answer, 0x9000),
        "00708002": (b"", 0x9000),
    }

    def fake_transmit(apdu_hex: str, **kwargs):
        del kwargs
        sent.append(apdu_hex)
        return answers.get(apdu_hex, (b"", 0x6A82))

    transport.transmit = fake_transmit
    transport.read_iccid = lambda: ICCID_1
    assert transport.card_identities() == {"iccid": ICCID_1, "eid": EID_A}
    assert sent[-1] == "00708002"
    transport.card_identities()
    assert len(sent) == 4


def test_toolkit_parameters_give_their_tars() -> None:
    field = bytes.fromhex("0100010100000202011606B20100B2010200")
    assert toolkit_parameter_tars(field) == ["B20100", "B20102"]
    assert toolkit_parameter_tars(b"") == []
    assert toolkit_parameter_tars(bytes.fromhex("01000101000002020116")) == []


def test_toolkit_parameters_carry_no_access_domain() -> None:
    # TS 102 226 v19 clause 8.2.1.3.2.2.1: the UICC toolkit field starts with the priority. This is the
    # uiccToolkitApplicationSpecificParametersField of the TS.48 v7.0 test profile (SAIP 2.3): TAR
    # Value(s) B20100 and 000000, read as one access domain octet and no TAR before.
    field = bytes.fromhex("010000000002010206B2010000000000")
    assert toolkit_parameter_tars(field) == ["B20100", "000000"]
    # Clause 8.2.1.3.2.1: the 'CA' field puts an Access Domain in front.
    assert toolkit_parameter_tars(bytes.fromhex("0100") + field, access_domain=True) == ["B20100", "000000"]


def test_a_package_gives_its_iccid_and_tars() -> None:
    class PE:
        def __init__(self, pe_type: str, decoded: dict) -> None:
            self.type = pe_type
            self.decoded = decoded

    field = bytes.fromhex("0100010100000202011603B20100")
    sequence = type("Sequence", (), {})()
    sequence.pe_list = [
        PE("header", {"iccid": bytes.fromhex("988802214365870921F1")}),
        PE("securityDomain", {"instance": {"applicationParameters": {"uiccToolkitApplicationSpecificParametersField": field}}}),
        PE("application", {"instanceList": [{"applicationParameters": {"uiccToolkitApplicationSpecificParametersField": bytes.fromhex("0100010100000202011603B00010")}}]}),
    ]
    assert tars_from_profile_package(sequence) == ("8988201234567890121", ["B20100", "B00010"])
