# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""OTA counters: the TARs of YggdraSIM's own INSTALL, and the profile of a named eSIM Port.

Every counter is keyed by the EID, the ICCID of the profile the packets go to,
the key set and the TAR. The SCP03 shell's INSTALL [for install] gives an
instance its TAR Value(s) (ETSI TS 102 226 v19 clause 8.2.1.3.2.7); the OTA
counters log them under the card's EID and ICCID, read beside the secure
session. Under Multiple Enabled Profiles (SGP.22 v3.1 clause 2.12) the OTA
shell's card_port names the eSIM Port whose enabled profile's ICCID keys the
counter (ProfileInfo enabledOnEsimPort, clause 5.7.15).
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

EID = "89049032000000000000000000000017"
ICCID_1 = "8988201234567890121"
ICCID_2 = "8988201234567890139"
ICCID_3 = "8988201234567890147"
EF_ICCID_1 = "988802214365870921F1"
EF_ICCID_2 = "988802214365870931F9"
EF_ICCID_3 = "988802214365870941F7"
ISD_R = "A0000005591010FFFFFFFF8900000100"
# The uiccToolkitApplicationSpecificParametersField of the TS.48 v7.0 test profile: TARs B20100, 000000.
TOOLKIT_FIELD = "010000000002010206B2010000000000"


def _tlv(tag: str, value: str) -> str:
    length = len(value) // 2
    return f"{tag}{length:02X}{value}" if length < 0x80 else f"{tag}81{length:02X}{value}"


def _install_parameters() -> str:
    return "C900" + _tlv("EA", _tlv("80", TOOLKIT_FIELD))


def _eid_answer() -> bytes:
    return bytes.fromhex(_tlv("BF3E", _tlv("5A", EID)))


def _profiles_answer(*profiles: str) -> bytes:
    return bytes.fromhex(_tlv("BF2D", _tlv("A0", "".join(_tlv("E3", entry) for entry in profiles))))


def _profile(ef_iccid: str, state: str, port: str = "") -> str:
    entry = _tlv("5A", ef_iccid) + _tlv("9F70", state)
    return entry + (_tlv("9F24", port) if port else "")


class _Card:
    """A card behind a plain sender: channel 2 opens, EF.ICCID and the ISD-R answer on it."""

    def __init__(self, profiles: bytes = b"") -> None:
        self.sent: list[str] = []
        self.answers = {
            "0070000001": (b"\x02", 0x9000),
            "02A4080C022FE2": (b"", 0x9000),
            "02B000000A": (bytes.fromhex(EF_ICCID_1), 0x9000),
            f"02A4040010{ISD_R}00": (b"", 0x9000),
            "82E2910006BF3E035C015A00": (_eid_answer(), 0x9000),
            "82E291000ABF2D075C055A9F709F2400": (profiles, 0x9000),
            "00708002": (b"", 0x9000),
        }

    def send(self, apdu_hex: str) -> tuple[bytes, int]:
        self.sent.append(apdu_hex)
        return self.answers.get(apdu_hex, (b"", 0x6A82))


@pytest.fixture()
def runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    from yggdrasim_common.device_inventory import DeviceInventoryStore

    monkeypatch.setenv("YGGDRASIM_RUNTIME_ROOT", str(tmp_path))
    # The OTA settings keep their state in the device inventory, whose path is
    # fixed when the module is first imported: another test of the same run
    # (test_scp80_counters, test_scp80_por_line_and_tar_log) left card_eid and
    # card_iccid there, so the inventory follows this test's runtime root too.
    # test_runtime_paths reloads that module, so SCP80.config may hold the class of an earlier import: patch both.
    import SCP80.config as ota_config

    for store in {DeviceInventoryStore, ota_config.DeviceInventoryStore}:
        monkeypatch.setattr(store, "DEFAULT_DB_PATH", tmp_path / "state" / "device_inventory.sqlite3")
    return tmp_path


def _ota_config():
    from SCP80.config import ConfigManager

    manager = ConfigManager()
    manager.set("kic_indicator", "32")
    manager.set("kid_indicator", "32")
    manager.save()
    return manager


# --- the INSTALL's TARs --------------------------------------------------------------


def test_the_install_parameters_give_the_toolkit_tars() -> None:
    from SCP80.counters import install_parameter_tars

    assert install_parameter_tars(bytes.fromhex(_install_parameters())) == ["B20100", "000000"]
    # Clause 8.2.1.3.2.1: the 'CA' field inside the System Specific Parameters, Access Domain first.
    sim_toolkit = "C900" + _tlv("EF", "C8020100" + _tlv("CA", "0100" + "01000000000201020301B200"))
    assert install_parameter_tars(bytes.fromhex(sim_toolkit)) == ["01B200"]
    assert install_parameter_tars(bytes.fromhex("C900")) == []
    assert install_parameter_tars(bytes.fromhex("C900EA05800301")) == []


def test_the_scp03_install_logs_its_tars_under_the_card_beside_the_session(runtime: Path) -> None:
    from SCP03.logic.gp import GlobalPlatformManager

    card = _Card()
    session_commands: list[str] = []

    def transmit(apdu_hex: str, silent: bool = False):
        del silent
        session_commands.append(apdu_hex)
        return b"", 0x90, 0x00

    def transmit_beside_session(apdu_hex: str, silent: bool = False):
        del silent
        data, sw = card.send(apdu_hex)
        return data, sw >> 8, sw & 0xFF

    tp = SimpleNamespace(
        session=SimpleNamespace(is_authenticated=True, authenticated_channel=0),
        transmit=transmit,
        transmit_beside_session=transmit_beside_session,
    )
    gp = GlobalPlatformManager(tp, {})
    _ota_config()
    gp.install_app("A000000999", "A00000099901", privileges="00", params=_install_parameters())

    assert len(session_commands) == 1 and session_commands[0].startswith("80E60C00")
    # The identities went on channel 2, which was closed again; nothing else left the basic channel.
    assert card.sent[:1] == ["0070000001"] and card.sent[-1:] == ["00708002"]
    assert all(command[:2] in ("00", "02", "82") for command in card.sent)
    from SCP80.counters import CounterStore

    store = CounterStore(runtime / "Workspace" / "SCP80" / "ota_counters.json")
    for tar in ("B20100", "000000"):
        entry = store.entry(EID, ICCID_1, "33", tar)
        assert entry is not None and entry["source"] == "install"
    assert store.eids_of(ICCID_1) == [EID]


def test_an_install_without_a_tar_sends_nothing_beside_the_session(runtime: Path) -> None:
    from SCP03.logic.gp import GlobalPlatformManager

    card = _Card()
    tp = SimpleNamespace(
        session=SimpleNamespace(is_authenticated=True, authenticated_channel=0),
        transmit=lambda apdu_hex, silent=False: (b"", 0x90, 0x00),
        transmit_beside_session=lambda apdu_hex, silent=False: (card.send(apdu_hex)[0], 0x90, 0x00),
    )
    GlobalPlatformManager(tp, {}).install_app("A000000999", "A00000099901", params="C900")
    assert card.sent == []
    assert not (runtime / "Workspace" / "SCP80" / "ota_counters.json").exists()


def test_an_install_the_card_refuses_logs_nothing(runtime: Path) -> None:
    from SCP03.logic.gp import GlobalPlatformManager

    card = _Card()
    tp = SimpleNamespace(
        session=SimpleNamespace(is_authenticated=True, authenticated_channel=0),
        transmit=lambda apdu_hex, silent=False: (b"", 0x6A, 0x80),
        transmit_beside_session=lambda apdu_hex, silent=False: (card.send(apdu_hex)[0], 0x90, 0x00),
    )
    GlobalPlatformManager(tp, {}).install_app("A000000999", "A00000099901", params=_install_parameters())
    assert card.sent == []


def test_a_card_without_eid_or_iccid_falls_back_to_the_ota_settings(runtime: Path) -> None:
    from SCP80.counters import log_install_tars

    config = _ota_config()
    line = log_install_tars(bytes.fromhex(_install_parameters()), {"eid": "", "iccid": ""}, config)
    assert "not logged" in line and "card_eid" in line
    config.set("card_eid", EID)
    config.set("card_iccid", ICCID_2)
    line = log_install_tars(bytes.fromhex(_install_parameters()), {"eid": "", "iccid": ""}, config)
    assert line.endswith(f"EID {EID}, ICCID {ICCID_2}, KVN 33.")
    assert config.counter_store().entry(EID, ICCID_2, "33", "B20100")["source"] == "install"


# --- the profile of a named eSIM Port ---------------------------------------------------


def test_the_identities_are_read_on_a_channel_of_their_own() -> None:
    from SCP80.counters import read_card_identities

    card = _Card()
    assert read_card_identities(card.send) == {"iccid": ICCID_1, "eid": EID}
    assert card.sent[0] == "0070000001" and card.sent[-1] == "00708002"


def test_a_named_port_takes_the_iccid_of_the_profile_enabled_on_it() -> None:
    from SCP80.counters import read_card_identities

    profiles = _profiles_answer(
        _profile(EF_ICCID_1, "01", "01"), _profile(EF_ICCID_2, "01", "02"), _profile(EF_ICCID_3, "00")
    )
    for port, iccid in ((1, ICCID_1), (2, ICCID_2), (3, ""), (0, "")):
        card = _Card(profiles)
        assert read_card_identities(card.send, port) == {"iccid": iccid, "eid": EID}
        assert "02B000000A" not in card.sent
    # A card that names no port for any profile (no MEP) has its one enabled profile on port 0.
    single = _profiles_answer(_profile(EF_ICCID_2, "00"), _profile(EF_ICCID_3, "01"))
    assert read_card_identities(_Card(single).send, 0)["iccid"] == ICCID_3
    assert read_card_identities(_Card(single).send, 1)["iccid"] == ""


def test_the_ota_shell_keys_the_counter_by_the_named_ports_profile(runtime: Path) -> None:
    from SCP80.cli import OtaShell

    config = _ota_config()
    config.set("transport", "reader")
    config.set("tar", "B20100")
    config.set("card_port", "2")
    asked: list = []

    def card_identities(port=None):
        asked.append(port)
        return {"eid": EID, "iccid": ICCID_2 if port == 2 else ICCID_1}

    shell = OtaShell.__new__(OtaShell)
    shell.config = config
    shell.transport = SimpleNamespace(card_identities=card_identities)
    shell._bind_counter()
    assert asked == [2]
    assert config.counter_binding == (EID, ICCID_2, "33", "B20100")


def test_card_port_takes_a_port_number_or_nothing(runtime: Path) -> None:
    config = _ota_config()
    config.set("card_port", "01")
    assert config.get("card_port") == "1"
    for value in ("x", "256", "-1"):
        with pytest.raises(ValueError):
            config.set("card_port", value)
    config.set("card_port", "")
    assert config.get("card_port") == ""
