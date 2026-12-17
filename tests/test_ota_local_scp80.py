# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Local OTA platform, SCP80: queue, send, PoR and counters against a receiving entity of the tests' own.

The card is ``tests/ota_local_support.FakeOtaCard``: AES-CBC and AES-CMAC from
``cryptography``, nothing from ``SCP80``, so a packet the platform builds and a
PoR it reads are held to a second implementation (TS 102 225 v19 clauses 5.1
and 5.2, TS 31.115 v19 clauses 4.2 to 4.4, TS 102 226 v19 clause 5).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ota_local_support import EID, ICCID, KEY_ENC, KEY_MAC, FakeOtaCard  # noqa: E402

from SCP80.ota_local import por as por_module  # noqa: E402
from SCP80.ota_local.service import OtaPlatform, PlatformError  # noqa: E402
from SCP80.ota_local.store import STATE_DONE, STATE_ERROR, STATE_SENT, OtaStore  # noqa: E402

READ_ICCID = "00A40004022FE2\n00B000000A"


@pytest.fixture(autouse=True)
def _demo_keys_quiet(monkeypatch):
    monkeypatch.setenv("YGGDRASIM_ALLOW_DEMO_KEYS", "1")


@pytest.fixture
def platform(tmp_path: Path) -> OtaPlatform:
    platform = OtaPlatform(OtaStore(tmp_path / "ota.sqlite3"), counter_path=tmp_path / "ota_counters.json")
    platform.add_card("card", eid=EID, iccid=ICCID)
    return platform


def _keyset(platform: OtaPlatform, name: str = "rfm", *, spi: str = "1639", tar: str = "B00120") -> None:
    platform.put_scp80_keyset("card", name, domain="MNO-SD", tar=tar, kic=KEY_ENC.hex(), kid=KEY_MAC.hex(),
                              kic_indicator="12", kid_indicator="12", spi=spi)


@pytest.mark.parametrize("spi", ["1619", "1639", "1621"])
@pytest.mark.parametrize("fmt", ["compact", "expanded", "expanded-indefinite"])
def test_a_script_runs_and_its_por_confirms_the_counter(platform, spi, fmt):
    """SPI2 '19' (PoR ciphered with CC in the acknowledgement), '39' (the same by SMS-SUBMIT, SGP.02 v4.3 clause
    2.4.3) and '21' (an unsecured PoR by SMS-SUBMIT); each format reads its own additional data."""
    _keyset(platform, spi=spi)
    card = FakeOtaCard()
    operation = platform.queue("card", "rfm", kind="rfm", fmt=fmt, script_text=READ_ICCID)
    outcome = platform.send(operation.id, connection=card)
    done = outcome.operation
    assert done.state == STATE_DONE, outcome.lines
    por = done.data["por"]
    assert por["status_code"] == "00"
    assert por["security"] == (por_module.UNSECURED if spi == "1621" else por_module.VERIFIED)
    assert done.data["result"] == "2 of 2 command(s) run, last status 9000."
    assert por["command_response"].replace(" ", "") == card.files["2FE2"].hex().upper()
    entry = platform.counters.entry(EID, ICCID, "11", "B00120")
    assert entry["card_cntr"] == "0000000001" and entry["cntr"] == "0000000002"


def test_the_card_holds_the_counter_the_platform_sent(platform):
    _keyset(platform)
    card = FakeOtaCard()
    for expected in (1, 2, 3):
        operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
        platform.send(operation.id, connection=card)
        assert card.counters[bytes.fromhex("B00120")] == expected


def test_a_por_whose_checksum_fails_confirms_nothing(platform):
    _keyset(platform)
    card = FakeOtaCard(tamper_por=True)
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    outcome = platform.send(operation.id, connection=card)
    assert outcome.operation.state == STATE_ERROR
    assert outcome.operation.data["por"]["security"] == por_module.FAILED
    entry = platform.counters.entry(EID, ICCID, "11", "B00120")
    # Delivered, so the sent counter is spent; never confirmed by a PoR that does not verify.
    assert entry["card_cntr"] is None and entry["cntr"] == "0000000002"


def test_a_success_without_the_asked_checksum_is_not_taken(platform):
    """SPI2 '39' asks for a ciphered PoR with a checksum; a PoR of status '00' without them proves nothing."""
    _keyset(platform)
    card = FakeOtaCard(strip_por_security=True)
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    outcome = platform.send(operation.id, connection=card)
    assert outcome.operation.state == STATE_ERROR
    assert outcome.operation.data["por"]["security"] == por_module.UNSECURED
    assert any(line.startswith("[-]") for line in outcome.lines)
    assert platform.counters.entry(EID, ICCID, "11", "B00120")["card_cntr"] is None


def test_a_por_that_echoes_another_counter_is_refused(platform):
    """TS 102 225 v19 clause 5.2 and SGP.02 v4.3 clause 2.4.3: the PoR carries the counter that was sent."""
    _keyset(platform)
    card = FakeOtaCard(echo_cntr=bytes.fromhex("0000000009"))
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    outcome = platform.send(operation.id, connection=card)
    assert outcome.operation.state == STATE_ERROR
    assert "echoes CNTR 0000000009" in outcome.operation.data["error"]


def test_counters_are_kept_per_tar_in_the_exactly_one_higher_mode(platform):
    """SPI1 counter bits '11' (TS 102 225 v19 clause 5.1.1): the card checks each TAR's own counter (an
    external card OS does), so a second TAR under the same keys starts at 1 again."""
    _keyset(platform, "usim", spi="1E39", tar="B00120")
    _keyset(platform, "isim", spi="1E39", tar="B00140")
    card = FakeOtaCard()
    for name in ("usim", "usim", "isim", "usim", "isim"):
        operation = platform.queue("card", name, kind="rfm", fmt="compact", script_text=READ_ICCID)
        assert platform.send(operation.id, connection=card).operation.state == STATE_DONE
    assert card.counters == {bytes.fromhex("B00120"): 3, bytes.fromhex("B00140"): 2}


def test_a_low_counter_is_reported_and_the_next_one_moves_past_it(platform):
    _keyset(platform)
    card = FakeOtaCard(counters={bytes.fromhex("B00120"): 5})
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    outcome = platform.send(operation.id, connection=card)
    assert outcome.operation.state == STATE_ERROR
    assert outcome.operation.data["por"]["status_code"] == "02"
    assert any("CNTR low" in line for line in outcome.lines)
    platform.counters.set_counter(EID, ICCID, "11", "B00120", "0000000006")
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    assert platform.send(operation.id, connection=card).operation.state == STATE_DONE


def test_a_script_too_long_for_one_message_goes_in_segments(platform):
    """TS 31.115 v19 clause 4.3: the card puts the segments together and answers once."""
    _keyset(platform)
    card = FakeOtaCard(files={"6F07": bytes(200)})
    update = "00D6000064" + "A5" * 100
    script = "\n".join(["00A40004026F07", update, "00D6006464" + "5A" * 100, "00B00000C8"])
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=script)
    outcome = platform.send(operation.id, connection=card)
    assert outcome.operation.state == STATE_DONE, outcome.lines
    assert outcome.operation.data["segments"] == card.envelopes == 2
    assert card.files["6F07"] == bytes([0xA5] * 100 + [0x5A] * 100)


def test_export_then_a_por_imported_back(platform):
    """The export route: the Command Packet leaves the platform, the PoR comes back as a SEND SHORT MESSAGE."""
    _keyset(platform)
    card = FakeOtaCard()
    operation = platform.queue("card", "rfm", kind="rfm", fmt="expanded", script_text=READ_ICCID)
    exported = platform.export(operation.id)
    assert exported.operation.state == STATE_SENT
    envelope = bytes.fromhex(exported.operation.data["envelopes"][0])
    data, sw = card._answer(envelope)
    assert sw >> 8 == 0x91
    fetched, _ = card._answer(bytes.fromhex("8012000000"))
    imported = platform.import_por(operation.id, fetched.hex())
    assert imported.operation.state == STATE_DONE, imported.lines
    assert platform.counters.entry(EID, ICCID, "11", "B00120")["card_cntr"] == "0000000001"


def test_an_ack_por_imported_as_user_data(platform):
    _keyset(platform, spi="1619")
    card = FakeOtaCard()
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    exported = platform.export(operation.id)
    data, _ = card._answer(bytes.fromhex(exported.operation.data["envelopes"][0]))
    assert platform.import_por(operation.id, data.hex()).operation.state == STATE_DONE


def test_another_card_in_the_reader_is_refused_before_any_packet(platform):
    _keyset(platform)
    card = FakeOtaCard(iccid="89882012345678901248")
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    with pytest.raises(PlatformError, match="ICCID"):
        platform.send(operation.id, connection=card)
    assert card.envelopes == 0
    assert platform.store.operation(operation.id).state == "CREATED"


def test_the_identity_is_read_from_the_card_when_the_record_has_none(tmp_path):
    platform = OtaPlatform(OtaStore(tmp_path / "ota.sqlite3"), counter_path=tmp_path / "c.json")
    platform.add_card("card", eid=EID)
    _keyset(platform)
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    platform.send(operation.id, connection=FakeOtaCard())
    assert platform.store.card("card").iccid == ICCID


def test_no_identity_no_counter(tmp_path):
    platform = OtaPlatform(OtaStore(tmp_path / "ota.sqlite3"), counter_path=tmp_path / "c.json")
    platform.add_card("card")
    _keyset(platform)
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    with pytest.raises(PlatformError, match="EID and ICCID"):
        platform.export(operation.id)


@pytest.mark.parametrize("spi, kid_indicator, reason", [
    ("1321", "12", "digital signature"),
    ("160D", "12", "digital signature"),
    ("1121", "12", "names no CRC"),
])
def test_an_spi_the_builder_cannot_write_is_refused(platform, spi, kid_indicator, reason):
    with pytest.raises(PlatformError, match=reason):
        platform.put_scp80_keyset("card", "rfm", domain="MNO-SD", tar="B00120", kic=KEY_ENC.hex(),
                                  kid=KEY_MAC.hex(), kic_indicator="12", kid_indicator=kid_indicator, spi=spi)


def test_an_unciphered_packet_with_a_crc32_and_its_por_verified(platform):
    """SPI '11 25': counter higher, no ciphering, a redundancy check (KID '15': CRC 32, TS 102 225 v19 clause
    5.1.3.2); PoR with the same RC by SMS-SUBMIT. The CRCs are zlib's, the PoR built here."""
    import zlib

    platform.put_scp80_keyset("card", "rfm", domain="MNO-SD", tar="B00120", kic=KEY_ENC.hex(), kid=KEY_MAC.hex(),
                              kic_indicator="12", kid_indicator="15", spi="1125")
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    packet = bytes.fromhex(platform.export(operation.id).operation.data["command_packet"])
    assert packet[2] == 0x11 and packet[3:7] == bytes.fromhex("11250015")
    assert packet[16:20] == (zlib.crc32(packet[0:16] + packet[20:]) & 0xFFFFFFFF).to_bytes(4, "big")
    cntr = packet[10:15]
    data = bytes.fromhex("01 9000".replace(" ", ""))
    head = (1 + 14 + len(data)).to_bytes(2, "big") + bytes([14]) + bytes.fromhex("B00120")
    body = cntr + bytes([0, 0])
    rc = (zlib.crc32(bytes.fromhex("027100") + head + body + data) & 0xFFFFFFFF).to_bytes(4, "big")
    imported = platform.import_por(operation.id, (bytes.fromhex("027100") + head + body + rc + data).hex())
    assert imported.operation.data["por"]["security"] == por_module.VERIFIED, imported.lines
    assert platform.counters.entry(EID, ICCID, "11", "B00120")["card_cntr"] == cntr.hex().upper()
    tampered = bytearray(rc)
    tampered[0] ^= 1
    second = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    platform.export(second.id)
    refused = platform.import_por(second.id, (bytes.fromhex("027100") + head + body + bytes(tampered) + data).hex())
    assert refused.operation.data["por"]["security"] == por_module.FAILED


def test_the_trigger_is_an_scp80_operation_the_card_takes(platform):
    _keyset(platform, "isd", tar="000000")
    platform.put_scp81_keyset("card", "tls", domain="ISD", psk_identity="PSKID1", psk="00" * 16)
    operation = platform.queue_trigger("card", "isd", "tls")
    assert operation.data["secured"] == "810E830C850A0650534B494431024001"
    card = FakeOtaCard()
    outcome = platform.send(operation.id, connection=card)
    assert outcome.operation.state == STATE_DONE, outcome.lines


def test_shell_and_platform_share_one_counter_file(tmp_path, monkeypatch):
    """The default counter file is the OTA shell's (SCP80/counters.py), so both see one counter per card and TAR."""
    monkeypatch.setenv("YGGDRASIM_RUNTIME_ROOT", str(tmp_path / "runtime"))
    from SCP80.config import ConfigManager
    from SCP80.ota_local.service import default_counter_path

    assert default_counter_path().name == ConfigManager.COUNTER_FILE
    assert default_counter_path().parent.name == "SCP80"


def test_a_canceled_operation_is_not_sent(platform):
    _keyset(platform)
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    platform.cancel(operation.id)
    with pytest.raises(PlatformError, match="CANCELED"):
        platform.send(operation.id, connection=FakeOtaCard())

