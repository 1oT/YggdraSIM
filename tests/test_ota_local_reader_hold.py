# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The Local OTA platform holds the reader it sends to; the GUI claims that same reader.

A send without a connection holds the card record's reader (or the one named) across
processes for its length (yggdrasim_common.reader_locks). The GUI's Send claims the reader
the send drives, not its own form field, and adding a card record claims none.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ota_local_support import EID, ICCID, KEY_ENC, KEY_MAC  # noqa: E402

from SCP80.ota_local.service import OtaPlatform, PlatformError  # noqa: E402
from SCP80.ota_local.store import OtaStore  # noqa: E402
from yggdrasim_common import reader_claims, reader_locks  # noqa: E402
from yggdrasim_common.gui_server.actions import ota_local as actions  # noqa: E402

READER = "Test Reader B 01 00"


class _Hold:
    def __init__(self, log: list, key: str) -> None:
        self.log, self.key = log, key

    def release(self) -> None:
        self.log.append(("release", self.key))


class _NoCard:
    def __init__(self, log: list) -> None:
        self.log = log

    def connect(self) -> bool:
        self.log.append(("connect", None))
        return False

    def disconnect(self) -> None:
        self.log.append(("disconnect", None))


@pytest.fixture
def platform(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> OtaPlatform:
    monkeypatch.setenv("YGGDRASIM_ALLOW_DEMO_KEYS", "1")
    monkeypatch.setattr(reader_claims, "reader_key", lambda name: str(name or "").strip() or "first reader")
    monkeypatch.setattr(reader_claims, "is_local_reader", lambda key: True)
    platform = OtaPlatform(OtaStore(tmp_path / "ota.sqlite3"), counter_path=tmp_path / "ota_counters.json")
    platform.add_card("card", eid=EID, iccid=ICCID, reader=READER)
    platform.put_scp80_keyset("card", "rfm", domain="MNO-SD", tar="B00120", kic=KEY_ENC.hex(), kid=KEY_MAC.hex(),
                              kic_indicator="12", kid_indicator="12", spi="1639")
    return platform


def _queue(platform: OtaPlatform) -> int:
    return platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text="00A40004022FE2").id


def test_a_send_holds_the_card_records_reader_for_its_length(platform, monkeypatch) -> None:
    log: list = []
    monkeypatch.setattr(reader_locks, "acquire", lambda key, holder, **_: log.append(("hold", key, holder))
                        or _Hold(log, key))
    with pytest.raises(PlatformError, match="no card"):
        platform.send(_queue(platform), transport_factory=lambda probe: _NoCard(log))
    assert log == [
        ("hold", READER, "SEND in the Local OTA console"),
        ("connect", None),
        ("disconnect", None),
        ("release", READER),
    ]


def test_a_busy_reader_is_refused_before_the_transport_is_built(platform, monkeypatch) -> None:
    built: list = []

    def _busy(key, holder, **_):
        raise reader_locks.ReaderBusyError(key, "a run in the eSIM Management console", 0.0)

    monkeypatch.setattr(reader_locks, "acquire", _busy)
    with pytest.raises(reader_locks.ReaderBusyError):
        platform.send(_queue(platform), transport_factory=lambda probe: built.append(probe))
    assert built == []


def test_the_gui_claims_the_reader_the_send_drives(platform, monkeypatch) -> None:
    claimed: list = []
    sent: list = []
    monkeypatch.setattr(actions, "_platform", lambda: platform)
    monkeypatch.setattr(reader_claims, "claim", lambda key, holder, **_: claimed.append(key) or object())
    monkeypatch.setattr(reader_claims, "release", lambda key, token: None)
    monkeypatch.setattr(platform, "send", lambda operation, **kwargs: sent.append(kwargs) or (_ for _ in ()).throw(
        PlatformError("stop")))
    with pytest.raises(PlatformError):
        actions._dispatch_send(None, operation=_queue(platform), reader="")
    assert claimed == [READER]
    assert sent[0]["holder"] == "Local OTA send in the GUI"


def test_the_route_claims_no_reader_for_card_add_and_send() -> None:
    specs = {spec.id: spec for spec in actions.SPECS}
    for action_id in ("ota_local.card_add", "ota_local.send"):
        assert specs[action_id].uses_reader is not None
        assert specs[action_id].uses_reader({"reader": READER}) is False
