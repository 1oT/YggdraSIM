# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The OTA shell reaches a local PC/SC reader by its name.

The index of a reader moves when another reader driver (a virtual reader)
is loaded, so an index can name another card from one day to the next. A
name set with ``set reader_name`` or ``--reader`` is resolved by
``resolve_reader_name`` when the shell connects, the rule the other shells
share; a name that matches no reader is refused before any APDU. An index is
taken only when given for the run (``--reader-index``, ``set reader_idx``): a
saved one is not loaded, and without a name or an index the reader transport
opens no reader. Fakes stand in for PC/SC; no card is opened.
"""

from __future__ import annotations

import sys
from typing import Any

import pytest

from yggdrasim_common import remote_readers
from yggdrasim_common.remote_readers import REMOTE_READER_INDEX

READERS = ["Reader A 00 00", "Virtual PCD 00 00", "Virtual PCD 00 01"]


@pytest.fixture()
def pcsc(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    import smartcard.System

    remote_readers.clear_remote_readers()
    monkeypatch.setattr(smartcard.System, "readers", lambda: list(READERS))
    monkeypatch.delenv("YGGDRASIM_CARD_BACKEND", raising=False)
    monkeypatch.delenv("YGGDRASIM_READER", raising=False)
    monkeypatch.delenv("YGGDRASIM_CARD_RELAY_URL", raising=False)
    yield READERS
    remote_readers.clear_remote_readers()


class _Config:
    def __init__(self, reader_name: str, reader_idx: str = "0") -> None:
        self.data = {"reader_idx": reader_idx, "reader_name": reader_name}

    def get_int(self, key: str) -> int:
        # As ConfigManager.get_int: an empty value reads as 0.
        return int(self.data[key] or "0")


def _transport(monkeypatch: pytest.MonkeyPatch, config: Any) -> tuple[Any, dict[str, Any]]:
    from SCP80 import transport as transport_module

    seen: dict[str, Any] = {}

    class FakeConnection:
        def getProtocol(self) -> int:  # noqa: N802 -- pyscard API name
            return 0

    def fake_create(**kwargs: Any) -> FakeConnection:
        seen.update(kwargs)
        return FakeConnection()

    monkeypatch.setattr(transport_module, "create_card_connection", fake_create)
    monkeypatch.setattr(transport_module, "is_virtual_card_backend", lambda: False)
    monkeypatch.setattr(transport_module, "PYSCRARD_AVAIL", True, raising=False)
    transport = transport_module.Transport(config)
    monkeypatch.setattr(transport, "_stk_bootstrap", lambda verbose=False: None)
    return transport, seen


def test_a_local_name_opens_its_reader_whatever_the_index(pcsc, monkeypatch: pytest.MonkeyPatch) -> None:
    transport, seen = _transport(monkeypatch, _Config("Virtual PCD 00 01", reader_idx="0"))
    assert transport.connect() is True
    assert seen["reader_index"] == 2
    assert seen["reader_name"] == ""


def test_an_unknown_name_is_refused_before_any_apdu(pcsc, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    transport, seen = _transport(monkeypatch, _Config("Virtual PCD 00 07"))
    assert transport.connect() is False
    assert seen == {}
    assert "reader not found" in capsys.readouterr().out


def test_without_a_name_the_index_is_used(pcsc, monkeypatch: pytest.MonkeyPatch) -> None:
    transport, seen = _transport(monkeypatch, _Config("", reader_idx="1"))
    assert transport.connect() is True
    assert seen["reader_index"] == 1


def test_without_a_name_or_an_index_no_reader_is_opened(pcsc, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    transport, seen = _transport(monkeypatch, _Config("", reader_idx=""))
    assert transport.connect() is False
    assert seen == {}
    out = capsys.readouterr().out
    assert "No reader named: start the OTA shell with --reader <name>" in out
    assert "--reader-index <n>" in out


def test_the_gui_terminals_pinned_reader_names_one(pcsc, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("YGGDRASIM_READER", "Reader A 00 00")
    transport, seen = _transport(monkeypatch, _Config("", reader_idx=""))
    assert transport.connect() is True
    # Index 0 with no name: create_card_connection takes the pinned reader for it.
    assert (seen["reader_index"], seen["reader_name"]) == (0, "")


def test_a_card_relay_named_in_the_environment_needs_no_reader(pcsc, monkeypatch: pytest.MonkeyPatch) -> None:
    # Every connection goes to the relay and none falls back to a local reader.
    monkeypatch.setenv("YGGDRASIM_CARD_RELAY_URL", "http://192.0.2.10:9997")
    transport, seen = _transport(monkeypatch, _Config("", reader_idx=""))
    assert transport.connect() is True
    assert (seen["reader_index"], seen["reader_name"]) == (0, "")


def test_a_saved_index_is_not_loaded(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("YGGDRASIM_RUNTIME_ROOT", str(tmp_path))
    remote_readers.clear_remote_readers()
    from SCP80.config import ConfigManager

    cfg = ConfigManager()
    assert cfg.get("reader_idx") == ""
    cfg.set("reader_idx", "1")
    cfg.save()
    assert cfg.get("reader_idx") == "1"
    # The next run starts without it: the index of a reader moves between runs.
    assert ConfigManager().get("reader_idx") == ""
    # A name is kept, and the index beside it with it (the name decides at connect).
    cfg.set("reader_name", "Virtual PCD 00 01")
    cfg.save()
    again = ConfigManager()
    assert (again.get("reader_name"), again.get("reader_idx")) == ("Virtual PCD 00 01", "1")


def test_a_stale_remote_name_still_says_so(pcsc, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    transport, seen = _transport(
        monkeypatch, _Config("Remote Lab: Site A", reader_idx=str(REMOTE_READER_INDEX))
    )
    assert transport.connect() is False
    assert seen == {}
    assert "not connected" in capsys.readouterr().out


def test_the_simulated_card_ignores_the_name(pcsc, monkeypatch: pytest.MonkeyPatch) -> None:
    from SCP80 import transport as transport_module

    transport, seen = _transport(monkeypatch, _Config("Virtual PCD 00 07"))
    monkeypatch.setattr(transport_module, "is_virtual_card_backend", lambda: True)
    assert transport.connect() is True
    assert seen["reader_name"] == ""


def test_setting_a_local_name_keeps_the_index(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("YGGDRASIM_RUNTIME_ROOT", str(tmp_path))
    remote_readers.clear_remote_readers()
    from SCP80.config import ConfigManager

    cfg = ConfigManager()
    cfg.set("reader_idx", "1")
    cfg.set("reader_name", "Virtual PCD 00 01")
    assert cfg.get("reader_name") == "Virtual PCD 00 01"
    assert cfg.get("reader_idx") == "1"


def test_the_shell_takes_reader_on_its_command_line(monkeypatch: pytest.MonkeyPatch) -> None:
    import SCP80.cli as cli_module
    import SCP80.main as main_module

    made: list[Any] = []

    class FakeConfig:
        def __init__(self) -> None:
            self.values: dict[str, str] = {}

        def set(self, key: str, value: str) -> None:
            self.values[key] = value

    class FakeShell:
        def __init__(self) -> None:
            self.config = FakeConfig()
            made.append(self)

        def run_commands(self, line: str) -> bool:
            self.ran = line
            return True

    monkeypatch.setattr(cli_module, "OtaShell", FakeShell)
    monkeypatch.setattr(sys, "argv", ["scp80", "--reader", "Virtual PCD 00 01", "--cmd", "show"])
    main_module.run_standalone()
    assert made[0].config.values == {"reader_name": "Virtual PCD 00 01"}
    assert made[0].ran == "show"


def test_the_shell_takes_reader_index_on_its_command_line(monkeypatch: pytest.MonkeyPatch) -> None:
    import SCP80.cli as cli_module
    import SCP80.main as main_module

    made: list[Any] = []

    class FakeConfig:
        def __init__(self) -> None:
            self.values: dict[str, str] = {}

        def set(self, key: str, value: str) -> None:
            self.values[key] = value

    class FakeShell:
        def __init__(self) -> None:
            self.config = FakeConfig()
            made.append(self)

        def run_commands(self, line: str) -> bool:
            return True

    monkeypatch.setattr(cli_module, "OtaShell", FakeShell)
    monkeypatch.setattr(sys, "argv", ["scp80", "--reader-index", "1", "--cmd", "show"])
    main_module.run_standalone()
    assert made[0].config.values == {"reader_idx": "1"}
    monkeypatch.setattr(sys, "argv", ["scp80", "--reader", "Reader A 00 00", "--reader-index", "1", "--cmd", "show"])
    with pytest.raises(SystemExit) as caught:
        main_module.run_standalone()
    assert caught.value.code == 2
