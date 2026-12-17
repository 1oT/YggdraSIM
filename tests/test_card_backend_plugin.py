# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""A plugin's card backend beside ``reader`` and ``sim``, with its launcher entry and GUI console.

A dummy plugin written into a scratch runtime root registers, through the
one plugin contract (``extend_target``), a card backend on the
``CardBackendRegistry``, an entry on the ``LauncherMenu`` and a console on
the ``PluginConsoleRegistry``. The tests check that the three appear, that
the backend is chosen as the built-in ones are (setting, GUI route, CLI
menu and ``--card-backend``), and that the card behind it answers APDUs
through ``create_card_connection`` and the SCP03 card transport.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import textwrap
from pathlib import Path
from typing import Iterator
from unittest import mock

import pytest

from yggdrasim_common import card_backend as cb
from yggdrasim_common import plugin_runtime

_PLUGIN_NAME = "dummy_card_backend_t"

# The dummy card: SELECT answers 9000, GET DATA tag 5A answers its data, any
# other command 6D00. Power events are counted so the tests see the hooks.
_PLUGIN_SOURCE = textwrap.dedent(
    '''
    from __future__ import annotations

    EVENTS = []
    ATR = [0x3B, 0x9F, 0x96, 0x80, 0x1F, 0xC7, 0x80, 0x31, 0xE0, 0x73, 0xFE, 0x21, 0x1B, 0x63, 0x3A, 0x20, 0x4E, 0x83, 0x00, 0x90, 0x00, 0x31]


    class DummyConnection:
        def __init__(self, reader_name):
            self.reader_name = reader_name
            self.connected = True
            EVENTS.append(("connect", reader_name))

        def getATR(self):
            return list(ATR)

        def getProtocol(self):
            return None

        def transmit(self, apdu):
            data = bytes(apdu)
            EVENTS.append(("apdu", data.hex().upper()))
            if data[1:2] == bytes([0xA4]):
                return [], 0x90, 0x00
            if data[:4] == bytes([0x80, 0xCA, 0x00, 0x5A]):
                return list(bytes.fromhex("5A0A89049032000000000000")), 0x90, 0x00
            return [], 0x6D, 0x00

        def disconnect(self):
            self.connected = False
            EVENTS.append(("disconnect", self.reader_name))


    def connect(protocol=None, reader_name=""):
        return DummyConnection(reader_name)


    class Console:
        @staticmethod
        def manifest():
            return {
                "id": "dummy-card",
                "title": "Dummy card",
                "summary": "The test plugin's card backend.",
                "actions": [{"id": "status", "label": "Status", "template": "STATUS", "fields": []}],
            }

        def status(self):
            return {"available": True, "running": True}

        def command(self, line):
            return {"line": line, "output": "dummy: " + line}


    class Provider:
        def extend_target(self, target):
            name = type(target).__name__
            if name == "CardBackendRegistry":
                # A provider that reads the setting while the registry is filled
                # gets it as it stands so far (no re-entry into the build).
                from yggdrasim_common import card_backend

                EVENTS.append(("setting while registering", card_backend.get_card_backend()))
                target.add_backend(
                    name="dummy",
                    label="Dummy card",
                    connect=connect,
                    reader_name="Dummy Card Reader",
                    status=lambda: "on, 3 APDUs",
                    on_select=lambda: EVENTS.append(("select", "dummy")),
                    on_deselect=lambda: EVENTS.append(("deselect", "dummy")),
                    aliases=("dummy-card",),
                    atr=lambda: bytes(ATR),
                )
            elif name == "LauncherMenu":
                target.add_entry("Z", "Dummy card", lambda: EVENTS.append(("launcher", "Z")))
            elif name == "PluginConsoleRegistry":
                target.add_console(Console())


    def register_plugins(manager):
        manager.register_capability("tests.dummy_card_backend.v1", Provider())
    '''
)


def _drop_plugin_modules() -> None:
    for name in list(sys.modules):
        if name == f"plugins.{_PLUGIN_NAME}" or name.startswith(f"plugins.{_PLUGIN_NAME}."):
            sys.modules.pop(name, None)
        if name == f"yggdrasim_plugin_{_PLUGIN_NAME}":
            sys.modules.pop(name, None)


def _reset_registries() -> None:
    plugin_runtime.reset_plugin_manager_for_tests()
    cb.reset_card_backend_registry_for_tests()
    try:
        from yggdrasim_common.gui_server.plugin_console_registry import reset_console_registry_for_tests
    except ImportError:
        return
    reset_console_registry_for_tests()


@pytest.fixture
def runtime_with_plugin(tmp_path: Path) -> Iterator[Path]:
    """A runtime root holding the dummy plugin, plugins allowed, backend on reader."""
    plugin_dir = tmp_path / "plugins" / _PLUGIN_NAME
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "__init__.py").write_text(_PLUGIN_SOURCE, encoding="utf-8")
    environment = {
        "YGGDRASIM_RUNTIME_ROOT": str(tmp_path),
        "YGGDRASIM_ALLOW_PLUGINS": "1",
        "YGGDRASIM_CARD_BACKEND": "reader",
    }
    with mock.patch.dict(os.environ, environment, clear=False):
        os.environ.pop("YGGDRASIM_DISALLOW_PLUGINS", None)
        _drop_plugin_modules()
        _reset_registries()
        try:
            yield tmp_path
        finally:
            _reset_registries()
            _drop_plugin_modules()
    _reset_registries()


def _plugin_events() -> list[tuple[str, str]]:
    return sys.modules[f"plugins.{_PLUGIN_NAME}"].EVENTS


def test_plugin_backend_is_offered_beside_reader_and_sim(runtime_with_plugin: Path) -> None:
    rows = cb.available_card_backends()
    assert [row["name"] for row in rows] == ["reader", "sim", "dummy"]
    dummy = rows[2]
    assert dummy == {"name": "dummy", "label": "Dummy card", "plugin": True, "virtual": True, "reader_name": "Dummy Card Reader"}
    assert cb.is_known_card_backend("dummy")
    assert cb.is_known_card_backend("Dummy-Card")
    assert cb.normalize_card_backend("dummy-card") == "dummy"
    assert not cb.is_known_card_backend("nonsense")
    # An unknown name still folds to the default, as before plugins could add one.
    assert cb.normalize_card_backend("nonsense") == cb.CARD_BACKEND_READER


def test_switching_reader_sim_and_plugin_backend(runtime_with_plugin: Path) -> None:
    assert cb.get_card_backend() == "reader"
    assert cb.is_virtual_card_backend() is False
    assert cb.set_card_backend("dummy", persist=True) == "dummy"
    assert cb.get_card_backend() == "dummy"
    assert cb.is_virtual_card_backend() is True
    assert cb.is_simulated_card_backend() is False
    assert cb.virtual_reader_name() == "Dummy Card Reader"
    assert cb.is_virtual_reader_name("Dummy Card Reader")
    assert cb.describe_card_backend() == "dummy [on, 3 APDUs]"
    # Persisted like the built-in choices, read back without the env override.
    with mock.patch.dict(os.environ, {}, clear=False):
        os.environ.pop(cb.CARD_BACKEND_ENV, None)
        assert cb.get_card_backend() == "dummy"
    assert cb.set_card_backend("sim", persist=False) == "sim"
    assert cb.is_simulated_card_backend() is True
    assert cb.virtual_reader_name() == cb.SIMULATED_READER_NAME
    assert cb.set_card_backend("reader", persist=False) == "reader"
    assert cb.virtual_reader_name() == ""
    hooks = [event for event in _plugin_events() if event[0] in ("select", "deselect")]
    assert hooks == [("select", "dummy"), ("deselect", "dummy")]
    # Re-selecting the active backend runs no hook.
    cb.set_card_backend("dummy", persist=False)
    cb.set_card_backend("dummy", persist=False)
    hooks = [event for event in _plugin_events() if event[0] in ("select", "deselect")]
    assert hooks == [("select", "dummy"), ("deselect", "dummy"), ("select", "dummy")]


def test_plugin_backend_answers_apdus(runtime_with_plugin: Path) -> None:
    cb.set_card_backend("dummy", persist=False)
    # Any reader name reaches the plugin's card, as with the simulator.
    connection = cb.create_card_connection(reader_index=3, reader_name="Some PC/SC Reader 00 00")
    assert connection.getATR()[0] == 0x3B
    data, sw1, sw2 = connection.transmit(list(bytes.fromhex("00A4040000")))
    assert (data, sw1, sw2) == ([], 0x90, 0x00)
    data, sw1, sw2 = connection.transmit(list(bytes.fromhex("80CA005A00")))
    assert bytes(data).hex().upper() == "5A0A89049032000000000000" and (sw1, sw2) == (0x90, 0x00)
    connection.disconnect()
    assert ("connect", "Some PC/SC Reader 00 00") in _plugin_events()
    assert ("apdu", "80CA005A00") in _plugin_events()
    # The APDU recorder wraps it like every other backend's connection.
    assert getattr(connection, "_yggdrasim_apdu_traced", False) is True


def test_scp03_card_transport_reaches_the_plugin_backend(runtime_with_plugin: Path) -> None:
    from SCP03.transport.card import CardTransporter

    cb.set_card_backend("dummy", persist=False)
    transporter = CardTransporter(reader_index=0, reader_name="")
    try:
        assert transporter.connect() is True
        data, sw1, sw2 = transporter.connection.transmit(list(bytes.fromhex("80CA005A00")))
        assert (sw1, sw2) == (0x90, 0x00) and bytes(data)[:2] == bytes.fromhex("5A0A")
    finally:
        transporter.disconnect()
    assert ("disconnect", "") in _plugin_events()


def test_reader_claims_use_the_plugin_reader(runtime_with_plugin: Path) -> None:
    from yggdrasim_common import reader_claims

    cb.set_card_backend("dummy", persist=False)
    assert reader_claims.reader_key("") == "Dummy Card Reader"
    assert reader_claims.reader_key("Some PC/SC Reader 00 00") == "Dummy Card Reader"
    assert reader_claims.is_local_reader("Dummy Card Reader") is False


def test_launcher_entry_and_gui_console_come_from_the_same_plugin(runtime_with_plugin: Path) -> None:
    from yggdrasim_common.launcher_menu import plugin_launcher_menu

    menu = plugin_launcher_menu()
    assert " [Z] Dummy card" in menu.lines()
    assert menu.dispatch("z") is True
    assert ("launcher", "Z") in _plugin_events()
    gui_registry = pytest.importorskip("yggdrasim_common.gui_server.plugin_console_registry")
    consoles = gui_registry.console_registry()
    assert [manifest["id"] for manifest in consoles.manifests()] == ["dummy-card"]
    assert consoles.refused() == []
    _manifest, console = consoles.get("dummy-card")
    assert console.command("STATUS") == {"line": "STATUS", "output": "dummy: STATUS"}


def test_gui_backend_route_lists_and_selects_the_plugin_backend(runtime_with_plugin: Path) -> None:
    fastapi = pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from yggdrasim_common.gui_server.routes import backend as backend_route

    app = fastapi.FastAPI()
    app.include_router(backend_route.router)
    client = TestClient(app)
    state = client.get("/api/backend/state").json()
    assert state["backend"] == "reader" and state["is_virtual"] is False
    assert [row["name"] for row in state["available"]] == ["reader", "sim", "dummy"]
    answer = client.post("/api/backend/card", json={"backend": "dummy"})
    assert answer.status_code == 200
    body = answer.json()
    assert body["backend"] == "dummy" and body["is_virtual"] is True and body["is_simulated"] is False
    assert body["description"] == "dummy [on, 3 APDUs]"
    refused = client.post("/api/backend/card", json={"backend": "nonsense"})
    assert refused.status_code == 400 and "'dummy'" in refused.json()["detail"]
    # The GUI change is session-scoped: nothing was persisted.
    assert not (runtime_with_plugin / "Workspace" / "main" / cb.CARD_BACKEND_SETTINGS_FILENAME).exists() or (
        "dummy" not in (runtime_with_plugin / "Workspace" / "main" / cb.CARD_BACKEND_SETTINGS_FILENAME).read_text()
    )


def test_gui_reader_list_shows_the_plugin_reader(runtime_with_plugin: Path) -> None:
    pytest.importorskip("fastapi")
    from yggdrasim_common.gui_server.routes import live

    cb.set_card_backend("dummy", persist=False)
    session = cb.create_card_connection()
    with mock.patch.object(live, "_reap_idle_card_sessions", lambda: None), mock.patch.object(
        live, "_session_atr_by_reader_name", lambda: {}
    ):
        answer = live.list_readers()
    assert answer.backend == "dummy"
    assert [row.name for row in answer.readers] == ["Dummy Card Reader"]
    assert answer.readers[0].atr_hex.startswith("3B9F")
    # The poll read the ATR through the backend's ``atr`` hook: no second
    # handle was opened beside the live one, and that one still answers.
    assert [event for event in _plugin_events() if event[0] == "connect"] == [("connect", "")]
    assert session.transmit(list(bytes.fromhex("00A4040000")))[1:] == (0x90, 0x00)
    session.disconnect()


def test_setting_read_while_the_registry_is_filled_does_not_reenter(runtime_with_plugin: Path) -> None:
    import threading

    answers: list[str] = []
    with mock.patch.dict(os.environ, {"YGGDRASIM_CARD_BACKEND": "dummy"}, clear=False):
        _reset_registries()
        worker = threading.Thread(target=lambda: answers.append(cb.get_card_backend()), daemon=True)
        worker.start()
        worker.join(timeout=20)
        assert not worker.is_alive(), "get_card_backend() deadlocked while the plugins filled the registry"
    assert answers == ["dummy"]
    assert ("setting while registering", "reader") in _plugin_events()


def _load_main_wrapper():
    path = Path(__file__).resolve().parent.parent / "main" / "main.py"
    spec = importlib.util.spec_from_file_location("main_wrapper_card_backend_plugin", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_cli_menu_and_card_backend_option_take_the_plugin_backend(runtime_with_plugin: Path) -> None:
    main_wrapper = _load_main_wrapper()
    choices = main_wrapper._plugin_backend_menu_choices()
    assert list(choices) == ["P1"] and choices["P1"]["name"] == "dummy"
    args = main_wrapper.argparse.Namespace(card_backend="dummy")
    assert main_wrapper._apply_launch_session_arguments(args) is None
    assert cb.get_card_backend() == "dummy"
    # A name no backend answers to is refused, never folded onto the reader.
    cb.set_card_backend("sim", persist=False)
    args = main_wrapper.argparse.Namespace(card_backend="nonsense")
    assert main_wrapper._apply_launch_session_arguments(args) == 2
    assert cb.get_card_backend() == "sim"


@pytest.mark.parametrize(
    "fields, message",
    [
        ({"name": "sim"}, "built-in"),
        ({"name": "ok", "aliases": ("pcsc",)}, "built-in"),
        ({"name": "Bad Name"}, "must match"),
        ({"name": "ok", "connect": "not callable"}, "callable connect"),
        ({"name": "ok", "status": "text"}, "status must be callable"),
    ],
)
def test_registry_refuses_names_and_hooks_outside_the_contract(fields: dict, message: str) -> None:
    registry = cb.CardBackendRegistry()
    arguments = {"name": "ok", "label": "OK", "connect": lambda **_kw: None}
    arguments.update(fields)
    with pytest.raises(ValueError, match=message):
        registry.add_backend(**arguments)
    assert registry.backends() == []


def test_registry_refuses_a_second_backend_of_the_same_name() -> None:
    registry = cb.CardBackendRegistry()
    registry.add_backend(name="one", label="One", connect=lambda **_kw: None, aliases=("uno",))
    with pytest.raises(ValueError, match="already registered"):
        registry.add_backend(name="uno", label="Other", connect=lambda **_kw: None)
    assert [backend.name for backend in registry.backends()] == ["one"]
    assert registry.get("UNO").name == "one"


def test_without_the_plugin_gate_no_plugin_backend_exists(tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugins" / _PLUGIN_NAME
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "__init__.py").write_text(_PLUGIN_SOURCE, encoding="utf-8")
    with mock.patch.dict(os.environ, {"YGGDRASIM_RUNTIME_ROOT": str(tmp_path), "YGGDRASIM_CARD_BACKEND": "dummy"}, clear=False):
        os.environ.pop("YGGDRASIM_ALLOW_PLUGINS", None)
        _drop_plugin_modules()
        _reset_registries()
        try:
            assert [row["name"] for row in cb.available_card_backends()] == ["reader", "sim"]
            # A saved or exported plugin name with its plugin absent reads as the reader, as any unknown value does.
            assert cb.get_card_backend() == "reader"
            assert cb.active_plugin_card_backend() is None
        finally:
            _reset_registries()
            _drop_plugin_modules()
