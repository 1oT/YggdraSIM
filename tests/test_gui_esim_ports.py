# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The GUI's port strip and port-bound actions (design yggdrasim-mep.md section 7.2).

Against the simulator's MANAGE LSI (ETSI TS 102 221 v18.4 clause 11.1.25) with its MEP
capability on, in each mode (SGP.22 v3.1 clause 2.12), and against a single-interface
card and a refusing reader. Nothing here touches a reader: every card connection is a
private simulator.
"""

from __future__ import annotations

import asyncio
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

pytest.importorskip("fastapi")

from fastapi import HTTPException  # noqa: E402

from yggdrasim_common import esim_ports, reader_claims  # noqa: E402
from yggdrasim_common.gui_server import esim_binding  # noqa: E402
from yggdrasim_common.gui_server.actions.registry import (  # noqa: E402
    ActionField,
    ActionSpec,
    KNOWN_FIELD_KINDS,
    action_scope,
    coerce_input,
)
from yggdrasim_common.gui_server.routes import actions as actions_routes  # noqa: E402
from yggdrasim_common.gui_server.routes import live as live_routes  # noqa: E402
from yggdrasim_common.gui_server.sessions import get_manager  # noqa: E402

SIM = "YggdraSIM Simulator"


def _run(coro):
    loop = asyncio.new_event_loop()
    executor = ThreadPoolExecutor(max_workers=4)
    loop.set_default_executor(executor)
    try:
        return loop.run_until_complete(coro)
    finally:
        executor.shutdown(wait=True)
        loop.close()


def _simulator(tmp_path: Path, modes=(0x01, 0x02, 0x03), highest=2, enabled_max=2):
    """A simulated-card facade over a private engine with the MEP capability on (SIMCARD/lse_base.py)."""
    from SIMCARD.connection import SimulatedCardConnection
    from SIMCARD.engine import SimulatedSimCardEngine
    from SIMCARD.state import SimMepConfig

    engine = SimulatedSimCardEngine(euicc_store_root=str(tmp_path / "euicc"), private=True)
    if modes:
        engine.state.mep = SimMepConfig(modes=list(modes), highest_lsi=highest, enabled_max=enabled_max)
    connection = SimulatedCardConnection.__new__(SimulatedCardConnection)
    connection._engine = engine
    connection._connected = False
    connection._protocol = None
    connection._owns_validation_lease = False
    connection.connect()
    return engine, connection


@pytest.fixture
def card(monkeypatch):
    """Route every card connection of the SIM backend to a private simulator; clean up after."""
    tmp = tempfile.TemporaryDirectory()
    state = SimpleNamespace(tmp=Path(tmp.name), raw=None)

    def install(**kwargs):
        _engine, raw = _simulator(state.tmp, **kwargs)
        state.raw = raw
        atr_hex = bytes(raw.getATR()).hex().upper()
        monkeypatch.setattr(
            live_routes,
            "_simulated_reader_row",
            lambda _atrs: live_routes.ReaderInfo(name=SIM, atr_hex=atr_hex, status="simulated card", kind="sim"),
        )
        return raw

    monkeypatch.setenv("YGGDRASIM_CARD_BACKEND", "sim")
    with mock.patch("yggdrasim_common.card_backend.virtual_reader_name", return_value=SIM), \
            mock.patch(
                "yggdrasim_common.card_backend._create_raw_card_connection",
                side_effect=lambda **_kw: state.raw,
            ):
        state.install = install
        yield state
    get_manager().close_all()
    esim_ports.close_all_sessions()
    tmp.cleanup()
    assert reader_claims.claimed_readers() == {}


# ----------------------------------------------------------------------
# GET /api/live/ports and POST /api/live/ports/open
# ----------------------------------------------------------------------


def test_without_a_card_session_the_strip_answers_from_the_atr_and_begins_none(card) -> None:
    raw = card.install()
    with mock.patch.object(raw, "transmit", side_effect=AssertionError("no APDU may be sent")):
        answer = live_routes.list_esim_ports(reader=SIM)
    assert answer["lsi"] == "offered"
    assert answer["ports"] == []
    assert answer["isdr"] == {"command_port": 0}
    assert esim_ports.esim_card_sessions() == {}
    assert [entry for entry in get_manager().list() if entry["kind"] == "esim-card"] == []


def test_a_single_interface_card_shows_no_ports_and_says_why(card) -> None:
    card.install(modes=())
    answer = live_routes.list_esim_ports(reader=SIM)
    assert answer["lsi"] == "none"
    assert "offers no LSIs" in answer["reason"]
    opened = live_routes.open_esim_ports(live_routes.PortsOpenRequest(reader=SIM))
    assert opened["lsi"] == "none"
    assert opened["ports"] == []
    assert esim_ports.esim_card_sessions() == {}


@pytest.mark.parametrize(
    ("card_modes", "expected_mode"),
    (((0x01, 0x02, 0x03), "MEP-A1"), ((0x02, 0x03), "MEP-A2"), ((0x03,), "MEP-B")),
)
def test_open_ports_begins_the_card_session_in_each_mode(card, card_modes, expected_mode) -> None:
    card.install(modes=card_modes)
    opened = live_routes.open_esim_ports(live_routes.PortsOpenRequest(reader=SIM))
    assert opened["lsi"] == "agreed"
    assert opened["mode"] == expected_mode
    assert opened["highest_lsi"] == 2
    assert opened["session"] is True
    # The GET now answers from the card session, and the session store holds it.
    again = live_routes.list_esim_ports(reader=SIM)
    assert again["mode"] == expected_mode
    stored = [entry for entry in get_manager().list() if entry["kind"] == "esim-card"]
    assert len(stored) == 1
    assert stored[0]["max_of_kind"] >= 1
    # Opening twice keeps one card session and one store entry.
    live_routes.open_esim_ports(live_routes.PortsOpenRequest(reader=SIM))
    assert len([entry for entry in get_manager().list() if entry["kind"] == "esim-card"]) == 1


def test_a_card_that_refuses_every_proposed_mode_is_refused_with_the_reason(card) -> None:
    card.install(modes=(0x02,))
    with mock.patch.object(esim_ports, "DEFAULT_PROPOSED_MODES", (0x03,)):
        session = esim_ports.EsimCardSession(card.raw, SIM, modes=(0x03,), enabled_max=2)
        esim_ports.register_session(session)
        session.ensure_begun()
    answer = live_routes.list_esim_ports(reader=SIM)
    assert answer["lsi"] == "refused"
    assert len(answer["reason"]) > 0


def test_the_card_session_is_not_in_the_shared_pool_and_is_protected_while_a_port_view_is_open(card) -> None:
    card.install()
    live_routes.open_esim_ports(live_routes.PortsOpenRequest(reader=SIM))
    stored = next(entry for entry in get_manager().list() if entry["kind"] == "esim-card")
    assert stored["protect_from_auto_close"] is False
    view = get_manager().open(
        kind="scp03",
        handle={},
        close=lambda: None,
        metadata={"reader_name": SIM, "esim_port": 2},
    )
    stored = next(entry for entry in get_manager().list() if entry["kind"] == "esim-card")
    assert stored["protect_from_auto_close"] is True
    get_manager().close(view.id)
    stored = next(entry for entry in get_manager().list() if entry["kind"] == "esim-card")
    assert stored["protect_from_auto_close"] is False
    # Closing it from the store closes the card session.
    get_manager().close(stored["id"])
    assert esim_ports.esim_card_sessions() == {}


def test_the_ports_route_needs_a_reader_name() -> None:
    with pytest.raises(HTTPException):
        live_routes.list_esim_ports(reader="  ")


# ----------------------------------------------------------------------
# Actions: the esim_port kind, the claim key and the connection
# ----------------------------------------------------------------------


def test_esim_port_is_a_field_kind_coerced_by_the_port_parser() -> None:
    assert "esim_port" in KNOWN_FIELD_KINDS
    field = ActionField(name="esim_port", label="eSIM Port", kind="esim_port")
    assert coerce_input(field, "2") == 2
    assert coerce_input(field, "ISDR") == "isdr"
    assert coerce_input(field, "") is None
    with pytest.raises(ValueError):
        coerce_input(field, "32")


def _port_spec(dispatcher, *, subsystem: str = "SCP80", tags=()) -> ActionSpec:
    return ActionSpec(
        id="test.esim_port",
        subsystem=subsystem,
        title="Send on a port",
        description="A card action for the port tests.",
        inputs=(ActionField(name="reader", label="Reader", kind="reader"),),
        dispatcher=dispatcher,
        requires_card=True,
        tags=tuple(tags),
    )


def test_a_port_tab_claims_the_port_key_and_reaches_create_card_connection(card) -> None:
    card.install()
    seen: dict[str, object] = {}

    def dispatcher(ctx, *, reader: str = "") -> dict:
        from yggdrasim_common import card_backend

        seen["claims"] = reader_claims.claimed_readers()
        seen["port"] = esim_binding.action_esim_port()
        connection = card_backend.create_card_connection(reader_name=reader, esim_port=esim_binding.action_esim_port())
        _data, sw1, sw2 = connection.transmit(bytes.fromhex("80F2000C00"))
        seen["sw"] = (sw1, sw2)
        seen["selected_lsi"] = connection.esim_session.selected_lsi
        return {"ok": True}

    spec = _port_spec(dispatcher)
    with mock.patch.object(actions_routes, "ensure_builtin_actions_loaded", lambda: SimpleNamespace(get=lambda _id: spec)):
        response = _run(
            actions_routes.run_action(spec.id, actions_routes.RunRequest(inputs={"reader": SIM, "esim_port": "2"}))
        )
    assert response.ok, response.error
    assert seen["port"] == 2
    assert seen["claims"] == {f"{SIM}#P2": "Send on a port"}
    assert seen["sw"] == (0x90, 0x00)
    assert seen["selected_lsi"] == 2
    # The card session the action began is now in the session store.
    assert len([entry for entry in get_manager().list() if entry["kind"] == "esim-card"]) == 1
    assert esim_binding.action_esim_port() is None


def test_the_scp03_transporter_takes_the_bound_port(card) -> None:
    card.install()
    from yggdrasim_common.gui_server.actions import scp03 as scp03_actions

    token = esim_binding.ACTION_ESIM_PORT.set(1)
    try:
        transporter = scp03_actions._open_card_transporter(0, SIM)
    finally:
        esim_binding.ACTION_ESIM_PORT.reset(token)
    assert transporter.connection.esim_port == 1


def test_an_isdr_scoped_action_runs_on_the_isdr_whatever_tab(card) -> None:
    card.install()
    seen: list[object] = []
    spec = _port_spec(
        lambda ctx, *, reader="": seen.append((esim_binding.action_esim_port(), reader_claims.claimed_readers())) or {},
        subsystem="eSIM Management",
    )
    assert action_scope(spec) == "isdr"
    with mock.patch.object(actions_routes, "ensure_builtin_actions_loaded", lambda: SimpleNamespace(get=lambda _id: spec)):
        response = _run(
            actions_routes.run_action(spec.id, actions_routes.RunRequest(inputs={"reader": SIM, "esim_port": "2"}))
        )
    assert response.ok, response.error
    assert seen == [("isdr", {f"{SIM}#ISDR": "Send on a port"})]


def test_a_port_scoped_action_from_the_isdr_tab_is_refused() -> None:
    spec = _port_spec(lambda ctx, **_kw: {}, subsystem="SCP80")
    with mock.patch.object(actions_routes, "ensure_builtin_actions_loaded", lambda: SimpleNamespace(get=lambda _id: spec)):
        with pytest.raises(HTTPException) as refused:
            _run(actions_routes.run_action(spec.id, actions_routes.RunRequest(inputs={"reader": "R", "esim_port": "isdr"})))
    assert refused.value.status_code == 422
    assert "pick a port tab" in refused.value.detail


def test_without_a_port_the_claim_key_is_today_s(monkeypatch) -> None:
    monkeypatch.setenv("YGGDRASIM_CARD_BACKEND", "reader")
    spec = _port_spec(lambda ctx, **_kw: {})
    assert actions_routes._action_reader(spec, {"reader": "Example USB Reader 0"}, None) == "Example USB Reader 0"
    session = SimpleNamespace(metadata={"reader_name": "Example USB Reader 1", "esim_port": 3})
    assert actions_routes._action_reader(spec, {}, session) == "Example USB Reader 1#P3"


def test_a_session_on_a_port_and_one_on_another_run_side_by_side(monkeypatch) -> None:
    monkeypatch.setenv("YGGDRASIM_CARD_BACKEND", "reader")
    inside = threading.Barrier(2, timeout=5)

    def dispatcher(ctx, *, session_id: str = "") -> dict:
        inside.wait()
        return {"ok": True}

    spec = ActionSpec(
        id="test.two_ports",
        subsystem="SCP03",
        title="Read EF",
        description="Two ports of one card.",
        inputs=(ActionField(name="session_id", label="Session", kind="string"),),
        dispatcher=dispatcher,
        requires_card=True,
    )
    sessions = {
        "s1": SimpleNamespace(metadata={"reader_name": "R", "esim_port": 1}, _lock=threading.RLock()),
        "s2": SimpleNamespace(metadata={"reader_name": "R", "esim_port": 2}, _lock=threading.RLock()),
    }
    monkeypatch.setattr(actions_routes, "_session_for_serialisation", lambda coerced: sessions[coerced["session_id"]])

    async def both():
        return await asyncio.gather(
            actions_routes._invoke_dispatcher(spec, None, {"session_id": "s1"}),
            actions_routes._invoke_dispatcher(spec, None, {"session_id": "s2"}),
        )

    assert _run(both()) == [{"ok": True}, {"ok": True}]


# ----------------------------------------------------------------------
# The page: what a card action sends from the active port tab
# ----------------------------------------------------------------------

_COMMAND_CENTER = Path(__file__).resolve().parents[1] / "gui_frontend" / "src" / "js" / "command-center.js"

_PAGE_HARNESS = r"""
var commandState = { readerBar: { ports: {}, activePort: {} } };
function readerBarCanonicalName(name) { return String(name || ""); }
%s
function run(answer, tab, scope, inputs) {
  commandState.readerBar.ports = { R: answer };
  commandState.readerBar.activePort = { R: tab };
  var action = { scope: scope, inputs: [
    { name: "reader", kind: "reader" },
    { name: "target_esim_port", kind: "int" },
  ] };
  var values = Object.assign({ reader: "R", target_esim_port: "3" }, inputs || {});
  esimStripApplyActionInputs(action, values, "R");
  return values;
}
var mepB = { session: true, lsi: "agreed", mode: "MEP-B", highest_lsi: 2, isdr: { command_port: 2 }, ports: [] };
var mepA1 = { session: true, lsi: "agreed", mode: "MEP-A1", highest_lsi: 2, isdr: { command_port: 0 }, ports: [] };
var offered = { session: false, lsi: "offered", mode: "", ports: [] };
var refused = { session: true, lsi: "refused", reason: "x", ports: [] };
console.log(JSON.stringify({
  isdrTabPortAction: run(mepB, "", "port"),
  isdrTabIsdrAction: run(mepB, "isdr", "isdr"),
  portTabPortAction: run(mepB, "1", "port"),
  portTabIsdrAction: run(mepB, "1", "isdr"),
  portTabMepA1: run(mepA1, "1", "isdr"),
  offered: run(offered, "1", "port"),
  refused: run(refused, "1", "port"),
  noScope: run(mepB, "1", ""),
}));
"""


def test_the_page_sends_the_port_of_the_active_tab_by_the_action_s_scope() -> None:
    import json
    import shutil
    import subprocess

    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    source = _COMMAND_CENTER.read_text(encoding="utf-8")
    start = source.index("  var ESIM_STRIP_ISDR = ")
    helpers = source[start:source.index("  function esimStripAfterReaderPoll(", start)]
    done = subprocess.run([node, "-e", _PAGE_HARNESS % helpers], capture_output=True, text=True, timeout=30, check=True)
    seen = json.loads(done.stdout)
    # The ISD-R tab is the port the ISD-R view uses (MEP-B: the port with CAT).
    assert seen["isdrTabPortAction"]["esim_port"] == "2"
    assert seen["isdrTabIsdrAction"]["esim_port"] == "isdr"
    assert seen["portTabPortAction"]["esim_port"] == "1"
    assert seen["portTabIsdrAction"]["esim_port"] == "isdr"
    # Target Port only under MEP-A1 (SGP.22 v3.1 clause 5.7.16).
    assert seen["portTabIsdrAction"]["target_esim_port"] == ""
    assert seen["portTabMepA1"]["target_esim_port"] == "3"
    # No card session in use, or no scope: the inputs are today's.
    for name in ("offered", "refused", "noScope"):
        assert "esim_port" not in seen[name], name
