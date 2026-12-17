# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""The card shells on eSIM ports: one case per shell family on the simulator in MEP-A1.

SGP.22 v3.1 §2.12 (one Profile per eSIM Port); TS 102 221 v18.4 §11.1.25 (MANAGE
LSI); GPC Amendment D v1.2 §7.1.1.6 (INITIALIZE UPDATE answers the key version of
the port's Profile); TS 102 225 v19 Annex A.1 (OTA counters per ICCID).
Test identifiers only: ICCIDs 8988..., the SGP.26 EID of the default card.
"""
from __future__ import annotations

import contextlib
import io
import os
from pathlib import Path
from unittest import mock

import pytest

from yggdrasim_common import esim_ports
from yggdrasim_common.esim_port_args import ESIM_PORT_ENV
from yggdrasim_common.esim_ports import EsimCardSession


@pytest.fixture(autouse=True)
def _no_sessions_left():
    yield
    esim_ports.close_all_sessions()


def _mep_a1(tmp_path: Path, images: bool = True) -> tuple[object, EsimCardSession]:
    """The simulator with ports 1 and 2 holding the first two test Profiles, MEP-A1 agreed."""
    from SIMCARD.connection import SimulatedCardConnection
    from tests.test_simcard_mep_modes import Card

    card = Card(tmp_path, 0x01, {0: 1, 1: 2}, images=images)
    raw = SimulatedCardConnection.__new__(SimulatedCardConnection)
    raw._engine = card.engine
    raw._connected = False
    raw._protocol = None
    raw._owns_validation_lease = False
    raw.connect()
    session = EsimCardSession(raw, "YggdraSIM Simulator", modes=(0x01,), enabled_max=2)
    session.ensure_begun()
    esim_ports.register_session(session)
    return card, session


def _view(session: EsimCardSession, port: int | str):
    view = session.view(port)
    view.connect()
    return view


class TestProfileShells:
    def test_scp03_initialize_update_per_port_keeps_separate_sessions(self, tmp_path) -> None:
        card, session = _mep_a1(tmp_path)
        answers = {}
        for port in (1, 2):
            data, sw1, sw2 = _view(session, port).transmit(bytes.fromhex("8050000008" + "11" * 8 + "00"))
            assert (sw1, sw2) == (0x90, 0x00)
            answers[port] = bytes(data).hex().upper()
        # The key version of each port's Profile's MNO-SD.
        assert answers[1][20:22] == "30"
        assert answers[2][20:22] == "31"
        # Port 2's INITIALIZE UPDATE left port 1's secure channel session where it was.
        _view(session, 1).transmit(bytes.fromhex("80F2000C00"))
        assert card.engine.state.scp03_session.key_version == 0x30

    def test_scp03_shell_ports_and_port(self, tmp_path) -> None:
        from SCP03.interface.shell import ShellDispatcher as SCP03Shell

        _card, session = _mep_a1(tmp_path)
        connected: list = []

        class Transport:
            reader_index = 0
            reader_name = ""

            def __init__(self) -> None:
                self.connection = _view(session, 1)

            def disconnect(self) -> None:
                connected.append("disconnect")

            def connect(self) -> bool:
                self.connection = _view(session, int(os.environ[ESIM_PORT_ENV]))
                connected.append(self.connection.esim_port)
                return True

        shell = SCP03Shell.__new__(SCP03Shell)
        shell.transport = Transport()
        shell._update_prompt_state = lambda: None
        out = io.StringIO()
        with mock.patch.dict(os.environ, {ESIM_PORT_ENV: "1"}), contextlib.redirect_stdout(out):
            shell._handle_ports()
            shell._handle_port("2")
            moved_to = os.environ[ESIM_PORT_ENV]
        text = out.getvalue()
        assert "  1) port 1  89882000000000000001" in text
        assert "  2) port 2  89882000000000000002" in text
        assert "[+] eSIM port: 2 of 0-2 | MEP-A1 (agreed)" in text
        assert connected == ["disconnect", 2]
        assert moved_to == "2"

    def test_scp80_counters_follow_the_port_s_iccid(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setenv("YGGDRASIM_RUNTIME_ROOT", str(tmp_path / "runtime"))
        from SCP80.config import ConfigManager
        from SCP80.transport import Transport

        _card, session = _mep_a1(tmp_path, images=False)
        manager = ConfigManager()
        manager.set("spi", "1621")
        manager.set("kic_indicator", "32")
        manager.set("kid_indicator", "32")
        manager.set("tar", "B20100")
        transport = Transport(manager)
        iccids = {}
        for port in (1, 2):
            transport.conn = _view(session, port)
            iccids[port] = transport.read_iccid()
        assert iccids == {1: "89882000000000000001", 2: "89882000000000000002"}
        eid = "89049032123451234512345678901235"
        manager.bind_counter({"eid": eid, "iccid": iccids[1]})
        manager.increment_counter()
        manager.increment_counter()
        first = int(manager.get("cntr"), 16)
        manager.bind_counter({"eid": eid, "iccid": iccids[2]})
        assert manager.get("cntr") == "0000000001"
        manager.bind_counter({"eid": eid, "iccid": iccids[1]})
        assert int(manager.get("cntr"), 16) == first


class TestEsimManagementShells:
    def test_local_access_ports_and_a_refused_move_under_mep_a1(self, tmp_path) -> None:
        from SCP11.local_access.main import LocalAccessShell

        _card, session = _mep_a1(tmp_path)
        view = _view(session, "isdr")
        shell = LocalAccessShell.__new__(LocalAccessShell)
        shell.session = type("Session", (), {"apdu_channel": type("Channel", (), {"_conn": view})()})()
        shell.cfg = type("Cfg", (), {"READER_INDEX": 0, "READER_NAME": ""})()
        out = io.StringIO()
        with mock.patch.dict(os.environ, {ESIM_PORT_ENV: "isdr"}), contextlib.redirect_stdout(out):
            shell._cmd_ports([])
            shell._cmd_port(["1"])
        text = out.getvalue()
        assert "  i) ISD-R (port 0)" in text
        assert "eSIM Port 0 only" in text

    def test_live_console_ports(self, tmp_path) -> None:
        from SCP11.live.console import SCP11Console

        _card, session = _mep_a1(tmp_path)
        console = SCP11Console.__new__(SCP11Console)
        console.apdu_channel = type("Channel", (), {"_conn": None})()
        out = io.StringIO()
        with mock.patch("yggdrasim_common.card_backend.esim_session_key", return_value="YggdraSIM Simulator"), \
                contextlib.redirect_stdout(out):
            console._cmd_ports("")
        assert "  i) ISD-R (port 0)" in out.getvalue()
        assert "  0) port 0" in out.getvalue()
