# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The eIM-local shell takes its reader by name (``--reader``), as the other shells do.

With a virtual reader driver loaded the virtual readers take the first PC/SC
indices and a physical reader moves up, so an index names another card
depending on what is installed. ASSOCIATE resets the card's eIM configuration
before AddInitialEim: on the wrong card that is destructive. The name is
resolved with ``resolve_reader_name``, which never falls back to another
reader, and again when the channel opens. An index is taken only when given
(``--reader-index``): without a name or an index the card verbs open no reader.
"""

from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

from SCP11.eim_local import main as eim_main
from SCP11.eim_local.engine.service import LocalEimError
from SCP11.eim_local.main import EimLocalShell, EimLocalStartupError

PHYSICAL = "Reader A 00 00"
VIRTUAL_0 = "Virtual PCD 00 00"
VIRTUAL_1 = "Virtual PCD 00 01"


def _readers(*names: str):
    return mock.patch("smartcard.System.readers", return_value=list(names))


class _Opened(Exception):
    """Raised by the stand-in channel: the test learns which index the card verb opened."""


class ReaderByNameTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        environment = mock.patch.dict(os.environ, {"YGGDRASIM_LOCAL_EIM_STORE": folder.name})
        environment.start()
        self.addCleanup(environment.stop)
        # No GUI terminal pinned a reader here (YGGDRASIM_READER); the restore above puts it back.
        os.environ.pop("YGGDRASIM_READER", None)
        os.environ.pop("YGGDRASIM_CARD_RELAY_URL", None)
        # The card verbs' reader lock is taken by name; the real PC/SC backend, not the simulator.
        backend = mock.patch("yggdrasim_common.card_backend.is_simulated_card_backend", return_value=False)
        backend.start()
        self.addCleanup(backend.stop)
        self.opened: list[int] = []

        def channel(reader_index: int = 0, **_options: object) -> object:
            self.opened.append(int(reader_index))
            raise _Opened(reader_index)

        pcsc = mock.patch("SCP11.transport.PcscApduChannel", side_effect=channel)
        pcsc.start()
        self.addCleanup(pcsc.stop)

    def test_a_name_selects_that_reader_at_its_index(self) -> None:
        with _readers(VIRTUAL_0, VIRTUAL_1, PHYSICAL):
            shell = EimLocalShell(reader_name=PHYSICAL)
            self.assertEqual((shell.cfg.READER_INDEX, shell.cfg.PCSC_READER_NAME, shell.cfg.READER_NAME),
                             (2, PHYSICAL, ""))
            verbs = shell._engine_verbs
            self.assertEqual(verbs._reader_name(), PHYSICAL)
            with self.assertRaises(_Opened):
                verbs._ensure_channel()
        self.assertEqual(self.opened, [2])

    def test_the_name_is_looked_up_again_when_the_channel_opens(self) -> None:
        with _readers(PHYSICAL):
            shell = EimLocalShell(reader_name=PHYSICAL)
        self.assertEqual(shell.cfg.READER_INDEX, 0)
        # The virtual readers came up in between and took the first indices.
        with _readers(VIRTUAL_0, VIRTUAL_1, PHYSICAL), self.assertRaises(_Opened):
            shell._engine_verbs._ensure_channel()
        self.assertEqual(self.opened, [2])

    def test_a_reader_gone_before_the_channel_opens_is_refused(self) -> None:
        with _readers(VIRTUAL_0, PHYSICAL):
            shell = EimLocalShell(reader_name=PHYSICAL)
        buffer = io.StringIO()
        with _readers(VIRTUAL_0), contextlib.redirect_stdout(buffer):
            shell._dispatch_command_line("EUICC READ", source="test")
        self.assertIn("reader not found", buffer.getvalue())
        self.assertEqual(self.opened, [])

    def test_an_unknown_name_is_refused_before_any_apdu(self) -> None:
        with _readers(VIRTUAL_0, PHYSICAL), self.assertRaises(EimLocalStartupError) as caught:
            EimLocalShell(reader_name="Virtual PCD 00 02")
        self.assertIn("reader not found", str(caught.exception))
        self.assertEqual(self.opened, [])

    def test_the_command_line_takes_reader_and_ends_with_exit_1_on_an_unknown_one(self) -> None:
        argv = ["SCP11.eim_local", "--reader", "No Such Reader", "--cmd", "EUICC READ"]
        buffer = io.StringIO()
        with _readers(VIRTUAL_0, PHYSICAL), mock.patch.object(sys, "argv", argv), \
                contextlib.redirect_stdout(buffer), self.assertRaises(SystemExit) as caught:
            eim_main.run_standalone()
        self.assertEqual(caught.exception.code, 1)
        self.assertIn("[STARTUP ERROR] --reader 'No Such Reader': reader not found", buffer.getvalue())
        self.assertEqual(self.opened, [])

    def test_the_command_line_passes_the_name_to_the_shell(self) -> None:
        argv = ["SCP11.eim_local", "--reader", VIRTUAL_1, "--cmd", "EUICC READ"]
        with _readers(PHYSICAL, VIRTUAL_0, VIRTUAL_1), mock.patch.object(sys, "argv", argv), \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            eim_main.run_standalone()
        self.assertEqual(self.opened, [2])

    def test_without_a_name_or_an_index_no_reader_is_opened(self) -> None:
        # The first PC/SC reader is whichever a driver lists first, so index 0 is no default.
        with _readers(VIRTUAL_0, PHYSICAL):
            shell = EimLocalShell()
            reader = shell._engine_verbs._reader_name()
            refusal = ""
            try:
                shell._engine_verbs._ensure_channel()
            except _Opened:
                pass
            except LocalEimError as error:
                refusal = str(error)
        self.assertEqual((reader, self.opened), ("", []))
        self.assertIn("--reader <name>", refusal)
        self.assertIn("--reader-index <n>", refusal)

    def test_a_card_verb_without_a_reader_says_how_to_name_one(self) -> None:
        buffer = io.StringIO()
        with _readers(VIRTUAL_0, PHYSICAL), contextlib.redirect_stdout(buffer):
            EimLocalShell()._dispatch_command_line("EUICC READ", source="test")
        self.assertIn("[!] No reader named: start the console with --reader <name>", buffer.getvalue())
        self.assertEqual(self.opened, [])

    def test_the_gui_terminals_pinned_reader_names_one(self) -> None:
        with _readers(VIRTUAL_0, PHYSICAL), mock.patch.dict(os.environ, {"YGGDRASIM_READER": PHYSICAL}):
            shell = EimLocalShell()
            self.assertEqual(shell._engine_verbs._reader_name(), PHYSICAL)
            with self.assertRaises(_Opened):
                shell._engine_verbs._ensure_channel()
        # Index 0 with no name: create_card_connection takes the pinned reader for it.
        self.assertEqual(self.opened, [0])

    def test_a_card_relay_named_in_the_environment_needs_no_reader(self) -> None:
        # Every connection goes to the relay and none falls back to a local reader.
        relay = {"YGGDRASIM_CARD_RELAY_URL": "http://192.0.2.10:9997"}
        with _readers(VIRTUAL_0, PHYSICAL), mock.patch.dict(os.environ, relay):
            shell = EimLocalShell()
            with self.assertRaises(_Opened):
                shell._engine_verbs._ensure_channel()
        self.assertEqual(self.opened, [0])

    def test_an_index_is_taken_when_given(self) -> None:
        with _readers(VIRTUAL_0, PHYSICAL):
            shell = EimLocalShell(reader_index=1)
            self.assertEqual((shell.cfg.READER_INDEX, shell.cfg.PCSC_READER_NAME), (1, ""))
            self.assertEqual(shell._engine_verbs._reader_name(), PHYSICAL)
            with self.assertRaises(_Opened):
                shell._engine_verbs._ensure_channel()
        self.assertEqual(self.opened, [1])

    def test_the_command_line_takes_reader_index(self) -> None:
        argv = ["SCP11.eim_local", "--reader-index", "1", "--cmd", "EUICC READ"]
        with _readers(VIRTUAL_0, PHYSICAL), mock.patch.object(sys, "argv", argv), \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            eim_main.run_standalone()
        self.assertEqual(self.opened, [1])

    def test_reader_and_reader_index_together_are_refused(self) -> None:
        argv = ["SCP11.eim_local", "--reader", PHYSICAL, "--reader-index", "1", "--cmd", "EUICC READ"]
        with _readers(VIRTUAL_0, PHYSICAL), mock.patch.object(sys, "argv", argv), \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            eim_main.run_standalone()
        self.assertEqual(caught.exception.code, 2)
        self.assertEqual(self.opened, [])


if __name__ == "__main__":
    unittest.main()
