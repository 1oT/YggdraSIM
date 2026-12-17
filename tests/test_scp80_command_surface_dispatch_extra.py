# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

import contextlib
import importlib.util
import io
import sys
import types
import unittest
from types import SimpleNamespace
from unittest import mock

from yggdrasim_common.quit_control import QuitAllRequested


def _install_smartcard_stubs() -> None:
    if "smartcard" in sys.modules:
        return
    if importlib.util.find_spec("smartcard") is not None:
        # pyscard is installed. The stub carries only the submodules this
        # file needs, so leaving it in sys.modules would break every later
        # test in the session that reaches smartcard.util.
        return

    smartcard_module = types.ModuleType("smartcard")
    system_module = types.ModuleType("smartcard.System")
    card_connection_module = types.ModuleType("smartcard.CardConnection")
    atr_module = types.ModuleType("smartcard.ATR")

    class _CardConnection:
        T0_protocol = 0
        T1_protocol = 1
        RAW_protocol = 2

    class _Atr:
        def __init__(self, _raw):
            pass

        @staticmethod
        def getSupportedProtocols():
            return {"T=1": True}

    system_module.readers = lambda: []
    card_connection_module.CardConnection = _CardConnection
    atr_module.ATR = _Atr

    smartcard_module.System = system_module
    smartcard_module.CardConnection = card_connection_module
    smartcard_module.ATR = atr_module

    sys.modules["smartcard"] = smartcard_module
    sys.modules["smartcard.System"] = system_module
    sys.modules["smartcard.CardConnection"] = card_connection_module
    sys.modules["smartcard.ATR"] = atr_module


_install_smartcard_stubs()

# The stubs installed above must be in sys.modules before the modules
# under test import their smart-card dependencies.
from SCP80.cli import OtaShell  # noqa: E402


class _DummyConfig:
    def __init__(self) -> None:
        self.data = {"transport": "print", "counter": "1"}
        self.save_calls = 0

    def get(self, key: str):
        return self.data.get(key)

    def save(self) -> None:
        self.save_calls += 1


class _DummyTransport:
    def __init__(self) -> None:
        self.disconnect_calls = 0
        self.reset_calls = 0

    def disconnect(self) -> None:
        self.disconnect_calls += 1

    def reset_connection(self) -> None:
        self.reset_calls += 1


class OtaShellCommandSurfaceDispatchExtraTests(unittest.TestCase):
    _COMMAND_CASES = {
        "history": ("history", "do_history", ()),
        "show": ("show", "do_show", ()),
        "set": ("set counter 9", "do_set", ("counter", "9")),
        "iccid": ("iccid 8901234567890123456", "do_iccid", ("8901234567890123456",)),
        "build": ("build -v", "do_build", ("-v",)),
        "send": ("send -v", "do_send", ("-v",)),
        "sendraw": ("sendraw 00A40400", "do_sendraw", ("00A40400",)),
        "reset": ("reset", "do_reset", ()),
        "script": ("script tests/demo_script.txt", "do_script", ("tests/demo_script.txt",)),
        "ota": ("ota 00A40400", "do_ota", ("00A40400",)),
        "help": ("help", "do_help", ()),
        "counters": ("counters import p.der", "do_counters", ("import", "p.der")),
        "ports": ("ports", "do_ports", ()),
        "port": ("port 2", "do_port", ("2",)),
    }

    def test_command_cases_cover_all_public_do_handlers(self) -> None:
        declared_handlers = {name for name in dir(OtaShell) if name.startswith("do_")}
        covered_handlers = {
            handler_name for _line, handler_name, _expected_args in self._COMMAND_CASES.values()
        }
        self.assertEqual(covered_handlers, declared_handlers)

    @staticmethod
    def _make_shell() -> OtaShell:
        shell = OtaShell.__new__(OtaShell)
        shell.config = _DummyConfig()
        shell.transport = _DummyTransport()
        shell.current_iccid = ""
        shell.last_command_ok = True
        shell.decoder = SimpleNamespace(
            sniff_context=lambda raw_apdu: (None, 0),
            try_decode=lambda fid, le, por, por_info=None: None,
        )
        shell._print_result = lambda result, **kwargs: None
        shell._print_reader_protocol_caveat = lambda multipart_required=False: None
        shell._bind_inventory_profile = lambda iccid, announce=True: True
        shell._refresh_inventory_from_reader = lambda announce=True: True
        shell.builder = SimpleNamespace(build_plan=lambda verbose=False, override_payload=None: None)
        return shell

    def test_each_named_command_dispatches_to_matching_handler(self) -> None:
        for command_name, (line, handler_name, expected_args) in sorted(self._COMMAND_CASES.items()):
            with self.subTest(command=command_name):
                shell = self._make_shell()
                captured_calls: list[tuple[str, ...]] = []
                setattr(
                    shell,
                    handler_name,
                    lambda *args: captured_calls.append(tuple(str(part) for part in args)),
                )

                with contextlib.redirect_stdout(io.StringIO()):
                    keep_running = shell._process_line(line)

                self.assertTrue(keep_running)
                self.assertEqual(captured_calls, [expected_args])

    def test_admin_command_routes_to_admin_shell_process(self) -> None:
        shell = self._make_shell()
        admin_calls: list[str] = []
        shell._run_scp03_tool = lambda: admin_calls.append("admin")

        with contextlib.redirect_stdout(io.StringIO()):
            keep_running = shell._process_line("admin")

        self.assertTrue(keep_running)
        self.assertEqual(admin_calls, ["admin"])

    def test_exit_aliases_disconnect_and_stop_processing(self) -> None:
        for command_name in ("quit", "exit", "q"):
            with self.subTest(command=command_name):
                shell = self._make_shell()

                with contextlib.redirect_stdout(io.StringIO()):
                    keep_running = shell._process_line(command_name)

                self.assertFalse(keep_running)
                self.assertEqual(shell.config.save_calls, 1)
                self.assertEqual(shell.transport.disconnect_calls, 1)

    def test_qa_command_disconnects_and_raises_global_quit(self) -> None:
        shell = self._make_shell()

        with mock.patch(
            "SCP80.cli.quit_all",
            side_effect=QuitAllRequested(),
        ):
            with self.assertRaises(QuitAllRequested):
                with contextlib.redirect_stdout(io.StringIO()):
                    shell._process_line("qa")

        self.assertEqual(shell.config.save_calls, 1)
        self.assertEqual(shell.transport.disconnect_calls, 1)


if __name__ == "__main__":
    unittest.main()
