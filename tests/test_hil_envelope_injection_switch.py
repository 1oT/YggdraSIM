# SPDX-License-Identifier: GPL-3.0-or-later
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The HIL session's ENVELOPE injection switch: the GUI's and the CLI menu's start of the supervised bridge.

The supervisor passes ``--allow-envelope-injection`` to the bridge it starts
(tests/test_hil_bridge_envelope_injection.py). Here the user service the GUI
and the CLI menu write carries it when the operator turns it on for that start,
and never otherwise. Nothing is started: the service calls are mocked.
"""

from __future__ import annotations

import importlib.util
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

from yggdrasim_common import hil_bridge_runtime
from yggdrasim_common.gui_server.actions import hil as hil_actions

ROOT = Path(__file__).resolve().parent.parent
FLAG = "--allow-envelope-injection"

_SPEC = importlib.util.spec_from_file_location("main_wrapper_envelope_switch", ROOT / "main" / "main.py")
assert _SPEC is not None and _SPEC.loader is not None
main_wrapper = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = main_wrapper
_SPEC.loader.exec_module(main_wrapper)


def _options(**kwargs):
    return hil_bridge_runtime.HilBridgeUserServiceOptions(
        python_executable="/opt/ygg/bin/python3", working_directory="/work/YggdraSIM", **kwargs
    )


class UnitTests(unittest.TestCase):
    def test_the_unit_carries_the_flag_only_when_asked(self) -> None:
        self.assertNotIn(FLAG, hil_bridge_runtime.render_user_service_unit(_options()))
        on = hil_bridge_runtime.render_user_service_unit(_options(envelope_injection_enabled=True))
        self.assertIn("-m Tools.HilBridge.supervisor", on)
        self.assertIn(FLAG, on)


class GuiActionTests(unittest.TestCase):
    def test_the_start_action_offers_the_switch_off_by_default(self) -> None:
        fields = {field.name: field for field in hil_actions.SESSION_START_SPEC.inputs}
        self.assertIn("allow_envelope_injection", fields)
        self.assertEqual(fields["allow_envelope_injection"].kind, "bool")
        self.assertFalse(fields["allow_envelope_injection"].default)

    def _start(self, **inputs):
        with mock.patch.object(
            hil_actions, "_ensure_hil_bridge_user_service", return_value=("/tmp/ygg.service", False, "svc")
        ) as ensure, mock.patch.object(
            hil_actions, "_activate_hil_bridge_service", return_value={"ok": True}
        ), mock.patch.object(
            hil_bridge_runtime, "query_user_service_state", return_value={"activeState": "inactive"}
        ), mock.patch.object(hil_bridge_runtime, "read_supervisor_state", return_value={}):
            result = hil_actions._dispatch_session_start(None, mode="raw", reader_name="Virtual PCD 00 00", **inputs)
        return ensure, result

    def test_the_start_action_passes_the_switch_to_the_unit(self) -> None:
        for given, expected in ((None, False), (False, False), ("false", False), (True, True), ("true", True)):
            with self.subTest(given=given):
                ensure, result = self._start(allow_envelope_injection=given)
                self.assertIs(ensure.call_args.kwargs["envelope_injection_enabled"], expected)
                self.assertIs(result["envelope_injection_enabled"], expected)

    def test_the_service_options_take_the_switch(self) -> None:
        with mock.patch.object(hil_bridge_runtime, "read_supervisor_state", return_value={}):
            off = hil_actions._build_hil_bridge_service_options(gsmtap_enabled=False)
            on = hil_actions._build_hil_bridge_service_options(gsmtap_enabled=False, envelope_injection_enabled=True)
        self.assertFalse(off.envelope_injection_enabled)
        self.assertTrue(on.envelope_injection_enabled)
        self.assertIn(FLAG, hil_bridge_runtime.render_user_service_unit(on))


class CliMenuTests(unittest.TestCase):
    def _start(self, view_mode: str, answers: list[str], **kwargs):
        with mock.patch.object(
            main_wrapper, "_ensure_hil_bridge_user_service", return_value=("/tmp/ygg.service", True)
        ) as ensure, mock.patch.object(
            main_wrapper.hil_bridge_runtime, "read_supervisor_state", return_value={}
        ), mock.patch.object(
            main_wrapper.hil_bridge_runtime, "query_user_service_state", return_value={"activeState": "inactive"}
        ), mock.patch.object(main_wrapper.hil_bridge_runtime, "start_user_service"), mock.patch.object(
            main_wrapper.hil_bridge_runtime, "wait_for_bridge_ready", return_value={}
        ), mock.patch.object(main_wrapper, "_view_hil_bridge_live_stream"), mock.patch.object(
            main_wrapper, "clear_screen"
        ), mock.patch("builtins.input", side_effect=answers), mock.patch(
            "sys.stdout", new_callable=io.StringIO
        ) as out:
            main_wrapper._start_hil_bridge_session(view_mode, **kwargs)
        return ensure, out.getvalue()

    def test_the_menu_asks_after_the_mode_and_takes_no_as_the_default(self) -> None:
        ensure, out = self._start("", ["1", ""])
        self.assertIs(ensure.call_args.kwargs["envelope_injection_enabled"], False)
        self.assertIn("ENVELOPE inject. : off", out)

    def test_the_menu_turns_it_on_for_yes(self) -> None:
        ensure, out = self._start("", ["1", "y"])
        self.assertIs(ensure.call_args.kwargs["envelope_injection_enabled"], True)
        self.assertIn("ENVELOPE inject. : offered (POST /envelope)", out)

    def test_a_start_with_its_mode_given_does_not_ask(self) -> None:
        ensure, _ = self._start("raw", [])
        self.assertIs(ensure.call_args.kwargs["envelope_injection_enabled"], False)
        ensure, _ = self._start("raw", [], envelope_injection=True)
        self.assertIs(ensure.call_args.kwargs["envelope_injection_enabled"], True)


class FrontendTests(unittest.TestCase):
    def test_the_workbench_sends_the_switch_and_the_bundle_carries_it(self) -> None:
        for path in ("gui_frontend/src/js/command-center.js", "yggdrasim_common/gui_server/static/app.js"):
            text = (ROOT / path).read_text(encoding="utf-8")
            with self.subTest(path=path):
                self.assertIn("allow_envelope_injection: !!state.envelopeInjection", text)
                self.assertIn('"ENVELOPE injection"', text)


if __name__ == "__main__":
    unittest.main()
