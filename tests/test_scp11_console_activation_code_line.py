# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""A line that starts with an Activation Code runs DOWNLOAD-PROFILE.

Only the Activation Code shape triggers it (SGP.22 v3.1 section 4.1, read
by ``_parse_activation_code``): a mistyped verb or a bare word stays an
unknown command and reaches no handler.
"""

from __future__ import annotations

import contextlib
import io
import unittest
from types import SimpleNamespace

from SCP11.live.console import SCP11Console as LiveConsole
from SCP11.relay.console import SCP11Console as RelayConsole
from SCP11.test.console import SCP11Console as RelayTestConsole


class _DummyCfg:
    RSP_SERVER_URL = "rsp.example.com"
    ES9_BASE_URL = "https://rsp.example.com"
    ES9_VERIFY_TLS = True
    ES9_CA_BUNDLE_PATH = ""


def _dummy_client() -> SimpleNamespace:
    provider = SimpleNamespace(
        set_base_url=lambda value: None,
        set_verify_tls=lambda enabled: None,
        set_ca_bundle_path=lambda path: None,
    )
    return SimpleNamespace(
        cfg=_DummyCfg(),
        apdu_channel=None,
        orchestrator=SimpleNamespace(profile_provider=provider),
    )


class ActivationCodeLineTests(unittest.TestCase):
    def _console(self, console_cls=LiveConsole):
        console = console_cls(_dummy_client())
        console._initialize_session = lambda: None
        console._deactivate_locked_help_pane = lambda: None
        calls: list[tuple[str, str]] = []
        # Aliases share one spec, so the stub records the spec's own name.
        for spec in console._commands.values():
            spec.handler = lambda argument, current=spec.name: calls.append((current, argument)) or True
        return console, calls

    def _run(self, console, line: str) -> tuple[bool, str]:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            ok = console.run_commands(line)
        return ok, output.getvalue()

    def test_bare_code_runs_download_profile_with_its_case_kept(self) -> None:
        for code in ("1$smdp.example.test$ABC-def-123", "LPA:1$smdp.example.test$Mx9-q", "lpa:1$smdp.example.test$"):
            with self.subTest(code=code):
                console, calls = self._console()
                ok, output = self._run(console, code)
                self.assertTrue(ok, output)
                self.assertEqual(calls, [("DOWNLOAD-PROFILE", code)])
                self.assertIn("running DOWNLOAD-PROFILE", output)
                self.assertNotIn("Unknown command", output)

    def test_trailing_debug_flag_is_taken_off_the_code(self) -> None:
        console, calls = self._console()
        self._run(console, "1$smdp.example.test$MID-1 --debug")
        self.assertEqual(calls, [("DOWNLOAD-PROFILE", "1$smdp.example.test$MID-1")])

    def test_code_in_a_batch_runs_beside_other_commands(self) -> None:
        console, calls = self._console()
        ok, output = self._run(console, "1$smdp.example.test$MID-2; GET-EID")
        self.assertTrue(ok, output)
        self.assertEqual(calls, [("DOWNLOAD-PROFILE", "1$smdp.example.test$MID-2"), ("GET-EID", "")])

    def test_other_words_stay_unknown_and_reach_no_handler(self) -> None:
        for line in (
            "LIST-PROFILE",
            "ABC-def-123",
            "2$smdp.example.test$MID",
            "foo$bar",
            "1$$MID",
            "1$smdp.example.test",
        ):
            with self.subTest(line=line):
                console, calls = self._console()
                _ok, output = self._run(console, line)
                self.assertEqual(calls, [])
                self.assertIn("Unknown command", output)

    def test_registered_verbs_are_never_shadowed(self) -> None:
        console, calls = self._console()
        self._run(console, "DOWNLOAD 1$smdp.example.test$MID-3")
        self.assertEqual(calls, [("DOWNLOAD", "1$smdp.example.test$MID-3")])

    def test_every_console_variant_with_the_verb_takes_a_bare_code(self) -> None:
        for console_cls in (LiveConsole, RelayConsole, RelayTestConsole):
            with self.subTest(console=console_cls.__module__):
                console, calls = self._console(console_cls)
                self._run(console, "1$smdp.example.test$MID-4")
                if "DOWNLOAD-PROFILE" in console._commands:
                    self.assertEqual(calls, [("DOWNLOAD-PROFILE", "1$smdp.example.test$MID-4")])
                else:
                    self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
