# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""The eSIM port options of the card shells, the picker, the banner and the PORT verbs."""
from __future__ import annotations

import argparse
import unittest

from yggdrasim_common import esim_port_args, esim_ports
from yggdrasim_common.esim_port_args import (
    ESIM_PORT_ENV,
    FAMILY_ESIM,
    FAMILY_PROFILE,
    MEP_MODES_ENV,
    MEP_PREAGREED_ENV,
    add_esim_port_arguments,
    apply_esim_port_arguments,
    banner_line,
    choose_port,
    env_esim_port,
    parse_mep_modes,
    picker_lines,
    port_verb,
)
from yggdrasim_common.esim_ports import EsimCardSession, parse_port_list, parse_preagreed
from tests.test_esim_ports import FakeLsiCard


def _parser(family: str = FAMILY_PROFILE) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="shell")
    add_esim_port_arguments(parser, family=family)
    return parser


class FlagTests(unittest.TestCase):
    def test_the_flags_reach_the_environment(self) -> None:
        env: dict[str, str] = {}
        parser = _parser()
        args = parser.parse_args(["--esim-port", "2", "--mep-preagreed", "A1:3", "--mep-modes", "B,A1"])
        state = apply_esim_port_arguments(args, environment=env, parser=parser)
        self.assertEqual(env, {ESIM_PORT_ENV: "2", MEP_PREAGREED_ENV: "A1:3", MEP_MODES_ENV: "B,A1"})
        self.assertEqual(state, {"port": "2", "preagreed": "A1:3", "modes": "B,A1"})
        self.assertEqual(env_esim_port(env), 2)

    def test_isdr_ask_and_an_empty_value(self) -> None:
        env = {ESIM_PORT_ENV: "1"}
        parser = _parser(FAMILY_ESIM)
        apply_esim_port_arguments(parser.parse_args(["--esim-port", "ISDR"]), environment=env, parser=parser)
        self.assertEqual(env_esim_port(env), "isdr")
        apply_esim_port_arguments(parser.parse_args(["--esim-port", "ask"]), environment=env, parser=parser)
        self.assertIsNone(env_esim_port(env))
        self.assertTrue(esim_port_args.env_wants_ask(env))
        apply_esim_port_arguments(parser.parse_args(["--esim-port", ""]), environment=env, parser=parser)
        self.assertNotIn(ESIM_PORT_ENV, env)

    def test_no_flag_leaves_the_environment_alone(self) -> None:
        env = {"OTHER": "x"}
        parser = _parser()
        apply_esim_port_arguments(parser.parse_args([]), environment=env, parser=parser)
        self.assertEqual(env, {"OTHER": "x"})

    def test_bad_values_are_parser_errors(self) -> None:
        for argv in (
            ["--esim-port", "32"],
            ["--esim-port", "two"],
            ["--mep-preagreed", "C:3"],
            ["--mep-modes", "A1,A1"],
            ["--mep-modes", "A3"],
        ):
            with self.subTest(argv=argv):
                parser = _parser()
                with self.assertRaises(SystemExit):
                    import contextlib
                    import io

                    with contextlib.redirect_stderr(io.StringIO()):
                        apply_esim_port_arguments(parser.parse_args(argv), environment={}, parser=parser)

    def test_mode_names(self) -> None:
        self.assertEqual(parse_mep_modes("A1,A2,B"), (1, 2, 3))
        self.assertEqual(parse_mep_modes("mep-b, a1"), (3, 1))


def _status(lsi: str = "agreed", mode: str = "MEP-A1", highest: int = 2, ports=None, isdr: int = 0) -> dict:
    return {
        "lsi": lsi,
        "reason": "",
        "mode": mode,
        "highest_lsi": highest,
        "isdr": {"command_port": isdr},
        "ports": ports or [],
    }


class PickerTests(unittest.TestCase):
    PORTS = [
        {"port": 1, "iccid": "89882000000000000010", "name": "Test one", "cat_initialised": True},
        {"port": 2, "iccid": "89882000000000000028", "name": "Test two", "cat_initialised": False},
    ]

    def test_one_line_per_port_and_the_isdr_for_esim_management(self) -> None:
        self.assertEqual(
            picker_lines(_status(ports=self.PORTS), family=FAMILY_ESIM),
            [
                "  0) port 0  no profile  CAT no",
                "  1) port 1  89882000000000000010  Test one  CAT yes",
                "  2) port 2  89882000000000000028  Test two  CAT no",
                "  i) ISD-R (port 0)",
            ],
        )
        self.assertEqual(len(picker_lines(_status(ports=self.PORTS), family=FAMILY_PROFILE)), 3)

    def test_a_single_interface_card_has_one_line(self) -> None:
        self.assertEqual(picker_lines(_status(lsi="none", mode="")), ["  0) single interface"])

    def test_the_non_interactive_rule(self) -> None:
        self.assertEqual(choose_port(_status(ports=self.PORTS), family=FAMILY_ESIM, interactive=False), "isdr")
        with self.assertRaises(SystemExit) as stopped:
            choose_port(_status(ports=self.PORTS), family=FAMILY_PROFILE, interactive=False)
        self.assertIn("choose one with --esim-port", str(stopped.exception))
        self.assertIn("1) port 1  89882000000000000010", str(stopped.exception))

    def test_the_interactive_choice(self) -> None:
        answers = iter(["7", "x", "2"])
        printed: list[str] = []
        chosen = choose_port(
            _status(ports=self.PORTS),
            family=FAMILY_PROFILE,
            interactive=True,
            input_func=lambda _prompt: next(answers),
            out=printed.append,
        )
        self.assertEqual(chosen, 2)
        self.assertEqual(printed.count("[!] give a port 0-2"), 2)
        answers = iter(["i"])
        self.assertEqual(
            choose_port(_status(), family=FAMILY_ESIM, interactive=True, input_func=lambda _p: next(answers), out=lambda _l: None),
            "isdr",
        )


class BannerTests(unittest.TestCase):
    def tearDown(self) -> None:
        esim_ports.close_all_sessions()

    def _session(self, mode_text: str | None) -> EsimCardSession:
        card = FakeLsiCard()
        session = EsimCardSession(card, "Fake Reader 00", preagreed=parse_preagreed(mode_text) if mode_text else None)
        session.ensure_begun()
        return session

    def test_agreed_pre_agreed_isdr_and_single(self) -> None:
        session = self._session(None)
        view = session.view(2)
        view.connect()
        session.set_port_list({2: ("89882000000000000028", "Test two")})
        line = banner_line(view)
        self.assertRegex(line, r"^eSIM port: 2 of 0-\d+ \| MEP-A\d \(agreed\) \| ICCID 89882000000000000028 \| Test two$")
        session = self._session("B:2")
        view = session.view(1)
        view.connect()
        self.assertEqual(banner_line(view), "eSIM port: 1 of 0-1 | MEP-B (pre-agreed, not checked)")
        isdr = session.view("isdr")
        isdr.connect()
        self.assertEqual(banner_line(isdr), "eSIM port: ISD-R via port 0 | MEP-B (pre-agreed, not checked)")
        self.assertEqual(banner_line(object()), "")


class PortVerbTests(unittest.TestCase):
    def tearDown(self) -> None:
        esim_ports.close_all_sessions()

    def test_ports_port_and_port_reset(self) -> None:
        card = FakeLsiCard()
        session = EsimCardSession(card, "Fake Reader 00", preagreed=parse_preagreed("A1:3"))
        session.ensure_begun()
        view = session.view(1)
        view.connect()
        lines = port_verb("PORTS", "", view, switch_to=None)
        self.assertEqual([line.split(")")[0].strip() for line in lines], ["0", "1", "2"])
        moved: list = []

        def switch_to(port):
            moved.append(port)
            target = session.view(port)
            target.connect()
            return target

        env: dict[str, str] = {}
        import os
        from unittest import mock

        with mock.patch.dict(os.environ, env, clear=False):
            self.assertEqual(port_verb("PORT", "2", view, switch_to=switch_to), ["[+] eSIM port: 2 of 0-2 | MEP-A1 (pre-agreed, not checked)"])
            self.assertEqual(os.environ[ESIM_PORT_ENV], "2")
        self.assertEqual(moved, [2])
        reset = port_verb("PORT", "RESET", view, switch_to=switch_to)
        self.assertTrue(reset[0].startswith("[+] Port 1: LSE reset, ATR "), reset)
        self.assertIn("not on the ISD-R", port_verb("PORT", "isdr", view, switch_to=switch_to)[0])
        self.assertIn("out of range", port_verb("PORT", "40", view, switch_to=switch_to)[0])
        self.assertEqual(port_verb("PORTS", "", object(), switch_to=None), ["  0) single interface"])


class PortListTests(unittest.TestCase):
    def test_enabled_profiles_by_port(self) -> None:
        def entry(iccid_swapped: str, name: str, state: int, port: int | None) -> bytes:
            body = bytes.fromhex("5A0A" + iccid_swapped) + bytes([0x92, len(name)]) + name.encode()
            body += bytes([0x9F, 0x70, 0x01, state])
            if port is not None:
                body += bytes([0x9F, 0x24, 0x01, port])
            return bytes([0xE3, len(body)]) + body

        items = entry("98880200000000000001", "one", 1, 1) + entry("98880200000000000028", "two", 0, None)
        items += entry("98880200000000000063", "three", 1, 2)
        answer = bytes([0xBF, 0x2D, len(items) + 2, 0xA0, len(items)]) + items
        self.assertEqual(
            parse_port_list(answer),
            {1: ("89882000000000000010", "one"), 2: ("89882000000000000036", "three")},
        )


if __name__ == "__main__":
    unittest.main()
