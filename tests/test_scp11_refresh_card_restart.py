# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""A REFRESH that ends the card session, answered by the IPAd as the mode asks.

TS 102 223 V18.3 §6.4.7: for "UICC Reset" the terminal sends no TERMINAL RESPONSE and resets
the card; for "eUICC Profile State Change" it answers and the card closes every logical
channel but 0; "Application Update" for an application of no interest fails with command data
not understood ('32', §8.12). The scripted card below answers an enable with a REFRESH and,
like a real one did, refuses its supplementary logical channel from then on until it has a new
card session: the second package of the poll has to reach it all the same.
"""

from __future__ import annotations

import contextlib
import io
import unittest
from unittest import mock

from SCP11.live.orchestrator import SGP22Orchestrator
from SCP11.transport import PcscApduChannel
from tests.test_scp11_orchestrator import FakeCfg, FakeProvider, wrap_tlv
from yggdrasim_common import stk_terminal
from yggdrasim_common.stk_terminal import (
    REFRESH_ACTION_ACKNOWLEDGE,
    REFRESH_ACTION_NOT_INTERESTED,
    REFRESH_ACTION_REACTIVATE,
    REFRESH_ACTION_RESET,
    REFRESH_MODE_ACTIONS,
    drain_proactive_commands,
    proactive_command_details,
    proactive_terminal_response_apdu,
    refresh_action,
)

EID = "89049032123451234512345678901235"
EIM_ID = "1.3.6.1.4.1.32473.999.10.124"


def _refresh(qualifier: int) -> bytes:
    """A fetched REFRESH: D0 { command details '01' with the mode, device identities UICC -> terminal }."""
    return bytes.fromhex("D009810301") + bytes([0x01, qualifier]) + bytes.fromhex("82028182")


def _lsi_command(qualifier: int, numbers: bytes | None = None) -> bytes:
    """A fetched LSI COMMAND (TS 102 223 V18.3 §6.6.45); '01' is UICC Platform Reset."""
    body = bytes.fromhex("810301") + bytes([0x79, qualifier]) + bytes.fromhex("82028182")
    if numbers is not None:
        body += bytes([0x92, len(numbers)]) + numbers
    return bytes([0xD0, len(body)]) + body


def _enable_package(counter: int) -> bytes:
    iccid = bytes.fromhex("98880214365870092143")
    signed = wrap_tlv("30", wrap_tlv("80", EIM_ID.encode()) + wrap_tlv("5A", bytes.fromhex(EID))
                      + wrap_tlv("81", bytes([counter])) + wrap_tlv("82", bytes(7) + bytes([counter]))
                      + wrap_tlv("A0", wrap_tlv("A3", wrap_tlv("5A", iccid))))
    return wrap_tlv("BF51", signed + wrap_tlv("5F37", b"\x00" * 64))


def _enable_result(counter: int, result: int) -> bytes:
    signed = wrap_tlv("30", wrap_tlv("80", EIM_ID.encode()) + wrap_tlv("81", bytes([counter]))
                      + wrap_tlv("82", bytes(7) + bytes([counter])) + wrap_tlv("83", bytes([counter]))
                      + wrap_tlv("30", wrap_tlv("83", bytes([result]))))
    return wrap_tlv("BF51", wrap_tlv("A0", signed + wrap_tlv("5F37", b"\x00" * 64)))


class RefreshingCard:
    """PC/SC connection of an eUICC that REFRESHes after its first enable and drops logical channel 1."""

    def __init__(self, qualifier: int = stk_terminal.REFRESH_QUALIFIER_UICC_RESET, fetched: bytes = b""):
        self.qualifier = qualifier
        self.fetched = bytes(fetched)
        self.open_channels = {0}
        self.pending_refresh = False
        self.relays: list[tuple[int, int]] = []
        self.terminal_responses: list[bytes] = []
        self.declarations = 0
        self.power_ups = 1
        self.calls: list[bytes] = []
        self.disposition = None

    def power_up(self) -> "RefreshingCard":
        self.power_ups += 1
        self.open_channels = {0}
        self.pending_refresh = False
        return self

    def disconnect(self) -> None:
        return None

    def transmit(self, apdu):
        command = bytes(apdu)
        self.calls.append(command)
        cla, ins, p1 = command[0], command[1], command[2]
        channel = cla & 0x03
        if ins == 0xAA:
            self.declarations += 1
            return [], 0x90, 0x00
        if ins == 0x70:
            if p1 == 0x80:
                self.open_channels.discard(command[3])
                return [], 0x90, 0x00
            if command[4] == 0x00:
                return [], 0x6C, 0x01
            self.open_channels.add(1)
            return [0x01], 0x90, 0x00
        if ins == 0x12:
            # The card takes its own REFRESH to heart at once: channel 1 is gone.
            self.pending_refresh = False
            self.open_channels = {0}
            return list(self.fetched or _refresh(self.qualifier)), 0x90, 0x00
        if ins == 0x14:
            self.terminal_responses.append(command)
            return [], 0x90, 0x00
        if channel not in self.open_channels:
            return [], 0x68, 0x81
        if ins == 0xA4:
            return list(bytes.fromhex("6F03840100")[:3]), 0x90, 0x00
        if ins == 0xE2:
            payload = command[5:5 + command[4]]
            if payload[:2] == b"\xBF\x51":
                counter = payload[payload.index(b"\x81\x01") + 2]
                self.relays.append((channel, counter))
                if len(self.relays) == 1:
                    return list(_enable_result(counter, 0)), 0x91, 0x0B
                return list(_enable_result(counter, 2)), 0x90, 0x00
            if payload[:2] in (b"\xBF\x28", b"\xBF\x2B"):
                return list(wrap_tlv(payload[:2].hex(), wrap_tlv("A0", b""))), 0x90, 0x00
            return [], 0x6A, 0x88
        return [], 0x90, 0x00


def _channel(card: RefreshingCard) -> PcscApduChannel:
    channel = PcscApduChannel.__new__(PcscApduChannel)
    channel._conn = card
    channel._reader_index = 0
    channel._raw_apdu_logging = False
    channel._quiet_apdu_logging = True
    channel._milestone_apdu_logging = False
    channel._last_milestone_label = ""
    channel._connect = lambda index: card.power_up()
    return channel


class RefreshModeTableTests(unittest.TestCase):
    def test_every_qualifier_of_the_clause_is_named(self) -> None:
        # TS 102 223 V18.3 §8.6: '00' to '0A' are coded, '0B' to 'FF' reserved.
        self.assertEqual(sorted(REFRESH_MODE_ACTIONS), list(range(0x0B)))
        expected = {0x04: REFRESH_ACTION_RESET, 0x09: REFRESH_ACTION_REACTIVATE, 0x0A: REFRESH_ACTION_NOT_INTERESTED}
        for qualifier in range(0x100):
            with self.subTest(qualifier=qualifier):
                self.assertEqual(refresh_action(_refresh(qualifier)),
                                 expected.get(qualifier, REFRESH_ACTION_ACKNOWLEDGE))

    def test_the_terminal_response_follows_the_mode(self) -> None:
        self.assertIsNone(proactive_terminal_response_apdu(_refresh(0x04)))
        for qualifier, result in ((0x00, 0x00), (0x01, 0x00), (0x09, 0x00), (0x0A, 0x32)):
            with self.subTest(qualifier=qualifier):
                answer = proactive_terminal_response_apdu(_refresh(qualifier))
                self.assertEqual(answer[:4], bytes.fromhex("80140000"))
                self.assertEqual(answer[5:10], bytes.fromhex("8103010101")[:4] + bytes([qualifier]))
                self.assertEqual(answer[-3:], bytes([0x83, 0x01, result]))

    def test_any_other_command_is_acknowledged_as_before(self) -> None:
        more_time = bytes.fromhex("D009810301020082028182")
        self.assertEqual(proactive_terminal_response_apdu(more_time),
                         stk_terminal.generic_terminal_response_apdu(more_time))
        # The mode is a REFRESH qualifier only: POLL INTERVAL ('03') with qualifier '04' is no reset.
        poll_interval = bytes.fromhex("D00D810301030482028182840200010A")
        self.assertEqual(refresh_action(poll_interval), REFRESH_ACTION_ACKNOWLEDGE)
        self.assertEqual(proactive_terminal_response_apdu(poll_interval),
                         stk_terminal.generic_terminal_response_apdu(poll_interval))

    def test_details_reader_takes_short_and_broken_input(self) -> None:
        for data in (b"", b"\xD0", b"\xD0\x05\x81\x03", b"\xD0\x81", bytes.fromhex("D0FF8103")):
            with self.subTest(data=data.hex()):
                self.assertIsNone(proactive_command_details(data))
        self.assertEqual(proactive_command_details(_refresh(0x04)), (0x01, 0x04))
        self.assertEqual(refresh_action(b""), REFRESH_ACTION_ACKNOWLEDGE)

    def test_the_shared_drain_owes_a_reset_instead_of_answering(self) -> None:
        sent: list[bytes] = []
        owed: list[bool] = []

        def exchange(apdu: bytes, _label: str):
            sent.append(bytes(apdu))
            if apdu[1] == 0x12:
                return _refresh(0x04), 0x90, 0x00
            return b"", 0x90, 0x00

        with contextlib.redirect_stdout(io.StringIO()):
            drain_proactive_commands(exchange, 0x91, 0x0B, "TEST", on_uicc_reset=lambda: owed.append(True))
        self.assertEqual([apdu[1] for apdu in sent], [0x12])
        self.assertEqual(owed, [True])


class TransportRefreshTests(unittest.TestCase):
    def _store_data(self, channel: PcscApduChannel) -> bytes:
        with contextlib.redirect_stdout(io.StringIO()), mock.patch("SCP11.transport.time.sleep"):
            return channel.send(bytes.fromhex("80E2910003BF2800"), "TEST")

    def test_uicc_reset_gets_no_terminal_response_and_a_reset_before_the_next_command(self) -> None:
        card = RefreshingCard()
        card.open_channels = {0, 1}
        channel = _channel(card)
        channel.ipad_declared = True
        card.transmit(list(bytes.fromhex("81E2910003BF2800")))
        with contextlib.redirect_stdout(io.StringIO()):
            channel._handle_proactive_refresh(b"", 0x91, 0x0B, "TEST")
        self.assertEqual(card.terminal_responses, [])
        self.assertEqual(channel.card_restart_owed, "UICC Reset")
        before = card.power_ups
        self._store_data(channel)
        self.assertEqual(card.power_ups, before + 1)
        self.assertEqual(channel.card_restart_owed, "")
        self.assertFalse(channel.ipad_declared)

    def test_profile_state_change_is_answered_and_ends_the_session(self) -> None:
        card = RefreshingCard(stk_terminal.REFRESH_QUALIFIER_EUICC_PROFILE_STATE_CHANGE)
        channel = _channel(card)
        channel.ipad_declared = True
        with contextlib.redirect_stdout(io.StringIO()):
            channel._handle_proactive_refresh(b"", 0x91, 0x0B, "TEST")
        self.assertEqual(len(card.terminal_responses), 1)
        self.assertEqual(card.terminal_responses[0][-3:], bytes.fromhex("830100"))
        self.assertEqual(channel.card_restart_owed, "eUICC Profile State Change")
        self.assertFalse(channel.ipad_declared)
        before = card.power_ups
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(channel.settle_card_restart("TEST"), "eUICC Profile State Change")
        self.assertEqual(card.power_ups, before)
        self.assertEqual(channel.card_restart_owed, "")

    def test_application_update_is_refused_as_not_understood(self) -> None:
        card = RefreshingCard(stk_terminal.REFRESH_QUALIFIER_APPLICATION_UPDATE)
        channel = _channel(card)
        with contextlib.redirect_stdout(io.StringIO()):
            channel._handle_proactive_refresh(b"", 0x91, 0x0B, "TEST")
        self.assertEqual(card.terminal_responses[0][-3:], bytes.fromhex("830132"))
        self.assertEqual(channel.card_restart_owed, "")

    def test_uicc_platform_reset_is_owed_as_a_reset_without_a_terminal_response(self) -> None:
        # TS 102 223 V18.3 §6.4.45: "The terminal shall not send the TERMINAL RESPONSE".
        card = RefreshingCard(fetched=_lsi_command(0x01))
        channel = _channel(card)
        with contextlib.redirect_stdout(io.StringIO()):
            channel._handle_proactive_refresh(b"", 0x91, 0x0C, "TEST")
        self.assertEqual(card.terminal_responses, [])
        self.assertEqual(channel.card_restart_owed, "UICC Reset")
        before = card.power_ups
        self._store_data(channel)
        self.assertEqual(card.power_ups, before + 1)

    def test_uicc_platform_reset_goes_to_the_card_session_when_one_is_set(self) -> None:
        card = RefreshingCard(fetched=_lsi_command(0x01))
        channel = _channel(card)
        resets: list[bool] = []
        channel.on_platform_reset = lambda: resets.append(True)
        with contextlib.redirect_stdout(io.StringIO()):
            channel._handle_proactive_refresh(b"", 0x91, 0x0C, "TEST")
        self.assertEqual(card.terminal_responses, [])
        self.assertEqual(resets, [True])
        self.assertEqual(channel.card_restart_owed, "")

    def test_a_session_request_without_a_card_session_is_answered_unable(self) -> None:
        card = RefreshingCard(fetched=_lsi_command(0x00, bytes([0x02])))
        channel = _channel(card)
        with contextlib.redirect_stdout(io.StringIO()):
            channel._handle_proactive_refresh(b"", 0x91, 0x0F, "TEST")
        self.assertEqual(card.terminal_responses[0][-4:], bytes.fromhex("83022000"))
        self.assertEqual(channel.card_restart_owed, "")

    def test_a_session_request_is_checked_by_the_card_session(self) -> None:
        card = RefreshingCard(fetched=_lsi_command(0x00, bytes([0x02])))
        channel = _channel(card)
        checked: list[list[int]] = []
        channel.on_lsi_session_request = checked.append
        with contextlib.redirect_stdout(io.StringIO()):
            channel._handle_proactive_refresh(b"", 0x91, 0x0F, "TEST")
        self.assertEqual(card.terminal_responses[0][-3:], bytes.fromhex("830100"))
        self.assertEqual(checked, [[2]])

    def test_a_reset_clears_what_was_owed(self) -> None:
        card = RefreshingCard()
        channel = _channel(card)
        channel.card_restart_owed = "UICC Reset"
        with mock.patch("SCP11.transport.time.sleep"):
            channel.reset()
        self.assertEqual(channel.card_restart_owed, "")


class IpadPollAfterRefreshTests(unittest.TestCase):
    def _run(self, qualifier: int) -> tuple[RefreshingCard, SGP22Orchestrator, list[bytes]]:
        card = RefreshingCard(qualifier)
        orchestrator = SGP22Orchestrator(cfg=FakeCfg(), apdu_channel=_channel(card), profile_provider=FakeProvider(b""))
        answers = []
        with contextlib.redirect_stdout(io.StringIO()), mock.patch("SCP11.transport.time.sleep"):
            orchestrator._phase_connect()
            for counter in (0x73, 0x74):
                answers.append(orchestrator._relay_eim_package_to_card(
                    _enable_package(counter), poll_round=counter - 0x72, package_index=1))
        return card, orchestrator, answers

    def test_the_second_package_reaches_the_card_after_a_uicc_reset(self) -> None:
        card, orchestrator, answers = self._run(stk_terminal.REFRESH_QUALIFIER_UICC_RESET)
        self.assertEqual(card.terminal_responses, [])
        self.assertEqual(card.power_ups, 2)
        self.assertEqual(card.declarations, 2)
        self.assertEqual([counter for _channel_number, counter in card.relays], [0x73, 0x74])
        self.assertEqual(answers[0][:2], b"\xBF\x51")
        self.assertEqual(answers[1], _enable_result(0x74, 2))
        self.assertEqual(orchestrator.apdu_channel.card_restart_owed, "")

    def test_the_second_package_reaches_the_card_after_a_profile_state_change(self) -> None:
        card, orchestrator, answers = self._run(stk_terminal.REFRESH_QUALIFIER_EUICC_PROFILE_STATE_CHANGE)
        self.assertEqual(len(card.terminal_responses), 1)
        self.assertEqual(card.power_ups, 1)
        self.assertEqual(card.declarations, 2)
        self.assertEqual([counter for _channel_number, counter in card.relays], [0x73, 0x74])
        self.assertEqual(answers[1], _enable_result(0x74, 2))


class IpadPollAfterPlatformResetTests(unittest.TestCase):
    def test_the_second_package_reaches_the_card_after_a_platform_reset(self) -> None:
        card = RefreshingCard(fetched=_lsi_command(0x01))
        orchestrator = SGP22Orchestrator(cfg=FakeCfg(), apdu_channel=_channel(card), profile_provider=FakeProvider(b""))
        answers = []
        with contextlib.redirect_stdout(io.StringIO()), mock.patch("SCP11.transport.time.sleep"):
            orchestrator._phase_connect()
            for counter in (0x73, 0x74):
                answers.append(orchestrator._relay_eim_package_to_card(
                    _enable_package(counter), poll_round=counter - 0x72, package_index=1))
        self.assertEqual(card.terminal_responses, [])
        self.assertEqual(card.power_ups, 2)
        self.assertEqual([counter for _channel_number, counter in card.relays], [0x73, 0x74])
        self.assertEqual(answers[1], _enable_result(0x74, 2))

    def test_the_terminal_profile_drain_owes_a_reset_for_a_platform_reset(self) -> None:
        card = RefreshingCard(fetched=_lsi_command(0x01))
        channel = _channel(card)
        orchestrator = SGP22Orchestrator(cfg=FakeCfg(), apdu_channel=channel, profile_provider=FakeProvider(b""))
        script = [(b"", 0x91, 0x0C)]

        def exchange(apdu: bytes, label: str):
            if apdu[1] == 0x10:
                return script.pop(0)
            response, sw1, sw2 = card.transmit(list(apdu))
            return bytes(response), sw1, sw2

        channel.exchange = exchange
        with contextlib.redirect_stdout(io.StringIO()):
            orchestrator._drain_proactive_after_terminal_profile(stk_terminal.terminal_profile_apdu(), "TEST")
        self.assertEqual(card.terminal_responses, [])
        self.assertEqual(channel.card_restart_owed, "UICC Reset")


class _StkModeTransport:
    """An SCP03 transport whose card answers TERMINAL PROFILE with a REFRESH of the given modes, one per session."""

    def __init__(self, modes: list[int]) -> None:
        self.modes = list(modes)
        self.sent: list[str] = []
        self.resets = 0
        self.session = None
        self._pending = b""

    def reset(self) -> bool:
        self.resets += 1
        return True

    def transmit(self, apdu_hex: str, silent: bool = False):
        apdu = apdu_hex.upper()
        self.sent.append(apdu)
        if apdu.startswith("80100000"):
            if not self.modes:
                return b"", 0x90, 0x00
            self._pending = _refresh(self.modes.pop(0))
            return b"", 0x91, len(self._pending)
        if apdu.startswith("801200"):
            fetched, self._pending = self._pending, b""
            return fetched, 0x90, 0x00
        return b"", 0x90, 0x00


class Scp03StkModeRefreshTests(unittest.TestCase):
    def _run(self, modes: list[int]) -> _StkModeTransport:
        from SCP03.logic.sgp22 import Sgp22Manager

        transport = _StkModeTransport(modes)
        with contextlib.redirect_stdout(io.StringIO()):
            Sgp22Manager(transport)._send_store_data_with_stk_mode("BF2D00")
        return transport

    def test_uicc_reset_gives_a_reset_and_a_new_bring_up(self) -> None:
        transport = self._run([0x04])
        self.assertEqual(transport.resets, 1)
        self.assertFalse([apdu for apdu in transport.sent if apdu.startswith("80140000")])
        self.assertEqual(sum(apdu.startswith("80100000") for apdu in transport.sent), 2)

    def test_a_second_uicc_reset_is_not_followed(self) -> None:
        transport = self._run([0x04, 0x04])
        self.assertEqual(transport.resets, 1)
        self.assertEqual(sum(apdu.startswith("80100000") for apdu in transport.sent), 2)

    def test_other_modes_are_answered_without_a_reset(self) -> None:
        transport = self._run([0x01])
        self.assertEqual(transport.resets, 0)
        self.assertEqual(sum(apdu.startswith("80140000") for apdu in transport.sent), 1)


if __name__ == "__main__":
    unittest.main()
