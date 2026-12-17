# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Device-side ES10b functions in the console IPA, and what the eIM is told afterwards.

ProfileRollback 'BF58', ExecuteFallbackMechanism 'BF5D' and ReturnFromFallback 'BF5E' (SGP.32
v1.2 §5.9.16, §5.9.20, §5.9.21) change the Enabled Profile without an eIM Package. A rollback's
new eUICC Package Result goes to the eIM (§3.3.2); a fallback or a return, a rollback answered
without a result, and an immediate Profile enabling are reported by the next GetEimPackage with
notifyStateChange and stateChangeCause (§6.3.2.6; v1.3 §3.2.3.1 step 17, §3.2.3.2 step 24).
"""

from __future__ import annotations

import contextlib
import io
import unittest
from typing import Any
from unittest import mock

from SCP11.eim_local.engine import codec
from SCP11.live.console import DEVICE_FUNCTIONS
from SCP11.live.models import EimPollRequest
from SCP11.live.orchestrator import SGP22Orchestrator
from tests.test_scp11_orchestrator import FakeApduChannel, FakeCfg, FakeProvider, wrap_tlv

EID = "89049032123451234512345678901235"
EIM_ID = "eim.example.test"


def _orchestrator() -> SGP22Orchestrator:
    return SGP22Orchestrator(cfg=FakeCfg(), apdu_channel=FakeApduChannel(), profile_provider=FakeProvider(b""))


def _request(raw_body: bytes | None = b"") -> EimPollRequest:
    return EimPollRequest(
        eim_fqdn=EIM_ID, eim_id=EIM_ID, eim_id_type="2", counter_value="", association_token="",
        supported_protocol="", euicc_ci_pkid="", indirect_profile_download="", euicc_configured_data="",
        eim_configuration_data="", eid=EID, raw_body=raw_body,
    )


def _package_result(eim_id: str = EIM_ID) -> bytes:
    signed = wrap_tlv("30", wrap_tlv("80", eim_id.encode()) + wrap_tlv("81", b"\x05") + wrap_tlv("82", b"\x01")
                      + wrap_tlv("02", b"\x01"))
    return wrap_tlv("BF51", wrap_tlv("A1", signed + wrap_tlv("5F37", b"\x00" * 64)))


def _signed_result(seq: int, items: bytes) -> bytes:
    signed = wrap_tlv("30", wrap_tlv("80", EIM_ID.encode()) + wrap_tlv("81", b"\x05") + wrap_tlv("82", b"\x01")
                      + wrap_tlv("83", bytes([seq])) + wrap_tlv("30", items))
    return wrap_tlv("BF51", wrap_tlv("A0", signed + wrap_tlv("5F37", b"\x00" * 64)))


def _result_list(*results: bytes) -> bytes:
    return wrap_tlv("BF2B", wrap_tlv("A2", b"".join(results)))


ENABLE_OK = wrap_tlv("80", b"\x00")
ROLLBACK_OK = wrap_tlv("8C", b"\x00")


def _get_eim_package_body(cause: int | None) -> bytes:
    inner = wrap_tlv("5A", bytes.fromhex(EID))
    if cause is not None:
        inner += wrap_tlv("80", b"") + wrap_tlv("81", bytes([cause]))
    return wrap_tlv("BF4F", inner)


class StateChangeReportTests(unittest.TestCase):
    def _send(self, orchestrator: SGP22Orchestrator, request: EimPollRequest, during: Any = None) -> list[Any]:
        sent: list[Any] = []

        def fake_get(sent_request: EimPollRequest) -> str:
            sent.append(sent_request.raw_body)
            if during is not None:
                during()
            return "answer"

        with mock.patch.object(orchestrator, "_get_eim_package", side_effect=fake_get):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(orchestrator._get_eim_package_reporting_state_change(request), "answer")
        return sent

    def test_every_state_change_cause_is_carried_once(self) -> None:
        for cause, name in codec.STATE_CHANGE_CAUSES.items():
            with self.subTest(cause=name):
                orchestrator = _orchestrator()
                orchestrator.note_state_change(cause)
                plain = _get_eim_package_body(None)
                self.assertEqual(self._send(orchestrator, _request(plain)), [_get_eim_package_body(cause)])
                self.assertIsNone(orchestrator._pending_state_change)
                self.assertEqual(self._send(orchestrator, _request(plain)), [plain])

    def test_a_value_outside_the_table_is_refused(self) -> None:
        orchestrator = _orchestrator()
        for cause in (7, 8, 126, 128, -1):
            with self.subTest(cause=cause):
                with self.assertRaises(ValueError):
                    orchestrator.note_state_change(cause)
        self.assertIsNone(orchestrator._pending_state_change)

    def test_a_change_noted_while_the_request_runs_is_kept(self) -> None:
        orchestrator = _orchestrator()
        orchestrator.note_state_change(1)
        self._send(orchestrator, _request(_get_eim_package_body(None)), during=lambda: orchestrator.note_state_change(5))
        self.assertEqual(orchestrator._pending_state_change[1], 5)

    def test_a_failed_request_keeps_the_change(self) -> None:
        orchestrator = _orchestrator()
        orchestrator.note_state_change(1)
        with mock.patch.object(orchestrator, "_get_eim_package", side_effect=RuntimeError("no eIM")):
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
                orchestrator._get_eim_package_reporting_state_change(_request(_get_eim_package_body(None)))
        self.assertEqual(orchestrator._pending_state_change[1], 1)

    def test_a_request_without_an_asn1_body_goes_out_unchanged(self) -> None:
        orchestrator = _orchestrator()
        orchestrator.note_state_change(1)
        self.assertEqual(self._send(orchestrator, _request(None)), [None])
        self.assertEqual(orchestrator._pending_state_change[1], 1)

    def test_the_poll_round_sends_its_get_eim_package_through_the_report(self) -> None:
        orchestrator = _orchestrator()
        with mock.patch.object(orchestrator, "_get_eim_package_reporting_state_change",
                               side_effect=RuntimeError("stop")) as reporting:
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
                orchestrator._run_single_eim_poll_round(_request(_get_eim_package_body(None)))
        reporting.assert_called_once()


class ImmediateEnableReportTests(unittest.TestCase):
    def test_an_immediate_enabling_is_reported_with_its_cause(self) -> None:
        orchestrator = _orchestrator()
        orchestrator._es10b_logical_channel = 1
        answer = wrap_tlv("BF5A", wrap_tlv("80", b"\x00"))
        with mock.patch.object(orchestrator, "_send_es10b_store_data", return_value=answer):
            with contextlib.redirect_stdout(io.StringIO()):
                orchestrator._request_immediate_enable()
        self.assertEqual(orchestrator._pending_state_change[1], 5)

    def test_a_refused_immediate_enabling_reports_nothing(self) -> None:
        orchestrator = _orchestrator()
        answer = wrap_tlv("BF5A", wrap_tlv("80", b"\x01"))
        with mock.patch.object(orchestrator, "_send_es10b_store_data", return_value=answer):
            with contextlib.redirect_stdout(io.StringIO()):
                orchestrator._request_immediate_enable()
        self.assertIsNone(orchestrator._pending_state_change)

    def test_a_download_with_a_matching_id_says_why_it_does_not_ask(self) -> None:
        orchestrator = _orchestrator()
        orchestrator._profile_download_trigger_flow = True
        orchestrator._ctx_params1_without_matching_id = False
        with mock.patch.object(orchestrator, "_decode_profile_installation_result",
                               return_value={"finalResultTag": b"\xA0"}):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertFalse(orchestrator._immediate_enable_due(b""))
        self.assertIn("[*] ImmediateEnable: not asked; CtxParams1 carried a MatchingID", out.getvalue())

    def test_an_unread_ctx_params1_is_not_called_a_matching_id(self) -> None:
        orchestrator = _orchestrator()
        orchestrator._profile_download_trigger_flow = True
        orchestrator._ctx_params1_without_matching_id = None
        with mock.patch.object(orchestrator, "_decode_profile_installation_result",
                               return_value={"finalResultTag": b"\xA0"}):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertFalse(orchestrator._immediate_enable_due(b""))
        self.assertIn("could not be read", out.getvalue())
        self.assertNotIn("carried a MatchingID,", out.getvalue())


class DeviceFunctionTests(unittest.TestCase):
    TAGS = {"rollback": codec.TAG_PROFILE_ROLLBACK, "fallback": codec.TAG_EXECUTE_FALLBACK,
            "return": codec.TAG_RETURN_FROM_FALLBACK}

    def _run(self, function: str, answer: bytes, stored: bytes = b"",
             **options: Any) -> tuple[SGP22Orchestrator, dict[str, Any], str]:
        orchestrator = _orchestrator()
        calls: dict[str, Any] = {"sent": [], "reset": 0, "poll": 0, "sync": 0, "provided": []}

        def send(payload: bytes, label: str) -> bytes:
            calls["sent"].append((payload, label))
            if payload == codec.build_retrieve_package_results_request():
                return stored or _result_list()
            return answer

        patches = [
            mock.patch.object(orchestrator, "_phase_connect"),
            mock.patch.object(orchestrator, "_send_es10b_store_data", side_effect=send),
            mock.patch.object(orchestrator, "_reset_after_device_function",
                              side_effect=lambda _name: calls.__setitem__("reset", calls["reset"] + 1)),
            mock.patch.object(orchestrator, "run_eim_poll",
                              side_effect=lambda: calls.__setitem__("poll", calls["poll"] + 1)),
            mock.patch.object(orchestrator, "_sync_pending_notifications",
                              side_effect=lambda: calls.__setitem__("sync", calls["sync"] + 1)),
            mock.patch.object(orchestrator, "_provide_rollback_package_result",
                              side_effect=lambda result: calls["provided"].append(result)),
        ]
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            orchestrator.run_device_function(function, **options)
        return orchestrator, calls, out.getvalue()

    def _answer(self, function: str, code: int, extra: bytes = b"") -> bytes:
        member = "02" if function == "rollback" else "80"
        return wrap_tlv(self.TAGS[function].hex(), wrap_tlv(member, bytes([code])) + extra)

    def test_the_console_and_the_orchestrator_name_the_same_functions(self) -> None:
        self.assertEqual(set(DEVICE_FUNCTIONS), set(self.TAGS))

    def test_the_request_carries_the_refresh_flag(self) -> None:
        for function, tag in self.TAGS.items():
            for refresh, flag in ((False, b"\x00"), (True, b"\xFF")):
                with self.subTest(function=function, refresh=refresh):
                    _o, calls, _out = self._run(function, self._answer(function, 0), refresh=refresh, report=False)
                    self.assertEqual(calls["sent"][0][0], tag + b"\x03\x80\x01" + flag)

    def test_a_fallback_or_a_return_is_reported_with_cause_fallback(self) -> None:
        for function in ("fallback", "return"):
            with self.subTest(function=function):
                orchestrator, calls, out = self._run(function, self._answer(function, 0))
                self.assertEqual(calls["reset"], 1)
                self.assertEqual(calls["poll"], 1)
                self.assertEqual(orchestrator._pending_state_change[1], 1)
                self.assertIn("[+]", out)

    def test_a_rollback_result_goes_to_the_eim(self) -> None:
        result = _package_result()
        orchestrator, calls, _out = self._run("rollback", self._answer("rollback", 0, result))
        self.assertEqual(calls["provided"], [result])
        self.assertIsNone(orchestrator._pending_state_change)
        # No poll is owed, but the rollback's Notifications still go to their SM-DP+.
        self.assertEqual((calls["poll"], calls["sync"]), (0, 1))

    def test_a_rollback_without_its_result_is_reported_as_undefined(self) -> None:
        for stored in (b"", _result_list(_signed_result(9, ENABLE_OK)), bytes.fromhex("6A88")):
            with self.subTest(stored=stored.hex()):
                orchestrator, calls, out = self._run("rollback", self._answer("rollback", 0), stored=stored)
                self.assertEqual(calls["provided"], [])
                self.assertEqual(orchestrator._pending_state_change[1], 127)
                self.assertEqual(calls["poll"], 1)
                self.assertIn("[!] Warning: ProfileRollback answered ok without the eUICC Package Result", out)
                self.assertEqual(calls["sent"][1][0], codec.build_retrieve_package_results_request())

    def test_a_rollback_result_kept_on_the_card_goes_to_the_eim(self) -> None:
        older = _signed_result(7, ENABLE_OK + ROLLBACK_OK)
        newest = _signed_result(9, ENABLE_OK + ROLLBACK_OK)
        stored = _result_list(older, _signed_result(10, ENABLE_OK), newest)
        orchestrator, calls, _out = self._run("rollback", self._answer("rollback", 0), stored=stored)
        self.assertEqual(calls["provided"], [newest])
        self.assertIsNone(orchestrator._pending_state_change)
        self.assertEqual((calls["poll"], calls["sync"]), (0, 1))

    def test_an_inline_result_is_sent_without_reading_the_list(self) -> None:
        _o, calls, _out = self._run("rollback", self._answer("rollback", 0, _package_result()))
        self.assertEqual(len(calls["sent"]), 1)

    def test_every_refusal_changes_nothing_and_tells_no_one(self) -> None:
        for function, tag in self.TAGS.items():
            for code, name in codec.DEVICE_FUNCTIONS[tag][1].items():
                if code == 0:
                    continue
                with self.subTest(function=function, result=name):
                    orchestrator, calls, out = self._run(function, self._answer(function, code))
                    self.assertEqual((calls["reset"], calls["poll"], calls["sync"]), (0, 0, 0))
                    self.assertIsNone(orchestrator._pending_state_change)
                    self.assertIn(f"[-] {codec.DEVICE_FUNCTIONS[tag][0]}:", out)
                    self.assertIn(f"{name} ({code})", out)

    def test_without_report_the_notifications_are_synced_and_no_eim_is_polled(self) -> None:
        orchestrator, calls, _out = self._run("fallback", self._answer("fallback", 0), report=False)
        self.assertEqual((calls["poll"], calls["sync"]), (0, 1))
        self.assertEqual(orchestrator._pending_state_change[1], 1)

    def test_an_unknown_function_is_refused_before_the_card(self) -> None:
        orchestrator = _orchestrator()
        with mock.patch.object(orchestrator, "_phase_connect") as connect, self.assertRaises(ValueError):
            orchestrator.run_device_function("emergency")
        connect.assert_not_called()


class RollbackResultRouteTests(unittest.TestCase):
    def _provide(self, entries: dict[int, str], eim_id: str = EIM_ID) -> tuple[list[Any], list[Any], str]:
        orchestrator = _orchestrator()
        provided: list[Any] = []
        built: list[Any] = []

        def build(matching_id: str, entry_index: int, expected_eim_id: str = "") -> EimPollRequest:
            built.append(entry_index)
            return _request()

        with mock.patch.object(orchestrator, "_resolve_eim_poll_entry_indices", return_value=list(entries)), \
                mock.patch.object(orchestrator, "_eim_ids_for_entry_indices", return_value=entries), \
                mock.patch.object(orchestrator, "_build_eim_poll_request", side_effect=build), \
                mock.patch.object(orchestrator, "_provide_eim_package_result", side_effect=provided.append), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            orchestrator._provide_rollback_package_result(_package_result(eim_id))
        return provided, built, out.getvalue()

    def test_the_result_goes_to_the_entry_its_eim_id_names(self) -> None:
        provided, built, _out = self._provide({0: "other.example.test", 1: EIM_ID})
        self.assertEqual(built, [1])
        self.assertEqual(len(provided), 1)
        body = provided[0].raw_body
        self.assertTrue(body.startswith(bytes.fromhex("BF50")))
        self.assertIn(_package_result(), body)

    def test_a_result_no_entry_names_stays_on_the_card(self) -> None:
        provided, built, out = self._provide({0: "a.example.test", 1: "b.example.test"})
        self.assertEqual((provided, built), ([], []))
        self.assertIn("[!] ProfileRollback: no eIM entry with eimId", out)

    def test_with_one_entry_the_result_goes_to_it(self) -> None:
        provided, built, _out = self._provide({0: "other.example.test"})
        self.assertEqual((len(provided), built), (1, [0]))


if __name__ == "__main__":
    unittest.main()
