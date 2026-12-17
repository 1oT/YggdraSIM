# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""ES10b.ImmediateEnable in the console IPA (SGP.32 v1.2 §5.9.15).

Where it goes: after ES9+.HandleNotification of the installation result on a direct download
(§3.2.3.1 steps 14 and 15), right after the installation on an indirect one (§3.2.3.2 steps 20
to 23), and only when CtxParams1 went without a MatchingID (§5.9.6). The install phase runs
against the strict simulated eUICC; its LoadBoundProfilePackage is stood in for by
``_deliver_installation_result`` (the Bound Profile Package here is not bound to its session
keys), so the order of the ES10 functions after it is the card's to judge: anything between the
installation and ImmediateEnable that is no Notification retrieval makes it answer
noSessionContext. The fakes are the orchestrator tests' own.
"""

from __future__ import annotations

import base64
import contextlib
import io
import unittest
from typing import Any
from unittest import mock

from SCP11.live import orchestrator as orchestrator_module
from SCP11.live.orchestrator import SGP22Orchestrator
from SCP11.payload_builder import PayloadBuilder
from SCP11.shared import immediate_enable
from SCP11.shared.gsma_error_codes import SGP32_IMMEDIATE_ENABLE_RESULT
from SCP11.shared.trace_dump import split_tlv_aware_chunks
from SIMCARD.etsi_fs import build_default_state
from SIMCARD.sgp import SgpLogic
from SIMCARD.state import SimProfileEntry
from tests.test_scp11_orchestrator import FakeApduChannel, FakeCfg, FakeProvider, wrap_tlv
from tests.test_simcard_server_authentication import DP_AUTH_ROLE, _root_ca, _server_certificate

IMMEDIATE_ENABLE = "DOWNLOAD: ImmediateEnable"
TRANSACTION_ID = b"\x10" * 16


def _bound_profile_package() -> bytes:
    """The synthetic BPP of the orchestrator's install test: bootstrap, A0, A1 and A3."""
    bf23_value = (
        wrap_tlv("82", b"\x01")
        + wrap_tlv("80", b"\x10" * 8)
        + wrap_tlv("A6", wrap_tlv("80", b"\x88") + wrap_tlv("81", b"\x10") + wrap_tlv("84", b"HOST"))
        + wrap_tlv("5F49", b"\x04" * 65)
        + wrap_tlv("5F37", b"\x05" * 64)
    )
    a1_value = wrap_tlv("88", b"\x01" * 247) + wrap_tlv("89", b"\x02")
    return wrap_tlv(
        "BF36",
        wrap_tlv("BF23", bf23_value) + wrap_tlv("A0", wrap_tlv("87", b"\xAA\xBB")) + wrap_tlv("A1", a1_value)
        + wrap_tlv("A3", wrap_tlv("86", b"\xCC\xDD")),
    )


def _prepare_download_response() -> str:
    signed2 = wrap_tlv("30", wrap_tlv("80", b"\x10" * 8) + wrap_tlv("5F49", b"\x06" * 65))
    ok = wrap_tlv("30", signed2 + wrap_tlv("5F37", b"\x07" * 64))
    return base64.b64encode(wrap_tlv("BF21", wrap_tlv("A0", ok))).decode("ascii")


class SimulatorChannel(FakeApduChannel):
    """STORE DATA goes to a strict simulated eUICC; the last LoadBoundProfilePackage block ends an
    installation there, with or without the grant AuthenticateServer would have recorded."""

    def __init__(self, events: list[tuple[str, str]], *, blocks: int, granted: bool = True, success: bool = True,
                 answer: bytes | None = None) -> None:
        super().__init__()
        self.events = events
        self.blocks = blocks
        self.granted = granted
        self.success = success
        self.answer = answer
        state = build_default_state()
        state.conformance_strict = True
        self.logic = SgpLogic(state)
        self.active = state.profiles[0]
        self.active.state = "enabled"
        ci, ci_key = _root_ca("Test CI")
        self.certificate, _key = _server_certificate(ci, ci_key, role_oid=DP_AUTH_ROLE)
        self.downloaded = SimProfileEntry(
            aid="A0000005591010FFFFFFFF8900001200",
            iccid="8988201234567890123",
            state="disabled",
            profile_class=self.active.profile_class,
            profile_name="Downloaded",
            notification_address=self.active.notification_address,
        )
        self.sent_blocks = 0

    def send(self, apdu: bytes, log_name: str) -> bytes:
        self.send_calls.append((log_name, apdu))
        self.events.append(("card", log_name))
        if "LoadBoundProfilePackage" in log_name:
            self.sent_blocks += 1
            if self.sent_blocks < self.blocks:
                return b""
            session = self.logic.state.sgp_session
            session.smdp_certificate = self.certificate
            session.immediate_enable_granted = self.granted
            if self.success:
                self.logic.state.profiles.append(self.downloaded)
            return self.logic._deliver_installation_result(
                success=self.success, profile=self.downloaded if self.success else None
            )
        if log_name == IMMEDIATE_ENABLE and self.answer is not None:
            return self.answer
        if len(apdu) > 5 and apdu[1] == 0xE2:
            response, sw1, sw2 = self.logic.handle_store_data(apdu[5:5 + apdu[4]])
            if (sw1, sw2) != (0x90, 0x00):
                raise IOError(f"APDU Failed: {sw1:02X}{sw2:02X}")
            return response
        return b""


class EventProvider(FakeProvider):
    def __init__(self, events: list[tuple[str, str]]) -> None:
        super().__init__(b"")
        self.events = events

    def handle_notification(self, request_obj: Any) -> dict:
        self.events.append(("provider", "HandleNotification"))
        return super().handle_notification(request_obj)


def _block_count(bpp: bytes) -> int:
    planner = SGP22Orchestrator(cfg=FakeCfg(), apdu_channel=FakeApduChannel(), profile_provider=None)
    return sum(len(split_tlv_aware_chunks(segment, 0xFF)) for segment in planner._segment_bound_profile_package(bpp))


class _InstallRig(unittest.TestCase):
    def _install(
        self,
        *,
        indirect: bool = False,
        trigger_flow: bool = True,
        without_matching_id: bool = True,
        held: bool = False,
        **channel_options: Any,
    ) -> tuple[SimulatorChannel, list[tuple[str, str]], str, bool]:
        events: list[tuple[str, str]] = []
        bpp = _bound_profile_package()
        channel = SimulatorChannel(events, blocks=_block_count(bpp), **channel_options)
        orchestrator = SGP22Orchestrator(cfg=FakeCfg(), apdu_channel=channel, profile_provider=EventProvider(events))
        orchestrator.state.transaction_id = TRANSACTION_ID
        orchestrator.state.prepare_download_response_b64 = _prepare_download_response()
        orchestrator.state.bpp_bytes = bpp
        orchestrator._profile_download_trigger_flow = trigger_flow
        orchestrator._ctx_params1_without_matching_id = without_matching_id
        orchestrator._indirect_download_active = indirect
        orchestrator._notification_sync_held = held
        with contextlib.redirect_stdout(io.StringIO()) as out:
            try:
                installed = orchestrator._phase_install_package()
            except RuntimeError:
                installed = False
        return channel, events, out.getvalue(), installed

    @staticmethod
    def _immediate_enable_lines(out: str) -> list[str]:
        # The synthetic bootstrap is unsigned, so the install phase prints its own '[!]' line.
        return [line for line in out.splitlines() if "ImmediateEnable" in line]

    @staticmethod
    def _after_installation(events: list[tuple[str, str]]) -> list[tuple[str, str]]:
        last = max(index for index, event in enumerate(events) if "LoadBoundProfilePackage" in event[1])
        return events[last + 1:]


class DirectRouteTests(_InstallRig):
    """§3.2.3.1 steps 14 to 17."""

    def test_immediate_enable_follows_the_sm_dp_and_precedes_the_removal_of_the_result(self) -> None:
        channel, events, out, installed = self._install()
        self.assertTrue(installed)
        after = self._after_installation(events)
        self.assertEqual(after[0], ("provider", "HandleNotification"))
        self.assertEqual(after[1], ("card", IMMEDIATE_ENABLE))
        self.assertEqual(after[2], ("card", "DOWNLOAD: SELECT ISD-R after ImmediateEnable"))
        self.assertTrue(after[3][1].startswith("DOWNLOAD: RemoveNotificationFromList"), after[3])
        # The card judged the order: ok(0) only when nothing but Notification retrieval came between.
        self.assertIn("[+] ImmediateEnable: ok(0)", out)
        self.assertEqual(channel.downloaded.state, "enabled")
        self.assertEqual(channel.active.state, "disabled")

    def test_basic_channel_selects_isd_r_again_after_ok(self) -> None:
        # §5.9.15: the eUICC selects the MF on the basic logical channel.
        _channel, events, _out, _installed = self._install()
        names = [name for _source, name in self._after_installation(events)]
        self.assertEqual(names[names.index(IMMEDIATE_ENABLE) + 1], "DOWNLOAD: SELECT ISD-R after ImmediateEnable")

    def test_the_request_carries_refresh_flag_false(self) -> None:
        # SGP.32 v1.2 §5.9.15: with refreshFlag set the eUICC switches only at the TERMINAL RESPONSE to
        # its REFRESH or at a reset; without it at once, which is what this IPA asks for.
        channel, _events, _out, _installed = self._install()
        sent = [apdu for name, apdu in channel.send_calls if name == IMMEDIATE_ENABLE]
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0][1], 0xE2)
        self.assertEqual(sent[0][5:5 + sent[0][4]], bytes.fromhex("BF5A03800100"))

    def test_the_new_notifications_are_retrieved_and_sent_after_it(self) -> None:
        # Step 17: the Notifications the enabling generated go to their receivers.
        channel, events, _out, _installed = self._install()
        after = self._after_installation(events)
        position = after.index(("card", IMMEDIATE_ENABLE))
        self.assertGreater(after[position + 1:].count(("provider", "HandleNotification")), 0)
        self.assertEqual(channel.logic.state.notifications, [])

    def test_held_notifications_still_get_the_request(self) -> None:
        channel, events, out, installed = self._install(held=True)
        self.assertTrue(installed)
        self.assertIn(("card", IMMEDIATE_ENABLE), events)
        self.assertNotIn(("provider", "HandleNotification"), events)
        self.assertEqual(channel.downloaded.state, "enabled")
        self.assertIn("[+] ImmediateEnable: ok(0)", out)


class IndirectRouteTests(_InstallRig):
    """§3.2.3.2 steps 20 to 23."""

    def test_immediate_enable_comes_before_the_notification_handling(self) -> None:
        channel, events, out, installed = self._install(indirect=True)
        self.assertTrue(installed)
        after = self._after_installation(events)
        self.assertEqual(after[0], ("card", IMMEDIATE_ENABLE))
        first_notification = after.index(("provider", "HandleNotification"))
        self.assertGreater(first_notification, 0)
        self.assertIn("[+] ImmediateEnable: ok(0)", out)
        self.assertEqual(channel.downloaded.state, "enabled")


class WhenNotAskedTests(_InstallRig):
    def _assert_not_asked(self, **options: Any) -> None:
        _channel, events, _out, _installed = self._install(**options)
        self.assertNotIn(("card", IMMEDIATE_ENABLE), events)

    def test_a_download_with_a_matching_id_does_not_ask(self) -> None:
        self._assert_not_asked(without_matching_id=False)

    def test_a_download_no_trigger_started_does_not_ask(self) -> None:
        self._assert_not_asked(trigger_flow=False)

    def test_a_failed_installation_does_not_ask(self) -> None:
        self._assert_not_asked(success=False)


class AnswerTests(_InstallRig):
    """Whatever the eUICC answers, the installed Profile is a finished download."""

    def test_not_granted_is_reported_and_the_download_still_succeeds(self) -> None:
        channel, _events, out, installed = self._install(granted=False)
        self.assertTrue(installed)
        self.assertIn("[*] ImmediateEnable: immediateEnableNotAvailable(1)", out)
        self.assertFalse(any(line.startswith("[!]") for line in self._immediate_enable_lines(out)), out)
        self.assertEqual(channel.downloaded.state, "disabled")

    def test_every_result_of_the_clause_is_reported_without_failing(self) -> None:
        for code, name in SGP32_IMMEDIATE_ENABLE_RESULT.items():
            with self.subTest(result=name):
                answer = wrap_tlv("BF5A", wrap_tlv("80", bytes([code])))
                _channel, _events, out, installed = self._install(answer=answer)
                self.assertTrue(installed)
                self.assertIn(f"ImmediateEnable: {name}({code})", out)
                self.assertFalse(any(line.startswith("[!]") for line in self._immediate_enable_lines(out)), out)

    def test_an_answer_that_does_not_read_is_reported_without_failing(self) -> None:
        _channel, _events, out, installed = self._install(answer=bytes.fromhex("6A80"))
        self.assertTrue(installed)
        self.assertIn("[*] ImmediateEnable: no result read", out)
        self.assertFalse(any(line.startswith("[!]") for line in self._immediate_enable_lines(out)), out)


class CodecTests(unittest.TestCase):
    def test_request(self) -> None:
        self.assertEqual(immediate_enable.build_request(refresh=False), bytes.fromhex("BF5A03800100"))
        self.assertEqual(immediate_enable.build_request(refresh=True), bytes.fromhex("BF5A038001FF"))

    def test_results_5_of_5(self) -> None:
        # SGP.32 v1.2 §5.9.15 and v1.3 §5.9.15 list the same five values.
        self.assertEqual(
            SGP32_IMMEDIATE_ENABLE_RESULT,
            {0: "ok", 1: "immediateEnableNotAvailable", 4: "noSessionContext", 5: "catBusy", 127: "undefinedError"},
        )
        for code, name in SGP32_IMMEDIATE_ENABLE_RESULT.items():
            answer = wrap_tlv("BF5A", wrap_tlv("80", bytes([code])))
            self.assertEqual(immediate_enable.read_result(answer), code)
            self.assertEqual(immediate_enable.describe(code), f"{name}({code})")
        self.assertEqual(immediate_enable.describe(9), "immediateEnableResult(9)")

    def test_answers_that_do_not_read_are_refused(self) -> None:
        for answer in ("", "BF", "BF5A", "BF5A03", "BF5A0380", "BF5A0580FF000000", "BF5A00", "BF3803800100",
                       "BF5A028000", "BF5A078005000000000"[:16]):
            with self.subTest(answer=answer), self.assertRaises(ValueError):
                immediate_enable.read_result(bytes.fromhex(answer))

    def test_matching_id_is_read_from_the_request_payload_builder_writes(self) -> None:
        def request(matching_id: str) -> bytes:
            return PayloadBuilder.build_auth_server(
                signed1=wrap_tlv("30", wrap_tlv("80", b"\x01" * 16) + wrap_tlv("81", b"\x02" * 16)
                                 + wrap_tlv("83", b"dp.example.test") + wrap_tlv("84", b"\x03" * 16)),
                signature=b"\x04" * 64,
                cert=_server_certificate(*_root_ca("Test CI"), role_oid=DP_AUTH_ROLE)[0],
                ctx_params={"matchingId": matching_id, "deviceInfo": {"tac": b"\x01\x02\x03\x04",
                                                                      "deviceCapabilities": {}}},
                root_ci_id=b"\x05" * 20,
            )

        # SGP.22 v2.7 §3.1.3: with a Default SM-DP+ the MatchingID is missing, not empty.
        self.assertTrue(immediate_enable.matching_id_missing(request("")))
        self.assertFalse(immediate_enable.matching_id_missing(request("TEST-MATCHING-ID")))

    def test_requests_that_do_not_read_are_refused(self) -> None:
        for request in ("", "00", "BF38", "BF3881FF00", "BF3800", "BF3803300100", "BF2000"):
            with self.subTest(request=request), self.assertRaises(ValueError):
                immediate_enable.matching_id_missing(bytes.fromhex(request))


class TriggerTests(unittest.TestCase):
    def _orchestrator(self) -> SGP22Orchestrator:
        orchestrator = SGP22Orchestrator(cfg=FakeCfg(), apdu_channel=FakeApduChannel(), profile_provider=None)
        orchestrator._read_default_smdp_address = lambda: "dp.example.test"
        return orchestrator

    def _parsed(self) -> Any:
        return mock.Mock(download_data_choice=orchestrator_module.DOWNLOAD_DATA_CONTACT_DEFAULT_SMDP,
                         eim_transaction_id=b"\x01\x02")

    def test_contact_default_smdp_goes_through_the_eim_when_indirect_is_preferred(self) -> None:
        orchestrator = self._orchestrator()
        with mock.patch.dict("os.environ", {orchestrator_module.INDIRECT_DOWNLOAD_ENV: "1"}), \
                mock.patch.object(orchestrator, "_run_indirect_profile_download", return_value=b"R") as indirect, \
                mock.patch.object(orchestrator, "_run_triggered_profile_download") as direct:
            self.assertEqual(orchestrator._handle_profile_download_trigger(self._parsed()), b"R")
        indirect.assert_called_once()
        self.assertEqual(indirect.call_args.kwargs, {"smdp_address": "dp.example.test", "matching_id": ""})
        direct.assert_not_called()

    def test_contact_default_smdp_runs_directly_otherwise(self) -> None:
        orchestrator = self._orchestrator()
        with mock.patch.dict("os.environ", {orchestrator_module.INDIRECT_DOWNLOAD_ENV: ""}), \
                mock.patch.object(orchestrator, "_run_triggered_profile_download", return_value=b"D") as direct, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(orchestrator._handle_profile_download_trigger(self._parsed()), b"D")
        self.assertEqual(direct.call_args.args[1:], ("dp.example.test", ""))

    def test_only_a_trigger_flow_is_marked_and_the_mark_is_restored(self) -> None:
        orchestrator = self._orchestrator()
        seen: list[bool] = []
        with mock.patch.object(orchestrator, "run_flow", side_effect=lambda **_kw: seen.append(
                orchestrator._profile_download_trigger_flow)):
            orchestrator._run_flow_for_trigger("", "dp.example.test")
        self.assertEqual(seen, [True])
        self.assertFalse(orchestrator._profile_download_trigger_flow)

    def test_authenticate_server_records_what_it_sent(self) -> None:
        from tests.test_scp11_orchestrator import build_self_signed_cert
        from cryptography.hazmat.primitives.asymmetric import ec

        for matching_id, missing in (("", True), ("TEST-MATCHING-ID", False)):
            with self.subTest(matching_id=matching_id):
                cfg = FakeCfg()
                cfg.CAPABILITIES = {"gsmSupportedRelease": b"\x99\x00\x00"}
                orchestrator = SGP22Orchestrator(cfg=cfg, apdu_channel=FakeApduChannel(), profile_provider=None)
                cert = build_self_signed_cert()
                key = ec.generate_private_key(ec.SECP256R1())
                orchestrator.cert_auth, orchestrator.key_auth = cert, key
                orchestrator.cert_pb, orchestrator.key_pb = cert, key
                orchestrator._local_credentials_loaded = True
                with contextlib.redirect_stdout(io.StringIO()):
                    orchestrator._phase_connect()
                    seed = orchestrator._build_local_auth_seed(smdp_address=cfg.RSP_SERVER_URL)
                    orchestrator._phase_authenticate_server(seed, matching_id=matching_id)
                self.assertIs(orchestrator._ctx_params1_without_matching_id, missing)


if __name__ == "__main__":
    unittest.main()
