# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""The IPA's cancellation of an RSP session after a failed AuthenticateClient or GetBoundProfilePackage.

SGP.32 v1.2 §3.2.3.2 step 15 and §3.2.3.3 for an indirect download, the
Download Rejection of SGP.22 v2.7 §3.1.3.1 for a lost GetBoundProfilePackage
answer, and 'Load BPP execution error' after an installation error on both
routes (SGP.22 v2.7 §3.1.3.3). The fakes are the orchestrator tests' own.
"""

from __future__ import annotations

import base64
import contextlib
import http.client
import io
import json
import ssl
import unittest
from unittest import mock

from SCP11.live.es9_client import Es9LikeClient, Es9StatusError
from SCP11.live.models import GetBoundProfilePackageRequest
from SCP11.live.orchestrator import SGP22Orchestrator
from SCP11.shared import esipa_download as esipa
from tests.test_scp11_orchestrator import FakeApduChannel, FakeCfg, FakeProvider, wrap_tlv

TRANSACTION_ID = b"\x10" * 16
EARLIER_TRANSACTION_ID = b"\x77" * 16
CARD_CANCEL_ANSWER = bytes.fromhex("BF4103810102")


def _cancel_payload(reason: int, transaction_id: bytes = TRANSACTION_ID) -> bytes:
    """The STORE DATA the fake channel records for ES10b.CancelSession (SGP.22 v2.7 §5.7.14)."""
    body = wrap_tlv("80", transaction_id) + wrap_tlv("81", bytes([reason]))
    command = wrap_tlv("BF41", body)
    return bytes([0x80, 0xE2, 0x91, 0x00, len(command)]) + command + b"\x00"  # case 4, Le '00'


class _Provider(FakeProvider):
    """A provider whose AuthenticateClient and GetBoundProfilePackage raise what the test hands it."""

    def __init__(self, *, authenticate_error: BaseException | None = None, bpp_error: BaseException | None = None):
        super().__init__(b"")
        self.authenticate_error = authenticate_error
        self.bpp_error = bpp_error

    def authenticate_client(self, request_obj):
        raise self.authenticate_error

    def get_bound_profile_package(self, request_obj):
        raise self.bpp_error


def _orchestrator(provider, *, indirect: bool, fallback: bool = False):
    channel = FakeApduChannel()
    orchestrator = SGP22Orchestrator(cfg=FakeCfg(), apdu_channel=channel, profile_provider=provider)
    orchestrator.state.transaction_id = TRANSACTION_ID
    orchestrator._indirect_download_active = indirect
    patch = mock.patch.object(orchestrator, "_local_fallback_enabled", return_value=fallback)
    return orchestrator, channel, patch


def _cancel_calls(channel) -> list[bytes]:
    return [payload for name, payload in channel.send_calls if name == "DOWNLOAD: CancelSession"]


def _prepare_download_response(transaction_id: bytes) -> str:
    signed2 = wrap_tlv("30", wrap_tlv("80", transaction_id) + wrap_tlv("5F49", b"\x06" * 65))
    ok = wrap_tlv("30", signed2 + wrap_tlv("5F37", b"\x07" * 64))
    return base64.b64encode(wrap_tlv("BF21", wrap_tlv("A0", ok))).decode("ascii")


class AuthenticateClientErrorTests(unittest.TestCase):
    """SGP.32 v1.2 §3.2.3.2 step 15 and §3.2.3.3 on an indirect download."""

    def _run(self, error: BaseException, *, indirect: bool = True, fallback: bool = False):
        provider = _Provider(authenticate_error=error)
        orchestrator, channel, patch = _orchestrator(provider, indirect=indirect, fallback=fallback)
        with patch, contextlib.redirect_stdout(io.StringIO()) as out:
            if fallback:
                result = orchestrator._get_prepare_download_payload_from_provider("rsp.example.com")
                self.assertIsNone(result)
            else:
                with self.assertRaises(RuntimeError) as raised:
                    orchestrator._get_prepare_download_payload_from_provider("rsp.example.com")
                self.assertIn("Provider authenticateClient failed", str(raised.exception))
                self.assertIs(raised.exception.__cause__, error)
        return provider, channel, out.getvalue()

    def test_an_error_answer_cancels_on_the_card_with_undefined_reason_and_stops(self):
        error = esipa.EsipaDownloadError("ESipa.AuthenticateClient error matchingIdRefused(6)", code=6,
                                         name="matchingIdRefused")
        provider, channel, out = self._run(error)
        self.assertEqual(_cancel_calls(channel), [_cancel_payload(127)])
        # Step 3: with undefinedReason the eUICC's answer is not sent on.
        self.assertEqual(provider.cancel_session_calls, [])
        self.assertIn("undefinedReason", out)

    def test_no_answer_from_the_eim_is_an_error_as_well(self):
        provider, channel, _ = self._run(IOError("ESipa.AuthenticateClient: the eIM sent no answer"))
        self.assertEqual(_cancel_calls(channel), [_cancel_payload(127)])
        self.assertEqual(provider.cancel_session_calls, [])

    def test_ppr_not_allowed_is_cancelled_with_that_reason_and_sent_on(self):
        error = esipa.EsipaDownloadError("ESipa.AuthenticateClient error pprNotAllowed(50)", code=50,
                                         name="pprNotAllowed")
        provider, channel, _ = self._run(error)
        self.assertEqual(_cancel_calls(channel), [_cancel_payload(3)])
        self.assertEqual(len(provider.cancel_session_calls), 1)
        request = provider.cancel_session_calls[0]
        self.assertEqual(base64.b64decode(request.transaction_id), TRANSACTION_ID)
        self.assertEqual(base64.b64decode(request.cancel_session_response), CARD_CANCEL_ANSWER)

    def test_the_session_is_named_by_its_own_transaction_id(self):
        # A PrepareDownload answer of an earlier download is still in the state.
        provider = _Provider(authenticate_error=esipa.EsipaDownloadError("x", code=6, name="matchingIdRefused"))
        orchestrator, channel, patch = _orchestrator(provider, indirect=True)
        orchestrator.state.prepare_download_response_b64 = _prepare_download_response(EARLIER_TRANSACTION_ID)
        with patch, contextlib.redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
            orchestrator._get_prepare_download_payload_from_provider("rsp.example.com")
        self.assertEqual(_cancel_calls(channel), [_cancel_payload(127)])

    def test_a_direct_download_sends_no_cancellation(self):
        # SGP.32 v1.2 §3.2.3.1 has the SM-DP+ end on its error; nothing is asked of the IPA.
        error = Es9StatusError("refused", endpoint="x", status="Failed", subject_code="8.2.6", reason_code="3.8")
        provider, channel, _ = self._run(error, indirect=False)
        self.assertEqual(_cancel_calls(channel), [])
        self.assertEqual(provider.cancel_session_calls, [])

    def test_local_fallback_still_signs_locally_and_cancels_nothing(self):
        provider, channel, _ = self._run(RuntimeError("no server"), indirect=False, fallback=True)
        self.assertEqual(_cancel_calls(channel), [])

    def test_a_card_that_refuses_the_cancellation_does_not_hide_the_error(self):
        provider = _Provider(authenticate_error=esipa.EsipaDownloadError("x", code=6, name="matchingIdRefused"))
        orchestrator, channel, patch = _orchestrator(provider, indirect=True)
        with patch, mock.patch.object(orchestrator, "_send_cancel_session_request", side_effect=IOError("6A88")), \
                contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(RuntimeError) as raised:
            orchestrator._get_prepare_download_payload_from_provider("rsp.example.com")
        self.assertIn("Provider authenticateClient failed: x", str(raised.exception))
        self.assertIn("ES10b.CancelSession failed (6A88)", out.getvalue())


class BoundProfilePackageErrorTests(unittest.TestCase):
    """A failed GetBoundProfilePackage: SGP.22 v2.7 §3.1.3.1 and SGP.32 v1.2 §3.2.3.3."""

    def _run(self, error: BaseException, *, indirect: bool):
        provider = _Provider(bpp_error=error)
        orchestrator, channel, patch = _orchestrator(provider, indirect=indirect)
        orchestrator.state.prepare_download_response_b64 = _prepare_download_response(TRANSACTION_ID)
        with patch, contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(RuntimeError) as raised:
            orchestrator._phase_get_bound_profile_package("rsp.example.com")
        self.assertIn("Provider getBoundProfilePackage failed", str(raised.exception))
        self.assertIs(raised.exception.__cause__, error)
        return provider, channel, out.getvalue()

    def test_a_lost_answer_on_a_direct_download_is_rejected_with_reason_timeout(self):
        lost = IOError("ES9 request failed for https://rsp.example.com/gsma/rsp2/es9plus/getBoundProfilePackage: "
                       "[Errno 104] Connection reset by peer")
        provider, channel, out = self._run(lost, indirect=False)
        self.assertEqual(_cancel_calls(channel), [_cancel_payload(2)])
        self.assertEqual(len(provider.cancel_session_calls), 1)
        self.assertEqual(base64.b64decode(provider.cancel_session_calls[0].cancel_session_response),
                         CARD_CANCEL_ANSWER)
        self.assertIn("ES9+.CancelSession sent", out)

    def test_a_lost_answer_on_an_indirect_download_goes_to_the_eim(self):
        provider, channel, out = self._run(IOError("the eIM sent no answer"), indirect=True)
        self.assertEqual(_cancel_calls(channel), [_cancel_payload(2)])
        self.assertEqual(len(provider.cancel_session_calls), 1)
        self.assertIn("ESipa.CancelSession sent", out)

    def test_an_answer_that_does_not_read_counts_as_lost(self):
        provider, channel, _ = self._run(IOError("ES9 response was not JSON: <html>"), indirect=False)
        self.assertEqual(_cancel_calls(channel), [_cancel_payload(2)])

    def test_metadata_mismatch_from_the_eim_is_cancelled_with_that_reason(self):
        error = esipa.EsipaDownloadError("ESipa.GetBoundProfilePackage error metadataMismatch(50)", code=50,
                                         name="metadataMismatch")
        provider, channel, _ = self._run(error, indirect=True)
        self.assertEqual(_cancel_calls(channel), [_cancel_payload(4)])
        self.assertEqual(len(provider.cancel_session_calls), 1)

    def test_an_error_the_sm_dp_answered_is_left_as_it_was(self):
        error = Es9StatusError("failed", endpoint="x", status="Failed", subject_code="8.10.1", reason_code="3.9")
        provider, channel, _ = self._run(error, indirect=False)
        self.assertEqual(_cancel_calls(channel), [])
        self.assertEqual(provider.cancel_session_calls, [])

    def test_another_error_the_eim_answered_is_left_as_it_was(self):
        error = esipa.EsipaDownloadError("ESipa.GetBoundProfilePackage error undefinedError(127)", code=127,
                                         name="undefinedError")
        provider, channel, _ = self._run(error, indirect=True)
        self.assertEqual(_cancel_calls(channel), [])

    def test_an_answer_without_a_bound_profile_package_counts_as_lost(self):
        # A connection lost after the headers of an answer whose length is its end reads as an empty body.
        provider = FakeProvider(b"")
        orchestrator, channel, patch = _orchestrator(provider, indirect=False)
        orchestrator.state.prepare_download_response_b64 = _prepare_download_response(TRANSACTION_ID)
        with patch, contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(RuntimeError) as raised:
            orchestrator._phase_get_bound_profile_package("rsp.example.com")
        self.assertIn("brought no Bound Profile Package", str(raised.exception))
        self.assertEqual(_cancel_calls(channel), [_cancel_payload(2)])
        self.assertEqual(len(provider.cancel_session_calls), 1)
        self.assertIn("ES9+.CancelSession sent", out.getvalue())

    def test_an_answer_cut_in_its_body_counts_as_lost(self):
        # A connection lost inside a body sent without Content-Length: the JSON does not read.
        cut = json.JSONDecodeError("Unterminated string starting at", '{"boundProfilePackage": "vzaC', 24)
        provider, channel, out = self._run(cut, indirect=False)
        self.assertEqual(_cancel_calls(channel), [_cancel_payload(2)])
        self.assertEqual(len(provider.cancel_session_calls), 1)
        self.assertIn("ES9+.CancelSession sent", out)

    def test_an_answer_without_a_bound_profile_package_from_the_eim_counts_as_lost(self):
        provider = FakeProvider(b"")
        orchestrator, channel, patch = _orchestrator(provider, indirect=True)
        orchestrator.state.prepare_download_response_b64 = _prepare_download_response(TRANSACTION_ID)
        with patch, contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(RuntimeError):
            orchestrator._phase_get_bound_profile_package("rsp.example.com")
        self.assertEqual(_cancel_calls(channel), [_cancel_payload(2)])
        self.assertEqual(len(provider.cancel_session_calls), 1)
        self.assertIn("ESipa.CancelSession sent", out.getvalue())

    def test_a_failed_server_cancellation_does_not_hide_the_error(self):
        provider = _Provider(bpp_error=IOError("connection reset"))
        provider.cancel_session = mock.Mock(side_effect=IOError("still offline"))
        orchestrator, channel, patch = _orchestrator(provider, indirect=False)
        with patch, contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(RuntimeError) as raised:
            orchestrator._phase_get_bound_profile_package("rsp.example.com")
        self.assertIn("connection reset", str(raised.exception))
        self.assertEqual(_cancel_calls(channel), [_cancel_payload(2)])
        self.assertIn("ES9+.CancelSession failed (still offline)", out.getvalue())


class _LostConnection:
    """An https connection to the SM-DP+ that loses the answer at one stage of the exchange."""

    def __init__(self, stage: str, loss: BaseException):
        self.stage = stage
        self.loss = loss
        self.sock = None

    def connect(self):
        if self.stage == "connect":
            raise self.loss

    def request(self, method, path, body=b"", headers=None):
        if self.stage == "request":
            raise self.loss

    def getresponse(self):
        if self.stage == "getresponse":
            raise self.loss
        return _LostBody(self.loss)

    def close(self):
        pass


class _LostBody:
    """Response headers that arrived, and a body that did not."""

    status = 200
    reason = "OK"
    headers: dict = {}

    def __init__(self, loss: BaseException):
        self.loss = loss

    def read(self):
        raise self.loss

    def close(self):
        pass


class LostAnswerOverTlsTests(unittest.TestCase):
    """A connection lost on an https:// SM-DP+ is reported once, never sent again.

    The ES9+ client retries a request only after a failed certificate check
    (dynamic trust, pinned key); a GetBoundProfilePackage sent again could
    succeed and hide the loss the IPA has to reject. The fault is made below
    every layer of the client, at the connection it opens.
    """

    LOSSES = (
        ("connect", ssl.SSLEOFError(8, "EOF occurred in violation of protocol")),
        ("connect", ConnectionResetError(104, "Connection reset by peer")),
        ("connect", TimeoutError("_ssl.c:989: The handshake operation timed out")),
        ("request", ssl.SSLEOFError(8, "EOF occurred in violation of protocol")),
        ("request", BrokenPipeError(32, "Broken pipe")),
        ("getresponse", http.client.RemoteDisconnected("Remote end closed connection without response")),
        ("getresponse", ssl.SSLZeroReturnError(6, "TLS/SSL connection has been closed (EOF)")),
        ("getresponse", TimeoutError("The read operation timed out")),
        ("read", http.client.IncompleteRead(b'{"boundProfilePackage": "', 4000)),
        ("read", ssl.SSLError(1, "[SSL: DECRYPTION_FAILED_OR_BAD_RECORD_MAC] decryption failed or bad record mac")),
        ("read", ConnectionResetError(104, "Connection reset by peer")),
        ("read", TimeoutError("The read operation timed out")),
    )

    def test_a_lost_answer_is_not_sent_again(self):
        request = GetBoundProfilePackageRequest(transaction_id="10101010", prepare_download_response="vyE=",
                                                smdp_address="smdpp.example.test")
        for stage, loss in self.LOSSES:
            with self.subTest(stage=stage, loss=type(loss).__name__):
                client = Es9LikeClient(base_url="https://smdpp.example.test")
                connections = mock.Mock(side_effect=lambda *args, **kwargs: _LostConnection(stage, loss))
                discovery = mock.Mock(return_value=[])  # trust discovery is for a failed certificate check only
                with mock.patch.object(client, "_create_http_connection", connections), \
                        mock.patch.object(client, "_build_ssl_context_for_endpoint", return_value=None), \
                        mock.patch.object(client, "_fetch_server_certificate_chain_der", discovery), \
                        contextlib.redirect_stdout(io.StringIO()), self.assertRaises(IOError) as raised:
                    client.get_bound_profile_package(request)
                self.assertEqual(connections.call_count, 1)
                self.assertEqual(discovery.call_count, 0)
                self.assertIs(raised.exception.__cause__, loss)


class InstallErrorTests(unittest.TestCase):
    """An error while the Bound Profile Package is installed: SGP.22 v2.7 §3.1.3.3, SGP.32 v1.2 §3.2.3.3."""

    def _run(self, *, indirect: bool):
        provider = FakeProvider(b"")
        channel = FakeApduChannel()
        orchestrator = SGP22Orchestrator(cfg=FakeCfg(), apdu_channel=channel, profile_provider=provider)
        orchestrator.state.transaction_id = TRANSACTION_ID
        orchestrator.state.prepare_download_response_b64 = _prepare_download_response(TRANSACTION_ID)
        orchestrator._indirect_download_active = indirect
        with contextlib.redirect_stdout(io.StringIO()) as out:
            orchestrator._attempt_install_failure_cleanup(IOError("LoadBoundProfilePackage: 6A 80"))
        return provider, channel, out.getvalue()

    def test_an_indirect_download_cancels_with_load_bpp_execution_error(self):
        provider, channel, out = self._run(indirect=True)
        self.assertEqual(_cancel_calls(channel), [_cancel_payload(5)])
        self.assertEqual(len(provider.cancel_session_calls), 1)
        self.assertIn("cancelSession reason=5", out)

    def test_a_direct_download_cancels_with_load_bpp_execution_error_as_well(self):
        provider, channel, out = self._run(indirect=False)
        self.assertEqual(_cancel_calls(channel), [_cancel_payload(5)])
        self.assertEqual(len(provider.cancel_session_calls), 1)
        self.assertIn("cancelSession reason=5", out)


class CancelSessionReasonTests(unittest.TestCase):
    def test_the_reasons_are_the_seven_of_the_asn1_definition(self):
        # SGP.22 v2.7 §5.7.14 CancelSessionReason: 7/7.
        expected = {"END_USER_REJECTION": 0, "POSTPONED": 1, "TIMEOUT": 2, "PPR_NOT_ALLOWED": 3,
                    "METADATA_MISMATCH": 4, "LOAD_BPP_EXECUTION_ERROR": 5, "UNDEFINED": 127}
        found = {name.removeprefix("CANCEL_SESSION_REASON_"): value
                 for name, value in vars(SGP22Orchestrator).items() if name.startswith("CANCEL_SESSION_REASON_")}
        self.assertEqual(found, expected)


if __name__ == "__main__":
    unittest.main()
