# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""errorResponse in the IPA's profileDownloadError (SGP.32 v1.2 and v1.3 §2.11.2.3).

The first ES10b error response of a download goes to the eIM as the eUICC
sent it. The CancelSessionRequest of an explicit cancellation, which SGP.32
v1.3 adds, goes only to an eUICC that declares v1.3 or later. The vectors
were written by the compiled SGP.32 v1.3 module (library asset), whose
ProfileDownloadTriggerResult keeps errorResponse as an OCTET STRING '04'.
"""

from __future__ import annotations

import contextlib
import io
import types
import unittest
from unittest import mock

from SCP11.live.orchestrator import SGP22Orchestrator
from tests.test_scp11_orchestrator import FakeApduChannel, FakeCfg, FakeProvider, wrap_tlv

TRANSACTION_ID = bytes.fromhex("0102030A")
# ProfileDownloadTriggerResult, eimTransactionId '0A0B', profileDownloadError undefinedError (127) with the
# AuthenticateServerResponse below as errorResponse; the same without it; with a CancelSessionRequest.
VECTOR_WITH_RESPONSE = "BF541982020A0B301380017F040EBF380BA10980040102030A020107"
VECTOR_WITHOUT_RESPONSE = "BF5405300380017F"
VECTOR_CANCEL_REQUEST = "BF5410300E80017F0409BF410680010A810102"
# AuthenticateServer's authenticateResponseError: transactionId 0102030A, ciPKUnknown (7), SGP.22 v2.7 §5.7.13.
AUTHENTICATE_ERROR = bytes.fromhex("BF380BA10980040102030A020107")
# PrepareDownload's downloadResponseError: the same transactionId, invalidTransactionId (5), SGP.22 v2.7 §5.7.5.
PREPARE_ERROR = wrap_tlv("BF21", wrap_tlv("A1", wrap_tlv("80", TRANSACTION_ID) + wrap_tlv("02", b"\x05")))
CANCEL_REQUEST_TIMEOUT = bytes.fromhex("BF410680010A810102")  # transactionId '0A', reason timeout (2)
CARD_CANCEL_ERROR = bytes.fromhex("BF4103810105")  # cancelSessionResponseError invalidTransactionId (5)
CARD_CANCEL_OK = wrap_tlv("BF41", wrap_tlv("A0", wrap_tlv("30", wrap_tlv("80", b"\x0A") + wrap_tlv("81", b"\x02"))
                                            + wrap_tlv("5F37", b"\x07" * 64)))


def _euicc_signed1(*versions: bytes) -> bytes:
    """euiccSigned1 whose euiccInfo2 [34] names *versions* in iotSpecificInfo [20] iotVersion [0]."""
    iot = wrap_tlv("B4", wrap_tlv("A0", b"".join(wrap_tlv("04", version) for version in versions))) if versions else b""
    info2 = wrap_tlv("BF22", wrap_tlv("81", b"\x02\x02\x00") + iot)
    return wrap_tlv("30", wrap_tlv("80", b"\x0A") + wrap_tlv("83", b"rsp.example.com") + wrap_tlv("84", b"\x01" * 16)
                    + info2 + wrap_tlv("A0", wrap_tlv("80", b"")))


class _Channel(FakeApduChannel):
    """The orchestrator tests' channel, answering ES10b.CancelSession with what the test hands it."""

    def __init__(self, cancel_answer: bytes) -> None:
        super().__init__()
        self.cancel_answer = cancel_answer

    def send(self, apdu: bytes, log_name: str) -> bytes:
        if "DOWNLOAD: CancelSession" in log_name:
            self.send_calls.append((log_name, apdu))
            return self.cancel_answer
        return super().send(apdu, log_name)


def _orchestrator(cancel_answer: bytes = CARD_CANCEL_OK) -> SGP22Orchestrator:
    orchestrator = SGP22Orchestrator(cfg=FakeCfg(), apdu_channel=_Channel(cancel_answer),
                                     profile_provider=FakeProvider(b""))
    orchestrator.state.transaction_id = b"\x0A"
    return orchestrator


class EncodingTests(unittest.TestCase):
    def test_the_error_response_goes_as_an_octet_string_behind_the_reason(self):
        built = _orchestrator()._build_profile_download_trigger_result_error(
            eim_transaction_id=bytes.fromhex("0A0B"), error_reason=127, error_response=AUTHENTICATE_ERROR)
        self.assertEqual(built.hex().upper(), VECTOR_WITH_RESPONSE)

    def test_without_an_error_response_the_result_is_as_before(self):
        built = _orchestrator()._build_profile_download_trigger_result_error(error_reason=127)
        self.assertEqual(built.hex().upper(), VECTOR_WITHOUT_RESPONSE)

    def test_a_cancel_session_request_goes_the_same_way(self):
        built = _orchestrator()._build_profile_download_trigger_result_error(error_response=CANCEL_REQUEST_TIMEOUT)
        self.assertEqual(built.hex().upper(), VECTOR_CANCEL_REQUEST)

    def test_the_vectors_read_back_with_the_compiled_module(self):
        from Tools.Asn1TlvDecode import gsma_schema

        if "SGP.32 v1.3 (library asset)" not in gsma_schema.type_source("ProfileDownloadTriggerResult"):
            self.skipTest("the SGP.32 v1.3 module of the library (docs/tel-docs/converted/_assets) is not here")
        decoded = gsma_schema.decode_type("ProfileDownloadTriggerResult", bytes.fromhex(VECTOR_WITH_RESPONSE))
        choice, error = decoded["profileDownloadTriggerResultData"]
        self.assertEqual((choice, error["profileDownloadErrorReason"], error["errorResponse"]),
                         ("profileDownloadError", 127, AUTHENTICATE_ERROR))
        decoded = gsma_schema.decode_type("ProfileDownloadTriggerResult", bytes.fromhex(VECTOR_WITHOUT_RESPONSE))
        self.assertNotIn("errorResponse", decoded["profileDownloadTriggerResultData"][1])
        decoded = gsma_schema.decode_type("ProfileDownloadTriggerResult", bytes.fromhex(VECTOR_CANCEL_REQUEST))
        self.assertEqual(decoded["profileDownloadTriggerResultData"][1]["errorResponse"], CANCEL_REQUEST_TIMEOUT)


class CaptureTests(unittest.TestCase):
    def _refused(self, orchestrator: SGP22Orchestrator, parse, data: bytes) -> None:
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(PermissionError):
            parse(data)

    def test_a_refused_authenticate_server_is_kept_as_the_card_sent_it(self):
        orchestrator = _orchestrator()
        self._refused(orchestrator, orchestrator._parse_authenticate_server_response, AUTHENTICATE_ERROR)
        self.assertEqual(orchestrator._download_error_response, AUTHENTICATE_ERROR)

    def test_an_authenticate_server_error_read_without_the_schema_is_kept_too(self):
        orchestrator = _orchestrator()
        with mock.patch("SCP11.live.orchestrator.decode_authenticate_server_response", side_effect=ValueError):
            self._refused(orchestrator, orchestrator._parse_authenticate_server_response, AUTHENTICATE_ERROR)
        self.assertEqual(orchestrator._download_error_response, AUTHENTICATE_ERROR)

    def test_a_refused_prepare_download_is_kept(self):
        orchestrator = _orchestrator()
        self._refused(orchestrator, orchestrator._parse_prepare_download_response, PREPARE_ERROR)
        self.assertEqual(orchestrator._download_error_response, PREPARE_ERROR)

    def test_a_prepare_download_error_read_without_the_schema_is_kept_too(self):
        orchestrator = _orchestrator()
        with mock.patch("SCP11.live.orchestrator.decode_prepare_download_response", side_effect=ValueError):
            self._refused(orchestrator, orchestrator._parse_prepare_download_response, PREPARE_ERROR)
        self.assertEqual(orchestrator._download_error_response, PREPARE_ERROR)

    def test_the_first_error_response_is_the_one_kept(self):
        orchestrator = _orchestrator(cancel_answer=CARD_CANCEL_ERROR)
        self._refused(orchestrator, orchestrator._parse_prepare_download_response, PREPARE_ERROR)
        with contextlib.redirect_stdout(io.StringIO()):
            orchestrator._send_cancel_session_request(2, transaction_id=b"\x0A")
        self.assertEqual(orchestrator._download_error_response, PREPARE_ERROR)

    def test_a_cancel_session_error_is_an_es10b_error_response(self):
        orchestrator = _orchestrator(cancel_answer=CARD_CANCEL_ERROR)
        orchestrator.state.euicc_signed1 = _euicc_signed1(b"\x01\x02\x00")
        with contextlib.redirect_stdout(io.StringIO()):
            orchestrator._send_cancel_session_request(2, transaction_id=b"\x0A")
        self.assertEqual(orchestrator._download_error_response, CARD_CANCEL_ERROR)

    def test_an_accepted_cancellation_goes_only_to_a_euicc_of_v1_3_or_later(self):
        for versions, kept in (((b"\x01\x02\x00",), b""), ((b"\x01\x03\x00",), CANCEL_REQUEST_TIMEOUT),
                               ((b"\x01\x02\x00", b"\x01\x03\x01"), CANCEL_REQUEST_TIMEOUT),
                               ((b"\x02\x00\x00",), CANCEL_REQUEST_TIMEOUT), ((), b""), (None, b"")):
            with self.subTest(versions=versions):
                orchestrator = _orchestrator()
                if versions is not None:
                    orchestrator.state.euicc_signed1 = _euicc_signed1(*versions)
                with contextlib.redirect_stdout(io.StringIO()):
                    orchestrator._send_cancel_session_request(2, transaction_id=b"\x0A")
                self.assertEqual(orchestrator._download_error_response, kept)

    def test_an_unreadable_euicc_signed1_reads_as_no_declaration_and_the_cancellation_goes_on(self):
        good_info2 = wrap_tlv("BF22", wrap_tlv("B4", wrap_tlv("A0", wrap_tlv("04", b"\x01\x03\x00"))))
        damaged = (
            b"\x30",
            b"\x30\x00",
            b"\x30\x81",
            b"\x30\x05\xBF\x22\x05\x81\x01",  # BF22 longer than what holds it
            wrap_tlv("30", bytes.fromhex("BF2205B403A00504")),  # iotVersion longer than iotSpecificInfo
            wrap_tlv("30", wrap_tlv("BF22", wrap_tlv("B4", wrap_tlv("A0", wrap_tlv("04", b"\x01\x03"))))),
            wrap_tlv("30", wrap_tlv("BF22", bytes.fromhex("B4FF"))),
            wrap_tlv("30", bytes.fromhex("BF2284FFFFFFFF")),
            wrap_tlv("31", good_info2),
            b"\xFF" * 8,
        )
        for signed1 in damaged:
            with self.subTest(signed1=signed1.hex()):
                orchestrator = _orchestrator()
                orchestrator.state.euicc_signed1 = signed1
                with contextlib.redirect_stdout(io.StringIO()):
                    answer = orchestrator._send_cancel_session_request(2, transaction_id=b"\x0A")
                self.assertEqual(answer, CARD_CANCEL_OK)
                self.assertEqual(orchestrator._download_error_response, b"")
        orchestrator = _orchestrator()
        orchestrator.state.euicc_signed1 = wrap_tlv("30", good_info2)
        with contextlib.redirect_stdout(io.StringIO()):
            orchestrator._send_cancel_session_request(2, transaction_id=b"\x0A")
        self.assertEqual(orchestrator._download_error_response, CANCEL_REQUEST_TIMEOUT)

    def test_end_user_rejection_is_never_kept(self):
        # The ProfileDownloadTriggerResult of SGP.32 v1.3 §2.11.2.3 excepts endUserRejection: no end user in IoT.
        orchestrator = _orchestrator()
        orchestrator.state.euicc_signed1 = _euicc_signed1(b"\x01\x03\x00")
        with contextlib.redirect_stdout(io.StringIO()):
            orchestrator._send_cancel_session_request(orchestrator.CANCEL_SESSION_REASON_END_USER_REJECTION,
                                                      transaction_id=b"\x0A")
        self.assertEqual(orchestrator._download_error_response, b"")


class TriggerResultTests(unittest.TestCase):
    def test_the_result_carries_what_the_download_kept(self):
        orchestrator = _orchestrator()
        orchestrator._download_error_response = AUTHENTICATE_ERROR
        parsed = types.SimpleNamespace(eim_transaction_id=bytes.fromhex("0A0B"))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            result = orchestrator._profile_download_trigger_result(parsed)
        self.assertEqual(result.hex().upper(), VECTOR_WITH_RESPONSE)
        self.assertIn("profileDownloadError undefinedError(127) with errorResponse", out.getvalue())

    def test_a_profile_installation_result_goes_without_it(self):
        orchestrator = _orchestrator()
        orchestrator._download_error_response = AUTHENTICATE_ERROR
        orchestrator.state.load_bpp_response = bytes.fromhex("BF3700")
        parsed = types.SimpleNamespace(eim_transaction_id=b"")
        with contextlib.redirect_stdout(io.StringIO()):
            result = orchestrator._profile_download_trigger_result(parsed)
        self.assertEqual(result.hex().upper(), "BF5403BF3700")

    def test_every_trigger_flow_starts_without_one(self):
        orchestrator = _orchestrator()
        parsed = types.SimpleNamespace(eim_transaction_id=b"")

        def refused_at_authenticate_server(**_kwargs):
            orchestrator._parse_authenticate_server_response(AUTHENTICATE_ERROR)

        def lost(**_kwargs):
            raise RuntimeError("the connection was lost")

        results = []
        with contextlib.redirect_stdout(io.StringIO()):
            for flow in (refused_at_authenticate_server, lost):
                with mock.patch.object(orchestrator, "run_flow", side_effect=flow):
                    results.append(orchestrator._run_triggered_profile_download(parsed, "rsp.example.com", "MATCH"))
        self.assertEqual(results[0].hex().upper(),
                         "BF5415301380017F040E" + AUTHENTICATE_ERROR.hex().upper())
        self.assertEqual(results[1].hex().upper(), VECTOR_WITHOUT_RESPONSE)


if __name__ == "__main__":
    unittest.main()
