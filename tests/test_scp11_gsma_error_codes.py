# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Tests for SCP11/shared/gsma_error_codes.py.

Covers all 14 public functions:
  describe_sgp22_profile_state_result, describe_sgp22_notification_sent_result,
  describe_sgp22_notifications_list_result_error, describe_sgp22_download_error,
  describe_sgp22_profile_installation_reason,
  describe_sgp32_eim_package_error, describe_sgp32_eim_package_result_error,
  describe_sgp32_profile_download_error_reason,
  resolve_sgp22_profile_state_result_code, resolve_sgp22_download_error_code,
  resolve_sgp22_profile_installation_reason_code,
  resolve_sgp32_eim_package_error_code, resolve_sgp32_eim_package_result_error_code,
  resolve_sgp32_profile_download_error_reason_code.
"""

from __future__ import annotations

import unittest

from SCP11.shared.gsma_error_codes import (
    describe_sgp22_download_error,
    describe_sgp22_notification_sent_result,
    describe_sgp22_notifications_list_result_error,
    describe_sgp22_profile_installation_reason,
    describe_sgp22_profile_state_result,
    describe_sgp32_eim_package_error,
    describe_sgp32_eim_package_result_error,
    describe_sgp32_profile_download_error_reason,
    resolve_sgp22_download_error_code,
    resolve_sgp22_profile_installation_reason_code,
    resolve_sgp22_profile_state_result_code,
    resolve_sgp32_eim_package_error_code,
    resolve_sgp32_eim_package_result_error_code,
    resolve_sgp32_profile_download_error_reason_code,
)


# ---------------------------------------------------------------------------
# describe_* functions: return human-readable string for a numeric code
# ---------------------------------------------------------------------------

class DescribeSgp22ProfileStateResultTests(unittest.TestCase):

    def test_known_code_zero_ok(self) -> None:
        result = describe_sgp22_profile_state_result(0)
        self.assertIsInstance(result, str)
        self.assertIn("ok", result.lower())

    def test_unknown_code_contains_code(self) -> None:
        result = describe_sgp22_profile_state_result(99)
        self.assertIn("99", result)


class DescribeSgp22NotificationSentResultTests(unittest.TestCase):

    def test_known_code_returns_string(self) -> None:
        result = describe_sgp22_notification_sent_result(0)
        self.assertIsInstance(result, str)

    def test_unknown_code_contains_code(self) -> None:
        result = describe_sgp22_notification_sent_result(200)
        self.assertIn("200", result)


class DescribeSgp22NotificationsListResultErrorTests(unittest.TestCase):

    def test_known_code_returns_name_and_code(self) -> None:
        result = describe_sgp22_notifications_list_result_error(127)
        self.assertEqual(result, "undefinedError(127)")

    def test_unknown_code_contains_code(self) -> None:
        result = describe_sgp22_notifications_list_result_error(200)
        self.assertIn("200", result)


class DescribeSgp22DownloadErrorTests(unittest.TestCase):

    def test_code_1_invalid_certificate(self) -> None:
        result = describe_sgp22_download_error(1)
        self.assertIsInstance(result, str)
        self.assertIn("invalidCertificate", result)

    def test_unknown_code_returns_string(self) -> None:
        result = describe_sgp22_download_error(255)
        self.assertIsInstance(result, str)


class DescribeSgp22ProfileInstallationReasonTests(unittest.TestCase):

    def test_code_1_incorrect_input(self) -> None:
        result = describe_sgp22_profile_installation_reason(1)
        self.assertIsInstance(result, str)

    def test_unknown_code_returns_string(self) -> None:
        result = describe_sgp22_profile_installation_reason(127)
        self.assertIsInstance(result, str)


class DescribeSgp32EimPackageErrorTests(unittest.TestCase):

    def test_code_1_no_package(self) -> None:
        result = describe_sgp32_eim_package_error(1)
        self.assertIsInstance(result, str)
        self.assertIn("noEimPackageAvailable", result)

    def test_unknown_code_returns_string(self) -> None:
        result = describe_sgp32_eim_package_error(250)
        self.assertIsInstance(result, str)


class DescribeSgp32EimPackageResultErrorTests(unittest.TestCase):

    def test_code_1_invalid_format(self) -> None:
        result = describe_sgp32_eim_package_result_error(1)
        self.assertIsInstance(result, str)

    def test_unknown_code_returns_string(self) -> None:
        result = describe_sgp32_eim_package_result_error(99)
        self.assertIsInstance(result, str)


class DescribeSgp32ProfileDownloadErrorReasonTests(unittest.TestCase):

    def test_code_104_ecall_active(self) -> None:
        result = describe_sgp32_profile_download_error_reason(104)
        self.assertEqual(result, "ecallActive(104)")

    def test_unknown_code_returns_string(self) -> None:
        result = describe_sgp32_profile_download_error_reason(254)
        self.assertIsInstance(result, str)


# ---------------------------------------------------------------------------
# resolve_* functions: map string/int values back to integer codes
# ---------------------------------------------------------------------------

class ResolveSgp22ProfileStateResultCodeTests(unittest.TestCase):

    def test_integer_known_code_passthrough(self) -> None:
        self.assertEqual(resolve_sgp22_profile_state_result_code(0), 0)

    def test_string_digit_resolves(self) -> None:
        self.assertEqual(resolve_sgp22_profile_state_result_code("0"), 0)

    def test_unknown_int_returns_default(self) -> None:
        self.assertEqual(resolve_sgp22_profile_state_result_code(999, 127), 127)

    def test_name_string_resolves(self) -> None:
        result = resolve_sgp22_profile_state_result_code("ok")
        self.assertEqual(result, 0)

    def test_empty_string_returns_default(self) -> None:
        self.assertEqual(resolve_sgp22_profile_state_result_code("", 5), 5)

    def test_bool_returns_default(self) -> None:
        self.assertEqual(resolve_sgp22_profile_state_result_code(True, 3), 3)


class ResolveSgp22DownloadErrorCodeTests(unittest.TestCase):

    def test_known_int_passthrough(self) -> None:
        self.assertEqual(resolve_sgp22_download_error_code(1), 1)

    def test_unknown_returns_default(self) -> None:
        self.assertEqual(resolve_sgp22_download_error_code(999, 127), 127)

    def test_name_string_resolves(self) -> None:
        result = resolve_sgp22_download_error_code("invalidCertificate")
        self.assertEqual(result, 1)


class ResolveSgp22ProfileInstallationReasonCodeTests(unittest.TestCase):

    def test_known_int_passthrough(self) -> None:
        self.assertEqual(resolve_sgp22_profile_installation_reason_code(1), 1)

    def test_unknown_returns_default(self) -> None:
        self.assertEqual(resolve_sgp22_profile_installation_reason_code(999, 127), 127)


class ResolveSgp32EimPackageErrorCodeTests(unittest.TestCase):

    def test_known_int_passthrough(self) -> None:
        self.assertEqual(resolve_sgp32_eim_package_error_code(1), 1)

    def test_unknown_returns_default(self) -> None:
        self.assertEqual(resolve_sgp32_eim_package_error_code(500, 127), 127)

    def test_name_resolves(self) -> None:
        result = resolve_sgp32_eim_package_error_code("noEimPackageAvailable")
        self.assertEqual(result, 1)


class ResolveSgp32EimPackageResultErrorCodeTests(unittest.TestCase):

    def test_known_int_passthrough(self) -> None:
        self.assertEqual(resolve_sgp32_eim_package_result_error_code(1), 1)

    def test_unknown_returns_default(self) -> None:
        self.assertEqual(resolve_sgp32_eim_package_result_error_code(500, 127), 127)


class ResolveSgp32ProfileDownloadErrorReasonCodeTests(unittest.TestCase):

    def test_known_int_passthrough(self) -> None:
        self.assertEqual(resolve_sgp32_profile_download_error_reason_code(104), 104)

    def test_unknown_returns_default(self) -> None:
        self.assertEqual(resolve_sgp32_profile_download_error_reason_code(500, 127), 127)

    def test_name_resolves(self) -> None:
        result = resolve_sgp32_profile_download_error_reason_code("ecallActive")
        self.assertEqual(result, 104)



class Es10bErrorResponseTableTests(unittest.TestCase):
    """The ES10b error enumerations an eIM reads in a profileDownloadError's errorResponse, row for row."""

    def test_authenticate_error_code_is_the_fifteen_of_sgp22_v3_1(self) -> None:
        # SGP.22 v3.1 §5.7.13 AuthenticateErrorCode: 15/15.
        from SCP11.shared.gsma_error_codes import SGP22_AUTHENTICATE_ERROR_CODE

        self.assertEqual(SGP22_AUTHENTICATE_ERROR_CODE, {
            1: "invalidCertificate", 2: "invalidSignature", 3: "unsupportedCurve", 4: "noSession",
            5: "invalidOid", 6: "euiccChallengeMismatch", 7: "ciPKUnknown", 8: "transactionIdError",
            9: "missingCrl", 10: "invalidCrlSignature", 11: "revokedCert", 12: "invalidCertOrCrlTime",
            13: "invalidCertOrCrlConfiguration", 14: "invalidIccid", 127: "undefinedError"})

    def test_cancel_session_reason_is_the_twenty_one_of_sgp22_v3_1(self) -> None:
        # SGP.22 v3.1 §5.7.14 CancelSessionReason: 21/21; the seven of SGP.22 v2.7 among them.
        from SCP11.live.orchestrator import SGP22Orchestrator
        from SCP11.shared.gsma_error_codes import SGP22_CANCEL_SESSION_REASON

        self.assertEqual(SGP22_CANCEL_SESSION_REASON, {
            0: "endUserRejection", 1: "postponed", 2: "timeout", 3: "pprNotAllowed", 4: "metadataMismatch",
            5: "loadBppExecutionError", 16: "sessionAborted", 17: "enterpriseProfilesNotSupported",
            18: "enterpriseRulesNotAllowed", 19: "enterpriseProfileNotAllowed", 20: "enterpriseOidMismatch",
            21: "enterpriseRulesError", 22: "enterpriseProfilesOnly", 23: "lprNotSupported",
            24: "lprNetworkDataNotAllowed", 25: "emptyProfileOrSpName", 27: "rpmDisabled",
            28: "invalidRpmPackage", 29: "loadRpmPackageError", 30: "operationAbandoned", 127: "undefinedReason"})
        ipad = {value for name, value in vars(SGP22Orchestrator).items() if name.startswith("CANCEL_SESSION_REASON_")}
        self.assertLessEqual(ipad, set(SGP22_CANCEL_SESSION_REASON))

    def test_cancel_session_response_error_and_download_error_code(self) -> None:
        # SGP.22 v3.1 §5.7.14 cancelSessionResponseError: 2/2; §5.7.5 DownloadErrorCode: 6/6.
        from SCP11.shared.gsma_error_codes import SGP22_CANCEL_SESSION_RESPONSE_ERROR, SGP22_DOWNLOAD_ERROR_CODE

        self.assertEqual(SGP22_CANCEL_SESSION_RESPONSE_ERROR, {5: "invalidTransactionId", 127: "undefinedError"})
        self.assertEqual(SGP22_DOWNLOAD_ERROR_CODE, {
            1: "invalidCertificate", 2: "invalidSignature", 3: "unsupportedCurve", 4: "noSession",
            5: "invalidTransactionId", 127: "undefinedError"})

    def test_the_describers_name_the_code(self) -> None:
        from SCP11.shared.gsma_error_codes import (
            describe_sgp22_authenticate_error,
            describe_sgp22_cancel_session_reason,
            describe_sgp22_cancel_session_response_error,
        )

        self.assertEqual(describe_sgp22_authenticate_error(7), "ciPKUnknown(7)")
        self.assertEqual(describe_sgp22_cancel_session_reason(2), "timeout(2)")
        self.assertEqual(describe_sgp22_cancel_session_response_error(5), "invalidTransactionId(5)")
        self.assertEqual(describe_sgp22_cancel_session_reason(26), "CancelSessionReason(26)")


if __name__ == "__main__":
    unittest.main()
