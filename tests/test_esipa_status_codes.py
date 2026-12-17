# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The ESipa error each ES9+' and ES11' status code is answered with, table by table.

The rows are typed here as SGP.22 v2.7 and SGP.02 v4.3 print them, each with the value of the
SGP.32 v1.3 ESipa error INTEGER it is answered with, so a mistyped code or value in the module
fails a comparison rather than passing a count.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from SCP11.eim_local.engine import smds
from SCP11.shared import esipa_download as esipa
from SCP11.shared import esipa_status_codes as codes

UNDEFINED = 127

# The ESipa error INTEGERs as SGP.32 v1.3 prints them (§6.3.2.1, §6.3.2.2, §6.3.2.3, §6.3.2.5).
ESIPA_INTEGERS: dict[str, dict[int, str]] = {
    "InitiateAuthentication": {
        1: "invalidDpAddress", 2: "euiccVersionNotSupportedByDp", 3: "ciPKIdNotSupported",
        50: "smdpAddressMismatch", 51: "smdpOidMismatch", 52: "invalidEimTransactionId",
        127: "undefinedError",
    },
    "AuthenticateClient": {
        1: "eumCertificateInvalid", 2: "eumCertificateExpired", 3: "euiccCertificateInvalid",
        4: "euiccCertificateExpired", 5: "euiccSignatureInvalid", 6: "matchingIdRefused", 7: "eidMismatch",
        8: "noEligibleProfile", 9: "ciPKUnknown", 10: "invalidTransactionId", 11: "insufficientMemory",
        18: "downloadOrderExpired", 50: "pprNotAllowed", 56: "eventIdUnknown", 127: "undefinedError",
    },
    "GetBoundProfilePackage": {
        1: "euiccSignatureInvalid", 2: "confirmationCodeMissing", 3: "confirmationCodeRefused",
        4: "confirmationCodeRetriesExceeded", 5: "bppRebindingRefused", 6: "deprecated",
        50: "metadataMismatch", 95: "invalidTransactionId", 127: "undefinedError",
    },
    "CancelSession": {1: "invalidTransactionId", 2: "euiccSignatureInvalid", 127: "undefinedError"},
}

# The rows as the tables print them, in their order: (subject code, reason code, subject, reason,
# ESipa value), the value None where the INTEGER has no value of its own for the row.
TABLES: dict[str, list[tuple[str, str, str, str, int | None]]] = {
    "InitiateAuthentication": [  # SGP.22 v2.7 §5.6.1 Table 37: 4 rows
        ("8.8.1", "3.8", "SM-DP+ Address", "Refused", 1),
        ("8.8.2", "3.1", "Security configuration", "Unsupported", 3),
        ("8.8.3", "3.1", "Specification Version Number", "Unsupported", 2),
        ("8.8.4", "3.7", "SM-DP+ Certificate", "Unavailable", None),
    ],
    "ES11.InitiateAuthentication": [  # SGP.22 v2.7 §5.8.1 Table 48a: 4 rows
        ("8.9.1", "3.8", "SM-DS Address", "Refused", 1),
        ("8.9.2", "3.1", "Security configuration", "Unsupported", 3),
        ("8.9.3", "3.1", "Specification Version Number", "Unsupported", 2),
        ("8.9.4", "3.7", "SM-DS Certificate", "Unavailable", None),
    ],
    "AuthenticateClient": [  # SGP.22 v2.7 §5.6.3 Table 43: 18 rows
        ("8.1.2", "6.1", "EUM Certificate", "Verification Failed", 1),
        ("8.1.2", "6.3", "EUM Certificate", "Expired", 2),
        ("8.1.3", "6.1", "eUICC Certificate", "Verification Failed", 3),
        ("8.1.3", "6.3", "eUICC Certificate", "Expired", 4),
        ("8.1", "6.1", "eUICC", "Verification Failed", 5),
        ("8.1", "4.8", "eUICC", "Insufficient Memory", 11),
        ("8.11.1", "3.9", "CI Public Key", "Unknown", 9),
        ("8.2", "1.2", "Profile", "Not allowed", None),
        ("8.10.1", "3.9", "TransactionId", "Unknown", 10),
        ("8.2.6", "3.8", "MatchingID", "Refused", 6),
        ("8.1.1", "3.8", "EID", "Refused", 7),
        ("8.2.5", "4.3", "Profile Type", "Stopped on warning", 8),
        ("8.8.5", "4.10", "Download order", "Time to Live Expired", 18),
        ("8.8.5", "6.4", "Download order", "Maximum number of retries exceeded", None),
        ("8.2.9", "1.2", "Profile Metadata", "Not Allowed", None),
        ("8.2.1", "1.2", "Profile ICCID", "Not Allowed", None),
        ("8.2.1", "6.4", "Profile ICCID", "Maximum number of attempts exceeded", None),
        ("8.2.9", "6.4", "Profile Metadata", "Maximum number of attempts exceeded", None),
    ],
    "ES11.AuthenticateClient": [  # SGP.22 v2.7 §5.8.2 Table 52: 8 rows
        ("8.1.2", "6.1", "EUM Certificate", "Verification Failed", 1),
        ("8.1.2", "6.3", "EUM Certificate", "Expired", 2),
        ("8.1.3", "6.1", "eUICC Certificate", "Verification Failed", 3),
        ("8.1.3", "6.3", "eUICC Certificate", "Expired", 4),
        ("8.1", "6.1", "eUICC", "Verification Failed", 5),
        ("8.10.1", "3.9", "TransactionId", "Unknown", 10),
        ("8.11.1", "3.9", "CI Public Key", "Unknown", 9),
        ("8.9.5", "3.9", "Event Record", "Unknown", 56),
    ],
    "GetBoundProfilePackage": [  # SGP.22 v2.7 §5.6.2 Table 40: 7 rows
        ("8.1", "6.1", "eUICC", "Verification Failed", 1),
        ("8.2", "3.7", "Profile", "Unavailable", 5),
        ("8.10.1", "3.9", "TransactionId", "Unknown", 95),
        ("8.2.7", "2.2", "Confirmation Code", "Mandatory Element Missing", 2),
        ("8.2.7", "3.8", "Confirmation Code", "Refused", 3),
        ("8.2.7", "6.4", "Confirmation Code", "Maximum number of retries exceeded", 4),
        ("8.8.5", "4.10", "Download order", "Time to Live Expired", None),
    ],
    "CancelSession": [  # SGP.22 v2.7 §5.6.5 Table 46: 3 rows
        ("8.10.1", "3.9", "TransactionId", "Unknown", 1),
        ("8.1", "6.1", "eUICC", "Verification Failed", 2),
        ("8.8", "3.10", "SM-DP+", "Invalid Association", None),
    ],
    "common": [  # SGP.02 v4.3 §5.1.6.4 Table 117: 8 rows
        ("1.1", "1.1", "Function requester", "Unknown (Identification or Authentication)", None),
        ("1.1", "1.2", "Function requester", "Not allowed (authorisation)", None),
        ("1.2", "4.2", "Function provider", "Execution error", None),
        ("1.2", "4.4", "Function provider", "Busy", None),
        ("1.2.1", "3.8", "Validity period", "Refused", None),
        ("1.6", "2.1", "Function", "Invalid", None),
        ("1.6", "2.2", "Function", "Mandatory Element Missing", None),
        ("1.6", "2.3", "Function", "Conditional Element Missing", None),
    ],
}
ROW_COUNTS = {
    "InitiateAuthentication": 4, "ES11.InitiateAuthentication": 4, "AuthenticateClient": 18,
    "ES11.AuthenticateClient": 8, "GetBoundProfilePackage": 7, "CancelSession": 3, "common": 8,
}
# The function names the eIM's relay passes (SCP11/eim_local/engine/indirect.py, _esipa_failure).
CALLER_FUNCTIONS = ("InitiateAuthentication", "ES11.InitiateAuthentication", "AuthenticateClient",
                    "ES11.AuthenticateClient", "GetBoundProfilePackage", "CancelSession")
RELAY = Path(__file__).resolve().parents[1] / "SCP11" / "eim_local" / "engine" / "indirect.py"


def _module_tables() -> dict[str, tuple[codes.StatusRow, ...]]:
    return {**codes.SPECIFIC_STATUS, "common": codes.COMMON_STATUS}


def _all_rows() -> list[codes.StatusRow]:
    return [row for rows in _module_tables().values() for row in rows]


class EsipaIntegers(unittest.TestCase):
    def test_the_name_tables_are_those_of_sgp32_v1_3(self) -> None:
        self.assertEqual(esipa.INITIATE_AUTHENTICATION_ERRORS, ESIPA_INTEGERS["InitiateAuthentication"])
        self.assertEqual(esipa.AUTHENTICATE_CLIENT_ERRORS, ESIPA_INTEGERS["AuthenticateClient"])
        self.assertEqual(esipa.GET_BOUND_PROFILE_PACKAGE_ERRORS, ESIPA_INTEGERS["GetBoundProfilePackage"])
        self.assertEqual(esipa.CANCEL_SESSION_ERRORS, ESIPA_INTEGERS["CancelSession"])
        self.assertEqual(codes.UNDEFINED_ERROR, UNDEFINED)

    def test_the_module_reads_the_name_tables_of_esipa_download(self) -> None:
        self.assertIs(codes.ESIPA_ERRORS["InitiateAuthentication"], esipa.INITIATE_AUTHENTICATION_ERRORS)
        self.assertIs(codes.ESIPA_ERRORS["AuthenticateClient"], esipa.AUTHENTICATE_CLIENT_ERRORS)
        self.assertIs(codes.ESIPA_ERRORS["GetBoundProfilePackage"], esipa.GET_BOUND_PROFILE_PACKAGE_ERRORS)
        self.assertIs(codes.ESIPA_ERRORS["CancelSession"], esipa.CANCEL_SESSION_ERRORS)

    def test_each_function_is_answered_in_its_esipa_function(self) -> None:
        self.assertEqual(codes.ESIPA_FUNCTION, {
            "InitiateAuthentication": "InitiateAuthentication",
            "ES11.InitiateAuthentication": "InitiateAuthentication",
            "AuthenticateClient": "AuthenticateClient",
            "ES11.AuthenticateClient": "AuthenticateClient",
            "GetBoundProfilePackage": "GetBoundProfilePackage",
            "CancelSession": "CancelSession",
        })


class Tables(unittest.TestCase):
    def test_every_row_of_every_table(self) -> None:
        tables = _module_tables()
        self.assertEqual(set(tables), set(TABLES))
        for function, expected in TABLES.items():
            with self.subTest(function=function):
                self.assertEqual(len(expected), ROW_COUNTS[function])
                rows = tables[function]
                self.assertEqual(len(rows), ROW_COUNTS[function])
                self.assertEqual(
                    [(row.subject_code, row.reason_code, row.subject, row.reason, row.esipa) for row in rows],
                    expected)
                self.assertEqual({row.function for row in rows}, {function})

    def test_each_row_has_a_value_or_the_reason_it_has_none(self) -> None:
        rows = _all_rows()
        for row in rows:
            with self.subTest(row=row):
                self.assertEqual(row.esipa is None, row in codes.NO_ESIPA_VALUE)
                if row.esipa is None:
                    self.assertTrue(codes.NO_ESIPA_VALUE[row].strip())
        self.assertLessEqual(set(codes.NO_ESIPA_VALUE), set(rows))
        self.assertEqual(len(rows), 52)
        self.assertEqual(sum(row.esipa is not None for row in rows), 34)
        self.assertEqual(len(codes.NO_ESIPA_VALUE), 18)

    def test_no_pair_twice_in_a_function(self) -> None:
        for function in CALLER_FUNCTIONS:
            with self.subTest(function=function):
                pairs = [(row.subject_code, row.reason_code)
                         for row in (*codes.SPECIFIC_STATUS[function], *codes.COMMON_STATUS)]
                self.assertEqual(len(pairs), len(set(pairs)))

    def test_a_valued_row_takes_a_named_value_of_its_own(self) -> None:
        for function, rows in codes.SPECIFIC_STATUS.items():
            names = ESIPA_INTEGERS[codes.ESIPA_FUNCTION[function]]
            for row in rows:
                if row.esipa is None:
                    continue
                with self.subTest(row=row):
                    self.assertIn(row.esipa, names)
                    self.assertNotIn(names[row.esipa], ("undefinedError", "deprecated"))

    def test_every_esipa_value_is_reached_or_named_without_a_row(self) -> None:
        for esipa_function, names in ESIPA_INTEGERS.items():
            with self.subTest(esipa_function=esipa_function):
                reached = {
                    row.esipa for function, rows in codes.SPECIFIC_STATUS.items()
                    if codes.ESIPA_FUNCTION[function] == esipa_function
                    for row in rows if row.esipa is not None
                }
                listed = {value for name, value in codes.ESIPA_VALUE_WITHOUT_ROW if name == esipa_function}
                self.assertEqual(reached | listed, set(names))
                self.assertFalse(reached & listed)
        self.assertLessEqual({name for name, _value in codes.ESIPA_VALUE_WITHOUT_ROW}, set(ESIPA_INTEGERS))
        self.assertTrue(all(reason.strip() for reason in codes.ESIPA_VALUE_WITHOUT_ROW.values()))
        # eventIdUnknown is reached through the SM-DS table only.
        self.assertEqual([row for row in _all_rows() if row.esipa == 56 and row.function != "common"],
                         [row for row in codes.ES11_AUTHENTICATE_CLIENT_STATUS if row.esipa == 56])


class Lookup(unittest.TestCase):
    def test_matching_id_refused_is_matching_id_refused(self) -> None:
        self.assertEqual(codes.esipa_error("AuthenticateClient", "8.2.6", "3.8"), 6)

    def test_every_row_is_answered_by_the_lookup(self) -> None:
        for function in CALLER_FUNCTIONS:
            for subject_code, reason_code, _subject, _reason, value in TABLES[function]:
                with self.subTest(function=function, code=(subject_code, reason_code)):
                    self.assertEqual(codes.esipa_error(function, subject_code, reason_code),
                                     UNDEFINED if value is None else value)

    def test_one_pair_has_a_value_per_function(self) -> None:
        functions = ("AuthenticateClient", "ES11.AuthenticateClient", "GetBoundProfilePackage", "CancelSession")
        self.assertEqual([codes.esipa_error(function, "8.10.1", "3.9") for function in functions], [10, 10, 95, 1])
        self.assertEqual([codes.esipa_error(function, "8.1", "6.1") for function in functions], [5, 5, 1, 2])

    def test_the_sm_ds_rows_take_the_numbers_of_the_esipa_integer(self) -> None:
        # SGP.22 v2.7 §6.6.2.7 numbers Event Record and TransactionId 6 and 7, which ESipa calls
        # matchingIdRefused and eidMismatch.
        self.assertEqual(codes.esipa_error("ES11.AuthenticateClient", "8.9.5", "3.9"), 56)
        self.assertEqual(codes.esipa_error("ES11.AuthenticateClient", "8.10.1", "3.9"), 10)
        self.assertEqual(codes.esipa_error("ES11.AuthenticateClient", "8.11.1", "3.9"), 9)

    def test_an_expired_download_order_is_answered_as_sgp32_v1_3_has_it(self) -> None:
        # SGP.32 v1.2 had it the other way round: no value in AuthenticateClient, 6 in GetBoundProfilePackage.
        self.assertEqual(codes.esipa_error("AuthenticateClient", "8.8.5", "4.10"), 18)
        self.assertEqual(codes.esipa_error("GetBoundProfilePackage", "8.8.5", "4.10"), UNDEFINED)

    def test_common_rows_and_pairs_no_table_names_give_undefined_error(self) -> None:
        for function in CALLER_FUNCTIONS:
            with self.subTest(function=function):
                for subject_code, reason_code, subject, _reason, _value in TABLES["common"]:
                    self.assertEqual(codes.esipa_error(function, subject_code, reason_code), UNDEFINED)
                    self.assertEqual(codes.status_row(function, subject_code, reason_code).subject, subject)
                self.assertEqual(codes.esipa_error(function, "9.9.9", "9.9"), UNDEFINED)
                self.assertIsNone(codes.status_row(function, "9.9.9", "9.9"))
        # A row of another function's table is no row of this one.
        self.assertEqual(codes.esipa_error("CancelSession", "8.2.6", "3.8"), UNDEFINED)
        self.assertEqual(codes.esipa_error("AuthenticateClient", "8.9.5", "3.9"), UNDEFINED)
        self.assertEqual(codes.esipa_error("InitiateAuthentication", "8.9.1", "3.8"), UNDEFINED)

    def test_names_and_codes_it_does_not_know_give_undefined_error(self) -> None:
        self.assertEqual(codes.esipa_error("common", "1.2", "4.2"), UNDEFINED)
        self.assertEqual(codes.esipa_error("HandleNotification", "8.10.1", "3.9"), UNDEFINED)
        self.assertEqual(codes.esipa_error("authenticateClient", "8.2.6", "3.8"), UNDEFINED)
        self.assertEqual(codes.esipa_error("", "8.2.6", "3.8"), UNDEFINED)
        self.assertEqual(codes.esipa_error("AuthenticateClient", "", ""), UNDEFINED)
        self.assertEqual(codes.esipa_error("AuthenticateClient", "8.2.6", ""), UNDEFINED)
        self.assertEqual(codes.esipa_error("AuthenticateClient", "8.2.6", "3.8.0"), UNDEFINED)

    def test_whitespace_around_the_codes_is_stripped(self) -> None:
        self.assertEqual(codes.esipa_error("AuthenticateClient", " 8.2.6 ", "\t3.8\n"), 6)
        self.assertEqual(codes.esipa_error("ES11.AuthenticateClient", "8.9.5\r\n", " 3.9"), 56)
        row = codes.status_row("CancelSession", "8.10.1 ", " 3.9")
        self.assertIsNotNone(row)
        self.assertEqual(row.esipa, 1)

    def test_the_names_the_relay_passes_each_have_a_table(self) -> None:
        self.assertEqual(set(codes.FUNCTIONS), set(CALLER_FUNCTIONS))
        self.assertEqual(set(codes.SPECIFIC_STATUS), set(CALLER_FUNCTIONS))
        for function in CALLER_FUNCTIONS:
            with self.subTest(function=function):
                valued = [row for row in codes.SPECIFIC_STATUS[function] if row.esipa is not None]
                self.assertTrue(valued)
                first = valued[0]
                self.assertEqual(codes.esipa_error(function, first.subject_code, first.reason_code), first.esipa)
        # Every name the relay hands to _esipa_failure is one of them, so a misspelt name cannot
        # turn every answer into undefinedError unseen.
        passed = {
            name
            for line in RELAY.read_text(encoding="utf-8").splitlines()
            if "_esipa_failure(" in line and "def _esipa_failure" not in line
            for name in re.findall(r'"([^"]+)"', line)
        }
        self.assertLessEqual(passed, set(codes.FUNCTIONS))


# The two ESipa error INTEGERs SGP.32 v1.2 prints otherwise than v1.3 (v1.2 §6.3.2.2, §6.3.2.3);
# initiateAuthenticationErrorEsipa and cancelSessionError are the same in both (§6.3.2.1, §6.3.2.5).
ESIPA_INTEGERS_V1_2: dict[str, dict[int, str]] = {
    "AuthenticateClient": {
        1: "eumCertificateInvalid", 2: "eumCertificateExpired", 3: "euiccCertificateInvalid",
        4: "euiccCertificateExpired", 5: "euiccSignatureInvalid", 6: "matchingIdRefused", 7: "eidMismatch",
        8: "noEligibleProfile", 9: "ciPKUnknown", 10: "invalidTransactionId", 11: "insufficientMemory",
        50: "pprNotAllowed", 56: "eventIdUnknown", 127: "undefinedError",
    },
    "GetBoundProfilePackage": {
        1: "euiccSignatureInvalid", 2: "confirmationCodeMissing", 3: "confirmationCodeRefused",
        4: "confirmationCodeRetriesExceeded", 5: "bppRebindingRefused", 6: "downloadOrderExpired",
        50: "metadataMismatch", 95: "invalidTransactionId", 127: "undefinedError",
    },
}
V1_2 = (1, 2, 0)
V1_3 = (1, 3, 0)


def _integers(version: tuple[int, int, int]) -> dict[str, dict[int, str]]:
    if version == V1_3:
        return ESIPA_INTEGERS
    return {function: ESIPA_INTEGERS_V1_2.get(function, names) for function, names in ESIPA_INTEGERS.items()}


def _info2(*versions: tuple[int, int, int]) -> bytes:
    """An EUICCInfo2 that declares *versions* in iotSpecificInfo [20] iotVersion [0] (SGP.32 v1.3 §5.9.2)."""
    listed = b"".join(esipa.tlv(b"\x04", bytes(version)) for version in versions)
    return esipa.tlv(b"\xBF\x22", esipa.tlv(b"\xB4", esipa.tlv(b"\xA0", listed)))


class _Refused(RuntimeError):
    def __init__(self, subject_code: str, reason_code: str) -> None:
        super().__init__(f"refused {subject_code} / {reason_code}")
        self.subject_code = subject_code
        self.reason_code = reason_code


class VersionValues(unittest.TestCase):
    """An eUICC is answered with the values of the SGP.32 version it declares."""

    def test_the_two_versions_differ_in_two_values_only(self) -> None:
        differing = {
            (function, value)
            for function in ESIPA_INTEGERS
            for value in set(_integers(V1_2)[function]) | set(_integers(V1_3)[function])
            if _integers(V1_2)[function].get(value) != _integers(V1_3)[function].get(value)
        }
        self.assertEqual(differing, {("AuthenticateClient", 18), ("GetBoundProfilePackage", 6)})

    def test_each_row_takes_the_value_its_name_has_in_each_version(self) -> None:
        self.assertEqual(set(codes.VERSION_VALUES),
                         {codes.AUTHENTICATE_CLIENT_ORDER_EXPIRED, codes.BPP_DOWNLOAD_ORDER_EXPIRED})
        for row, by_version in codes.VERSION_VALUES.items():
            for version in (V1_2, V1_3):
                names = _integers(version)[codes.ESIPA_FUNCTION[row.function]]
                named = [value for value, name in names.items() if name == "downloadOrderExpired"]
                with self.subTest(row=(row.function, row.subject_code, row.reason_code), version=version):
                    self.assertEqual(by_version[version], named[0] if named else UNDEFINED)

    def test_an_expired_download_order_by_version(self) -> None:
        cases = {
            ("AuthenticateClient", V1_2): UNDEFINED, ("AuthenticateClient", V1_3): 18,
            ("AuthenticateClient", None): UNDEFINED,
            ("GetBoundProfilePackage", V1_2): 6, ("GetBoundProfilePackage", V1_3): UNDEFINED,
            ("GetBoundProfilePackage", None): UNDEFINED,
        }
        for (function, version), value in cases.items():
            with self.subTest(function=function, version=version):
                self.assertEqual(codes.esipa_error(function, "8.8.5", "4.10", version=version), value)

    def test_every_other_row_is_answered_alike_whatever_the_version(self) -> None:
        for row in _all_rows():
            if row in codes.VERSION_VALUES:
                continue
            for function in ([row.function] if row.function != "common" else list(CALLER_FUNCTIONS)):
                answers = {codes.esipa_error(function, row.subject_code, row.reason_code, version=version)
                           for version in (V1_2, V1_3, None)}
                with self.subTest(function=function, code=(row.subject_code, row.reason_code)):
                    self.assertEqual(len(answers), 1)

    def test_the_newest_declared_version_decides(self) -> None:
        self.assertIsNone(codes.binding_version(()))
        self.assertEqual(codes.binding_version([V1_2]), V1_2)
        self.assertEqual(codes.binding_version([V1_3]), V1_3)
        self.assertEqual(codes.binding_version([V1_2, V1_3]), V1_3)
        self.assertEqual(codes.binding_version([(1, 1, 0)]), V1_2)
        self.assertEqual(codes.binding_version([(1, 4, 0)]), V1_3)
        self.assertEqual(codes.binding_version([(1, 2, 1)]), V1_2)

    def test_the_relay_answers_by_the_euicc_info2_on_record(self) -> None:
        from SCP11.eim_local.engine.indirect import _esipa_failure

        expired = _Refused("8.8.5", "4.10")
        self.assertEqual(_esipa_failure("GetBoundProfilePackage", expired, _info2(V1_2)), 6)
        self.assertEqual(_esipa_failure("GetBoundProfilePackage", expired, _info2(V1_3)), UNDEFINED)
        self.assertEqual(_esipa_failure("GetBoundProfilePackage", expired, b""), UNDEFINED)
        self.assertEqual(_esipa_failure("AuthenticateClient", expired, _info2(V1_2)), UNDEFINED)
        self.assertEqual(_esipa_failure("AuthenticateClient", expired, _info2(V1_2, V1_3)), 18)
        self.assertEqual(_esipa_failure("AuthenticateClient", expired, b"\xBF\x22\x01"), UNDEFINED)
        # A row both versions share is answered alike with or without a version.
        refused = _Refused("8.2.6", "3.8")
        self.assertEqual({_esipa_failure("AuthenticateClient", refused, info) for info in
                          (_info2(V1_2), _info2(V1_3), b"")}, {6})


class LocalSmdsRows(unittest.TestCase):
    """The local SM-DS raises the rows of its own table (SGP.22 v3.1), and the relay answers by them."""

    def test_the_local_sm_ds_rows_reach_the_esipa_values(self) -> None:
        initiate = {
            smds.ADDRESS_REFUSED: 1,
            smds.SECURITY_CONFIGURATION_UNSUPPORTED: 3,
            smds.CERTIFICATE_UNAVAILABLE: UNDEFINED,
        }
        authenticate = {
            smds.CERTIFICATE_VERIFICATION_FAILED: 3,
            smds.CERTIFICATE_EXPIRED: 4,
            smds.EUICC_VERIFICATION_FAILED: 5,
            smds.TRANSACTION_ID_UNKNOWN: 10,
            smds.CI_PUBLIC_KEY_UNKNOWN: 9,
            smds.EVENT_RECORD_UNKNOWN: 56,
            # Rows of the SGP.22 v3.1 table that v2.7 does not have; ESipa has no value for them.
            smds.EUICC_VALUE_HAS_CHANGED: UNDEFINED,
            smds.LPA_VALUE_HAS_CHANGED: UNDEFINED,
            smds.PUSH_SERVICE_UNSUPPORTED: UNDEFINED,
            smds.PUSH_REGISTRATION_UNSUPPORTED: UNDEFINED,
            smds.PUSH_REGISTRATION_INVALID_MATCH: UNDEFINED,
            smds.FUNCTION_UNSUPPORTED: UNDEFINED,
        }
        self.assertEqual(set(initiate), set(smds.INITIATE_AUTHENTICATION_STATUS))
        self.assertEqual(set(authenticate), set(smds.AUTHENTICATE_CLIENT_STATUS))
        for function, expected in (("ES11.InitiateAuthentication", initiate),
                                   ("ES11.AuthenticateClient", authenticate)):
            for status, value in expected.items():
                with self.subTest(function=function, status=status):
                    self.assertEqual(codes.esipa_error(function, status.subject_code, status.reason_code), value)
        for status in smds.COMMON_STATUS:
            with self.subTest(status=status):
                self.assertEqual(
                    codes.esipa_error("ES11.AuthenticateClient", status.subject_code, status.reason_code), UNDEFINED)


if __name__ == "__main__":
    unittest.main()
