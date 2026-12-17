# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The ESipa error an ES9+' or ES11' status code is answered with in the eIM's indirect download.

SGP.32 v1.3 has the eIM return the error of its ES9+' or ES11' call to the IPA as the same error
(§5.14.1, §5.14.2, §5.14.3 and §5.14.8), and in the ASN.1 binding that error is a value of the
ESipa function's error INTEGER (§6.3.2.1, §6.3.2.2, §6.3.2.3, §6.3.2.5). The tables below are the
specific status codes of SGP.22 v2.7, the version SGP.32 v1.3 cites, and the common ones of
SGP.02 v4.3, the version SGP.22 v2.7 cites. A row carries the INTEGER value of its own name, the
way SGP.22 v2.7 §6.6.2 names the same errors in the ES9+ binding; a row without one is answered
undefinedError and is listed in ``NO_ESIPA_VALUE`` with the reason, and the values no row reaches
are listed in ``ESIPA_VALUE_WITHOUT_ROW``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from SCP11.shared import esipa_download as esipa

# SGP.32 v1.2, which cites SGP.22 v2.5, answers an expired download order (8.8.5 / 4.10) the other
# way round: its authenticateClientErrorEsipa has no downloadOrderExpired(18) (§6.3.2.2), and its
# getBoundProfilePackageErrorEsipa names value 6 downloadOrderExpired where v1.3 keeps 6 as
# deprecated (§6.3.2.3), the same change SGP.22 made between v2.5 and v2.7 (§6.6.2.2, §6.6.2.3).
# Those two values are the only ones the four ESipa error INTEGERs of the two versions do not share
# (§6.3.2.1-§6.3.2.3 and §6.3.2.5 of each); ``VERSION_VALUES`` answers them by the version the eUICC
# declares, and the tables below carry the values of v1.3. Unchanged between the two besides: the
# eIM's own additions (v1.2 Tables 9a, 11a, 13a are v1.3 Tables 13a, 15a, 17a) and the status code
# tables, except that SGP.22 v2.5 Table 43 has no Activation Code Retrieval rows.
SGP32_V1_2 = (1, 2, 0)
SGP32_V1_3 = (1, 3, 0)

INITIATE_AUTHENTICATION = "InitiateAuthentication"
AUTHENTICATE_CLIENT = "AuthenticateClient"
GET_BOUND_PROFILE_PACKAGE = "GetBoundProfilePackage"
CANCEL_SESSION = "CancelSession"
ES11_INITIATE_AUTHENTICATION = "ES11.InitiateAuthentication"
ES11_AUTHENTICATE_CLIENT = "ES11.AuthenticateClient"
COMMON = "common"
FUNCTIONS = (INITIATE_AUTHENTICATION, ES11_INITIATE_AUTHENTICATION, AUTHENTICATE_CLIENT,
             ES11_AUTHENTICATE_CLIENT, GET_BOUND_PROFILE_PACKAGE, CANCEL_SESSION)

# The ESipa function each one is answered in: ESipa.InitiateAuthentication and
# ESipa.AuthenticateClient call ES9+' or ES11' (SGP.32 v1.3 §5.14.1, §5.14.3).
ESIPA_FUNCTION: dict[str, str] = {
    INITIATE_AUTHENTICATION: INITIATE_AUTHENTICATION,
    ES11_INITIATE_AUTHENTICATION: INITIATE_AUTHENTICATION,
    AUTHENTICATE_CLIENT: AUTHENTICATE_CLIENT,
    ES11_AUTHENTICATE_CLIENT: AUTHENTICATE_CLIENT,
    GET_BOUND_PROFILE_PACKAGE: GET_BOUND_PROFILE_PACKAGE,
    CANCEL_SESSION: CANCEL_SESSION,
}
# The values of each ESipa error INTEGER by name (SGP.32 v1.3 §6.3.2.1-§6.3.2.3, §6.3.2.5).
ESIPA_ERRORS: dict[str, dict[int, str]] = {
    INITIATE_AUTHENTICATION: esipa.INITIATE_AUTHENTICATION_ERRORS,
    AUTHENTICATE_CLIENT: esipa.AUTHENTICATE_CLIENT_ERRORS,
    GET_BOUND_PROFILE_PACKAGE: esipa.GET_BOUND_PROFILE_PACKAGE_ERRORS,
    CANCEL_SESSION: esipa.CANCEL_SESSION_ERRORS,
}
UNDEFINED_ERROR = esipa.UNDEFINED_ERROR


@dataclass(frozen=True)
class StatusRow:
    """One row of a status code table and the value of the ESipa error INTEGER it is answered with.

    ``esipa`` is None when the INTEGER has no value of its own for the row; such a row is answered
    undefinedError (127).
    """

    function: str
    subject_code: str
    reason_code: str
    subject: str
    reason: str
    esipa: int | None


def _row(function: str, subject_code: str, reason_code: str, subject: str, reason: str,
         esipa_name: str = "") -> StatusRow:
    """A row of *function*'s table; *esipa_name* names its value in the ESipa error INTEGER."""
    if not esipa_name:
        return StatusRow(function, subject_code, reason_code, subject, reason, None)
    names = ESIPA_ERRORS[ESIPA_FUNCTION[function]]
    for value, name in names.items():
        if name == esipa_name:
            return StatusRow(function, subject_code, reason_code, subject, reason, value)
    raise ValueError(f"{esipa_name} is no value of the ESipa.{ESIPA_FUNCTION[function]} error INTEGER")


# ES9+.InitiateAuthentication, SGP.22 v2.7 §5.6.1 Table 37. The order of the rows is not the order
# of the INTEGER: Security configuration is ciPKIdNotSupported(3).
SMDP_CERTIFICATE_UNAVAILABLE = _row(
    INITIATE_AUTHENTICATION, "8.8.4", "3.7", "SM-DP+ Certificate", "Unavailable")
INITIATE_AUTHENTICATION_STATUS = (
    _row(INITIATE_AUTHENTICATION, "8.8.1", "3.8", "SM-DP+ Address", "Refused", "invalidDpAddress"),
    _row(INITIATE_AUTHENTICATION, "8.8.2", "3.1", "Security configuration", "Unsupported",
         "ciPKIdNotSupported"),
    _row(INITIATE_AUTHENTICATION, "8.8.3", "3.1", "Specification Version Number", "Unsupported",
         "euiccVersionNotSupportedByDp"),
    SMDP_CERTIFICATE_UNAVAILABLE,
)

# ES11.InitiateAuthentication, SGP.22 v2.7 §5.8.1 Table 48a. The ES11 binding answers with the
# INTEGER of ES9+.InitiateAuthentication (§6.6.2.6), so the SM-DS rows take its Dp-named values.
SMDS_CERTIFICATE_UNAVAILABLE = _row(
    ES11_INITIATE_AUTHENTICATION, "8.9.4", "3.7", "SM-DS Certificate", "Unavailable")
ES11_INITIATE_AUTHENTICATION_STATUS = (
    _row(ES11_INITIATE_AUTHENTICATION, "8.9.1", "3.8", "SM-DS Address", "Refused", "invalidDpAddress"),
    _row(ES11_INITIATE_AUTHENTICATION, "8.9.2", "3.1", "Security configuration", "Unsupported",
         "ciPKIdNotSupported"),
    _row(ES11_INITIATE_AUTHENTICATION, "8.9.3", "3.1", "Specification Version Number", "Unsupported",
         "euiccVersionNotSupportedByDp"),
    SMDS_CERTIFICATE_UNAVAILABLE,
)

# ES9+.AuthenticateClient, SGP.22 v2.7 §5.6.3 Table 43. EID - Refused and Profile Type - Stopped on
# warning take their value by the Description column ("EID doesn't match the expected value", "No
# eligible Profile for this eUICC/Device"). The last four rows are those of the Activation Code
# Retrieval (§3.1.7).
PROFILE_NOT_RELEASED = _row(AUTHENTICATE_CLIENT, "8.2", "1.2", "Profile", "Not allowed")
DOWNLOAD_ORDER_RETRIES_EXCEEDED = _row(
    AUTHENTICATE_CLIENT, "8.8.5", "6.4", "Download order", "Maximum number of retries exceeded")
ACR_NOT_ALLOWED = _row(AUTHENTICATE_CLIENT, "8.2.9", "1.2", "Profile Metadata", "Not Allowed")
PROFILE_ICCID_NOT_ALLOWED = _row(AUTHENTICATE_CLIENT, "8.2.1", "1.2", "Profile ICCID", "Not Allowed")
ACR_RETRIEVALS_EXCEEDED = _row(
    AUTHENTICATE_CLIENT, "8.2.1", "6.4", "Profile ICCID", "Maximum number of attempts exceeded")
ACR_RETRY_ATTEMPTS_EXCEEDED = _row(
    AUTHENTICATE_CLIENT, "8.2.9", "6.4", "Profile Metadata", "Maximum number of attempts exceeded")
# downloadOrderExpired(18) is new in SGP.32 v1.3; v1.2 has no value for this row (VERSION_VALUES).
AUTHENTICATE_CLIENT_ORDER_EXPIRED = _row(
    AUTHENTICATE_CLIENT, "8.8.5", "4.10", "Download order", "Time to Live Expired", "downloadOrderExpired")
AUTHENTICATE_CLIENT_STATUS = (
    _row(AUTHENTICATE_CLIENT, "8.1.2", "6.1", "EUM Certificate", "Verification Failed",
         "eumCertificateInvalid"),
    _row(AUTHENTICATE_CLIENT, "8.1.2", "6.3", "EUM Certificate", "Expired", "eumCertificateExpired"),
    _row(AUTHENTICATE_CLIENT, "8.1.3", "6.1", "eUICC Certificate", "Verification Failed",
         "euiccCertificateInvalid"),
    _row(AUTHENTICATE_CLIENT, "8.1.3", "6.3", "eUICC Certificate", "Expired", "euiccCertificateExpired"),
    _row(AUTHENTICATE_CLIENT, "8.1", "6.1", "eUICC", "Verification Failed", "euiccSignatureInvalid"),
    _row(AUTHENTICATE_CLIENT, "8.1", "4.8", "eUICC", "Insufficient Memory", "insufficientMemory"),
    _row(AUTHENTICATE_CLIENT, "8.11.1", "3.9", "CI Public Key", "Unknown", "ciPKUnknown"),
    PROFILE_NOT_RELEASED,
    _row(AUTHENTICATE_CLIENT, "8.10.1", "3.9", "TransactionId", "Unknown", "invalidTransactionId"),
    _row(AUTHENTICATE_CLIENT, "8.2.6", "3.8", "MatchingID", "Refused", "matchingIdRefused"),
    _row(AUTHENTICATE_CLIENT, "8.1.1", "3.8", "EID", "Refused", "eidMismatch"),
    _row(AUTHENTICATE_CLIENT, "8.2.5", "4.3", "Profile Type", "Stopped on warning", "noEligibleProfile"),
    AUTHENTICATE_CLIENT_ORDER_EXPIRED,
    DOWNLOAD_ORDER_RETRIES_EXCEEDED,
    ACR_NOT_ALLOWED,
    PROFILE_ICCID_NOT_ALLOWED,
    ACR_RETRIEVALS_EXCEEDED,
    ACR_RETRY_ATTEMPTS_EXCEEDED,
)

# ES11.AuthenticateClient, SGP.22 v2.7 §5.8.2 Table 52. ESipa.AuthenticateClient returns an
# ES11'.AuthenticateClient error to the IPA as well (SGP.32 v1.3 §5.14.3), in the numbers of its
# own INTEGER: Event Record - Unknown is eventIdUnknown(56) there, where the SM-DS's binding
# (SGP.22 v2.7 §6.6.2.7) has 6, which ESipa calls matchingIdRefused.
ES11_AUTHENTICATE_CLIENT_STATUS = (
    _row(ES11_AUTHENTICATE_CLIENT, "8.1.2", "6.1", "EUM Certificate", "Verification Failed",
         "eumCertificateInvalid"),
    _row(ES11_AUTHENTICATE_CLIENT, "8.1.2", "6.3", "EUM Certificate", "Expired", "eumCertificateExpired"),
    _row(ES11_AUTHENTICATE_CLIENT, "8.1.3", "6.1", "eUICC Certificate", "Verification Failed",
         "euiccCertificateInvalid"),
    _row(ES11_AUTHENTICATE_CLIENT, "8.1.3", "6.3", "eUICC Certificate", "Expired",
         "euiccCertificateExpired"),
    _row(ES11_AUTHENTICATE_CLIENT, "8.1", "6.1", "eUICC", "Verification Failed", "euiccSignatureInvalid"),
    _row(ES11_AUTHENTICATE_CLIENT, "8.10.1", "3.9", "TransactionId", "Unknown", "invalidTransactionId"),
    _row(ES11_AUTHENTICATE_CLIENT, "8.11.1", "3.9", "CI Public Key", "Unknown", "ciPKUnknown"),
    _row(ES11_AUTHENTICATE_CLIENT, "8.9.5", "3.9", "Event Record", "Unknown", "eventIdUnknown"),
)

# ES9+.GetBoundProfilePackage, SGP.22 v2.7 §5.6.2 Table 40. Profile - Unavailable takes
# bppRebindingRefused by the Description column ("BPP is not available for a new binding").
BPP_DOWNLOAD_ORDER_EXPIRED = _row(
    GET_BOUND_PROFILE_PACKAGE, "8.8.5", "4.10", "Download order", "Time to Live Expired")
GET_BOUND_PROFILE_PACKAGE_STATUS = (
    _row(GET_BOUND_PROFILE_PACKAGE, "8.1", "6.1", "eUICC", "Verification Failed", "euiccSignatureInvalid"),
    _row(GET_BOUND_PROFILE_PACKAGE, "8.2", "3.7", "Profile", "Unavailable", "bppRebindingRefused"),
    _row(GET_BOUND_PROFILE_PACKAGE, "8.10.1", "3.9", "TransactionId", "Unknown", "invalidTransactionId"),
    _row(GET_BOUND_PROFILE_PACKAGE, "8.2.7", "2.2", "Confirmation Code", "Mandatory Element Missing",
         "confirmationCodeMissing"),
    _row(GET_BOUND_PROFILE_PACKAGE, "8.2.7", "3.8", "Confirmation Code", "Refused",
         "confirmationCodeRefused"),
    _row(GET_BOUND_PROFILE_PACKAGE, "8.2.7", "6.4", "Confirmation Code", "Maximum number of retries exceeded",
         "confirmationCodeRetriesExceeded"),
    BPP_DOWNLOAD_ORDER_EXPIRED,
)

# ES9+.CancelSession, SGP.22 v2.7 §5.6.5 Table 46. The eIM forwards the status of
# ES9+'.CancelSession as that of ESipa.CancelSession (SGP.32 v1.3 §5.14.8).
SMDP_OID_INVALID = _row(CANCEL_SESSION, "8.8", "3.10", "SM-DP+", "Invalid Association")
CANCEL_SESSION_STATUS = (
    _row(CANCEL_SESSION, "8.10.1", "3.9", "TransactionId", "Unknown", "invalidTransactionId"),
    _row(CANCEL_SESSION, "8.1", "6.1", "eUICC", "Verification Failed", "euiccSignatureInvalid"),
    SMDP_OID_INVALID,
)

# The common status codes any function may answer, which SGP.22 v2.7 §5.2.6.3 takes from
# SGP.02 v4.3 §5.1.6.4 Table 117. Table 118 beside it is the 'Expired' execution status of a
# function with a Validity Period, which SGP.22 v2.7 §5.2.4 leaves out of the Functions Input Header.
FUNCTION_REQUESTER_UNKNOWN = _row(
    COMMON, "1.1", "1.1", "Function requester", "Unknown (Identification or Authentication)")
FUNCTION_REQUESTER_NOT_ALLOWED = _row(COMMON, "1.1", "1.2", "Function requester", "Not allowed (authorisation)")
EXECUTION_ERROR = _row(COMMON, "1.2", "4.2", "Function provider", "Execution error")
FUNCTION_PROVIDER_BUSY = _row(COMMON, "1.2", "4.4", "Function provider", "Busy")
VALIDITY_PERIOD_REFUSED = _row(COMMON, "1.2.1", "3.8", "Validity period", "Refused")
FUNCTION_INVALID = _row(COMMON, "1.6", "2.1", "Function", "Invalid")
MANDATORY_ELEMENT_MISSING = _row(COMMON, "1.6", "2.2", "Function", "Mandatory Element Missing")
CONDITIONAL_ELEMENT_MISSING = _row(COMMON, "1.6", "2.3", "Function", "Conditional Element Missing")
COMMON_STATUS = (
    FUNCTION_REQUESTER_UNKNOWN, FUNCTION_REQUESTER_NOT_ALLOWED, EXECUTION_ERROR, FUNCTION_PROVIDER_BUSY,
    VALIDITY_PERIOD_REFUSED, FUNCTION_INVALID, MANDATORY_ELEMENT_MISSING, CONDITIONAL_ELEMENT_MISSING,
)

# The specific table of each function; the common rows apply to every one of them.
SPECIFIC_STATUS: dict[str, tuple[StatusRow, ...]] = {
    INITIATE_AUTHENTICATION: INITIATE_AUTHENTICATION_STATUS,
    ES11_INITIATE_AUTHENTICATION: ES11_INITIATE_AUTHENTICATION_STATUS,
    AUTHENTICATE_CLIENT: AUTHENTICATE_CLIENT_STATUS,
    ES11_AUTHENTICATE_CLIENT: ES11_AUTHENTICATE_CLIENT_STATUS,
    GET_BOUND_PROFILE_PACKAGE: GET_BOUND_PROFILE_PACKAGE_STATUS,
    CANCEL_SESSION: CANCEL_SESSION_STATUS,
}

_NO_ACR = ("an Activation Code Retrieval row (SGP.22 v2.7 §3.1.7): the ESipa INTEGER has no value for "
           "it, and SGP.22 v2.5 Table 43, which SGP.32 v1.2 cites, has no such row")
_NOT_RELEVANT = ("no ESipa error INTEGER has a value for it, and SGP.22 v3.1 §6.6.1.1 calls it not "
                 "relevant for ES9+ and ES11")

# Rows the ESipa error INTEGER of their function has no value of its own for, each with the reason.
# esipa_error() answers them undefinedError (127).
NO_ESIPA_VALUE: dict[StatusRow, str] = {
    SMDP_CERTIFICATE_UNAVAILABLE: "no value names a missing CERT.DPauth.ECDSA; ciPKIdNotSupported is the "
                                  "Security configuration row's (8.8.2), and SGP.22 v2.7 §6.6.2.1 has no "
                                  "value for this row either",
    SMDS_CERTIFICATE_UNAVAILABLE: "no value names a missing CERT.DSauth.ECDSA; ciPKIdNotSupported is the "
                                  "Security configuration row's (8.9.2)",
    PROFILE_NOT_RELEASED: "no value names a Profile that is not released (nor does SGP.22 v2.7 §6.6.2.2)",
    DOWNLOAD_ORDER_RETRIES_EXCEEDED: "no value names exhausted download retries; downloadOrderExpired is the "
                                     "Time to Live Expired row's",
    ACR_NOT_ALLOWED: _NO_ACR,
    PROFILE_ICCID_NOT_ALLOWED: _NO_ACR,
    ACR_RETRIEVALS_EXCEEDED: _NO_ACR,
    ACR_RETRY_ATTEMPTS_EXCEEDED: _NO_ACR,
    BPP_DOWNLOAD_ORDER_EXPIRED: "SGP.32 v1.3 §6.3.2.3 keeps value 6 as deprecated(6), 'no longer used', as "
                                "SGP.22 v2.7 §6.6.2.3 does; SGP.32 v1.2 §6.3.2.3 named 6 "
                                "downloadOrderExpired, the value an eUICC of v1.2 is answered with "
                                "(VERSION_VALUES)",
    SMDP_OID_INVALID: "cancelSessionError has no value for an SM-DP+ OID that does not match "
                      "(nor does SGP.22 v2.7 §6.6.2.5)",
    FUNCTION_REQUESTER_UNKNOWN: _NOT_RELEVANT,
    FUNCTION_REQUESTER_NOT_ALLOWED: _NOT_RELEVANT,
    EXECUTION_ERROR: "answered undefinedError(127), the catch-all every ESipa error INTEGER ends with, "
                     "which names no status code; SGP.22 v2.7 maps no common status code into its "
                     "binding, and v3.1 §6.6.1.1 maps this one to undefinedError",
    FUNCTION_PROVIDER_BUSY: "no ESipa error INTEGER has functionProviderBusy, which SGP.22 v3.1 §6.6.1.1 "
                            "gives the value 126 in its own binding",
    VALIDITY_PERIOD_REFUSED: "SGP.22 v2.7 §5.2.4 leaves the Validity Period out of the Functions Input "
                             "Header; " + _NOT_RELEVANT,
    FUNCTION_INVALID: "no ESipa error INTEGER has invalidInputData, which SGP.22 v3.1 §6.6.1.1 gives "
                      "the value 124 in its own binding",
    MANDATORY_ELEMENT_MISSING: "no ESipa error INTEGER has missingInputData, which SGP.22 v3.1 §6.6.1.1 "
                               "gives the value 125 in its own binding",
    CONDITIONAL_ELEMENT_MISSING: "no ESipa error INTEGER has missingInputData, which SGP.22 v3.1 §6.6.1.1 "
                                 "gives the value 125 in its own binding",
}

# Values of the ESipa error INTEGERs no row above is answered with, by ESipa function, each with
# the reason. The values 50 to 52 answer checks of the eIM's own, whose status codes SGP.32 v1.3
# adds to the function (Tables 13a, 15a, 17a); no SM-DP+ or SM-DS answers with those codes.
ESIPA_VALUE_WITHOUT_ROW: dict[tuple[str, int], str] = {
    (INITIATE_AUTHENTICATION, 50): "smdpAddressMismatch is the eIM's own check (SGP.32 v1.3 §5.14.1 "
                                   "Table 13a: 8.8.1 / 3.10)",
    (INITIATE_AUTHENTICATION, 51): "smdpOidMismatch is the eIM's own check (SGP.32 v1.3 §5.14.1 "
                                   "Table 13a: 8.8 / 3.10)",
    (INITIATE_AUTHENTICATION, 52): "invalidEimTransactionId is the eIM's own check (SGP.32 v1.3 §5.14.1 "
                                   "Table 13a: 8.31.2 / 3.10)",
    (INITIATE_AUTHENTICATION, UNDEFINED_ERROR): "the answer for a row without a value and for a pair "
                                                "no table names",
    (AUTHENTICATE_CLIENT, 50): "pprNotAllowed is the eIM's own check (SGP.32 v1.3 §5.14.3 Table 17a: "
                               "8.2.8 / 1.2)",
    (AUTHENTICATE_CLIENT, UNDEFINED_ERROR): "the answer for a row without a value and for a pair no "
                                            "table names",
    (GET_BOUND_PROFILE_PACKAGE, 6): "deprecated(6): 'this value is no longer used' (SGP.32 v1.3 §6.3.2.3); "
                                    "an eUICC of v1.2 is answered with it for the expired download order",
    (GET_BOUND_PROFILE_PACKAGE, 50): "metadataMismatch is the eIM's own check (SGP.32 v1.3 §5.14.2 "
                                     "Table 15a: 8.2.9 / 3.11)",
    (GET_BOUND_PROFILE_PACKAGE, UNDEFINED_ERROR): "the answer for a row without a value and for a pair "
                                                  "no table names",
    (CANCEL_SESSION, UNDEFINED_ERROR): "the answer for a row without a value and for a pair no table "
                                       "names",
}

# The rows the two versions answer with different values, and the value of each version. An eUICC
# that declares no version is answered undefinedError (127), the one value both versions name alike
# for these rows.
VERSION_VALUES: dict[StatusRow, dict[tuple[int, int, int], int]] = {
    AUTHENTICATE_CLIENT_ORDER_EXPIRED: {SGP32_V1_2: UNDEFINED_ERROR, SGP32_V1_3: 18},
    BPP_DOWNLOAD_ORDER_EXPIRED: {SGP32_V1_2: 6, SGP32_V1_3: UNDEFINED_ERROR},
}

_LOOKUP: dict[str, dict[tuple[str, str], StatusRow]] = {
    function: {(row.subject_code, row.reason_code): row for row in (*COMMON_STATUS, *rows)}
    for function, rows in SPECIFIC_STATUS.items()
}


def status_row(function: str, subject_code: str, reason_code: str) -> StatusRow | None:
    """The row of *function*'s table, or of the common one, for the code pair; None when none names it."""
    return _LOOKUP.get(function, {}).get((str(subject_code).strip(), str(reason_code).strip()))


def binding_version(iot_versions: Iterable[tuple[int, ...]]) -> tuple[int, int, int] | None:
    """The SGP.32 version whose ESipa error values an eUICC is answered with; None when it declares none.

    *iot_versions* is the iotVersion list of its EUICCInfo2 (``SCP03.logic.euicc_info2.declared_iot_versions``).
    The newest one decides: v1.3 and later read as v1.3, anything before as v1.2, the oldest version the
    specification library holds.
    """
    declared = [tuple(version) for version in iot_versions]
    if len(declared) == 0:
        return None
    return SGP32_V1_3 if max(declared) >= SGP32_V1_3 else SGP32_V1_2


def esipa_error(
    function: str,
    subject_code: str,
    reason_code: str,
    *,
    version: tuple[int, int, int] | None = SGP32_V1_3,
) -> int:
    """The ESipa error value for an ES9+' / ES11' status code of *function*; undefinedError (127) for a row
    whose ESipa INTEGER has no value of its own and for a pair no table names.

    *version* is the SGP.32 version of the eUICC (``binding_version``); it decides the rows of
    ``VERSION_VALUES``, and None, a version not known, answers those undefinedError.
    """
    row = status_row(function, subject_code, reason_code)
    if row is None:
        return UNDEFINED_ERROR
    by_version = VERSION_VALUES.get(row)
    if by_version is not None:
        return UNDEFINED_ERROR if version is None else by_version.get(version, UNDEFINED_ERROR)
    if row.esipa is None:
        return UNDEFINED_ERROR
    return row.esipa
