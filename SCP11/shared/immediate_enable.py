# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""ES10b.ImmediateEnable: the request, the reading of its answer, and when the eUICC can grant it.

GSMA SGP.32 v1.2 §5.9.15 defines ImmediateEnableRequest 'BF5A' { refreshFlag BOOLEAN } and
ImmediateEnableResponse 'BF5A' { immediateEnableResult [0] INTEGER }; the module uses
AUTOMATIC TAGS, so refreshFlag is '80' as well. The eUICC grants the immediate enabling at
ES10b.AuthenticateServer only when the MatchingID is missing in CtxParams1 and the server's
OID and FQDN match its default SM-DP+ data (§5.9.6). SGP.22 v2.7 §3.1.3 leaves the MatchingID
out exactly when the Default SM-DP+ is used, so ``matching_id_missing`` reads, from the
AuthenticateServerRequest that went to the card, whether a grant was possible at all.
"""

from __future__ import annotations

from SCP11.shared.ber_tlv import read_ber_tlv, read_single_ber_tlv
from SCP11.shared.esipa_download import tlv
from SCP11.shared.gsma_error_codes import SGP32_IMMEDIATE_ENABLE_RESULT, describe_sgp32_immediate_enable_result

IMMEDIATE_ENABLE_TAG = b"\xBF\x5A"
AUTHENTICATE_SERVER_TAG = b"\xBF\x38"
RESULT_OK = 0
RESULTS = SGP32_IMMEDIATE_ENABLE_RESULT


def build_request(*, refresh: bool) -> bytes:
    """ImmediateEnableRequest with refreshFlag TRUE or FALSE."""
    return tlv(IMMEDIATE_ENABLE_TAG, tlv(b"\x80", b"\xFF" if refresh else b"\x00"))


def read_result(response: bytes) -> int:
    """The immediateEnableResult of an ImmediateEnableResponse.

    Raises ValueError for an answer that is no ImmediateEnableResponse or holds no result.
    A value outside the five of §5.9.15 is returned as it is; ``describe`` names it unknown.
    """
    try:
        tag, value, _raw = read_single_ber_tlv(bytes(response or b""))
        if tag != IMMEDIATE_ENABLE_TAG:
            raise ValueError(f"tag {tag.hex().upper()} is not ImmediateEnableResponse 'BF5A'")
        offset = 0
        while offset < len(value):
            member_tag, member_value, _member_raw, offset = read_ber_tlv(value, offset)
            if member_tag == b"\x80":
                if len(member_value) == 0 or len(member_value) > 4:
                    raise ValueError(f"immediateEnableResult of {len(member_value)} octets")
                return int.from_bytes(member_value, "big", signed=True)
    except (ValueError, IndexError) as error:
        raise ValueError(f"ImmediateEnable answer does not decode: {error}") from error
    raise ValueError("ImmediateEnable answer carries no immediateEnableResult '80'.")


def describe(code: int) -> str:
    """The result's name and value, e.g. ``noSessionContext(4)``."""
    return describe_sgp32_immediate_enable_result(int(code))


def matching_id_missing(authenticate_server_request: bytes) -> bool:
    """Whether the CtxParams1 of an AuthenticateServerRequest carries no matchingId.

    AuthenticateServerRequest 'BF38' is { serverSigned1, serverSignature1, euiccCiPKIdToBeUsed,
    serverCertificate, ctxParams1 } (SGP.22 v2.7 §5.7.13); later versions add members after
    ctxParams1. Its fifth member, ctxParams1, is the CHOICE ctxParamsForCommonAuthentication
    'A0', whose optional matchingId is '80'. Raises ValueError for bytes that are no such request.
    """
    try:
        tag, value, _raw = read_single_ber_tlv(bytes(authenticate_server_request or b""))
        if tag != AUTHENTICATE_SERVER_TAG:
            raise ValueError(f"tag {tag.hex().upper()} is not AuthenticateServerRequest 'BF38'")
        members: list[tuple[bytes, bytes]] = []
        offset = 0
        while offset < len(value) and len(members) < 5:
            member_tag, member_value, _member_raw, offset = read_ber_tlv(value, offset)
            members.append((member_tag, member_value))
        if len(members) < 5 or members[4][0] != b"\xA0":
            raise ValueError("no ctxParamsForCommonAuthentication 'A0' as the fifth member")
        context = members[4][1]
        offset = 0
        while offset < len(context):
            member_tag, _member_value, _member_raw, offset = read_ber_tlv(context, offset)
            if member_tag == b"\x80":
                return False
    except (ValueError, IndexError) as error:
        raise ValueError(f"AuthenticateServerRequest does not decode: {error}") from error
    return True
