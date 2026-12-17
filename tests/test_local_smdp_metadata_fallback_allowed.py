# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The Local SM-DP+'s Profile Metadata carries the SGP.32 v1.3 members: fallbackAllowed, ecallIndication.

SGP.32 v1.3 §5.5 (p.118-119) adds to ES8+.StoreMetadata, after the SGP.22
members, ``ecallIndication [123] BOOLEAN OPTIONAL -- Tag '9F7B'``,
``fallbackAllowed [103] BOOLEAN OPTIONAL -- Tag '9F67'`` and
``iotSpecificMetadata [100]`` (no data object defined, not written). §4.4
(p.108-109): only a Profile whose fallbackAllowed is TRUE can be given the
fallbackAttribute, so without the member every setFallbackAttribute is answered
fallbackNotAllowed. ES6.UpdateMetadata (§5.4.2, p.117) adds fallbackAllowed only.

pySim's RSP module stops at the SGP.22 members, so the codec appends them; the
LOAD-PROFILE path builds its request with pySim's ProfileMetadata, whose every
use (AuthenticateClient's profileMetadata, the BSP MAC chain, the BPP's '88'
segment) asks the same object, and is tested on those bytes.
"""

from __future__ import annotations

import contextlib
import io
import unittest
from unittest import mock

from SCP11.local_access.metadata_codec import (
    SGP32_NOT_SUPPORTED_STORE_METADATA_MEMBERS,
    SGP32_STORE_METADATA_BOOLEANS,
    SGP32_UPDATE_METADATA_BOOLEANS,
    encode_store_metadata_request,
    encode_update_metadata_request,
)
from SCP11.local_access.session import LocalIsdrSession
from SCP11.shared.ber_tlv import read_ber_tlv, read_single_ber_tlv
from SIMCARD.sgp import SgpLogic

ICCID = "89882110000000000173"


def _members(encoded: bytes) -> list[tuple[str, bytes]]:
    """The (tag, value) members of one DER SEQUENCE, in order."""
    _tag, value, _raw = read_single_ber_tlv(encoded)
    out: list[tuple[str, bytes]] = []
    offset = 0
    while offset < len(value):
        tag, member, _raw_member, offset = read_ber_tlv(value, offset)
        out.append((tag.hex().upper(), bytes(member)))
    return out


def _document(**profile: object) -> dict:
    return {"profile": {"iccid": ICCID, "name": "Test profile", "profile_class": "OPERATIONAL", **profile},
            "operator": {"name": "Test operator"}}


class TableTests(unittest.TestCase):
    def test_the_members_of_sgp32_section_5_5_are_written_or_named_as_not_supported(self) -> None:
        # SGP.32 v1.3 §5.5, p.119: the members after serviceSpecificDataNotStoredInEuicc, in order.
        clause = [("ecallIndication", "9F7B"), ("fallbackAllowed", "9F67"), ("iotSpecificMetadata", "BF64")]
        written = [(member, tag.hex().upper()) for _key, tag, member in SGP32_STORE_METADATA_BOOLEANS]
        self.assertEqual(written + [("iotSpecificMetadata", "BF64")], clause)
        self.assertEqual(SGP32_NOT_SUPPORTED_STORE_METADATA_MEMBERS, {"iotSpecificMetadata"})

    def test_update_metadata_takes_fallback_allowed_only(self) -> None:
        # SGP.32 v1.3 §5.4.2, p.117: UpdateMetadataRequest ends with fallbackAllowed '9F67'.
        self.assertEqual([(member, tag.hex().upper()) for _key, tag, member in SGP32_UPDATE_METADATA_BOOLEANS],
                         [("fallbackAllowed", "9F67")])


class CodecTests(unittest.TestCase):
    def test_fallback_allowed_true_and_false_reach_store_metadata(self) -> None:
        for value, octet in ((True, b"\xFF"), (False, b"\x00"), ("on", b"\xFF")):
            with self.subTest(value=value):
                members = _members(encode_store_metadata_request(_document(fallback_allowed=value)))
                self.assertEqual(members[-1], ("9F67", octet))

    def test_both_members_follow_the_sgp22_members_in_clause_order(self) -> None:
        tags = [tag for tag, _value in _members(encode_store_metadata_request(
            _document(fallback_allowed=True, ecall_indication=False)))]
        self.assertEqual(tags[-2:], ["9F7B", "9F67"])
        self.assertEqual(tags[0], "5A")

    def test_absent_or_null_leaves_the_member_out(self) -> None:
        for document in (_document(), _document(fallback_allowed=None)):
            tags = [tag for tag, _value in _members(encode_store_metadata_request(document))]
            self.assertNotIn("9F67", tags)
            self.assertNotIn("9F7B", tags)

    def test_a_value_that_is_no_boolean_is_refused_naming_the_field(self) -> None:
        with self.assertRaises(ValueError) as caught:
            encode_store_metadata_request(_document(fallback_allowed="perhaps"))
        self.assertIn("profile.fallback_allowed (fallbackAllowed)", str(caught.exception))

    def test_v3_members_and_sgp32_members_are_not_combined(self) -> None:
        document = _document(fallback_allowed=True)
        document["v3"] = {"hri_server_address": "hri.example.test"}
        with self.assertRaises(ValueError) as caught:
            encode_store_metadata_request(document)
        self.assertIn("no StoreMetadataRequest defines both", str(caught.exception))

    def test_update_metadata_carries_fallback_allowed_alone_or_with_other_fields(self) -> None:
        self.assertEqual(encode_update_metadata_request({"profile": {"fallback_allowed": True}}).hex().upper(),
                         "BF2A049F6701FF")
        members = _members(encode_update_metadata_request({"profile": {"name": "New", "fallback_allowed": False}}))
        self.assertEqual(members, [("92", b"New"), ("9F67", b"\x00")])

    def test_update_metadata_never_carries_ecall_indication(self) -> None:
        with self.assertRaises(ValueError):
            encode_update_metadata_request({"profile": {"ecall_indication": True}})


def _header() -> bytes:
    profile_type = b"Test profile type"
    iccid = bytes.fromhex(ICCID)
    content = b"\x82" + bytes([len(profile_type)]) + profile_type + b"\x83" + bytes([len(iccid)]) + iccid
    return b"\xA0" + bytes([len(content)]) + content


class _NoCard:
    def send(self, apdu: bytes, log_name: str) -> bytes:
        raise AssertionError(f"no APDU expected: {log_name}")


class LoadProfileTests(unittest.TestCase):
    def _request(self, override: dict) -> bytes:
        session = LocalIsdrSession(apdu_channel=_NoCard())
        with mock.patch.object(session, "_load_optional_metadata_document", return_value=override), \
                contextlib.redirect_stdout(io.StringIO()):
            return session.build_store_metadata_request(_header())

    def test_load_profile_metadata_carries_fallback_allowed(self) -> None:
        encoded = self._request({"profile": {"fallback_allowed": True}})
        self.assertEqual(_members(encoded)[-1], ("9F67", b"\xFF"))
        # The simulated eUICC reads it from the BPP's StoreMetadata as an eUICC does.
        logic = object.__new__(SgpLogic)
        with mock.patch.object(SgpLogic, "_default_notification_address", return_value=""):
            parsed = SgpLogic._parse_store_metadata_request(logic, encoded)
        self.assertIs(parsed.get("fallback_allowed"), True)

    def test_every_use_of_the_metadata_object_gets_the_same_bytes(self) -> None:
        session = LocalIsdrSession(apdu_channel=_NoCard())
        with mock.patch.object(session, "_load_optional_metadata_document",
                               return_value={"profile": {"fallback_allowed": True, "ecall_indication": False}}), \
                contextlib.redirect_stdout(io.StringIO()):
            metadata = session._build_pysim_profile_metadata(_header())
        first = metadata.gen_store_metadata_request()
        self.assertEqual(metadata.gen_store_metadata_request(), first)
        self.assertEqual([tag for tag, _value in _members(first)][-2:], ["9F7B", "9F67"])

    def test_without_the_field_the_request_is_pysims_own(self) -> None:
        tags = [tag for tag, _value in _members(self._request({}))]
        self.assertNotIn("9F67", tags)


if __name__ == "__main__":
    unittest.main()
