# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The Local SM-DP+ keeps the StoreMetadataRequest names within their SIZE bounds.

SGP.22 v2.7 §5.5.3 (and SGP.32 v1.3 §5.5): serviceProviderName is UTF8String
(SIZE(0..32)) and profileName UTF8String (SIZE(0..64)). Without a metadata file
LOAD-PROFILE names the profile after the package header's profileType, and a
TCA test package's profileType holds 100 characters: the eUICC refused the
StoreMetadata (incorrectInputValues). A derived name is cut to its bound; a
name the operator's metadata file gives is refused before the card, naming
the field.
"""

from __future__ import annotations

import contextlib
import io
import unittest
from unittest import mock

from SCP11.local_access.metadata_codec import (
    PROFILE_NAME_MAX,
    SERVICE_PROVIDER_NAME_MAX,
    build_store_metadata_request_payload,
    build_update_metadata_request_payload,
)
from SCP11.local_access.session import LocalIsdrSession
from SCP11.shared.pysim_support import decode_rsp_type

ICCID = "89882110000000000173"
LONG_TYPE = "TCA profile type of the maximum length " + "x" * 61


def _tlv(tag: bytes, value: bytes) -> bytes:
    if len(value) < 0x80:
        return tag + bytes([len(value)]) + value
    return tag + bytes([0x81, len(value)]) + value


def _header(profile_type: str) -> bytes:
    """A ProfileHeader 'A0' with profileType '82' and iccid '83' (TCA SAIP V3.4.1 section 8.2)."""
    iccid = bytes.fromhex(ICCID)
    return _tlv(b"\xA0", _tlv(b"\x82", profile_type.encode("utf-8")) + _tlv(b"\x83", iccid))


class _NoCard:
    def send(self, apdu: bytes, log_name: str) -> bytes:
        raise AssertionError(f"no APDU expected: {log_name}")


class LoadProfileNameTests(unittest.TestCase):
    def setUp(self) -> None:
        self.session = LocalIsdrSession(apdu_channel=_NoCard())

    def _store_metadata(self, override: dict) -> tuple[dict, str]:
        output = io.StringIO()
        with mock.patch.object(self.session, "_load_optional_metadata_document", return_value=override), \
                contextlib.redirect_stdout(output):
            encoded = self.session.build_store_metadata_request(_header(LONG_TYPE))
        return dict(decode_rsp_type("StoreMetadataRequest", encoded) or {}), output.getvalue()

    def test_the_profile_type_is_100_characters(self) -> None:
        self.assertEqual(len(LONG_TYPE), 100)

    def test_names_derived_from_a_long_profile_type_are_cut_to_their_bounds(self) -> None:
        decoded, output = self._store_metadata({})
        self.assertEqual(decoded["profileName"], LONG_TYPE[:PROFILE_NAME_MAX])
        self.assertEqual(decoded["serviceProviderName"], LONG_TYPE[:SERVICE_PROVIDER_NAME_MAX])
        self.assertIn("profileName taken from the package's profileType has 100 characters", output)
        self.assertIn("serviceProviderName taken from the package's profileType has 100 characters", output)

    def test_the_cut_is_said_once_per_load(self) -> None:
        self._store_metadata({})
        _decoded, output = self._store_metadata({})
        self.assertEqual(output, "")

    def test_names_the_metadata_file_gives_are_kept(self) -> None:
        decoded, output = self._store_metadata({"profile": {"name": "Test profile"},
                                                "operator": {"name": "Test operator"}})
        self.assertEqual((decoded["profileName"], decoded["serviceProviderName"]), ("Test profile", "Test operator"))
        self.assertEqual(output, "")

    def test_a_long_name_the_metadata_file_gives_is_refused_naming_the_field(self) -> None:
        for override, field_name in (({"profile": {"name": "n" * 65}}, "profile.name"),
                                     ({"operator": {"name": "o" * 33}}, "operator.name")):
            with self.subTest(field=field_name), self.assertRaises(ValueError) as caught:
                self._store_metadata(override)
            self.assertIn(f"Metadata field {field_name} has", str(caught.exception))

    def test_names_at_their_bounds_pass_unchanged(self) -> None:
        decoded, output = self._store_metadata({"profile": {"name": "n" * 64}, "operator": {"name": "o" * 32}})
        self.assertEqual((len(decoded["profileName"]), len(decoded["serviceProviderName"])), (64, 32))
        self.assertEqual(output, "")


def _document(**profile: object) -> dict:
    return {"profile": {"iccid": ICCID, "profile_class": "OPERATIONAL", **profile}, "operator": {"name": "Test operator"}}


class CodecNameTests(unittest.TestCase):
    def test_a_long_profile_type_is_refused_naming_its_field_and_profile_name(self) -> None:
        for build in (build_store_metadata_request_payload, build_update_metadata_request_payload):
            with self.subTest(build=build.__name__), self.assertRaises(ValueError) as caught:
                build(_document(name="", profile_type=LONG_TYPE))
            message = str(caught.exception)
            self.assertIn("from profile.profile_type", message)
            self.assertIn("set profile.name", message)

    def test_a_long_name_is_refused_naming_profile_name(self) -> None:
        with self.assertRaises(ValueError) as caught:
            build_store_metadata_request_payload(_document(name="n" * 65, profile_type="short"))
        self.assertIn("from profile.name", str(caught.exception))
        self.assertNotIn("set profile.name", str(caught.exception))

    def test_profile_name_wins_over_a_long_profile_type(self) -> None:
        payload = build_store_metadata_request_payload(_document(name="Test profile", profile_type=LONG_TYPE))
        self.assertEqual(payload["profileName"], "Test profile")


if __name__ == "__main__":
    unittest.main()
