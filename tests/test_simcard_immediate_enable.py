# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""ES10b.ImmediateEnable of the simulated eUICC (SGP.32 v1.2 §5.9.15) and its grant (§5.9.6).

AuthenticateServer runs on the strict rig of tests/test_simcard_server_authentication.py, so
the grant is decided on a real request: immediate Profile enabling activated, no MatchingID in
CtxParams1, and the OID and FQDN of the server equal to the stored default SM-DP+ data. The
installation itself is not run: ``_deliver_installation_result``, which the final
LoadBoundProfilePackage calls, stands for it. Every other command goes through STORE DATA.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from SCP11.shared import immediate_enable
from SCP11.shared.gsma_error_codes import SGP32_IMMEDIATE_ENABLE_RESULT
from SIMCARD.engine import SimulatedSimCardEngine
from SIMCARD.state import SimProfileEntry
from SIMCARD.utils import encode_oid_value, read_tlv, tlv
from tests import test_simcard_load_bound_profile_package as bound_package
from tests.test_simcard_server_authentication import (
    DP_AUTH_ROLE,
    OTHER_SMDP_OID,
    SMDP_OID,
    TRANSACTION_ID,
    _raw_signature,
    _root_ca,
    _server_certificate,
    _StrictRig,
)

SERVER_ADDRESS = "testsmdpplus1.example.com"
REQUEST = immediate_enable.build_request(refresh=False)


def _authenticate_server_request(
    euicc_challenge: bytes,
    certificate_der: bytes,
    key: ec.EllipticCurvePrivateKey,
    *,
    ci_pkid: bytes,
    server_address: str = SERVER_ADDRESS,
    matching_id: str | None = None,
) -> bytes:
    """AuthenticateServerRequest as the strict rig builds it, with the address and MatchingID open."""
    server_signed1 = tlv(
        "30",
        tlv("80", TRANSACTION_ID) + tlv("81", euicc_challenge) + tlv("83", server_address.encode())
        + tlv("84", b"\x55" * 16),
    )
    body = server_signed1 + tlv("5F37", _raw_signature(key, server_signed1)) + tlv("04", ci_pkid) + certificate_der
    # ctxParamsForCommonAuthentication [0] { matchingId [0] OPTIONAL, deviceInfo [1] }
    matching = tlv("80", matching_id.encode()) if matching_id is not None else b""
    body += tlv("A0", matching + tlv("A1", tlv("80", bytes.fromhex("01020304")) + tlv("A1", b"")))
    return tlv("BF38", body)


def _result(response: bytes) -> int:
    return immediate_enable.read_result(response)


class _Rig(_StrictRig):
    def setUp(self) -> None:
        super().setUp()
        self.state.immediate_enable_flag = True
        self.state.immediate_enable_smdp_oid = SMDP_OID
        self.state.immediate_enable_smdp_address = SERVER_ADDRESS
        self.active = self.state.profiles[0]
        self.active.state = "enabled"
        self.downloaded = SimProfileEntry(
            aid="A0000005591010FFFFFFFF8900001200",
            iccid="8988201234567890123",
            state="disabled",
            profile_class=self.active.profile_class,
            profile_name="Downloaded",
            notification_address=self.active.notification_address,
        )

    def _authenticate_with(self, **kwargs: object) -> None:
        request = _authenticate_server_request(
            self._challenge(), self.dpauth_der, self.dpauth_key, ci_pkid=self.signing_ci_pkid, **kwargs
        )
        response, sw1, sw2 = self.logic.handle_store_data(request)
        self.assertEqual((sw1, sw2), (0x90, 0x00))
        _tag, value, _raw, _next = read_tlv(response, 0)
        self.assertEqual(value[:1], b"\xA0", "AuthenticateServer goes on whatever the grant")

    def _install(self, *, success: bool = True) -> None:
        # The final ES10b.LoadBoundProfilePackage: the Profile is added, then the result delivered.
        if success:
            self.state.profiles.append(self.downloaded)
        self.logic._deliver_installation_result(success=success, profile=self.downloaded if success else None)

    def _send(self, command: bytes) -> tuple[bytes, int, int]:
        return self.logic.handle_store_data(command)


class GrantTests(_Rig):
    """§5.9.6: what AuthenticateServer records."""

    def _granted(self, **kwargs: object) -> bool:
        self._authenticate_with(**kwargs)
        return self.state.sgp_session.immediate_enable_granted

    def test_granted_with_the_flag_no_matching_id_and_the_default_sm_dp_data(self) -> None:
        self.assertTrue(self._granted())

    def test_not_granted_while_immediate_profile_enabling_is_off(self) -> None:
        self.state.immediate_enable_flag = False
        self.assertFalse(self._granted())

    def test_not_granted_when_ctx_params1_carries_a_matching_id_even_an_empty_one(self) -> None:
        self.assertFalse(self._granted(matching_id="TEST-MATCHING-ID"))
        self.assertFalse(self._granted(matching_id=""))

    def test_not_granted_for_another_sm_dp_address(self) -> None:
        self.assertFalse(self._granted(server_address="other-smdpplus.example.com"))

    def test_the_address_is_compared_as_a_dns_name(self) -> None:
        self.assertTrue(self._granted(server_address=SERVER_ADDRESS.upper()))

    def test_not_granted_for_another_sm_dp_oid(self) -> None:
        self.state.immediate_enable_smdp_oid = OTHER_SMDP_OID
        self.assertFalse(self._granted())

    def test_not_granted_without_stored_default_sm_dp_data(self) -> None:
        self.state.immediate_enable_smdp_oid = ""
        self.assertFalse(self._granted())
        self.state.immediate_enable_smdp_oid = SMDP_OID
        self.state.immediate_enable_smdp_address = ""
        self.assertFalse(self._granted())

    def test_cancel_session_leaves_no_grant(self) -> None:
        # §5.9.9: the eUICC revokes any grant to immediately enable a Profile.
        self.assertTrue(self._granted())
        cancel = tlv("BF41", tlv("80", TRANSACTION_ID) + tlv("81", b"\x7F"))
        response, _sw1, _sw2 = self._send(cancel)
        self.assertEqual(response[:3], bytes.fromhex("BF4161"), "cancelSessionResponseOk")
        self.assertFalse(self.state.sgp_session.immediate_enable_granted)
        self.assertEqual(_result(self._send(REQUEST)[0]), 4)


class ImmediateEnableTests(_Rig):
    """§5.9.15 in the order of its checks."""

    def _granted_installation(self) -> None:
        self._authenticate_with()
        self.assertTrue(self.state.sgp_session.immediate_enable_granted)
        self._install()

    def test_ok_enables_the_downloaded_profile_and_disables_the_one_enabled_before(self) -> None:
        self.active.rollback_armed = True
        self.state.previous_enabled_aid = self.active.aid
        self._granted_installation()
        before = len(self.state.notifications)
        response, sw1, sw2 = self._send(REQUEST)
        self.assertEqual((sw1, sw2), (0x90, 0x00))
        self.assertEqual(_result(response), 0)
        self.assertEqual(self.downloaded.state, "enabled")
        self.assertEqual(self.active.state, "disabled")
        self.assertEqual(self.state.active_profile_aid, self.downloaded.aid)
        # The authorisation to use the Profile Rollback Mechanism is reset.
        self.assertFalse(any(entry.rollback_armed for entry in self.state.profiles))
        self.assertEqual(self.state.previous_enabled_aid, "")
        operations = [entry.operation for entry in self.state.notifications[before:]]
        self.assertIn(self.logic.NOTIF_ENABLE, operations)

    def test_notification_retrieval_between_installation_and_request_keeps_the_context(self) -> None:
        self._granted_installation()
        for command in (bytes.fromhex("BF2800"), bytes.fromhex("BF2B00")):
            self._send(command)
        self.assertEqual(_result(self._send(REQUEST)[0]), 0)

    def test_any_other_es10_function_in_between_is_no_session_context(self) -> None:
        for command in (
            bytes.fromhex("BF3003800101"),  # RemoveNotificationFromList
            bytes.fromhex("BF2D00"),  # GetProfilesInfo
            bytes.fromhex("BF3C00"),  # GetEuiccConfiguredData
        ):
            with self.subTest(command=command.hex().upper()):
                self.state.profiles = [entry for entry in self.state.profiles if entry is not self.downloaded]
                self.downloaded.state = "disabled"
                self._granted_installation()
                self._send(command)
                self.assertEqual(_result(self._send(REQUEST)[0]), 4)
                self.assertEqual(self.downloaded.state, "disabled")

    def test_without_an_installation_it_is_no_session_context(self) -> None:
        self.assertEqual(_result(self._send(REQUEST)[0]), 4)

    def test_a_second_request_is_no_session_context(self) -> None:
        self._granted_installation()
        self.assertEqual(_result(self._send(REQUEST)[0]), 0)
        self.assertEqual(_result(self._send(REQUEST)[0]), 4)

    def test_an_installation_without_the_grant_is_not_available(self) -> None:
        self._authenticate_with(matching_id="TEST-MATCHING-ID")
        self._install()
        self.assertEqual(_result(self._send(REQUEST)[0]), 1)
        self.assertEqual(self.downloaded.state, "disabled")

    def test_a_failed_installation_is_not_available(self) -> None:
        self._authenticate_with()
        self._install(success=False)
        self.assertEqual(_result(self._send(REQUEST)[0]), 1)

    def test_an_emergency_profile_with_ecall_indication_is_not_available(self) -> None:
        self.downloaded.ecall_indication = True
        self._granted_installation()
        self.assertEqual(_result(self._send(REQUEST)[0]), 1)
        self.assertEqual(self.downloaded.state, "disabled")

    def test_refresh_flag_set_switches_at_once_as_well(self) -> None:
        self._granted_installation()
        self.assertEqual(_result(self._send(immediate_enable.build_request(refresh=True))[0]), 0)
        self.assertEqual(self.downloaded.state, "enabled")

    def test_a_malformed_request_is_refused_and_ends_the_context(self) -> None:
        self._granted_installation()
        _response, sw1, sw2 = self._send(bytes.fromhex("BF5A00"))
        self.assertEqual((sw1, sw2), (0x6A, 0x80))
        self.assertEqual(_result(self._send(REQUEST)[0]), 4)

    def test_every_answered_result_is_one_of_the_clause(self) -> None:
        # ImmediateEnableResponse, SGP.32 v1.2 §5.9.15 and v1.3 §5.9.15: 5/5 named, catBusy(5) a
        # MAY this simulator does not answer.
        self.assertEqual(
            SGP32_IMMEDIATE_ENABLE_RESULT,
            {0: "ok", 1: "immediateEnableNotAvailable", 4: "noSessionContext", 5: "catBusy", 127: "undefinedError"},
        )
        answered = {0, 1, 4}
        not_answered = {5: "catBusy is a MAY", 127: "no failure of the switch is modelled"}
        self.assertEqual(answered | set(not_answered), set(SGP32_IMMEDIATE_ENABLE_RESULT))


class RealInstallationTests(unittest.TestCase):
    """ImmediateEnable after a real ES10b.LoadBoundProfilePackage: a signed, session-bound package."""

    setUp = bound_package.LoadBoundProfilePackageTests.setUp
    _store_data = bound_package.LoadBoundProfilePackageTests._store_data
    _segments = bound_package.LoadBoundProfilePackageTests._segments
    _load_up_to_a3 = bound_package.LoadBoundProfilePackageTests._load_up_to_a3

    def _install(self, *, enabled: bool) -> None:
        # The rig's AuthenticateServer names testsmdpplus1.example.com, carries no MatchingID and a
        # CERT.DPauth with OID SMDP_OID.
        self.state.immediate_enable_flag = enabled
        self.state.immediate_enable_smdp_oid = SMDP_OID
        self.state.immediate_enable_smdp_address = SERVER_ADDRESS
        segments = self._segments()
        self._load_up_to_a3(segments)
        choice_tag, _members = bound_package._final_result(self._store_data(segments["a3"]))
        self.assertEqual(choice_tag, b"\xA0")

    def test_the_installed_profile_is_enabled(self) -> None:
        self._install(enabled=True)
        self.assertEqual(_result(self._store_data(REQUEST)), 0)
        installed = [entry for entry in self.state.profiles if entry.iccid == bound_package.ICCID]
        self.assertEqual([entry.state for entry in installed], ["enabled"])
        self.assertEqual([entry.iccid for entry in self.state.profiles if entry.state == "enabled"],
                         [bound_package.ICCID])

    def test_without_immediate_profile_enabling_it_is_not_available(self) -> None:
        self._install(enabled=False)
        self.assertEqual(_result(self._store_data(REQUEST)), 1)


class EngineTests(unittest.TestCase):
    """What the card engine adds around the ES10 handler: the REFRESH and the reset."""

    ISDR_SELECT = bytes.fromhex("00A4040010A0000005591010FFFFFFFF8900000100")

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.engine = SimulatedSimCardEngine(
            quirks_path=str(root / "missing_quirks.py"),
            isdr_config_path=str(root / "missing_isdr.json"),
            sim_eim_identity_path=str(root / "missing_eim_identity.json"),
            euicc_store_root=str(root / "euicc"),
            profile_store_path=str(root / "profile_store"),
        )
        state = self.engine.state
        self.active = next(entry for entry in state.profiles if entry.state == "enabled")
        self.downloaded = SimProfileEntry(
            aid="A0000005591010FFFFFFFF8900001200",
            iccid="8988201234567890123",
            state="disabled",
            profile_class=self.active.profile_class,
            profile_name="Downloaded",
            notification_address=self.active.notification_address,
        )
        self._transmit(self.ISDR_SELECT, store_data=False)

    def _transmit(self, payload: bytes, *, store_data: bool = True) -> tuple[bytes, int, int]:
        apdu = bytes([0x80, 0xE2, 0x91, 0x00, len(payload)]) + payload if store_data else payload
        return self.engine.transmit(apdu)

    def _end_installation(self) -> None:
        ci, ci_key = _root_ca("Test CI")
        session = self.engine.state.sgp_session
        session.smdp_certificate, _key = _server_certificate(ci, ci_key, role_oid=DP_AUTH_ROLE)
        session.immediate_enable_granted = True
        self.engine.state.profiles.append(self.downloaded)
        self.engine.sgp._deliver_installation_result(success=True, profile=self.downloaded)
        self.engine.state.pending_fetch_queue.clear()

    def test_no_refresh_without_the_refresh_flag(self) -> None:
        # §5.9.15: the eUICC enables the Profile at once and selects the MF; no REFRESH follows.
        self._end_installation()
        response, sw1, sw2 = self._transmit(immediate_enable.build_request(refresh=False))
        self.assertEqual((sw1, sw2), (0x90, 0x00))
        self.assertEqual(_result(response), 0)
        self.assertEqual(self.downloaded.state, "enabled")
        self.assertEqual(self.engine.state.pending_fetch_queue, [])

    def test_a_refresh_with_the_refresh_flag(self) -> None:
        self._end_installation()
        response, _sw1, _sw2 = self._transmit(immediate_enable.build_request(refresh=True))
        self.assertEqual(_result(response), 0)
        self.assertEqual(len(self.engine.state.pending_fetch_queue), 1)

    def test_a_card_reset_after_the_installation_is_no_session_context(self) -> None:
        self._end_installation()
        self.engine.reset()
        self._transmit(self.ISDR_SELECT, store_data=False)
        response, _sw1, _sw2 = self._transmit(REQUEST)
        self.assertEqual(_result(response), 4)
        self.assertEqual(self.downloaded.state, "disabled")


class DefaultAddressNoteTests(_StrictRig):
    """The NOTE of SGP.32 v1.2 §3.4.4 step 2 and §3.4.5 step 4: a stored defaultSmdpAddress is also the
    default SM-DP+ address of GetEuiccConfiguredAddresses."""

    def test_configure_immediate_profile_enabling_by_the_ipa(self) -> None:
        # §3.4.5 step 2: only an eUICC without eIM Configuration Data takes it.
        self.state.eim_entries = []
        request = tlv("BF59", tlv("80", b"") + tlv("82", b"dp.example.test"))
        response, _sw1, _sw2 = self.logic.handle_store_data(request)
        self.assertEqual(response, bytes.fromhex("BF5903800100"))
        self.assertEqual(self.state.default_dp_address, "dp.example.test")
        self.assertEqual(self.state.immediate_enable_smdp_address, "dp.example.test")

    def test_configure_immediate_enable_by_the_eim(self) -> None:
        result = self.logic._psmo_configure_immediate_enable(tlv("80", b"") + tlv("82", b"dp.example.test"))
        self.assertEqual(result, bytes.fromhex("870100"))
        self.assertEqual(self.state.default_dp_address, "dp.example.test")

    def test_without_an_address_the_default_address_stays(self) -> None:
        self.state.eim_entries = []
        self.state.default_dp_address = "kept.example.test"
        response, _sw1, _sw2 = self.logic.handle_store_data(tlv("BF59", tlv("80", b"")))
        self.assertEqual(response, bytes.fromhex("BF5903800100"))
        self.assertEqual(self.state.default_dp_address, "kept.example.test")


class SetDefaultDpAddressWhileConfiguredTests(_StrictRig):
    """SGP.32 v1.2 §5.9.25: SetDefaultDpAddress only while immediate enable is not configured, else
    undefinedError; the eIM's setDefaultDpAddress is processed as that function (§2.11.1.1). The
    simulator reads "configured" as immediate Profile enabling activated."""

    def setUp(self) -> None:
        super().setUp()
        result = self.logic._psmo_configure_immediate_enable(tlv("80", b"") + tlv("82", b"dp.example.test"))
        self.assertEqual(result, bytes.fromhex("870100"))

    def test_the_psmo_is_refused_while_immediate_profile_enabling_is_on(self) -> None:
        result = self.logic._psmo_set_default_dp_address(tlv("80", b"other.example.test"))
        self.assertEqual(result, bytes.fromhex("BF650380017F"))
        self.assertEqual(self.state.default_dp_address, "dp.example.test")

    def test_the_es10b_function_is_refused_while_immediate_profile_enabling_is_on(self) -> None:
        response, _sw1, _sw2 = self.logic.handle_store_data(tlv("BF65", tlv("80", b"other.example.test")))
        self.assertEqual(response, bytes.fromhex("BF650380017F"))
        self.assertEqual(self.state.default_dp_address, "dp.example.test")

    def test_after_the_deactivation_it_is_taken_and_the_stored_data_stays(self) -> None:
        self.assertEqual(self.logic._psmo_configure_immediate_enable(b""), bytes.fromhex("870100"))
        self.assertEqual(self.logic._psmo_set_default_dp_address(tlv("80", b"")), bytes.fromhex("BF6503800100"))
        self.assertEqual(self.state.default_dp_address, "")
        self.assertEqual(self.state.immediate_enable_smdp_address, "dp.example.test")

    def test_a_malformed_psmo_is_answered_undefined_error(self) -> None:
        # setDefaultDpAddressResult has ok (0) and undefinedError (127) alone.
        self.assertEqual(self.logic._psmo_configure_immediate_enable(b""), bytes.fromhex("870100"))
        for body in (b"", tlv("81", b"dp.example.test"), tlv("80", b"a" * 129), tlv("80", b"\xff\xfe")):
            with self.subTest(body=body.hex()):
                self.assertEqual(self.logic._psmo_set_default_dp_address(body), bytes.fromhex("BF650380017F"))


class StoredOidTests(_Rig):
    """The defaultSmdpOid the card is configured with is the OID it compares at AuthenticateServer.

    The rig's SM-DP+ OID is 2.999.10, contents '88 37 0A': its first subidentifier, 2*40+999, spans
    two octets (ITU-T X.690 (02/2021) §8.19.4). Read as one octet it became {3 16 55 10}, and no
    immediate enabling was ever granted to that SM-DP+.
    """

    def setUp(self) -> None:
        super().setUp()
        self.state.eim_entries = []
        self.state.immediate_enable_flag = False
        self.state.immediate_enable_smdp_oid = ""
        self.state.immediate_enable_smdp_address = ""
        self.configuration = tlv("80", b"") + tlv("81", encode_oid_value(SMDP_OID)) + tlv("82", SERVER_ADDRESS.encode())

    def _stored(self) -> tuple[bool, str, str]:
        return (
            self.state.immediate_enable_flag,
            self.state.immediate_enable_smdp_oid,
            self.state.immediate_enable_smdp_address,
        )

    def test_configured_by_the_ipa_the_oid_reads_back_whole_and_is_granted(self) -> None:
        response, _sw1, _sw2 = self.logic.handle_store_data(tlv("BF59", self.configuration))
        self.assertEqual(response, bytes.fromhex("BF5903800100"))
        self.assertEqual(self._stored(), (True, SMDP_OID, SERVER_ADDRESS))
        self._authenticate_with()
        self.assertTrue(self.state.sgp_session.immediate_enable_granted)

    def test_configured_by_the_eim_the_oid_reads_back_whole_and_is_granted(self) -> None:
        self.assertEqual(self.logic._psmo_configure_immediate_enable(self.configuration), bytes.fromhex("870100"))
        self.assertEqual(self._stored(), (True, SMDP_OID, SERVER_ADDRESS))
        self._authenticate_with()
        self.assertTrue(self.state.sgp_session.immediate_enable_granted)

    def test_a_malformed_oid_is_refused_and_changes_nothing(self) -> None:
        # A leading '80' octet (X.690 (02/2021) §8.19.2) and a subidentifier cut off before its last octet.
        for contents in (bytes.fromhex("8037"), bytes.fromhex("88")):
            body = tlv("80", b"") + tlv("81", contents) + tlv("82", b"other.example.test")
            with self.subTest(by="ipa", contents=contents.hex()):
                response, _sw1, _sw2 = self.logic.handle_store_data(tlv("BF59", body))
                # ConfigureImmediateProfileEnablingResponse undefinedError(127), SGP.32 v1.2 §5.9.17.
                self.assertEqual(response, bytes.fromhex("BF590380017F"))
                self.assertEqual(self._stored(), (False, "", ""))
            with self.subTest(by="eim", contents=contents.hex()):
                # EuiccPackageResult configureImmediateEnableResult commandError(7), SGP.32 v1.2 §2.11.2.1.
                self.assertEqual(self.logic._psmo_configure_immediate_enable(body), bytes.fromhex("870107"))
                self.assertEqual(self._stored(), (False, "", ""))


if __name__ == "__main__":
    unittest.main()
