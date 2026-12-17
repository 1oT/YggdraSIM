# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The indirect download keeps the Matching ID when the IPA names the SM-DP+ itself.

GSMA SGP.32 v1.3 section 5.14.1: "If IPA does not generate ctxParams1 (see IPA
capability eimCtxParams1Generation), the eIM SHALL generate ctxParams1 based
on matchingId (if available) and DeviceInfo." An IPA without
eimDownloadDataHandling is served the Activation Code and may send
smdpAddress in ESipa.InitiateAuthentication (only an IPA with that capability
"SHALL NOT send smdpAddress"). The eIM took the Matching ID only when the IPA
left the address out, so ctxParams1 went to the SM-DP+ without it and the
SM-DP+ served its default Profile instead of the ordered one.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from SCP11.eim_local.engine.indirect import IndirectRelay
from SCP11.eim_local.engine.service import LocalEim, OperationRequest
from SCP11.shared import esipa_download as esipa
from tests.test_local_eim_indirect import EID, StubSmdp, _declare_capabilities, _serve_download

tlv = esipa.tlv
CODE = "1$smdpp.example.test$MID-9"
# ipaFeatures directRspServerCommunication, indirectRspServerCommunication, eimCtxParams1Generation and
# eimProfileMetadataVerification (SGP.32 v1.3 section 4.1): no eimDownloadDataHandling, so the
# trigger carries the Activation Code. The IPA of the exit run declared these.
CAPABILITIES = "800203D8"
DEVICE_INFO = tlv(b"\x80", bytes.fromhex("35290611")) + tlv(b"\xA1", b"")


class MatchingIdTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.engine = LocalEim(Path(folder.name))
        self.smdp = StubSmdp()
        self.addresses: list[str] = []

        def factory(address: str) -> StubSmdp:
            self.addresses.append(address)
            return self.smdp

        self.relay = IndirectRelay(self.engine, provider_factory=factory)
        _declare_capabilities(self.engine, "", device_info_hex=DEVICE_INFO.hex().upper())

    def _initiate(self, smdp_address: str) -> tuple[int, esipa.InitiateAuthenticationOk]:
        operation = self.engine.submit([OperationRequest(
            eid=EID, type="PROFILE_DOWNLOAD_TRIGGER", params={"activation_code": CODE, "indirect": True},
        )])[0]
        served = _serve_download(self.engine, CAPABILITIES)
        # Without eimDownloadDataHandling the trigger carries the Activation Code.
        self.assertIn(CODE.encode(), served.package)
        answer = self.relay.handle(esipa.encode_initiate_authentication_request(esipa.InitiateAuthenticationRequest(
            euicc_challenge=b"\x01" * 16, smdp_address=smdp_address, euicc_info1=bytes.fromhex("BF2000"),
            eim_transaction_id=bytes.fromhex(operation.transaction_id),
        )))
        return operation.id, esipa.decode_initiate_authentication_response(answer)

    def _ctx_params1(self, matching_id: bytes) -> bytes:
        inner = (tlv(b"\x80", matching_id) if matching_id else b"") + tlv(b"\xA1", DEVICE_INFO)
        return tlv(b"\xA2", tlv(b"\xA0", inner))

    def test_ctx_params1_carries_the_matching_id_when_the_ipa_names_the_sm_dp_plus(self) -> None:
        _operation_id, answer = self._initiate("smdpp.example.test")
        self.assertEqual(answer.ctx_params1, self._ctx_params1(b"MID-9"))
        self.assertEqual(self.addresses, ["smdpp.example.test"])

    def test_the_address_is_compared_without_case(self) -> None:
        _operation_id, answer = self._initiate("SMDPP.Example.Test")
        self.assertEqual(answer.ctx_params1, self._ctx_params1(b"MID-9"))

    def test_the_ipa_leaving_the_address_out_still_gets_it_from_the_code(self) -> None:
        _operation_id, answer = self._initiate("")
        self.assertEqual(answer.ctx_params1, self._ctx_params1(b"MID-9"))

    def test_another_sm_dp_plus_named_by_the_ipa_gets_no_matching_id_and_the_eim_says_so(self) -> None:
        operation_id, answer = self._initiate("other.example.test")
        self.assertEqual(answer.ctx_params1, self._ctx_params1(b""))
        self.assertEqual(self.addresses, ["other.example.test"])
        events = [entry["event"] for entry in self.engine.operation(operation_id).history]
        self.assertTrue(any("Matching ID is not sent to other.example.test" in event for event in events), events)
