# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The Local eIM's private alternatives of SGP.32 v1.3's Psmo, Eco and EuiccResultData.

SGP.32 v1.3's module is EXTENSIBILITY IMPLIED, and a card may define PSMOs, eCOs
and results of its own under PRIVATE-class tags. The Local eIM holds them as
tables (SCP11/eim_local/private_alternatives.py); the first module in them is
the module of an external card OS, "CardOsSgp32ExtensionsV1": read and set the IPAe's settings
(eCO 'F0', 'F1'), start the Fallback Mechanism and the Profile Rollback (PSMO
'F2', 'F3'), results 'F0', 'F1', 'D2', 'D3', the capability 'F4' in EUICCInfo2.

The vectors are that project's own, copied whole apart from the module name
(tests/data/card_os_ext_vectors.json): the signed requests its tests sent and the
signed answers its workstation card returned. The eIM key is the SGP.26 test
eIM key (Variant O, NIST), the card's certificate is the test eUICC certificate
those answers are signed with (tests/data/card_os_ext_euicc_cert_nist.pem, gitignored as every PEM is).

Every request the Local eIM builds is held to its vector: the signed part
octet for octet (the codec route, and the queue route with the
eimTransactionId the queue adds taken out), the vector's own signature verified
over what the eIM built, the eIM's own signature (randomised ECDSA,
``codec.sign_raw``) verified with PK_S_EIMsign_ECDSA_NIST, and, signed the way
the vectors were (RFC 6979), the whole request equal. Every answer decodes to
the fields the vectors' test names and verifies with the card's key.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from SCP11.eim_local import private_alternatives as pa
from SCP11.eim_local.eim_package_codec import lint_eim_package_document
from SCP11.eim_local.engine import codec, traffic
from SCP11.eim_local.engine.catalogue import (
    OPERATION_TYPES,
    OperationError,
    build_items,
    normalize_params,
    operation_type,
)
from SCP11.eim_local.engine.package_import import requests_from_document
from SCP11.eim_local.engine.service import STATE_ERROR, STATE_SUCCESS, LocalEim, OperationRequest
from SCP11.eim_local.engine_shell import QUEUE_VERBS
from SCP11.eim_local.psmo_builders import ECO_OPERATIONS, PSMO_OPERATIONS, PsmoBuildError, build_eco, build_psmo
from SCP11.shared.ber_tlv import read_ber_tlv, read_single_ber_tlv

ROOT = Path(__file__).resolve().parents[1]
VECTORS = json.loads((ROOT / "tests" / "data" / "card_os_ext_vectors.json").read_text(encoding="utf-8"))
CARD_CERT_PATH = ROOT / "tests" / "data" / "card_os_ext_euicc_cert_nist.pem"
EIM_DIR = ROOT / "SCP11" / "SGP.26_test_Certs" / "Valid Test Cases" / "Variant O" / "EIM"
# Every PEM and DER is gitignored, so a clean checkout has none of these.
for _path in (CARD_CERT_PATH, EIM_DIR / "SK_S_EIMsign_ECDSA_NIST.pem", EIM_DIR / "PK_S_EIMsign_ECDSA_NIST.pem",
              EIM_DIR / "CERT_S_EIMsign_ECDSA_NIST.der"):
    if not _path.is_file():
        raise unittest.SkipTest(f"test certificate or key absent: {_path.name}")
CARD_CERT = x509.load_pem_x509_certificate(CARD_CERT_PATH.read_bytes()).public_bytes(serialization.Encoding.DER)
EIM_KEY = serialization.load_pem_private_key((EIM_DIR / "SK_S_EIMsign_ECDSA_NIST.pem").read_bytes(), None)
EIM_PUBLIC = serialization.load_pem_public_key((EIM_DIR / "PK_S_EIMsign_ECDSA_NIST.pem").read_bytes())

EIM_ID = "testeim1"
EID = "89049032858200000100000000000147"
OTHER_EID = "89049032123451234512345678901235"

# Each request vector: the queue operation(s) the eIM builds it from, its EID and counterValue.
# 'mixed' is two typed rows of one psmoList (package import); the rest are one operation.
CASES: dict[str, tuple[list[tuple[str, dict]], str, int]] = {
    "read_settings": ([("IPAE_READ_SETTINGS", {})], EID, 16),
    "set_settings": ([("IPAE_SET_SETTINGS", {"poll_seconds": "7200", "loss_attempts": "4"})], EID, 17),
    "read_after_set": ([("IPAE_READ_SETTINGS", {})], EID, 18),
    "set_out_of_range": ([("IPAE_SET_SETTINGS", {"poll_seconds": "0"})], EID, 19),
    "set_not_consistent": ([("IPAE_SET_SETTINGS", {"retry_seconds": "8000"})], EID, 20),
    "read_after_refusals": ([("IPAE_READ_SETTINGS", {})], EID, 21),
    "fallback_refused": ([("IPAE_EXECUTE_FALLBACK", {})], EID, 22),
    "rollback_refused": ([("IPAE_PROFILE_ROLLBACK", {})], EID, 23),
    "mixed": ([("GET_RAT", {}), ("IPAE_PROFILE_ROLLBACK", {})], EID, 24),
    "bad_signature": ([("IPAE_READ_SETTINGS", {})], EID, 25),
    "wrong_eid": ([("IPAE_READ_SETTINGS", {})], OTHER_EID, 25),
    "old_counter": ([("IPAE_READ_SETTINGS", {})], EID, 16),
}
# The vector whose signature is 64 zero octets on purpose (the card's bad-signature case).
ZERO_SIGNATURE = ("bad_signature",)

DEFAULTS = {"firstSeconds": 30, "pollSeconds": 3600, "retrySeconds": 60, "waitSeconds": 30, "lostPollSeconds": 60,
            "rollbackAfter": 5, "lossAttempts": 5, "flags": ["lossRollback", "lossFallback", "mccPoll"]}
AFTER_SET = dict(DEFAULTS, pollSeconds=7200, lossAttempts=4)


def _split(request_hex: str) -> tuple[bytes, bytes, bytes]:
    """A request vector's euiccPackageSigned '30' TLV, its list's contents ('A0'/'A1' value) and its signature."""
    _tag, value, _raw = read_single_ber_tlv(bytes.fromhex(request_hex))
    _signed_tag, signed_value, signed_raw, offset = read_ber_tlv(value, 0)
    signature_tag, signature, _sraw, _end = read_ber_tlv(value, offset)
    assert signature_tag == b"\x5F\x37"
    items = b""
    at = 0
    while at < len(signed_value):
        tag, inner, _inner_raw, at = read_ber_tlv(signed_value, at)
        if tag in (b"\xA0", b"\xA1"):
            items = bytes(inner)
    return bytes(signed_raw), items, bytes(signature)


def _items_for(rows: list[tuple[str, dict]]) -> tuple[str, bytes]:
    kinds = {operation_type(name).package for name, _params in rows}
    assert len(kinds) == 1
    items = b"".join(build_items(operation_type(name), normalize_params(operation_type(name), params))
                     for name, params in rows)
    return kinds.pop(), items


def _rfc6979(data: bytes) -> bytes:
    r_value, s_value = decode_dss_signature(EIM_KEY.sign(data, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    return r_value.to_bytes(32, "big") + s_value.to_bytes(32, "big")


class VectorFileTests(unittest.TestCase):
    def test_the_vectors_are_the_module_and_names_this_suite_covers(self) -> None:
        self.assertEqual(VECTORS["module"], pa.CARD_OS_EXTENSIONS_V1.asn1_module)
        self.assertEqual(set(VECTORS["requests"]), set(CASES))
        self.assertEqual(set(VECTORS["answers"]), set(CASES) | {"euicc_info2_extensions", "no_ipae_read_settings",
                                                                 "no_ipae_fallback"})

    def test_the_vectors_are_signed_with_the_sgp26_test_eim_key(self) -> None:
        for name, request in VECTORS["requests"].items():
            if name in ZERO_SIGNATURE:
                continue
            with self.subTest(vector=name):
                signed, _items, signature = _split(request)
                self.assertTrue(codec.verify_raw(EIM_PUBLIC, codec.signature_input(signed, None), signature))


class RequestTests(unittest.TestCase):
    """The codec route: build_items, build_euicc_package_signed, sign_raw, as the queue serves a package."""

    def test_every_request_is_built_octet_for_octet(self) -> None:
        for name, (rows, eid, counter) in CASES.items():
            with self.subTest(vector=name):
                kind, items = _items_for(rows)
                vector_signed, vector_items, vector_signature = _split(VECTORS["requests"][name])
                self.assertEqual(items.hex().upper(), vector_items.hex().upper())
                signed = codec.build_euicc_package_signed(eim_id=EIM_ID, eid=eid, counter_value=counter,
                                                          transaction_id=b"", kind=kind, items=items)
                self.assertEqual(signed.hex().upper(), vector_signed.hex().upper())
                tbs = codec.signature_input(signed, None)
                ours = codec.sign_raw(EIM_KEY, tbs)
                self.assertTrue(codec.verify_raw(EIM_PUBLIC, tbs, ours))
                if name in ZERO_SIGNATURE:
                    self.assertEqual(vector_signature, bytes(64))
                    continue
                self.assertTrue(codec.verify_raw(EIM_PUBLIC, tbs, vector_signature))
                whole = codec.build_euicc_package_request(signed, _rfc6979(tbs))
                self.assertEqual(whole.hex().upper(), VECTORS["requests"][name])

    def test_the_commands_carry_the_private_tags(self) -> None:
        self.assertEqual(build_eco({"operation": "ipae_read_settings"}), bytes.fromhex("F000"))
        self.assertEqual(build_psmo({"operation": "ipae_execute_fallback"}), bytes.fromhex("F200"))
        self.assertEqual(build_psmo({"operation": "ipae_profile_rollback"}), bytes.fromhex("F300"))
        every = build_eco({"operation": "ipae_set_settings", "first_seconds": 30, "poll_seconds": 3600,
                           "retry_seconds": 60, "wait_seconds": 30, "lost_poll_seconds": 60, "rollback_after": 5,
                           "loss_attempts": 5, "flags": "lossRollback, lossFallback, mccPoll"})
        self.assertEqual(every.hex().upper(), "F11A80011E81020E1082013C83011E84013C850105860105870205E0")

    def test_flags_are_a_der_named_bit_string(self) -> None:
        def flags(value: str) -> str:
            return build_eco({"operation": "ipae_set_settings", "flags": value}).hex().upper()

        self.assertEqual(flags("lossRollback"), "F10487020780")
        self.assertEqual(flags("loss_fallback"), "F10487020640")
        self.assertEqual(flags("mccPoll|lossRollback"), "F104870205A0")
        self.assertEqual(flags("none"), "F103870100")
        with self.assertRaises(PsmoBuildError):
            flags("radioOff")

    def test_a_value_out_of_range_is_built_and_warned(self) -> None:
        kind = OPERATION_TYPES["IPAE_SET_SETTINGS"]
        self.assertEqual(build_items(kind, {"poll_seconds": 0}), bytes.fromhex("F103810100"))
        warnings = pa.range_warnings(pa.by_type(kind.name)[1], {"poll_seconds": 0})
        self.assertEqual(len(warnings), 1)
        self.assertIn("pollSeconds 0 is outside 1..86400", warnings[0])
        self.assertIn("at least one", pa.range_warnings(pa.by_type(kind.name)[1], {})[0])
        self.assertEqual(build_items(kind, {}), bytes.fromhex("F100"))

    def test_the_mixed_list_comes_from_typed_rows_of_one_package_document(self) -> None:
        document = {
            "package_type": "euicc_package_request_psmos",
            "sgp32": {"euicc_package_request": {
                "choice": "euicc_package_request_containing_psmos",
                "euicc_package_request_containing_psmos": {
                    "psmos": [{"operation": "get_rat"}, {"operation": "ipae_profile_rollback"}],
                },
            }},
        }
        [request] = requests_from_document(document, EID)
        self.assertEqual(request.type, "PSMO_RAW")
        self.assertEqual(request.params["items"], _split(VECTORS["requests"]["mixed"])[1].hex().upper())

    def test_the_package_lint_knows_the_private_rows(self) -> None:
        def lint(rows: list[dict]) -> list[str]:
            document = {
                "package_type": "euicc_package_request_ecos",
                "sgp32": {"euicc_package_request": {
                    "choice": "euicc_package_request_containing_ecos",
                    "euicc_package_request_containing_ecos": {"ecos": rows},
                }},
            }
            return [error for error in lint_eim_package_document(document).get("errors", []) if "ecos" in error]

        self.assertEqual(lint([{"operation": "ipae_set_settings", "poll_seconds": 7200}]), [])
        self.assertTrue(any("radioOff" in error for error in lint([{"operation": "ipae_set_settings",
                                                                     "flags": "radioOff"}])))

    def test_the_operations_reach_the_shell_and_the_builder_tables(self) -> None:
        expected = {"IPAE-READ-SETTINGS": "IPAE_READ_SETTINGS", "IPAE-SET-SETTINGS": "IPAE_SET_SETTINGS",
                    "IPAE-FALLBACK": "IPAE_EXECUTE_FALLBACK", "IPAE-ROLLBACK": "IPAE_PROFILE_ROLLBACK"}
        for verb, type_name in expected.items():
            with self.subTest(verb=verb):
                self.assertEqual(QUEUE_VERBS[verb], type_name)
                self.assertEqual(operation_type(verb).name, type_name)
                self.assertTrue(OPERATION_TYPES[type_name].signed)
        self.assertEqual(OPERATION_TYPES["IPAE_EXECUTE_FALLBACK"].package, "psmo")
        self.assertEqual(OPERATION_TYPES["IPAE_READ_SETTINGS"].package, "eco")
        # The builder tables stay SGP.32's (the simulator dispatches each row); build_psmo / build_eco reach the
        # private rows of their own list kind, and only those.
        self.assertNotIn("ipae_profile_rollback", PSMO_OPERATIONS)
        self.assertNotIn("ipae_set_settings", ECO_OPERATIONS)
        with self.assertRaises(PsmoBuildError):
            build_psmo({"operation": "ipae_read_settings"})
        with self.assertRaises(PsmoBuildError):
            build_eco({"operation": "ipae_profile_rollback"})
        # The device-side functions keep their verbs: the signed ones are other operations.
        self.assertEqual(operation_type("ROLLBACK").name, "PROFILE_ROLLBACK")
        self.assertEqual(operation_type("EXECUTE-FALLBACK").name, "EXECUTE_FALLBACK")
        with self.assertRaises(OperationError):
            normalize_params(OPERATION_TYPES["IPAE_READ_SETTINGS"], {"poll_seconds": "1"})


class RegistryTests(unittest.TestCase):
    def _module(self, **changes: object) -> pa.PrivateModule:
        values = dict(name="otherRead", operation="other_read", type_name="OTHER_READ", verb="OTHER-READ",
                      title="Another card's read", list_kind=pa.LIST_ECO, tag=b"\xE5",
                      result=pa.ResultShape(b"\xC5", "otherReadResult", pa.RESULT_INTEGER, codes={0: "ok"}))
        values.update(changes)
        return pa.PrivateModule(label="another card v1", asn1_module="OtherV1",
                                alternatives=(pa.Alternative(**values),))

    def test_a_tag_that_is_not_private_class_is_refused(self) -> None:
        with self.assertRaises(pa.PrivateAlternativeError):
            pa.register(self._module(tag=b"\xA6"))

    def test_a_tag_or_verb_already_taken_is_refused(self) -> None:
        with self.assertRaises(pa.PrivateAlternativeError):
            pa.register(self._module(tag=b"\xF0"))
        with self.assertRaises(pa.PrivateAlternativeError):
            pa.register(self._module(result=pa.ResultShape(b"\xD3", "x", pa.RESULT_INTEGER)))
        with self.assertRaises(pa.PrivateAlternativeError):
            pa.register(self._module(verb="IPAE-ROLLBACK"))
        self.assertEqual(len(pa.MODULES), 1)


class ResultTests(unittest.TestCase):
    """Every answer vector through the Local eIM's result decoder, and the card's signature verified."""

    def _decoded(self, name: str) -> codec.EuiccPackageResult:
        decoded = codec.decode_euicc_package_result(bytes.fromhex(VECTORS["answers"][name]))
        if decoded.signed:
            self.assertTrue(codec.verify_euicc_package_result(decoded, CARD_CERT, None), name)
        return decoded

    def _one(self, name: str, counter: int) -> codec.ResultItem:
        decoded = self._decoded(name)
        self.assertEqual((decoded.kind, decoded.eim_id, decoded.counter_value), ("result", EIM_ID, counter))
        self.assertEqual(len(decoded.items), 1, [item.describe() for item in decoded.items])
        return decoded.items[0]

    def test_read_settings_gives_every_setting(self) -> None:
        for name, counter, expected in (("read_settings", 16, DEFAULTS), ("read_after_set", 18, AFTER_SET),
                                        ("read_after_refusals", 21, AFTER_SET)):
            with self.subTest(vector=name):
                item = self._one(name, counter)
                self.assertEqual((item.name, item.tag, item.ok, item.code), ("ipaeReadSettingsResult", "F0", True, None))
                self.assertEqual(item.detail["values"], expected)
                self.assertNotIn("missing", item.detail)
                self.assertEqual(item.detail["module"], "Card OS extensions v1")
        self.assertEqual(self._decoded("read_settings").seq_number, 1)

    def test_set_settings_gives_its_code_and_the_member_refused(self) -> None:
        for name, counter, code, text, refused in (
            ("set_settings", 17, 0, "ok", None),
            ("set_out_of_range", 19, 1, "outOfRange, refusedSetting pollSeconds (1)", 1),
            ("set_not_consistent", 20, 2, "notConsistent, refusedSetting retrySeconds (2)", 2),
        ):
            with self.subTest(vector=name):
                item = self._one(name, counter)
                self.assertEqual((item.name, item.tag, item.code, item.text, item.ok),
                                 ("ipaeSetSettingsResult", "F1", code, text, code == 0))
                self.assertEqual(item.detail["values"].get("refusedSetting"), refused)

    def test_fallback_and_rollback_give_their_codes(self) -> None:
        fallback = self._one("fallback_refused", 22)
        self.assertEqual((fallback.name, fallback.tag, fallback.code, fallback.text, fallback.ok),
                         ("ipaeExecuteFallbackResult", "D2", 7, "commandError", False))
        rollback = self._one("rollback_refused", 23)
        self.assertEqual((rollback.name, rollback.tag, rollback.code, rollback.text, rollback.ok),
                         ("ipaeProfileRollbackResult", "D3", 1, "rollbackNotAllowed", False))
        self.assertEqual(rollback.describe(), "ipaeProfileRollbackResult: rollbackNotAllowed (1)")

    def test_the_mixed_list_gives_two_results_in_order(self) -> None:
        decoded = self._decoded("mixed")
        self.assertEqual([(item.name, item.code) for item in decoded.items],
                         [("getRATResult", None), ("ipaeProfileRollbackResult", 1)])

    def test_the_errors_of_clause_5_9_1(self) -> None:
        bad = self._decoded("bad_signature")
        self.assertEqual((bad.kind, bad.eim_id), ("error_unsigned", EIM_ID))
        for name, counter, code, error in (("wrong_eid", 25, 3, "invalidEid"), ("old_counter", 16, 4, "replayError")):
            with self.subTest(vector=name):
                decoded = self._decoded(name)
                self.assertEqual((decoded.kind, decoded.counter_value, decoded.error_code, decoded.error_name),
                                 ("error_signed", counter, code, error))

    def test_a_card_without_the_module_answers_unknown_or_damaged_command(self) -> None:
        for name, counter in (("no_ipae_read_settings", 16), ("no_ipae_fallback", 17)):
            with self.subTest(vector=name):
                item = self._one(name, counter)
                self.assertEqual((item.name, item.code, item.text), ("processingTerminated", 2, "unknownOrDamagedCommand"))

    def test_the_capability_element(self) -> None:
        element = bytes.fromhex(VECTORS["answers"]["euicc_info2_extensions"])
        declared = pa.decode_capability(pa.CARD_OS_EXTENSIONS_V1, element)
        self.assertEqual(declared["version"], 1)
        self.assertEqual(declared["operations"], ["ipaeReadSettings", "ipaeSetSettings", "ipaeExecuteFallback",
                                                  "ipaeProfileRollback"])
        self.assertEqual(declared["other"], {"82": ""})
        module, rollback = pa.by_type("IPAE_PROFILE_ROLLBACK")
        info2 = codec.tlv(b"\xBF\x22", bytes.fromhex("8103020300") + element)
        self.assertEqual(pa.capability_warnings(module, rollback, info2), [])
        without = codec.tlv(b"\xBF\x22", bytes.fromhex("8103020300"))
        self.assertIn("no cardOsExtensions", pa.capability_warnings(module, rollback, without)[0])
        fewer = bytes.fromhex("F409800101810204E08200")
        self.assertIn("does not declare ipaeProfileRollback",
                      pa.capability_warnings(module, rollback, codec.tlv(b"\xBF\x22", fewer))[0])

    def test_the_traffic_view_names_the_private_commands_and_results(self) -> None:
        names = traffic._private_name("psmo", b"\xF3"), traffic._private_name("eco", b"\xF1")
        self.assertEqual(names, ("ipaeProfileRollback (Card OS extensions v1)", "ipaeSetSettings (Card OS extensions v1)"))
        rows, folded = traffic._package_request_rows(bytes.fromhex(VECTORS["requests"]["set_settings"]))
        self.assertIn("ipaeSetSettings (Card OS extensions v1) pollSeconds 7200, lossAttempts 4", folded)
        self.assertTrue(any(row.tag == "F1" for row in rows))


class QueueTests(unittest.TestCase):
    """The queue route: submitted, signed and served as the eIM's other packages, the answers taken back."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.engine = LocalEim(Path(directory.name))
        self.engine.import_identity(
            eim_id=EIM_ID, eim_fqdn="eim.example.test",
            signing_key_path=str(EIM_DIR / "SK_S_EIMsign_ECDSA_NIST.pem"),
            signing_certificate_path=str(EIM_DIR / "CERT_S_EIMsign_ECDSA_NIST.der"),
        )
        self.engine.register(EID)
        self.engine.apply_card_reads(EID, {"euicc_certificate": CARD_CERT})
        self.engine.update_record(EID, {"counter_value": 15})

    def _serve(self, name: str) -> tuple[int, bytes]:
        [(type_name, params)] = CASES[name][0]
        operation = self.engine.submit([OperationRequest(eid=EID, type=type_name, params=params)])[0]
        served = self.engine.next_package(EID)
        self.assertEqual(served.operation.id, operation.id)
        return operation.id, served.response

    def test_each_package_is_served_signed_as_its_vector(self) -> None:
        order = ["read_settings", "set_settings", "read_after_set", "set_out_of_range", "set_not_consistent",
                 "read_after_refusals", "fallback_refused", "rollback_refused"]
        expected = {"read_settings": (STATE_SUCCESS, "ipaeReadSettingsResult"),
                    "set_settings": (STATE_SUCCESS, "ipaeSetSettingsResult: ok (0)"),
                    "set_out_of_range": (STATE_ERROR, "outOfRange, refusedSetting pollSeconds (1) (1)"),
                    "fallback_refused": (STATE_ERROR, "ipaeExecuteFallbackResult: commandError (7)"),
                    "rollback_refused": (STATE_ERROR, "ipaeProfileRollbackResult: rollbackNotAllowed (1)")}
        for name in order:
            with self.subTest(vector=name):
                operation_id, response = self._serve(name)
                package = self._package(response)
                signed, items, signature = _split(package.hex().upper())
                self.assertTrue(codec.verify_raw(EIM_PUBLIC, codec.signature_input(signed, None), signature))
                self.assertEqual(self._without_transaction_id(signed).hex().upper(),
                                 _split(VECTORS["requests"][name])[0].hex().upper())
                accepted = self.engine.import_result(operation_id, VECTORS["answers"][name])
                operation = self.engine.operation(operation_id)
                self.assertNotIn("unverified", operation.flags, operation.warnings)
                if name in expected:
                    state, text = expected[name]
                    self.assertEqual(operation.state, state, accepted.messages)
                    self.assertIn(text, operation.history[-1]["event"])

    def test_a_queued_set_out_of_range_carries_the_warning(self) -> None:
        operation = self.engine.submit([OperationRequest(eid=EID, type="IPAE_SET_SETTINGS",
                                                         params={"poll_seconds": "0"})])[0]
        self.assertTrue(any("pollSeconds 0 is outside" in warning for warning in operation.warnings), operation.warnings)
        [entry] = self.engine.plan([OperationRequest(eid=EID, type="IPAE_SET_SETTINGS",
                                                     params={"poll_seconds": "7200", "flags": "mccPoll"})])
        self.assertEqual(entry.description, "Set the IPAe's settings (Card OS extensions v1): pollSeconds 7200, flags mccPoll")
        self.assertEqual(entry.preview_hex, "F10881021C2087020520")

    @staticmethod
    def _package(response: bytes) -> bytes:
        """The EuiccPackageRequest inside GetEimPackageResponse 'BF4F' (its euiccPackageRequest alternative)."""
        _tag, value, _raw = read_single_ber_tlv(response)
        tag, _inner, raw, _end = read_ber_tlv(value, 0)
        assert tag == codec.TAG_EUICC_PACKAGE, tag.hex()
        return bytes(raw)

    @staticmethod
    def _without_transaction_id(signed: bytes) -> bytes:
        """euiccPackageSigned with the eimTransactionId [2] the queue adds taken out; the vectors carry none."""
        _tag, value, _raw = read_single_ber_tlv(signed)
        body = b""
        at = 0
        while at < len(value):
            tag, _inner, raw, at = read_ber_tlv(value, at)
            if tag != b"\x82":
                body += raw
        return codec.tlv(b"\x30", body)


if __name__ == "__main__":
    unittest.main()
