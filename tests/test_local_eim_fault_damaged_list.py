# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The Local eIM's deliberately wrong packages: the damaged list, and every fault on the inject route.

A negative suite against an eUICC needs an eIM that gets one thing wrong per
operation. QUEUE ``--fault`` (and the GUI's Inject fault) already gave a bad
eimSignature, a counterValue at the stored one or past 0x7FFFFF, an eidValue
of another eUICC, an unknown eimId and a wrong associationToken. The damaged
list is new: SGP.32 v1.3 §5.9.1 (p.124), "If a PSMO or an eCO in the eUICC
Package is unknown or unsupported, or the command data cannot be interpreted,
the error code SHALL be unknownOrDamagedCommand". The package is signed over
the damaged list, so the eUICC reaches the PSMO execution past its signature,
EID and counter checks and answers with a signed result.
"""

from __future__ import annotations

import ast
import unittest
from pathlib import Path

from SCP11.eim_local.engine.catalogue import DAMAGED_COMMAND_DATA, FAULTS, OperationError, damaged_items
from SCP11.eim_local.engine.service import ROUTE_INJECT, STATE_ERROR, OperationRequest
from SCP11.shared.ber_tlv import read_ber_tlv
from SIMCARD.sgp32_packages import decode_euicc_package_request, verify_eim_signature
from tests.test_local_eim_inject import InjectBase

OPS_MODULE = Path(__file__).resolve().parents[1] / "yggdrasim_common" / "gui_server" / "actions" / "eim_local_ops.py"


class DamagedListTests(InjectBase):
    def _faulted(self, type_name: str, fault: str) -> int:
        request = OperationRequest(eid=self.card.eid, type=type_name, fault=fault)
        return self.engine.submit([request])[0].id

    def test_the_damaged_list_is_signed_and_reaches_psmo_execution(self) -> None:
        self.prime()
        operation_id = self._faulted("PROFILE_INFO_LIST", "damaged-list")
        self.run_inject()
        operation = self.engine.operation(operation_id)
        envelope = decode_euicc_package_request(bytes.fromhex(operation.served_hex))
        first_tag, first_value, _raw, _end = read_ber_tlv(envelope.psmo_items[0], 0)
        self.assertEqual((first_tag.hex().upper(), bytes(first_value)), ("BF2D", DAMAGED_COMMAND_DATA))
        public_key = self.engine.identity().signing_public_key_der()
        token = self.engine.record(self.card.eid).association_token
        self.assertTrue(verify_eim_signature(public_key, envelope.signed_blob, envelope.eim_signature, token or 0))
        # The eUICC answered with a signed result: the package passed signature, EID and counter checks.
        self.assertEqual((operation.state, operation.route), (STATE_ERROR, ROUTE_INJECT))
        self.assertNotIn("euiccPackageErrorUnsigned", operation.history[-1]["event"])
        self.assertTrue(any("fault injected" in warning for warning in operation.warnings))

    def test_the_items_after_the_damaged_one_are_kept(self) -> None:
        first = bytes.fromhex("A600")
        second = bytes.fromhex("BF2D00")
        damaged = damaged_items(first + second)
        self.assertEqual(damaged, bytes.fromhex("A603") + DAMAGED_COMMAND_DATA + second)
        with self.assertRaises(OperationError):
            damaged_items(b"")

    def test_the_damaged_command_data_does_not_read_as_a_tlv(self) -> None:
        with self.assertRaises(ValueError):
            read_ber_tlv(DAMAGED_COMMAND_DATA, 0)


class FaultsOnTheInjectRouteTests(InjectBase):
    def test_every_fault_is_carried_by_injection_and_draws_an_error(self) -> None:
        self.prime()
        for fault in FAULTS:
            with self.subTest(fault=fault):
                request = OperationRequest(eid=self.card.eid, type="PROFILE_INFO_LIST", fault=fault)
                operation_id = self.engine.submit([request])[0].id
                self.run_inject()
                operation = self.engine.operation(operation_id)
                self.assertEqual((operation.state, operation.route), (STATE_ERROR, ROUTE_INJECT), operation.history)


class GuiChoicesTests(unittest.TestCase):
    def test_the_gui_offers_every_fault_of_the_engine(self) -> None:
        # Read from the source: the GUI module keeps its own copy so the server starts without the engine.
        tree = ast.parse(OPS_MODULE.read_text(encoding="utf-8"))
        choices = next(ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
                       and any(getattr(target, "id", "") == "FAULT_CHOICES" for target in node.targets))
        self.assertEqual(choices, ["", *FAULTS])


if __name__ == "__main__":
    unittest.main()
