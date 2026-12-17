# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""A faulted operation's lines name the fault, never an answer the eUICC did not give.

The catalogue's fault texts carried the answer each fault expects ("counterValue
above 0x7FFFFF (expect counterValueOutOfRange or replayError)"), and an
operation repeated the text as its warning. A tool reading the eIM's output for
the card's answer found it there before the card had answered: an operation the
card answered SUCCESS, and one it never answered, both read as the expected
error. The expectation is now kept apart (FAULT_ANSWERS, shown by HELP QUEUE).

counter-overflow serves counterValue 0x800000. GSMA SGP.32 v1.3 section
2.11.1.1 has an eUICC handle counter values "at least up to value of 8388607
(0x7FFFFF)", and section 2.11.1.1.1 gives counterValueOutOfRange only "in case
the counterValue exceeds the maximum value supported by the eUICC": an eUICC
with a wider range accepts the package, which the expectation now says.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

from SCP11.eim_local.engine import codec
from SCP11.eim_local.engine.catalogue import FAULT_ACCEPTED, FAULT_ANSWERS, FAULTS, fault_answers_text
from SCP11.eim_local.engine.esipa import handle_asn1
from SCP11.eim_local.engine_shell import DOCS, EngineVerbs
from tests.test_local_eim_service import ServiceTestBase
from tests.test_local_eim_traffic import _request

# Every result name the eUICC can give to a signed package (codec's tables, SGP.32 v1.3 section 2.11.2.1)
# and every answer the catalogue expects.
RESULT_NAMES = (
    set(codec.EUICC_PACKAGE_ERRORS.values())
    | set(codec.EUICC_PACKAGE_UNSIGNED_ERRORS.values())
    | {"euiccPackageErrorUnsigned", "euiccPackageErrorSigned", "processingTerminated", "unknownOrDamagedCommand"}
    | {word for answers in FAULT_ANSWERS.values() for answer in answers for word in answer.split()
       if answer != FAULT_ACCEPTED}
)


def _named_results(text: str) -> set[str]:
    return {name for name in RESULT_NAMES if name in text}


class FaultTextTests(ServiceTestBase):
    def test_every_fault_has_its_answers_and_no_fault_text_names_one(self) -> None:
        self.assertEqual(set(FAULTS), set(FAULT_ANSWERS))
        for fault, text in FAULTS.items():
            self.assertEqual(_named_results(text), set(), fault)
            self.assertNotIn("expect", text, fault)

    def test_counter_overflow_may_be_accepted(self) -> None:
        self.assertEqual(FAULT_ANSWERS["counter-overflow"],
                         ("counterValueOutOfRange", "replayError", FAULT_ACCEPTED))
        self.assertIn("0x800000", FAULTS["counter-overflow"])
        self.assertIn("counter-overflow (counterValueOutOfRange, replayError or accepted)", DOCS["QUEUE"]["summary"])
        for fault in FAULTS:
            self.assertIn(f"{fault} ({fault_answers_text(fault)})", DOCS["QUEUE"]["summary"])

    def test_queue_and_op_name_no_answer_before_the_card_gives_one(self) -> None:
        lines: list[str] = []
        verbs = EngineVerbs(SimpleNamespace(session=None), emit=lines.append)
        for fault in FAULTS:
            with self.subTest(fault=fault):
                lines.clear()
                verbs.cmd_queue(f"LIST-PROFILES {self.card.eid} --fault {fault}")
                queued = "\n".join(lines)
                self.assertIn(f"fault injected: {FAULTS[fault]}", queued)
                self.assertEqual(_named_results(queued), set(), queued)
                operation_id = max(entry.id for entry in self.engine.operations(eid=self.card.eid))
                lines.clear()
                verbs.cmd_op(str(operation_id))
                verbs.cmd_op(f"{operation_id} --json")
                self.assertEqual(_named_results("\n".join(lines)), set(), lines)
                if fault == "damaged-list":
                    # Its served package is narrated as "not readable".
                    self.engine.cancel(operation_id)
                    continue
                # Served and not yet answered: the package's rows name no result either.
                handle_asn1(self.engine, _request(self.card.eid))
                operation = self.engine.operation(operation_id)
                self.assertEqual(operation.state, "SENT")
                lines.clear()
                verbs.cmd_op(str(operation_id))
                self.assertEqual(_named_results("\n".join(lines)), set(), lines)
                self.assertEqual(_named_results(json.dumps(operation.warnings)), set())
                self.engine.cancel(operation_id)
