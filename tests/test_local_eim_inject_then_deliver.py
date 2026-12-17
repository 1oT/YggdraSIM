# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Every queued operation reaches the eUICC when INJECT and DELIVER take turns.

The run an IPA listener and a reader share: the fallback attribute is set by
injection; a rollback, the fallback mechanism, the return from it and a
Profile list are queued behind it. INJECT carries the list and passes over
the three device-side functions (SGP.32 v1.3 §5.14.4 Table 18 has no eIM
Package for them; the IPA calls ES10b.ProfileRollback,
ExecuteFallbackMechanism and ReturnFromFallback itself, §5.9.16, §5.9.20,
§5.9.21), and DELIVER, the reader as the IoT Device, runs them. Before, the
first device-side function ended every INJECT and the list behind it was
never sent.
"""

from __future__ import annotations

import unittest

from SCP11.eim_local.engine.delivery import deliver
from SCP11.eim_local.engine.service import ROUTE_DIRECT, ROUTE_INJECT, STATE_CREATED, STATE_ERROR, STATE_SUCCESS
from tests.test_local_eim_engine import DISABLED, ENABLED
from tests.test_local_eim_inject import InjectBase


class InjectThenDeliverTests(InjectBase):
    def test_the_fallback_functions_and_the_list_behind_them_all_run(self) -> None:
        self.prime()
        # The simulated eUICC's disabled Profile has fallbackAllowed TRUE (SGP.32 v1.3 §4.4).
        fallback = self.queue("SET_FALLBACK_ATTRIBUTE", iccid=DISABLED)
        self.run_inject()
        self.assertEqual(self.state_of(fallback), STATE_SUCCESS)

        rollback = self.queue("PROFILE_ROLLBACK")
        execute = self.queue("EXECUTE_FALLBACK")
        back = self.queue("RETURN_FROM_FALLBACK")
        listing = self.queue("PROFILE_INFO_LIST")
        self.run_inject()
        self.assertEqual((self.state_of(listing), self.engine.operation(listing).route), (STATE_SUCCESS, ROUTE_INJECT))
        self.assertEqual([self.state_of(i) for i in (rollback, execute, back)], [STATE_CREATED] * 3)
        self.assertFalse(any(line.startswith("[!]") for line in self.lines), self.lines)

        resets: list[str] = []
        deliver(self.engine, self.card.exchange, self.card.eid, reset=lambda: resets.append("reset") is None)
        outcome = {operation_id: self.engine.operation(operation_id) for operation_id in (rollback, execute, back)}
        self.assertTrue(all(operation.route == ROUTE_DIRECT for operation in outcome.values()))
        # No enable PSMO granted a rollback since the last package (§5.9.16): the eUICC refuses it.
        self.assertEqual(outcome[rollback].state, STATE_ERROR)
        self.assertIn("rollbackNotAllowed", outcome[rollback].error)
        self.assertEqual((outcome[execute].state, outcome[back].state), (STATE_SUCCESS, STATE_SUCCESS))
        self.assertEqual(outcome[execute].result["items"], ["executeFallbackMechanismResult: ok (0)"])
        self.assertEqual(outcome[back].result["items"], ["returnFromFallbackResult: ok (0)"])
        self.assertEqual(len(resets), 2)

        final = self.queue("PROFILE_INFO_LIST")
        self.run_inject()
        self.assertEqual(self.state_of(final), STATE_SUCCESS)
        profiles = {profile["iccid"]: profile["state"] for profile in self.engine.record(self.card.eid).profiles}
        self.assertEqual((profiles[ENABLED], profiles[DISABLED]), ("enabled", "disabled"))


if __name__ == "__main__":
    unittest.main()
