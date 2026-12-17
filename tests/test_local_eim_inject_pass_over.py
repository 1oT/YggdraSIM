# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""INJECT passes over what injection cannot carry and sends the operations behind it.

SGP.32 v1.3 §5.14.4 Table 18 is closed: an eIM Package holds an
EuiccPackageRequest, an IpaEuiccDataRequest, a ProfileDownloadTriggerRequest or
EimAcknowledgements. A device-side function (ES10b.ProfileRollback,
ExecuteFallbackMechanism, ReturnFromFallback; §5.9.16, §5.9.20, §5.9.21) is
called by the IPA itself, so no eIM Package carries it, and the listener in
this tree runs no download for an injected trigger. Before, the first such
operation ended the run and every operation behind it stayed CREATED; now it
stays queued in its place, INJECT says once which route carries it, and goes
on. DELIVER, the reader as the IoT Device, then carries the device functions.
"""

from __future__ import annotations

import contextlib
import io
import os
import tempfile
import unittest
from unittest import mock

from SCP11.eim_local.engine.delivery import deliver
from SCP11.eim_local.engine.service import ROUTE_DIRECT, ROUTE_INJECT, STATE_CREATED, STATE_SUCCESS
from SCP11.eim_local.main import EimLocalShell
from tests.test_local_eim_engine import EIM_ID, SimCard
from tests.test_local_eim_inject import InjectBase, ListenerBase, SimIpa

DEVICE_FUNCTIONS = ("PROFILE_ROLLBACK", "EXECUTE_FALLBACK", "RETURN_FROM_FALLBACK")


class PassOverTests(InjectBase):
    def test_a_device_function_between_two_lists_stays_queued_and_the_second_list_is_sent(self) -> None:
        self.prime()
        first = self.queue("PROFILE_INFO_LIST")
        rollback = self.queue("PROFILE_ROLLBACK")
        second = self.queue("PROFILE_INFO_LIST")
        position = self.engine.operation(rollback).position
        self.run_inject()
        self.assertEqual((self.state_of(first), self.state_of(second)), (STATE_SUCCESS, STATE_SUCCESS))
        operation = self.engine.operation(rollback)
        self.assertEqual((operation.state, operation.position, operation.served_hex), (STATE_CREATED, position, ""))
        said = [line for line in self.lines if f"operation {rollback} " in line]
        self.assertEqual(len(said), 1, self.lines)
        self.assertIn("device-side function", said[0])
        self.assertIn("DELIVER", said[0])
        self.assertFalse(any(line.startswith("[!]") for line in self.lines), self.lines)

    def test_each_device_function_is_passed_over(self) -> None:
        self.prime()
        waiting = [self.queue(name) for name in DEVICE_FUNCTIONS]
        listing = self.queue("PROFILE_INFO_LIST")
        self.run_inject()
        self.assertEqual(self.state_of(listing), STATE_SUCCESS)
        self.assertEqual([self.state_of(operation_id) for operation_id in waiting], [STATE_CREATED] * 3)
        for operation_id in waiting:
            self.assertEqual(sum(1 for line in self.lines if f"operation {operation_id} " in line), 1, self.lines)

    def test_once_sends_the_operation_behind_a_device_function(self) -> None:
        self.prime()
        rollback = self.queue("PROFILE_ROLLBACK")
        listing = self.queue("PROFILE_INFO_LIST")
        steps = self.run_inject(once=True)
        self.assertEqual([step.operation_id for step in steps], [listing])
        self.assertEqual((self.state_of(rollback), self.state_of(listing)), (STATE_CREATED, STATE_SUCCESS))

    def test_a_download_is_passed_over_without_its_data_request(self) -> None:
        self.prime()
        download = self.queue("PROFILE_DOWNLOAD_TRIGGER", activation_code="1$smdp.example.test$MATCHING-ID")
        listing = self.queue("PROFILE_INFO_LIST")
        self.run_inject()
        self.assertEqual((self.state_of(download), self.state_of(listing)), (STATE_CREATED, STATE_SUCCESS))
        self.assertNotIn("profileDownloadTriggerRequest", self.transport.kinds())
        # The data request asked before each download is the polling IPA's: injection did not ask it.
        self.assertNotIn("download_data_for", self.engine.record(self.card.eid).data)
        self.assertNotIn("ipaEuiccDataRequest", self.transport.kinds())
        self.assertTrue(any("is a profile download" in line and "SERVE" in line for line in self.lines), self.lines)

    def test_deliver_then_carries_the_device_functions_injection_passed_over(self) -> None:
        self.prime()
        waiting = [self.queue(name) for name in DEVICE_FUNCTIONS]
        listing = self.queue("PROFILE_INFO_LIST")
        self.run_inject()
        self.assertEqual(self.engine.operation(listing).route, ROUTE_INJECT)
        deliver(self.engine, self.card.exchange, self.card.eid)
        for operation_id in waiting:
            operation = self.engine.operation(operation_id)
            self.assertTrue(operation.final, (operation.type, operation.state))
            self.assertEqual(operation.route, ROUTE_DIRECT)
            self.assertEqual(operation.result.get("kind"), "device")


class ShellBatchTests(ListenerBase):
    """The shell's batch: a run that passed over an operation is no failed command (exit code 0)."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        environment = mock.patch.dict(os.environ, {"YGGDRASIM_LOCAL_EIM_STORE": folder.name})
        environment.start()
        self.addCleanup(environment.stop)
        self.shell = EimLocalShell()
        engine = self.shell._engine_verbs.engine
        engine.new_identity(eim_id=EIM_ID, eim_fqdn="eim.yggdrasim.local")
        self.card = SimCard()
        engine.associate(self.card.exchange, self.card.eid)
        self.engine = engine
        reader = mock.patch.object(type(self.shell._engine_verbs), "_with_reader",
                                   side_effect=AssertionError("INJECT opened the reader"))
        reader.start()
        self.addCleanup(reader.stop)

    def test_a_batch_with_a_passed_over_device_function_succeeds(self) -> None:
        listener = self.serve(SimIpa(self.card).answer)
        eid = self.card.eid
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            ok = self.shell.run_commands(f"QUEUE ROLLBACK {eid}; QUEUE LIST-PROFILES {eid}; "
                                         f"INJECT {eid} target={listener.url}")
        self.assertTrue(ok, output.getvalue())
        self.assertIn("device-side function", output.getvalue())
        states = {operation.type: operation.state for operation in self.engine.operations(eid=eid)}
        self.assertEqual((states["PROFILE_ROLLBACK"], states["PROFILE_INFO_LIST"]), (STATE_CREATED, STATE_SUCCESS))


if __name__ == "__main__":
    unittest.main()
