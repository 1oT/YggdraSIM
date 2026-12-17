# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The Local eIM store under a writer that holds the write lock past the busy timeout.

A writer whose commit waits for the file system's journal holds the lock
meanwhile; under other processes' writes that took 10-56 s and once over 4
minutes, past the 15 s busy timeout, and protocol sweeps died at BEGIN
IMMEDIATE with "database is locked". A transaction of a store given patience
(the sweep's) tries BEGIN again until it runs out; nothing is written before
BEGIN succeeds. A store answering a device keeps one busy timeout.
"""

from __future__ import annotations

import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from SCP11.eim_local.engine import store as store_module
from SCP11.eim_local.engine.store import EimStore, TlsHandshake

HOLD_SECONDS = 1.2


class StoreLockTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "local_eim.sqlite3"
        self.store = EimStore(self.path)
        busy = mock.patch.object(store_module, "BUSY_TIMEOUT_SECONDS", 0.1)
        busy.start()
        self.addCleanup(busy.stop)

    def _hold_the_write_lock(self, seconds: float) -> threading.Thread:
        """Another connection takes the write lock and keeps it for *seconds*, as a writer in a slow commit does."""
        taken = threading.Event()

        def hold() -> None:
            other = sqlite3.connect(str(self.path), timeout=5.0, isolation_level=None)
            try:
                other.execute("BEGIN IMMEDIATE")
                other.execute("INSERT INTO setting (key, value) VALUES ('holder', '1') "
                              "ON CONFLICT(key) DO UPDATE SET value = excluded.value")
                taken.set()
                time.sleep(seconds)
                other.execute("COMMIT")
            finally:
                other.close()

        thread = threading.Thread(target=hold, daemon=True)
        thread.start()
        self.assertTrue(taken.wait(5.0), "the holder never took the lock")
        self.addCleanup(thread.join, 10.0)
        return thread

    def test_a_patient_store_waits_past_the_busy_timeout_for_the_lock(self) -> None:
        patient = EimStore(self.path, patience=store_module.TRANSACTION_PATIENCE_SECONDS)
        self._hold_the_write_lock(HOLD_SECONDS)
        started = time.monotonic()
        patient.set_setting("after", 1)
        self.assertGreaterEqual(time.monotonic() - started, HOLD_SECONDS * 0.5)
        self.assertEqual(patient.setting("after"), 1)
        self.assertEqual(patient.setting("holder"), 1)

    def test_a_store_without_patience_gives_up_after_one_busy_timeout(self) -> None:
        self.assertEqual(self.store.patience, 0.0)
        holder = self._hold_the_write_lock(HOLD_SECONDS * 4)
        with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
            self.store.set_setting("after", 1)
        # It gave up while the lock was still held, not after the holder let go.
        self.assertTrue(holder.is_alive())

    def test_a_handshake_record_waits_when_given_patience(self) -> None:
        self._hold_the_write_lock(HOLD_SECONDS)
        with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
            self.store.insert_handshake(TlsHandshake(id=0, at="", outcome="completed"), patience=0.0)
        handshake_id = self.store.insert_handshake(
            TlsHandshake(id=0, at="", outcome="refused", alert="bad_certificate"),
            patience=store_module.TRANSACTION_PATIENCE_SECONDS)
        self.assertGreater(handshake_id, 0)

    def test_the_patience_is_bounded(self) -> None:
        holder = self._hold_the_write_lock(HOLD_SECONDS * 4)
        with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
            with self.store.transaction(patience=0.3) as connection:
                connection.execute("INSERT INTO setting (key, value) VALUES ('never', '1')")
        self.assertTrue(holder.is_alive())
        self.assertIsNone(self.store.setting("never"))

    def test_an_error_other_than_a_lock_is_not_tried_again(self) -> None:
        calls: list[str] = []

        class _Connection:
            def execute(self, statement: str) -> None:
                calls.append(statement)
                raise sqlite3.OperationalError("disk I/O error")

        with self.assertRaisesRegex(sqlite3.OperationalError, "disk I/O error"):
            store_module._begin_immediate(_Connection(), patience=5.0)
        self.assertEqual(calls, ["BEGIN IMMEDIATE"])


if __name__ == "__main__":
    unittest.main()
