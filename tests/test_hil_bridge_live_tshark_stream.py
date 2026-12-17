# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

from __future__ import annotations

import io
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from Tools.HilBridge.live_tshark_stream import (
    DEFAULT_STREAM_QUEUE_CAPACITY,
    LiveTsharkStream,
    LiveTsharkStreamOptions,
    build_live_stream_command,
    ensure_fifo,
)


SAMPLE_LINES = [
    '"1"\t"0.000000000"\t"1744634400.123456"\t"127.0.0.1"\t"127.0.0.1"\t"GSMTAP"\t"40"\t"Sample A"\t"0a:1b:2c"',
    '"2"\t"0.000500000"\t"1744634400.678901"\t"127.0.0.1"\t"127.0.0.1"\t"GSMTAP"\t"44"\t"Sample B"\t"ab:cd"',
    '"3"\t"0.001000000"\t"1744634400.999999"\t"127.0.0.1"\t"127.0.0.1"\t"GSMTAP"\t"48"\t"Sample C"\t"ff"',
]


class FakeProcess:
    """Minimal Popen-like stand-in used by LiveTsharkStream tests."""

    def __init__(
        self,
        stdout_lines: list[str],
        *,
        delay_between_lines: float = 0.0,
        stderr_payload: bytes = b"",
    ) -> None:
        self._stdout_lines = list(stdout_lines)
        self._delay_between_lines = float(delay_between_lines)
        self._stderr_payload = bytes(stderr_payload)
        self._exit_event = threading.Event()
        self._returncode: int | None = None
        self.stdout = _SlowTextIterator(
            self._stdout_lines,
            delay=self._delay_between_lines,
            close_event=self._exit_event,
        )
        self.stderr = io.BytesIO(self._stderr_payload)

    def poll(self) -> int | None:
        return self._returncode

    def terminate(self) -> None:
        self._returncode = 143
        self._exit_event.set()

    def kill(self) -> None:
        self._returncode = 137
        self._exit_event.set()

    def wait(self, *, timeout: float | None = None) -> int | None:
        self._exit_event.wait(timeout=timeout)
        return self._returncode


class _SlowTextIterator:
    """Iterator that yields pre-supplied lines with optional delays and supports early close."""

    def __init__(
        self,
        lines: list[str],
        *,
        delay: float,
        close_event: threading.Event,
    ) -> None:
        self._lines = list(lines)
        self._index = 0
        self._delay = float(delay)
        self._close_event = close_event
        self._closed = False

    def __iter__(self) -> "_SlowTextIterator":
        return self

    def __next__(self) -> bytes:
        if self._closed or self._close_event.is_set():
            raise StopIteration
        if self._index >= len(self._lines):
            raise StopIteration
        next_line = self._lines[self._index]
        self._index += 1
        if self._delay > 0.0:
            time.sleep(self._delay)
        return (next_line + "\n").encode("utf-8")

    def close(self) -> None:
        self._closed = True


class BuildLiveStreamCommandTests(unittest.TestCase):
    def test_command_contains_fifo_interface_and_line_flush(self) -> None:
        command = build_live_stream_command(
            "/tmp/example.fifo",
            tshark_binary="/usr/bin/tshark",
        )
        self.assertIn("-i", command)
        fifo_index = command.index("-i")
        self.assertEqual(command[fifo_index + 1], "/tmp/example.fifo")
        self.assertIn("-l", command)
        self.assertEqual(command[0], "/usr/bin/tshark")

    def test_extra_command_tokens_are_appended(self) -> None:
        command = build_live_stream_command(
            "/tmp/example.fifo",
            extra_command=("--disable-protocol", "tcp"),
        )
        self.assertEqual(command[-2], "--disable-protocol")
        self.assertEqual(command[-1], "tcp")


class EnsureFifoTests(unittest.TestCase):
    def test_ensure_fifo_creates_named_pipe(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            fifo_path = Path(temp_dir) / "live.fifo"
            ensure_fifo(str(fifo_path))
            self.assertTrue(fifo_path.exists())
            import stat
            self.assertTrue(stat.S_ISFIFO(os.stat(fifo_path).st_mode))

    def test_ensure_fifo_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            fifo_path = Path(temp_dir) / "live.fifo"
            ensure_fifo(str(fifo_path))
            ensure_fifo(str(fifo_path))
            self.assertTrue(fifo_path.exists())

    def test_ensure_fifo_rejects_empty_path(self) -> None:
        with self.assertRaises(ValueError):
            ensure_fifo("")

    def test_ensure_fifo_rejects_existing_regular_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            regular_path = Path(temp_dir) / "regular.txt"
            regular_path.write_text("", encoding="utf-8")
            with self.assertRaises(OSError):
                ensure_fifo(str(regular_path))


class LiveTsharkStreamTests(unittest.TestCase):
    def _make_stream(
        self,
        fifo_path: str,
        stdout_lines: list[str],
        *,
        delay_between_lines: float = 0.0,
        stderr_payload: bytes = b"",
    ) -> tuple[LiveTsharkStream, FakeProcess]:
        fake_process_slot: dict[str, FakeProcess] = {}

        def popen_factory(command, environment):
            fake = FakeProcess(
                stdout_lines,
                delay_between_lines=delay_between_lines,
                stderr_payload=stderr_payload,
            )
            fake_process_slot["process"] = fake
            return fake

        stream = LiveTsharkStream(
            LiveTsharkStreamOptions(
                fifo_path=fifo_path,
                tshark_binary="echo",
                queue_capacity=DEFAULT_STREAM_QUEUE_CAPACITY,
            ),
            popen_factory=popen_factory,
        )
        self.assertTrue(stream.start())
        return stream, fake_process_slot["process"]

    def _wait_for_row_count(
        self,
        stream: LiveTsharkStream,
        *,
        expected_count: int,
        timeout_seconds: float = 2.0,
    ) -> list:
        deadline = time.monotonic() + float(timeout_seconds)
        collected: list = []
        while time.monotonic() < deadline:
            collected.extend(stream.drain())
            if len(collected) >= expected_count:
                return collected
            time.sleep(0.02)
        collected.extend(stream.drain())
        return collected

    def test_stream_parses_stdout_lines_into_summary_rows(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            fifo_path = Path(temp_dir) / "live.fifo"
            stream, _ = self._make_stream(str(fifo_path), SAMPLE_LINES)
            try:
                rows = self._wait_for_row_count(stream, expected_count=3)
                self.assertEqual(len(rows), 3)
                self.assertEqual([row.number for row in rows], [1, 2, 3])
                self.assertEqual(rows[0].info, "Sample A")
                self.assertEqual(rows[0].udp_payload_hex, "0A1B2C")
            finally:
                stream.stop(timeout=0.5)

    def test_drain_returns_empty_when_no_rows_pending(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            fifo_path = Path(temp_dir) / "live.fifo"
            stream, _ = self._make_stream(str(fifo_path), [], delay_between_lines=0.0)
            try:
                time.sleep(0.1)
                self.assertEqual(stream.drain(), [])
            finally:
                stream.stop(timeout=0.5)

    def test_error_text_includes_stderr_tail(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            fifo_path = Path(temp_dir) / "live.fifo"
            stream, _ = self._make_stream(
                str(fifo_path),
                [],
                stderr_payload=b"tshark: Capture child died unexpectedly.\n",
            )
            try:
                deadline = time.monotonic() + 1.0
                while time.monotonic() < deadline:
                    if "Capture child died" in stream.error_text():
                        break
                    time.sleep(0.02)
                self.assertIn("Capture child died", stream.error_text())
            finally:
                stream.stop(timeout=0.5)

    def test_start_fails_gracefully_when_popen_raises(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            fifo_path = Path(temp_dir) / "live.fifo"

            def failing_factory(command, environment):
                raise RuntimeError("tshark is missing from test harness.")

            stream = LiveTsharkStream(
                LiveTsharkStreamOptions(fifo_path=str(fifo_path)),
                popen_factory=failing_factory,
            )
            self.assertFalse(stream.start())
            self.assertIn("tshark is missing", stream.error_text())

    def test_stop_is_idempotent_and_closes_keepalive_fd(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            fifo_path = Path(temp_dir) / "live.fifo"
            stream, _ = self._make_stream(str(fifo_path), SAMPLE_LINES)
            stream.stop(timeout=0.5)
            stream.stop(timeout=0.5)
            self.assertFalse(stream.is_alive())

    def test_start_stops_the_process_when_a_reader_thread_cannot_start(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            fifo_path = Path(temp_dir) / "live.fifo"
            started: list[FakeProcess] = []

            def popen_factory(command, environment):
                started.append(FakeProcess([]))
                return started[-1]

            stream = LiveTsharkStream(
                LiveTsharkStreamOptions(fifo_path=str(fifo_path)),
                popen_factory=popen_factory,
            )
            with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
                self.assertFalse(stream.start())
            self.assertEqual(len(started), 1)
            self.assertIsNotNone(started[0].poll(), "the started process was left running")
            self.assertIn("Could not start the tshark readers", stream.error_text())
            self.assertIsNone(stream._runtime.keepalive_fd)


# A stand-in for tshark. Its first child ignores SIGTERM, SIGINT and SIGHUP, as the child tshark
# forks for dumpcap does until it reaches exec (it still runs tshark's own handler there).
_FAKE_TSHARK = """#!/bin/sh
( trap '' TERM INT HUP; while :; do sleep 0.05; done ) &
echo "$$ $!" > "$FAKE_TSHARK_PIDS"
exec sleep 30
"""


def _pid_gone(pid: int) -> bool:
    if os.path.isdir("/proc/self"):
        try:
            with open(f"/proc/{pid}/stat", encoding="ascii") as handle:
                return handle.read().rsplit(")", 1)[1].split()[0] == "Z"
        except FileNotFoundError:
            return True
        except OSError:
            pass
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    return False


def _wait_until(predicate, timeout_seconds: float) -> bool:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


@unittest.skipUnless(os.name == "posix", "process groups are POSIX")
class LiveTsharkStreamProcessTests(unittest.TestCase):
    """The capture process and everything it forks end with the stream or its owner."""

    def setUp(self) -> None:
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.directory = Path(temp_dir.name)
        self.fifo_path = self.directory / "live.fifo"
        self.pid_file = self.directory / "pids"
        self.fake_tshark = self.directory / "fake-tshark"
        self.fake_tshark.write_text(_FAKE_TSHARK, encoding="ascii")
        self.fake_tshark.chmod(0o700)
        patcher = mock.patch.dict(os.environ, {"FAKE_TSHARK_PIDS": str(self.pid_file)})
        patcher.start()
        self.addCleanup(patcher.stop)

    def _started_pids(self) -> tuple[int, int]:
        self.assertTrue(
            _wait_until(lambda: len(self.pid_file.read_text().split()) == 2 if self.pid_file.exists() else False, 10.0),
            "the stand-in for tshark did not start",
        )
        leader, child = (int(word) for word in self.pid_file.read_text().split())
        for pid in (leader, child):
            self.addCleanup(self._kill_quietly, pid)
        return leader, child

    @staticmethod
    def _kill_quietly(pid: int) -> None:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass

    def test_the_capture_process_has_a_process_group_of_its_own(self) -> None:
        stream = LiveTsharkStream(
            LiveTsharkStreamOptions(fifo_path=str(self.fifo_path), tshark_binary=str(self.fake_tshark))
        )
        self.assertTrue(stream.start())
        try:
            leader, child = self._started_pids()
            self.assertEqual(os.getpgid(leader), leader)
            self.assertNotEqual(os.getpgid(leader), os.getpgrp())
            self.assertEqual(os.getpgid(child), leader)
        finally:
            stream.stop(timeout=1.0)

    def test_stop_ends_what_the_capture_process_forked(self) -> None:
        stream = LiveTsharkStream(
            LiveTsharkStreamOptions(fifo_path=str(self.fifo_path), tshark_binary=str(self.fake_tshark))
        )
        self.assertTrue(stream.start())
        leader, child = self._started_pids()
        stream.stop(timeout=1.0)
        self.assertTrue(_wait_until(lambda: _pid_gone(leader), 3.0), "the capture process outlived stop()")
        self.assertTrue(_wait_until(lambda: _pid_gone(child), 3.0), "a child of the capture process outlived stop()")

    @unittest.skipUnless(sys.platform.startswith("linux"), "PR_SET_PDEATHSIG is Linux")
    def test_the_capture_process_dies_with_its_owner(self) -> None:
        owner = subprocess.run(
            [
                sys.executable,
                "-c",
                "import os, sys, time\n"
                "sys.path.insert(0, sys.argv[1])\n"
                "from Tools.HilBridge.live_tshark_stream import LiveTsharkStream, LiveTsharkStreamOptions\n"
                "stream = LiveTsharkStream(LiveTsharkStreamOptions(fifo_path=sys.argv[2], tshark_binary=sys.argv[3]))\n"
                "assert stream.start()\n"
                "deadline = time.monotonic() + 10\n"
                "while not os.path.exists(sys.argv[4]) and time.monotonic() < deadline:\n"
                "    time.sleep(0.02)\n"
                "time.sleep(0.2)\n"
                "os._exit(0)\n",
                str(Path(__file__).resolve().parents[1]),
                str(self.fifo_path),
                str(self.fake_tshark),
                str(self.pid_file),
            ],
            timeout=60,
            check=False,
        )
        self.assertEqual(owner.returncode, 0)
        leader, _child = self._started_pids()
        self.assertTrue(_wait_until(lambda: _pid_gone(leader), 3.0), "the capture process outlived its owner")


if __name__ == "__main__":
    unittest.main()
