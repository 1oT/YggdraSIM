# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""
CLI entry point for the APDU mutation fuzzer.

The CLI is intentionally noisy about the safety gates: it prints the
opt-in status, the allow-lists, and the crash-dump directory before
the first APDU is transmitted. Running without ``--i-mean-it`` or
without at least one ``--allow-iccid`` / ``--allow-imsi`` exits
immediately with a non-zero code.

Transport selection:

* ``--transport pcsc`` -- the PC/SC reader named exactly by ``--reader``;
  the card's ICCID is read from EF.ICCID for the safety gate. Requires
  :mod:`pyscard`.
* ``--transport null`` -- in-process smoke test harness. Always
  returns the fake probe ``("fake", "fake")`` and replies ``9000`` to
  every APDU. Useful for CI.
* ``--transport sim`` -- the in-process simulated eUICC. No hardware and
  nothing to brick, so this is the one target that can run unattended.
  The safety gate still applies unchanged; the CLI seeds the allow-list
  from the simulator's own probed identity when no ``--allow-iccid`` /
  ``--allow-imsi`` was supplied, and says so on stdout.

The runner itself lives in :mod:`Tools.ApduFuzz.runner`.
"""

from __future__ import annotations

import argparse
import os
import logging
import sys
from pathlib import Path
from typing import Sequence

from .corpus import Corpus, filter_select_only, load_corpus
from .mutators import MUTATORS
from .runner import FuzzerRunner
from .safety import FuzzerSafetyError, SafetyConfig, build_allow_set


_LOGGER = logging.getLogger(__name__)


class _NullTransport:
    """In-process fake transport that always returns 9000.

    Exists so CI / integration tests can exercise the CLI without a
    live reader. Every :func:`transmit` response is ``(b"", 0x9000)``.
    """

    def __init__(self, *, iccid: str, imsi: str) -> None:
        self._iccid = iccid
        self._imsi = imsi

    def probe_card_identity(self) -> tuple[str, str]:
        """Read the ATR and ICCID from the target card and return a summary dict."""
        return self._iccid, self._imsi

    def transmit(self, _apdu: bytes) -> tuple[bytes, int]:
        return b"", 0x9000

    def close(self) -> None:
        """Disconnect from the card reader and release resources."""
        return None


def _build_null_transport(args: argparse.Namespace) -> _NullTransport:
    iccid = str(args.null_iccid or "").strip()
    imsi = str(args.null_imsi or "").strip()
    if len(iccid) == 0 and len(imsi) == 0:
        iccid = "8988000000000000TEST"
    return _NullTransport(iccid=iccid, imsi=imsi)


class _SimulatorTransport:
    """Transport backed by the in-process simulated eUICC.

    ``SimulatedSimCardEngine.transmit`` returns ``(data, SW1, SW2)``;
    the runner contract wants ``(data, sw)``, so the two status bytes are
    folded here.
    """

    def __init__(self) -> None:
        from SIMCARD.connection import get_shared_engine

        self._engine = get_shared_engine()

    def probe_card_identity(self) -> tuple[str, str]:
        """Return the simulator's configured (ICCID, IMSI) pair."""
        state = self._engine.state
        iccid = str(getattr(state, "iccid", "") or "").strip()
        imsi = str(getattr(state, "imsi", "") or "").strip()
        return iccid, imsi

    def transmit(self, apdu: bytes) -> tuple[bytes, int]:
        from SIMCARD.connection import transmit_shared

        data, sw1, sw2 = transmit_shared(bytes(apdu))
        return data, ((sw1 & 0xFF) << 8) | (sw2 & 0xFF)

    def close(self) -> None:
        """The simulator is a process-wide singleton; nothing to release."""
        return None


def _build_sim_transport(_args: argparse.Namespace) -> _SimulatorTransport:
    return _SimulatorTransport()


# ETSI TS 102 221 v18.4 clause 11.1.1.2: SELECT by path from the MF (P1 '08'), no data returned (P2 '0C'),
# of EF.ICCID '2FE2' (clause 13.2, Table 13.3: READ ALW); clause 11.1.3: READ BINARY of its 10 bytes.
_SELECT_EF_ICCID = bytes.fromhex("00A4080C022FE2")
_READ_EF_ICCID = bytes.fromhex("00B000000A")


def _read_card_iccid(transmit) -> str:
    """The ICCID in the card's EF.ICCID, or '' when the card does not give it with '9000'.

    *transmit* takes an APDU and returns ``(data, sw)``. Any other status word,
    a short read or digits that are not BCD give '', so the safety gate
    refuses rather than fuzzing a card it could not name.
    """
    from SCP11.shared.iccid import decode_ef_iccid

    _data, sw = transmit(_SELECT_EF_ICCID)
    if sw != 0x9000:
        return ""
    data, sw = transmit(_READ_EF_ICCID)
    if sw != 0x9000:
        return ""
    try:
        return decode_ef_iccid(bytes(data))
    except ValueError:
        return ""


def _choose_reader(available, name: str):
    """The PC/SC reader named exactly *name*; SystemExit with the names when none is, or no name was given."""
    names = [str(reader) for reader in available]
    if len(available) == 0:
        raise SystemExit("[-] No PC/SC readers detected.")
    if len(name) == 0:
        raise SystemExit(f"[-] The pcsc transport needs --reader <name>, the reader's exact name. Available: {names}")
    for reader in available:
        if str(reader) == name:
            return reader
    raise SystemExit(f"[-] No PC/SC reader is named {name!r} (the name is matched exactly). Available: {names}")


class _PcscTransport:
    """A card in a PC/SC reader; the identity the safety gate checks is read from its EF.ICCID."""

    def __init__(self, connection, *, probe_iccid: str = "", probe_imsi: str = "", reader_hold=None) -> None:
        self._connection = connection
        self._probe_iccid = str(probe_iccid or "").strip()
        self._probe_imsi = str(probe_imsi or "").strip()
        # The reader's lock across processes (yggdrasim_common/reader_locks.py), held while
        # the transport lives, so an eSIM card session or another tool holding the reader
        # refuses this one by name instead of being reset under.
        self._reader_hold = reader_hold

    def probe_card_identity(self) -> tuple[str, str]:
        """Return (ICCID, IMSI): the ICCID read from the card, else the one --probe-iccid declares; --probe-imsi's IMSI."""
        iccid = _read_card_iccid(self.transmit)
        if len(iccid) == 0:
            # A card that does not give EF.ICCID (locked, or not a UICC) is named by the operator's declaration.
            iccid = self._probe_iccid
        return iccid, self._probe_imsi

    def transmit(self, apdu: bytes) -> tuple[bytes, int]:
        response, sw1, sw2 = self._connection.transmit(list(apdu))
        return bytes(response), (sw1 << 8) | sw2

    def close(self) -> None:
        """Disconnect from the card reader and release resources."""
        try:
            self._connection.disconnect()
        except Exception as disconnect_error:
            _LOGGER.warning(
                "pcsc disconnect raised: %s: %s",
                disconnect_error.__class__.__name__,
                disconnect_error,
            )
        hold, self._reader_hold = self._reader_hold, None
        if hold is not None:
            hold.release()


def _build_pcsc_transport(args: argparse.Namespace) -> _PcscTransport:
    try:
        from smartcard.System import readers  # type: ignore[import-not-found]
        from smartcard.CardConnection import CardConnection  # type: ignore[import-not-found]
    except ImportError as error:
        raise SystemExit(
            "[-] PC/SC transport requires pyscard. Install with "
            "`pip install pyscard` and ensure pcscd is running. "
            f"Underlying error: {error}"
        )

    from yggdrasim_common import reader_locks

    chosen = _choose_reader(list(readers()), str(args.reader or "").strip())
    try:
        hold = reader_locks.acquire(str(chosen), f"yggdrasim-apdu-fuzzer (pid {os.getpid()})", long_running=True)
    except reader_locks.ReaderBusyError as busy:
        raise SystemExit(f"[-] {busy}") from busy
    try:
        connection = chosen.createConnection()
        connection.connect(CardConnection.T0_protocol | CardConnection.T1_protocol)
    except BaseException:
        hold.release()
        raise
    return _PcscTransport(
        connection, probe_iccid=args.probe_iccid, probe_imsi=args.probe_imsi, reader_hold=hold
    )


def _parse_corpus(args: argparse.Namespace) -> Corpus:
    path = Path(args.corpus).expanduser().resolve()
    corpus = load_corpus(path)
    if args.select_only is True:
        return filter_select_only(corpus)
    return corpus


def _build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="yggdrasim-apdu-fuzzer",
        description=(
            "APDU mutation fuzzer. Replays a known-good corpus with "
            "random bit/length/tag mutations against a physical or "
            "fake-transport eUICC. Safety-gated: requires --i-mean-it "
            "plus an allow-list."
        ),
    )
    parser.add_argument(
        "--corpus",
        required=True,
        help="Path to a session-recorder JSON dump or a bare APDU list.",
    )
    parser.add_argument(
        "--seed",
        type=lambda s: int(str(s), 0),
        default=0xDEADBEEF,
        help="RNG seed (default 0xDEADBEEF). Integers may be decimal or hex.",
    )
    parser.add_argument(
        "--max-apdus",
        type=int,
        default=100,
        help="Upper bound on APDUs transmitted in this run (default 100).",
    )
    parser.add_argument(
        "--inter-command-delay",
        type=float,
        default=0.0,
        help="Sleep between commands in seconds (default 0).",
    )
    parser.add_argument(
        "--mutator",
        action="append",
        default=[],
        choices=sorted(MUTATORS.keys()),
        help="Enable a specific mutator. Repeat to enable several. Default: all.",
    )
    parser.add_argument(
        "--select-only",
        action="store_true",
        help="Restrict the corpus to SELECT (CLA=00 INS=A4) commands only.",
    )
    parser.add_argument("--i-mean-it", action="store_true", dest="i_mean_it")
    parser.add_argument(
        "--allow-iccid",
        action="append",
        default=[],
        help="Allow-list a card ICCID. Repeat for multiple.",
    )
    parser.add_argument(
        "--allow-imsi",
        action="append",
        default=[],
        help="Allow-list an IMSI. Repeat for multiple.",
    )
    parser.add_argument(
        "--workspace-root",
        default="",
        help="Workspace root used for crash-dump directory (default: cwd).",
    )
    parser.add_argument(
        "--crash-dump-root",
        default="",
        help="Override the crash-dump base directory.",
    )
    parser.add_argument(
        "--max-apdus-per-run",
        type=int,
        default=10_000,
        help="Safety cap on max APDUs per run (policy, default 10_000).",
    )
    parser.add_argument(
        "--transport",
        choices=["pcsc", "null", "sim"],
        default="null",
        help=(
            "Transport backend. 'null' is a fake that always returns 9000; "
            "'sim' drives the in-process simulated eUICC."
        ),
    )
    parser.add_argument(
        "--reader",
        default="",
        help="PC/SC reader, its exact name (pcsc transport only; required there).",
    )
    parser.add_argument(
        "--probe-iccid",
        default="",
        help="PC/SC only: the ICCID of a card that does not give its EF.ICCID (the read wins otherwise).",
    )
    parser.add_argument(
        "--probe-imsi",
        default="",
        help="PC/SC only: declare the card's IMSI for an --allow-imsi match (it is not read).",
    )
    parser.add_argument(
        "--null-iccid",
        default="",
        help="Null transport only: fake ICCID to report on probe.",
    )
    parser.add_argument(
        "--null-imsi",
        default="",
        help="Null transport only: fake IMSI to report on probe.",
    )
    return parser


def run_cli(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments and run the APDU fuzzer against the configured target."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    parser = _build_argument_parser()
    args = parser.parse_args(argv)

    workspace_root = (
        Path(args.workspace_root).expanduser().resolve()
        if len(str(args.workspace_root or "").strip()) > 0
        else Path.cwd().resolve()
    )
    crash_dump_root = (
        Path(args.crash_dump_root).expanduser().resolve()
        if len(str(args.crash_dump_root or "").strip()) > 0
        else None
    )
    allowed_iccids = build_allow_set(args.allow_iccid)
    allowed_imsis = build_allow_set(args.allow_imsi)

    # The simulator is in-process and has no physical card behind it, so the
    # allow-list has nothing to protect. Seed it from the simulator's own
    # identity rather than adding a gate bypass: assert_safety_gate still
    # runs, still matches, and the physical-card path is untouched.
    prebuilt_transport = None
    if args.transport == "sim":
        prebuilt_transport = _build_sim_transport(args)
        if len(allowed_iccids) == 0 and len(allowed_imsis) == 0:
            sim_iccid, sim_imsi = prebuilt_transport.probe_card_identity()
            allowed_iccids = build_allow_set([sim_iccid] if sim_iccid else [])
            allowed_imsis = build_allow_set([sim_imsi] if sim_imsi else [])
            sys.stdout.write(
                "[*] simulator target: seeded allow-list from the simulated card "
                f"(ICCID={sim_iccid or 'unknown'} IMSI={sim_imsi or 'unknown'})\n"
            )

    config = SafetyConfig(
        workspace_root=workspace_root,
        i_mean_it=bool(args.i_mean_it),
        allowed_iccids=allowed_iccids,
        allowed_imsis=allowed_imsis,
        crash_dump_root=crash_dump_root,
        max_apdus_per_run=max(1, int(args.max_apdus_per_run)),
    )

    try:
        corpus = _parse_corpus(args)
    except FileNotFoundError as error:
        sys.stderr.write(f"[-] {error}\n")
        return 4
    except ValueError as error:
        sys.stderr.write(f"[-] corpus parse error: {error}\n")
        return 4

    if corpus.command_count == 0:
        sys.stderr.write("[-] corpus yielded zero commands. Nothing to fuzz.\n")
        return 4

    if prebuilt_transport is not None:
        transport = prebuilt_transport
    elif args.transport == "pcsc":
        transport = _build_pcsc_transport(args)
    else:
        transport = _build_null_transport(args)

    enabled_mutators = tuple(args.mutator) if len(args.mutator) > 0 else None
    runner = FuzzerRunner(
        config=config,
        corpus=corpus,
        transport=transport,
        seed=int(args.seed),
        enabled_mutators=enabled_mutators,
        max_apdus=int(args.max_apdus),
        inter_command_delay_seconds=float(args.inter_command_delay),
    )

    try:
        stats = runner.execute()
    except FuzzerSafetyError as gate_error:
        sys.stderr.write(f"[-] safety gate refused the run: {gate_error}\n")
        return 5

    sys.stdout.write(
        f"[+] fuzzer run completed: sent={stats.sent} "
        f"crashes={stats.crashes} halt_reason={stats.halt_reason or 'ok'}\n"
    )
    for dump in stats.crash_records:
        sys.stdout.write(f"    crash-dump: {dump}\n")
    return 1 if stats.crashes > 0 else 0


if __name__ == "__main__":
    raise SystemExit(run_cli())
