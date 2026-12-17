# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""The card session of a card with logical secure element interfaces, and its port views.

One card connection fans out to each eSIM Port (an LSI, ETSI TS 102 221 v18.4 §7.5) of
an MEP eUICC (SGP.22 v3.1 §2.12). ``EsimCardSession`` owns the wire of one reader in this
process and is the only code that sends MANAGE LSI (TS 102 221 v18.4 §11.1.25): configure
LSIs once per card session, select LSI between whole exchanges, reset LSE for a port
reset. ``EsimPortConnection`` is a PC/SC-shaped view bound to one port; the shells keep
their own per-port state (selection, channels, secure channels, toolkit) on it.
``IsdrView`` is the one ISD-R. A card whose ATR offers no LSIs gets no card session.
"""
from __future__ import annotations

import contextvars

import logging
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from yggdrasim_common.apdu_tables import MANAGE_LSI_OPERATIONS
from yggdrasim_common.stk_terminal import drain_proactive_commands

_LOGGER = logging.getLogger(__name__)

# TS 102 221 v18.4 §11.1.25.2 MANAGE LSI: CLA '80', INS '7C', P1 by Table 11.34c, P2 the LSI.
MANAGE_LSI_CLA = 0x80
MANAGE_LSI_INS = 0x7C
LSI_SELECT = 0x00
LSI_RESET_LSE = 0x01
LSI_ASSIGN_SWP = 0x02
LSI_RETRIEVE_SWP = 0x03
LSI_CONFIGURE = 0x04
LSI_OPERATIONS: dict[int, str] = MANAGE_LSI_OPERATIONS
# TS 102 221 v18.4 §7.5: the LSI range is '00' to '1F'.
LSI_MAX = 0x1F
# SGP.22 v3.1 §3.4.1.1 Table 6d: MEP modes in configure LSIs.
MEP_A1 = 0x01
MEP_A2 = 0x02
MEP_B = 0x03
MEP_MODE_LABELS: dict[int, str] = {MEP_A1: "MEP-A1", MEP_A2: "MEP-A2", MEP_B: "MEP-B"}
DEFAULT_PROPOSED_MODES: tuple[int, ...] = (MEP_A1, MEP_A2, MEP_B)
DEFAULT_ENABLED_MAX = 4
# How long a port may hold the wire after a '61xx' or '6Cxx' before the pin is dropped.
PIN_TIMEOUT_S = 10.0
# PC/SC status codes that say the card was reset or unpowered under this session.
_PCSC_CARD_RESET_STATUS = frozenset({0x80100067, 0x80100068})
_STATUS_NO_DATA = bytes.fromhex("80F2000C00")
_INS_TERMINAL_PROFILE = 0x10
_INS_FETCH = 0x12
_INS_TERMINAL_RESPONSE = 0x14
_INS_ENVELOPE = 0xC2
_INS_GET_RESPONSE = 0xC0
RAW_MANAGE_LSI_REFUSAL = (
    "MANAGE LSI is the card session's (yggdrasim_common/esim_ports.py); use the port picker or `PORT RESET`"
)
ISDR_PORT = "isdr"


class EsimPortError(RuntimeError):
    """A port of a card session cannot be used as asked."""


class EsimCardReset(EsimPortError):
    """The card or the port was reset under a view: its port state is gone."""


@dataclass
class EsimLsiConfig:
    """What the card session agreed with the card (TS 102 221 v18.4 §11.1.25; SGP.22 v3.1 §3.4.1.1).

    ``status`` is "none" (the ATR offers no LSIs), "offered" (seen in the ATR, no card
    session yet), "refused" (configure LSIs refused, or no joint MEP mode), "agreed" or
    "pre-agreed". ``highest_lsi`` counts from 0 ('80'), ``enabled_max`` from 1 ('91').
    """

    status: str = "none"
    reason: str = ""
    lsi_used: bool = False
    highest_lsi: int = 0
    nad: bool = False
    mode: int | None = None
    enabled_max: int = 0
    card_modes: tuple[int, ...] = ()
    source: str = ""

    def mode_label(self) -> str:
        if self.mode is None:
            return "SEP"
        return MEP_MODE_LABELS.get(self.mode, f"mode {self.mode:02X}")

    def to_json(self) -> dict[str, Any]:
        return {
            "lsi": self.status,
            "reason": self.reason,
            "mode": self.mode_label() if self.mode is not None else "",
            "highest_lsi": self.highest_lsi,
            "enabled_max": self.enabled_max,
            "card_modes": [MEP_MODE_LABELS.get(mode, f"{mode:02X}") for mode in self.card_modes],
            "source": self.source,
        }


@dataclass
class PortState:
    """One LSE as the card session sees it."""

    port: int
    atr: bytes = b""
    generation: int = 0
    cat_initialised: bool = False
    proactive_pending: int = 0
    open_command: bytes = b""
    iccid: str = ""
    name: str = ""
    notices: list[str] = field(default_factory=list)


@dataclass
class _Pin:
    port: int
    kind: str  # "response" (61xx / 6Cxx, TS 102 221 v18.4 §12.1.1) or "fetch" (91xx, policy)
    thread: int
    deadline: float


def _tlvs(data: bytes) -> dict[int, bytes]:
    """One-byte-tag, one-byte-length TLVs of a MANAGE LSI answer; stops at a truncated one."""
    found: dict[int, bytes] = {}
    position = 0
    raw = bytes(data or b"")
    while position + 1 < len(raw):
        tag = raw[position]
        length = raw[position + 1]
        if position + 2 + length > len(raw):
            break
        found.setdefault(tag, raw[position + 2:position + 2 + length])
        position += 2 + length
    return found


def proposal_highest_lsi(modes: tuple[int, ...], enabled_max: int) -> int:
    """'80' of the proposal: port 0 for the ISD-R plus the profile ports under MEP-A (SGP.22 v3.1 §3.4.1.1 NOTE 3)."""
    if any(mode in (MEP_A1, MEP_A2) for mode in modes):
        highest = int(enabled_max)
    else:
        highest = int(enabled_max) - 1
    return max(0, min(LSI_MAX, highest))


def configure_lsis_apdu(modes: tuple[int, ...] = DEFAULT_PROPOSED_MODES, enabled_max: int = DEFAULT_ENABLED_MAX) -> bytes:
    """MANAGE LSI (configure LSIs): '80' highest LSI, '90' modes in priority order, '91' enabled maximum.

    TS 102 221 v18.4 §11.1.25.2 with SGP.22 v3.1 §3.4.1.1 Table 6d. '81' (LSI options) is
    omitted: no transport here can put a NAD byte on each block, and an absent '81' reads
    as all bits 0 (TS 102 221 v18.4 §11.1.25.2).
    """
    ordered = tuple(int(mode) for mode in modes)
    if len(ordered) == 0 or len(ordered) > 3 or any(mode not in MEP_MODE_LABELS for mode in ordered):
        raise ValueError(f"MEP modes must be one to three of 01, 02, 03; got {ordered!r}")
    if int(enabled_max) < 1 or int(enabled_max) > LSI_MAX:
        raise ValueError(f"maximum number of enabled profiles out of range: {enabled_max}")
    body = (
        bytes([0x80, 0x01, proposal_highest_lsi(ordered, enabled_max)])
        + bytes([0x90, len(ordered)]) + bytes(ordered)
        + bytes([0x91, 0x01, int(enabled_max)])
    )
    return bytes([MANAGE_LSI_CLA, MANAGE_LSI_INS, LSI_CONFIGURE, 0x00, len(body)]) + body + b"\x00"


def parse_configure_lsis_answer(data: bytes, proposed_highest: int) -> EsimLsiConfig:
    """The agreed configuration from a configure LSIs answer (Table 6e)."""
    found = _tlvs(data)
    highest = found.get(0x80, b"")
    if len(highest) != 1:
        return EsimLsiConfig(status="refused", reason="configure LSIs answered without a highest LSI ('80')")
    options = found.get(0x81, b"\x00")
    modes = found.get(0x90, b"")
    joint_max = found.get(0x91, b"")
    config = EsimLsiConfig(
        status="agreed",
        lsi_used=True,
        highest_lsi=min(highest[0], int(proposed_highest), LSI_MAX),
        nad=bool(options[:1] and options[0] & 0x01),
        card_modes=tuple(modes[1:]),
        enabled_max=joint_max[0] if len(joint_max) == 1 else 0,
        source="configured",
    )
    if len(modes) == 0:
        config.status = "refused"
        config.reason = "the card answered configure LSIs without MEP modes ('90', SGP.22 v3.1 §3.4.1.1)"
        return config
    if modes[0] == 0x00:
        config.status = "refused"
        config.reason = (
            "no jointly supported MEP mode ('90' answered '00', SGP.22 v3.1 §3.4.1.1); "
            "the card is used as a single interface"
        )
        return config
    if modes[0] not in MEP_MODE_LABELS:
        config.status = "refused"
        config.reason = f"the card answered MEP mode '{modes[0]:02X}', which SGP.22 v3.1 Table 6d does not define"
        return config
    config.mode = modes[0]
    return config


def parse_preagreed(text: str) -> EsimLsiConfig:
    """``MODE:LSIS`` (``A1:3``, ``A2:3``, ``B:2``): a configuration fixed for a non-removable card.

    TS 102 221 v18.4 §7.5 lets the terminal skip configure LSIs when it is pre-agreed.
    LSIS counts the LSIs; under MEP-A1 and MEP-A2 one of them is port 0 for the ISD-R
    (SGP.22 v3.1 §3.4.1.1 NOTE 3).
    """
    raw = str(text or "").strip().upper()
    mode_text, _, count_text = raw.partition(":")
    modes = {"A1": MEP_A1, "MEP-A1": MEP_A1, "A2": MEP_A2, "MEP-A2": MEP_A2, "B": MEP_B, "MEP-B": MEP_B}
    if mode_text not in modes:
        raise ValueError(f"pre-agreed MEP mode {mode_text!r}: give A1, A2 or B, as in A1:3")
    try:
        count = int(count_text)
    except ValueError as exc:
        raise ValueError(f"pre-agreed LSI count {count_text!r} is not a number, as in A1:3") from exc
    mode = modes[mode_text]
    minimum = 2 if mode in (MEP_A1, MEP_A2) else 1
    if count < minimum or count > LSI_MAX + 1:
        raise ValueError(f"pre-agreed LSI count {count} out of range for {MEP_MODE_LABELS[mode]}")
    enabled_max = count - 1 if mode in (MEP_A1, MEP_A2) else count
    return EsimLsiConfig(
        status="pre-agreed",
        lsi_used=True,
        highest_lsi=count - 1,
        mode=mode,
        enabled_max=enabled_max,
        card_modes=(mode,),
        source="pre-agreed",
        reason="pre-agreed, not checked",
    )


def _pcsc_status(error: BaseException) -> int | None:
    hresult = getattr(error, "hresult", None)
    if isinstance(hresult, int) and hresult != -1:
        return hresult & 0xFFFFFFFF
    text = str(error)
    for code in _PCSC_CARD_RESET_STATUS:
        if f"0x{code:08X}" in text.upper().replace("0X", "0x"):
            return code
    return None


def _is_manage_lsi(apdu: bytes) -> bool:
    return len(apdu) >= 2 and (apdu[0] & 0x80) != 0 and apdu[1] == MANAGE_LSI_INS


def _process_label() -> str:
    return f"pid {os.getpid()}"


class EsimCardSession:
    """The wire of one reader in this process, for a card that offers LSIs."""

    def __init__(
        self,
        raw: Any,
        reader: str,
        *,
        modes: tuple[int, ...] = DEFAULT_PROPOSED_MODES,
        enabled_max: int = DEFAULT_ENABLED_MAX,
        preagreed: EsimLsiConfig | None = None,
        hold_reader_lock: bool = False,
        pin_timeout_s: float = PIN_TIMEOUT_S,
        physical_reset: Callable[[Any], object] | None = None,
    ) -> None:
        self.raw = raw
        self.reader = str(reader or "")
        self.modes = tuple(modes)
        self.enabled_max = int(enabled_max)
        self.preagreed = preagreed
        self.pin_timeout_s = float(pin_timeout_s)
        self._physical_reset = physical_reset
        self._cond = threading.Condition(threading.RLock())
        self._pin: _Pin | None = None
        self._reader_hold: Any = None
        self._reset_counter: int | None = None
        self._proactive_depth = 0
        self.generation = 0
        self.begun = False
        self.closed = False
        self.config = EsimLsiConfig()
        self.physical_atr = b""
        self.selected_lsi = 0
        self.ports: dict[int, PortState] = {}
        self.port_profiles: dict[int, tuple[str, str]] = {}
        # The ISD-R's Command Port under MEP-B once a view moved it; None: the lowest port with CAT.
        self.isdr_command_port: int | None = None
        self.log: list[str] = []
        if hold_reader_lock:
            from yggdrasim_common import reader_locks

            self._reader_hold = reader_locks.acquire(
                self.reader, f"eSIM card session ({_process_label()})", long_running=True
            )

    # -- the raw wire --------------------------------------------------------------

    def _note(self, line: str) -> None:
        self.log.append(line)
        del self.log[:-200]
        _LOGGER.info("esim_ports %s: %s", self.reader, line)

    def _read_reset_counter(self) -> int | None:
        get_counter = getattr(self.raw, "getResetCounter", None)
        if not callable(get_counter):
            return None
        try:
            return int(get_counter())
        except Exception:  # noqa: BLE001 -- a facade without a counter reports none
            return None

    def _raw_exchange(self, apdu: bytes, port: int | None, lsi_op: str = "") -> tuple[bytes, int, int]:
        try:
            self.raw._yggdrasim_esim_port = port
            self.raw._yggdrasim_lsi_op = lsi_op
        except Exception:  # noqa: BLE001 -- a connection without attributes records no port
            pass
        try:
            data, sw1, sw2 = self.raw.transmit(list(bytes(apdu)))
        except Exception as error:
            if _pcsc_status(error) in _PCSC_CARD_RESET_STATUS:
                self._end("the card was reset or unpowered outside this card session")
                raise EsimCardReset(f"{self.reader}: the card was reset: port state is gone ({error})") from error
            raise
        finally:
            try:
                self.raw._yggdrasim_esim_port = None
                self.raw._yggdrasim_lsi_op = ""
            except Exception:  # noqa: BLE001
                pass
        return bytes(data or b""), int(sw1) & 0xFF, int(sw2) & 0xFF

    def _session_command(self, apdu: bytes, port: int | None, lsi_op: str) -> tuple[bytes, int, int]:
        """A command of the session's own, its '61xx' or '6Cxx' answer fetched in the same turn (§12.1.1)."""
        data, sw1, sw2 = self._raw_exchange(apdu, port, lsi_op)
        if sw1 == 0x6C:
            data, sw1, sw2 = self._raw_exchange(bytes(apdu[:-1]) + bytes([sw2]), port, lsi_op)
        collected = bytearray(data)
        rounds = 0
        while sw1 == 0x61 and rounds < 16:
            rounds += 1
            more, sw1, sw2 = self._raw_exchange(bytes([0x00, _INS_GET_RESPONSE, 0x00, 0x00, sw2]), port, lsi_op)
            collected.extend(more)
        return bytes(collected), sw1, sw2

    # -- lifetime --------------------------------------------------------------------

    def _end(self, reason: str) -> None:
        with self._cond:
            self.generation += 1
            self.begun = False
            self.ports.clear()
            self.port_profiles = {}
            self.isdr_command_port = None
            self.selected_lsi = 0
            self._pin = None
            self.config = EsimLsiConfig()
            self._note(f"card session ended: {reason}")
            self._cond.notify_all()

    def ensure_begun(self) -> None:
        with self._cond:
            if self.closed:
                raise EsimPortError(f"{self.reader}: the card session is closed")
            if self.begun:
                return
            self._begin()

    def _begin(self) -> None:
        from SCP03.transport.card import atr_lsi_supported

        try:
            self.physical_atr = bytes(self.raw.getATR() or b"")
        except Exception:  # noqa: BLE001 -- an unreadable ATR offers nothing
            self.physical_atr = b""
        self.begun = True
        self.selected_lsi = 0
        self.ports.clear()
        if atr_lsi_supported(self.physical_atr) is False:
            self.config = EsimLsiConfig(
                status="none",
                reason=(
                    f"{self.reader}: the card's ATR offers no LSIs (TS 102 221 v18.4 Table 6.7); "
                    "it is a single-interface card"
                ),
            )
        elif self.preagreed is not None:
            self.config = EsimLsiConfig(**{**self.preagreed.__dict__})
            self._note(f"LSI configuration pre-agreed: {self.config.mode_label()}, highest LSI {self.config.highest_lsi}")
        else:
            self.config = self._configure()
        self._reset_counter = self._read_reset_counter()

    def _configure(self) -> EsimLsiConfig:
        apdu = configure_lsis_apdu(self.modes, self.enabled_max)
        data, sw1, sw2 = self._session_command(apdu, 0, LSI_OPERATIONS[LSI_CONFIGURE])
        if (sw1, sw2) != (0x90, 0x00):
            return EsimLsiConfig(
                status="refused",
                reason=(
                    f"{self.reader}: MANAGE LSI (configure LSIs) answered {sw1:02X}{sw2:02X}. The card offers LSIs, "
                    "but this reader did not indicate them in PPS2 (the reader's firmware or driver runs the PPS; "
                    "TS 102 221 v18.4 clause 7.5). Only port 0 is reachable through this reader."
                ),
            )
        config = parse_configure_lsis_answer(data, proposal_highest_lsi(self.modes, self.enabled_max))
        if config.status == "refused":
            config.reason = f"{self.reader}: {config.reason}"
            # The LSIs stay configured for this card session; only LSI 0 is used.
        self._note(f"configure LSIs: {config.status}, {config.mode_label()}, highest LSI {config.highest_lsi}")
        return config

    def close(self) -> None:
        with self._cond:
            if self.closed:
                return
            self._end("closed")
            self.closed = True
        _unregister(self)
        hold = self._reader_hold
        self._reader_hold = None
        if hold is not None:
            hold.release()
        try:
            self.raw.disconnect()
        except Exception:  # noqa: BLE001 -- teardown must not raise
            pass

    def physical_reset(self) -> None:
        """Reset the whole card and begin a new card session (every port's state is gone)."""
        with self._cond:
            self._end("physical reset requested")
            if self._physical_reset is not None:
                self._physical_reset(self.raw)
            else:
                _reset_raw_connection(self.raw)
            self._begin()

    # -- ports -----------------------------------------------------------------------

    def lsi_usable(self) -> bool:
        return self.config.lsi_used and self.config.status in ("agreed", "pre-agreed")

    def check_port(self, port: int) -> None:
        if port == 0:
            return
        if self.config.status == "none" or self.config.status == "refused":
            raise EsimPortError(self.config.reason or f"{self.reader}: only port 0 is reachable")
        if port < 0 or port > self.config.highest_lsi:
            raise EsimPortError(
                f"{self.reader}: port {port} is above the highest LSI agreed for this card session "
                f"({self.config.highest_lsi})"
            )

    def open_port(self, port: int) -> PortState:
        """The port's state, sending reset LSE the first time it is opened in this card session (§11.1.25 NOTE 2)."""
        with self._cond:
            self.ensure_begun()
            self.check_port(port)
            state = self.ports.get(port)
            if state is not None:
                return state
            state = PortState(port=port)
            if self.lsi_usable():
                self._wait_for_wire(port)
                state.atr = self._reset_lse_locked(port)
            else:
                state.atr = self.physical_atr
            self.ports[port] = state
            return state

    def _reset_lse_locked(self, port: int) -> bytes:
        apdu = bytes([MANAGE_LSI_CLA, MANAGE_LSI_INS, LSI_RESET_LSE, port & 0xFF, 0x00])
        data, sw1, sw2 = self._session_command(apdu, port, LSI_OPERATIONS[LSI_RESET_LSE])
        if (sw1, sw2) != (0x90, 0x00):
            raise EsimPortError(f"{self.reader}: MANAGE LSI (reset LSE) on port {port} answered {sw1:02X}{sw2:02X}")
        # The reset LSE also selects the LSI (TS 102 221 v18.4 §11.1.25.1).
        self.selected_lsi = port
        if self._pin is not None and self._pin.port == port:
            self._pin = None
        self._reset_counter = self._read_reset_counter()
        return _tlvs(data).get(0x80, b"")

    def reset_port(self, port: int) -> bytes:
        """Reset LSE on *port*: the other ports are untouched; the port's views drop their state."""
        with self._cond:
            self.ensure_begun()
            self.check_port(port)
            if self.lsi_usable() is False:
                raise EsimPortError(f"{self.reader}: no LSIs in use in this card session; reset the card instead")
            self._wait_for_wire(port)
            atr = self._reset_lse_locked(port)
            state = self.ports.get(port) or PortState(port=port)
            state.atr = atr
            state.generation += 1
            state.cat_initialised = False
            state.proactive_pending = 0
            state.open_command = b""
            self.ports[port] = state
            self._note(f"reset LSE on port {port}")
            self._cond.notify_all()
            return atr

    def set_port_list(self, profiles: dict[int, tuple[str, str]]) -> list[int]:
        """The profiles on the ports, from enabledOnEsimPort ('9F24', SGP.22 v3.1 §5.7.15).

        A port whose profile changed has its generation bumped, so its views drop their
        state (PIN state, cached files, proactive session; §3.2.1 step 11). Returns the
        ports that changed. A port opened before keeps its entry as "no profile".
        """
        changed: list[int] = []
        with self._cond:
            self.port_profiles = {int(port): (str(iccid), str(name)) for port, (iccid, name) in profiles.items()}
            for port, state in self.ports.items():
                iccid, name = self.port_profiles.get(port, ("", ""))
                if state.iccid != iccid:
                    if state.iccid or iccid:
                        changed.append(port)
                        if len(state.iccid) > 0:
                            state.generation += 1
                            state.cat_initialised = False
                            state.proactive_pending = 0
                            state.open_command = b""
                    state.iccid = iccid
                state.name = name
            if changed:
                self._note(f"profiles changed on ports {changed}")
        return changed

    def bump_port(self, port: int, reason: str) -> None:
        """The port's profile or LSE session changed: its views drop their state at their next use."""
        with self._cond:
            state = self.ports.get(port)
            if state is None:
                return
            state.generation += 1
            state.cat_initialised = False
            state.proactive_pending = 0
            state.open_command = b""
            self._note(f"port {port}: {reason}")

    # -- turns -----------------------------------------------------------------------

    def _wait_for_wire(self, port: int) -> None:
        """Wait while another port holds the wire (S6); a pin left open past its time is dropped."""
        me = threading.get_ident()
        while self._pin is not None and self._pin.port != port:
            pin = self._pin
            if pin.kind == "fetch" and pin.thread == me:
                # The thread that saw the '91xx' moves on first (an LSI COMMAND it answers);
                # no response is lost, the proactive command stays pending on its port.
                return
            remaining = pin.deadline - time.monotonic()
            if remaining <= 0:
                lost = self.ports.get(pin.port)
                message = (
                    f"port {pin.port} held the wire for {self.pin_timeout_s:.0f} s without its "
                    + ("GET RESPONSE; its response is lost (TS 102 221 v18.4 clause 12.1.1)"
                       if pin.kind == "response" else "FETCH; the proactive command stays pending")
                )
                if lost is not None:
                    lost.notices.append(message)
                self._note(message)
                self._pin = None
                return
            self._cond.wait(remaining)

    def _check_foreign_reset(self) -> None:
        counter = self._read_reset_counter()
        if counter is None or self._reset_counter is None:
            self._reset_counter = counter
            return
        if counter != self._reset_counter:
            self._end("the card was reset outside this card session")
            raise EsimCardReset(f"{self.reader}: the card was reset: port state is gone")

    def transmit_port(self, port: int, apdu: bytes) -> tuple[bytes, int, int]:
        """One turn: MANAGE LSI (select LSI) when the port differs from the selected LSI, then the command."""
        command = bytes(apdu)
        if _is_manage_lsi(command):
            raise EsimPortError(RAW_MANAGE_LSI_REFUSAL)
        with self._cond:
            if self.begun:
                self._check_foreign_reset()
            self.ensure_begun()
            self.check_port(port)
            self._wait_for_wire(port)
            state = self.ports.get(port)
            if state is None:
                raise EsimCardReset(f"{self.reader}: port {port} is not open in this card session")
            if self.lsi_usable() and port != self.selected_lsi:
                _, sw1, sw2 = self._raw_exchange(
                    bytes([MANAGE_LSI_CLA, MANAGE_LSI_INS, LSI_SELECT, port & 0xFF]), port, LSI_OPERATIONS[LSI_SELECT]
                )
                if (sw1, sw2) != (0x90, 0x00):
                    raise EsimPortError(f"{self.reader}: MANAGE LSI (select LSI) {port} answered {sw1:02X}{sw2:02X}")
                self.selected_lsi = port
            ins = command[1] if len(command) > 1 else -1
            if ins in (_INS_ENVELOPE, _INS_FETCH) and len(state.open_command) > 0 and ins != _INS_TERMINAL_RESPONSE:
                notice = f"port {port}: a proactive command is open on this port (fetched, not yet answered)"
                state.notices.append(notice)
                self._note(notice)
            data, sw1, sw2 = self._raw_exchange(command, port)
            self._reset_counter = self._read_reset_counter()
            if ins == _INS_FETCH:
                state.proactive_pending = 0
                if sw1 in (0x90, 0x91):
                    state.open_command = data
            elif ins == _INS_TERMINAL_RESPONSE:
                state.open_command = b""
            elif ins == _INS_TERMINAL_PROFILE and sw1 in (0x90, 0x91):
                state.cat_initialised = True
            if sw1 in (0x61, 0x6C):
                self._pin = _Pin(port, "response", threading.get_ident(), time.monotonic() + self.pin_timeout_s)
            elif sw1 == 0x91:
                state.proactive_pending = sw2
                self._pin = _Pin(port, "fetch", threading.get_ident(), time.monotonic() + self.pin_timeout_s)
            elif self._pin is not None and self._pin.port == port:
                self._pin = None
            self._cond.notify_all()
            return data, sw1, sw2

    # -- proactive rule hooks (yggdrasim_common/stk_terminal.py) ---------------------

    def lsi_reachable(self, ports: list[int]) -> bool:
        """Whether every LSI of a Proactive Session Request can be checked now (TS 102 223 V18.3 §6.4.45)."""
        if self.lsi_usable() is False or len(ports) == 0:
            return False
        return all(port in self.ports and port <= self.config.highest_lsi for port in ports)

    def lsi_session_request(self, ports: list[int]) -> None:
        """STATUS on each LSI named, then the proactive commands that answer it on that port."""
        if self._proactive_depth > 2:
            self._note("LSI COMMAND nested too deep; not followed")
            return
        self._proactive_depth += 1
        try:
            for port in ports:
                _, sw1, sw2 = self.transmit_port(port, _STATUS_NO_DATA)
                self.drain_port(port, sw1, sw2, f"LSI COMMAND -> port {port}")
        finally:
            self._proactive_depth -= 1

    def drain_port(self, port: int, sw1: int, sw2: int, log_name: str) -> tuple[int, int, int]:
        def exchange(apdu: bytes, _label: str) -> tuple[bytes, int, int]:
            return self.transmit_port(port, apdu)

        return drain_proactive_commands(
            exchange,
            sw1,
            sw2,
            log_name,
            on_uicc_reset=lambda: self.reset_port(port),
            on_lsi_session_request=self.lsi_session_request,
            on_platform_reset=self.physical_reset,
            lsi_reachable=self.lsi_reachable,
        )

    def initialise_cat(self, port: int) -> tuple[int, int]:
        """The one TERMINAL PROFILE on *port* if its LSE session has had none; drains what it answers."""
        from yggdrasim_common.stk_terminal import terminal_profile_apdu

        state = self.open_port(port)
        if state.cat_initialised:
            return 0x90, 0x00
        _, sw1, sw2 = self.transmit_port(port, terminal_profile_apdu())
        sw1, sw2, _ = self.drain_port(port, sw1, sw2, f"TERMINAL PROFILE port {port}")
        return sw1, sw2

    # -- views -----------------------------------------------------------------------

    def view(self, port: int | str) -> "EsimPortConnection":
        if port == ISDR_PORT:
            return IsdrView(self)
        return EsimPortConnection(self, int(port))

    def status(self) -> dict[str, Any]:
        with self._cond:
            payload = {"reader": self.reader, **self.config.to_json()}
            payload["generation"] = self.generation
            payload["isdr"] = {"command_port": isdr_port_for(self)}
            listed = sorted(set(self.ports) | set(self.port_profiles))
            payload["ports"] = []
            for port in listed:
                state = self.ports.get(port)
                iccid, name = self.port_profiles.get(port, ("", ""))
                payload["ports"].append(
                    {
                        "port": port,
                        "iccid": iccid,
                        "name": name,
                        "opened": state is not None,
                        "cat_initialised": bool(state is not None and state.cat_initialised),
                        "generation": state.generation if state is not None else 0,
                    }
                )
            return payload


def isdr_port_for(session: EsimCardSession) -> int:
    """The port the ISD-R view sends on: 0 under MEP-A1 and MEP-A2 (SGP.22 v3.1 §2.12); under MEP-B the
    lowest port with CAT initialised, else 0."""
    if session.lsi_usable() is False or session.config.mode != MEP_B:
        return 0
    chosen = session.isdr_command_port
    if chosen is not None and chosen in session.ports:
        # Moved there by an ISD-R view of this card session (PORT n, or an Enable on that port).
        return chosen
    with_cat = sorted(port for port, state in session.ports.items() if state.cat_initialised)
    return with_cat[0] if with_cat else 0


def _reset_raw_connection(raw: Any) -> None:
    """A physical reset through the raw connection: a reconnect with reset where PC/SC offers one."""
    reconnect = getattr(raw, "reconnect", None)
    if callable(reconnect) and getattr(raw, "hcard", None) is not None:
        try:
            from smartcard.scard import SCARD_RESET_CARD

            reconnect(disposition=SCARD_RESET_CARD)
            return
        except Exception:  # noqa: BLE001 -- fall back to a disconnect and connect
            pass
    raw.disconnect()
    raw.connect()


class EsimPortConnection:
    """A PC/SC-shaped connection bound to one port of a card session."""

    _yggdrasim_apdu_traced = True

    def __init__(self, session: EsimCardSession, port: int) -> None:
        self.esim_session = session
        self._port = int(port)
        self._session_generation: int | None = None
        self._port_generation: int | None = None
        self._attached = False

    @property
    def esim_port(self) -> int | str:
        return self._port

    def _current_port(self) -> int:
        return self._port

    def connect(self, protocol: Any = None, **_kwargs: Any) -> None:
        """Attach without a reset (the first view of a port in a card session resets its LSE)."""
        del protocol
        self._attach()

    def _attach(self) -> PortState:
        session = self.esim_session
        port = self._current_port()
        state = session.open_port(port)
        self._session_generation = session.generation
        self._port_generation = state.generation
        self._attached = True
        return state

    def disconnect(self, *_args: Any, **_kwargs: Any) -> None:
        """Detach; never unpowers the card under the other ports."""
        self._attached = False

    def _check_generation(self) -> None:
        session = self.esim_session
        session.ensure_begun()
        if self._attached is False or self._session_generation is None:
            self._attach()
            return
        state = session.ports.get(self._current_port())
        if self._session_generation != session.generation or state is None or state.generation != self._port_generation:
            self._attached = False
            raise EsimCardReset(
                f"{session.reader}: the card was reset: port state is gone (port {self._current_port()}); "
                "the next command reopens the port"
            )

    def transmit(self, apdu: Any, *_args: Any, **_kwargs: Any) -> tuple[list[int], int, int]:
        session = self.esim_session
        try:
            self._check_generation()
            data, sw1, sw2 = session.transmit_port(self._current_port(), bytes(apdu))
        except EsimCardReset:
            self._attached = False
            raise
        return list(data), sw1, sw2

    def getATR(self) -> list[int]:
        session = self.esim_session
        session.ensure_begun()
        state = session.ports.get(self._current_port())
        if state is not None and len(state.atr) > 0:
            return list(state.atr)
        return list(session.physical_atr)

    def getProtocol(self) -> Any:
        get_protocol = getattr(self.esim_session.raw, "getProtocol", None)
        return get_protocol() if callable(get_protocol) else None

    def esim_port_reset(self) -> bytes:
        """Reset LSE on this port (TS 102 221 v18.4 §11.1.25); the view keeps its attachment."""
        atr = self.esim_session.reset_port(self._current_port())
        state = self.esim_session.ports[self._current_port()]
        self._session_generation = self.esim_session.generation
        self._port_generation = state.generation
        self._attached = True
        return atr

    # Proactive rule hooks, read by the transports (yggdrasim_common/stk_terminal.py).
    def lsi_reachable(self, ports: list[int]) -> bool:
        return self.esim_session.lsi_reachable(ports)

    def on_lsi_session_request(self, ports: list[int]) -> None:
        self.esim_session.lsi_session_request(ports)

    def on_platform_reset(self) -> None:
        self.esim_session.physical_reset()


# The ISD-R AID (SGP.02 v4.2 §2.2.3).
_ISDR_AID = bytes.fromhex("A0000005591010FFFFFFFF8900000100")
_SELECT_MF = bytes.fromhex("00A40004023F00")


class IsdrView(EsimPortConnection):
    """The one ISD-R: a view whose port the card session chooses by mode.

    Under MEP-A1 and MEP-A2 it is port 0 (SGP.22 v3.1 §2.12). Under MEP-B the ISD-R is
    one and not multi-selectable (§3.4.1), so the view holds it on one port at a time,
    its Command Port, and moves only between RSP sessions (§3.0.3).
    """

    def __init__(self, session: EsimCardSession) -> None:
        super().__init__(session, 0)
        self._port = isdr_port_for(session)
        self._moved = False
        self.isdr_selected = False
        self.rsp_session_port: int | None = None

    @property
    def esim_port(self) -> int | str:
        return ISDR_PORT

    @property
    def command_port(self) -> int:
        return self._port

    def _attach(self) -> PortState:
        self.esim_session.ensure_begun()
        if self._moved is False or self.esim_session.generation != self._session_generation:
            self._port = isdr_port_for(self.esim_session)
            self._moved = False
            self.isdr_selected = False
            self.rsp_session_port = None
        return super()._attach()

    def move_to(self, port: int) -> None:
        """Make *port* the Command Port: leave the ISD-R on the old port, select nothing yet on the new one."""
        session = self.esim_session
        session.ensure_begun()
        if session.config.mode in (MEP_A1, MEP_A2) and port != 0:
            raise EsimPortError(
                f"{session.config.mode_label()}: the ISD-R is selected on eSIM Port 0 only (SGP.22 v3.1 clause 2.12)"
            )
        if port == self._port and self._attached:
            return
        if self.rsp_session_port is not None:
            raise EsimPortError(
                f"RSP session open on port {self.rsp_session_port} (SGP.22 v3.1 clause 3.0.3); finish or cancel it first"
            )
        if self.isdr_selected and self._attached:
            # Leave the ISD-R on the old port's basic channel before it is selected elsewhere.
            try:
                session.transmit_port(self._port, _SELECT_MF)
            except EsimPortError:
                pass
        self.isdr_selected = False
        self._port = int(port)
        self._moved = True
        session.isdr_command_port = int(port)
        super()._attach()

    def transmit(self, apdu: Any, *_args: Any, **_kwargs: Any) -> tuple[list[int], int, int]:
        command = bytes(apdu)
        data, sw1, sw2 = super().transmit(command)
        self._track(command, bytes(data), sw1)
        return data, sw1, sw2

    def _track(self, command: bytes, data: bytes, sw1: int) -> None:
        ok = sw1 in (0x90, 0x91, 0x61)
        if len(command) >= 5 and command[1] == 0xA4 and command[2] == 0x04:
            self.isdr_selected = ok and command[5:5 + command[4]] == _ISDR_AID
            return
        if len(command) < 7 or command[1] != 0xE2:
            return
        payload_tag = command[5:7]
        if payload_tag == b"\xBF\x2E" and ok:
            # GetEUICCChallenge opens an RSP session (SGP.22 v3.1 §3.0.3).
            self.rsp_session_port = self._port
        elif payload_tag == b"\xBF\x41" or b"\xBF\x37" in data:
            # CancelSession, or the ProfileInstallationResult that ends a download.
            self.rsp_session_port = None

    def end_rsp_session(self) -> None:
        self.rsp_session_port = None


# -- ES10c Enable and Disable per mode (SGP.22 v3.1 §3.2.1, §3.2.2, §5.7.16, §5.7.17) ------

ES10C_ENABLE = "enable"
ES10C_DISABLE = "disable"


@dataclass(frozen=True)
class Es10cPortFields:
    """Where an Enable or Disable goes and what it carries.

    ``command_port`` is the port the ISD-R view sends on (None: the current one, or the
    single interface); ``target_esim_port`` is the value of targetEsimPort ('82'), None
    when the field is absent; ``refresh`` is the refreshFlag; ``cat_ports`` are the ports
    that need CAT initialised first (SGP.22 v3.1 §3.2.1 step 1; §5.7.16 answers
    commandError without it).
    """

    command_port: int | None
    target_esim_port: int | None
    refresh: bool
    cat_ports: tuple[int, ...] = ()


def es10c_port_fields(
    mode: int | None,
    operation: str,
    target_port: int | None = None,
    refresh: bool | None = None,
    *,
    cat_on_target: bool = True,
    current_port: int | None = None,
) -> Es10cPortFields:
    """The one place the Command Port, targetEsimPort and refreshFlag rules live.

    SEP (``mode`` None): the interface, no targetEsimPort, the refreshFlag as given
    (default not set, as before). MEP-A1: port 0, targetEsimPort for Enable only (the
    LPA "SHALL only provide targetEsimPort for MEP-A1", §5.7.16), the refreshFlag the
    user's choice (default set). MEP-A2: port 0, no targetEsimPort, the refreshFlag
    never set ("For MEP-A2, the LPA SHALL NOT set the refreshFlag", §3.2.1). MEP-B:
    Enable on the Target Port, Disable on the Target Port when CAT is initialised there,
    else on the current port (§3.2.2); the refreshFlag always set. A request against
    these rules raises ValueError naming the clause.
    """
    if operation not in (ES10C_ENABLE, ES10C_DISABLE):
        raise ValueError(f"ES10c operation {operation!r} has no port rule")
    if mode is None:
        return Es10cPortFields(None, None, bool(refresh) if refresh is not None else False)
    if mode == MEP_A1:
        flag = True if refresh is None else bool(refresh)
        if operation == ES10C_ENABLE:
            if target_port is None or target_port < 1:
                raise ValueError("MEP-A1: Enable needs a Target Port above 0 (SGP.22 v3.1 clause 3.2.1)")
            cat = (0, target_port) if flag else ()
            return Es10cPortFields(0, target_port, flag, cat)
        # Disable: the REFRESH path runs only when CAT is initialised on the Target Port
        # (§5.7.17); the LSI COMMAND then arrives on port 0, so port 0 needs CAT as well.
        # Without CAT on the Target Port the eUICC disables at once (§3.2.2).
        cat = (0,) if flag and cat_on_target else ()
        return Es10cPortFields(0, None, flag, cat)
    if mode == MEP_A2:
        if refresh:
            raise ValueError("MEP-A2: the LPA SHALL NOT set the refreshFlag (SGP.22 v3.1 clause 3.2.1, 3.2.2)")
        return Es10cPortFields(0, None, False)
    if mode == MEP_B:
        if refresh is False:
            raise ValueError("MEP-B: the LPA SHALL set the refreshFlag (SGP.22 v3.1 clause 3.2.1, 3.2.2)")
        if operation == ES10C_ENABLE:
            if target_port is None:
                raise ValueError("MEP-B: Enable is sent on the Target Port; name it (SGP.22 v3.1 clause 3.2.1)")
            return Es10cPortFields(target_port, None, True, (target_port,))
        if target_port is not None and cat_on_target:
            return Es10cPortFields(target_port, None, True, (target_port,))
        return Es10cPortFields(current_port, None, True)
    raise ValueError(f"MEP mode {mode!r} is not one of SGP.22 v3.1 Table 6d")


def profile_state_request(
    operation: str, identifier_tlv: bytes, fields: Es10cPortFields
) -> bytes:
    """EnableProfileRequest ('BF31') or DisableProfileRequest ('BF32') with the fields of the mode.

    Automatic tags of the module (SGP.22 v3.1 §5.7.16, §5.7.17): profileIdentifier 'A0',
    refreshFlag '81', targetEsimPort '82' (Enable only).
    """
    tag = b"\xBF\x31" if operation == ES10C_ENABLE else b"\xBF\x32"
    body = bytes([0xA0, len(identifier_tlv)]) + bytes(identifier_tlv)
    body += bytes([0x81, 0x01, 0xFF if fields.refresh else 0x00])
    if operation == ES10C_ENABLE and fields.target_esim_port is not None:
        port = int(fields.target_esim_port)
        body += bytes([0x82, 0x01, port]) if port < 0x80 else bytes([0x82, 0x02, 0x00, port])
    if len(body) > 0x7F:
        return tag + bytes([0x81, len(body)]) + body
    return tag + bytes([len(body)]) + body


# GetProfilesInfo with a tag list (SGP.22 v3.1 §5.7.15): ICCID, name, state, enabledOnEsimPort.
_PORT_LIST_REQUEST = bytes.fromhex("80E291000B" "BF2D08" "5C06" "5A" "92" "9F70" "9F24") + b"\x00"


def _ber_items(data: bytes) -> list[tuple[int, bytes]]:
    """Top-level BER-TLV items (tags of one to three bytes, definite lengths); stops at the first bad one."""
    items: list[tuple[int, bytes]] = []
    position = 0
    while position < len(data):
        tag = data[position]
        position += 1
        if tag & 0x1F == 0x1F:
            while position < len(data):
                tag = (tag << 8) | data[position]
                position += 1
                if data[position - 1] & 0x80 == 0:
                    break
        if position >= len(data):
            break
        length = data[position]
        position += 1
        if length & 0x80:
            count = length & 0x7F
            length = int.from_bytes(data[position:position + count], "big")
            position += count
        value = data[position:position + length]
        if len(value) != length:
            break
        items.append((tag, value))
        position += length
    return items


def parse_port_list(answer: bytes) -> dict[int, tuple[str, str]]:
    """The enabled profiles by eSIM Port from a ProfileInfoListResponse ('BF2D')."""
    listing: dict[int, tuple[str, str]] = {}
    for tag, value in _ber_items(bytes(answer)):
        if tag != 0xBF2D:
            continue
        for inner_tag, inner in _ber_items(value):
            if inner_tag != 0xA0:
                continue
            for entry_tag, entry in _ber_items(inner):
                if entry_tag != 0xE3:
                    continue
                fields = dict(_ber_items(entry))
                port_bytes = fields.get(0x9F24, b"")
                if fields.get(0x9F70, b"\x00")[:1] != b"\x01" or not 0 < len(port_bytes) <= 2:
                    continue
                iccid_raw = fields.get(0x5A, b"").hex().upper()
                iccid = "".join(iccid_raw[i + 1] + iccid_raw[i] for i in range(0, len(iccid_raw) - 1, 2)).rstrip("F")
                name = fields.get(0x92, b"").decode("utf-8", "replace")
                listing[int.from_bytes(port_bytes, "big")] = (iccid, name)
    return listing


def read_port_list(view: "IsdrView") -> dict[int, tuple[str, str]]:
    """GetProfilesInfo with '9F24' on the ISD-R view and the card session's port list from it."""
    session = view.esim_session
    if session.lsi_usable() is False:
        return {}
    if session.config.mode == MEP_B:
        # The ISD-R answers ES10 on a port with CAT under MEP-B (SGP.22 v3.1 §2.12).
        session.initialise_cat(view.command_port)
    data, sw1, sw2 = view.transmit(bytes.fromhex("00A4040010") + _ISDR_AID + b"\x00")
    if sw1 not in (0x90, 0x61):
        raise EsimPortError(f"SELECT ISD-R answered {sw1:02X}{sw2:02X}")
    data, sw1, sw2 = view.transmit(_PORT_LIST_REQUEST)
    if (sw1, sw2) != (0x90, 0x00):
        raise EsimPortError(f"GetProfilesInfo answered {sw1:02X}{sw2:02X}")
    listing = parse_port_list(bytes(data))
    session.set_port_list(listing)
    return listing


def port_view_of(connection: Any) -> "EsimPortConnection | None":
    """The connection itself when it is a port of a card session, else None (a mock never counts)."""
    return connection if isinstance(connection, EsimPortConnection) else None


# The port a GUI action runs on, bound for the length of the run (gui_server/esim_binding.py);
# create_card_connection takes it when its caller names no port. Outside the GUI it stays None.
ACTION_ESIM_PORT: contextvars.ContextVar = contextvars.ContextVar("yggdrasim_action_esim_port", default=None)


# -- the process registry ------------------------------------------------------------

_SESSIONS: dict[str, EsimCardSession] = {}
_SESSIONS_LOCK = threading.Lock()


def esim_card_sessions() -> dict[str, EsimCardSession]:
    """The card sessions of this process, by reader."""
    with _SESSIONS_LOCK:
        return dict(_SESSIONS)


def register_session(session: EsimCardSession) -> EsimCardSession:
    with _SESSIONS_LOCK:
        current = _SESSIONS.get(session.reader)
        if current is not None and current is not session and current.closed is False:
            raise EsimPortError(f"{session.reader}: a card session is already open in this process")
        _SESSIONS[session.reader] = session
    return session


def _unregister(session: EsimCardSession) -> None:
    with _SESSIONS_LOCK:
        if _SESSIONS.get(session.reader) is session:
            del _SESSIONS[session.reader]


def close_all_sessions() -> None:
    for session in list(esim_card_sessions().values()):
        session.close()


def parse_esim_port(value: Any) -> int | str | None:
    """``None``, a port number '0' to '31', or ``"isdr"``."""
    if value is None:
        return None
    if isinstance(value, int):
        port = value
    else:
        text = str(value).strip().lower()
        if len(text) == 0:
            return None
        if text == ISDR_PORT:
            return ISDR_PORT
        try:
            port = int(text, 10)
        except ValueError as exc:
            raise ValueError(f"eSIM port {value!r}: give a number 0-{LSI_MAX} or 'isdr'") from exc
    if port < 0 or port > LSI_MAX:
        raise ValueError(f"eSIM port {port} out of range 0-{LSI_MAX}")
    return port


def connection_for_port(
    raw_factory: Callable[[], Any],
    reader: str,
    esim_port: int | str,
    *,
    hold_reader_lock: bool = False,
    preagreed: EsimLsiConfig | None = None,
    modes: tuple[int, ...] = DEFAULT_PROPOSED_MODES,
    enabled_max: int = DEFAULT_ENABLED_MAX,
) -> Any:
    """A connection to *esim_port* of the card in *reader*, from its card session.

    The session is begun here when there is none. A card whose ATR offers no LSIs gets
    no session: port 0 and the ISD-R are the raw connection, as today; another port is
    refused with the reason.
    """
    port = parse_esim_port(esim_port)
    session = esim_card_sessions().get(reader)
    if session is None or session.closed:
        from SCP03.transport.card import atr_lsi_supported

        raw = raw_factory()
        try:
            atr = bytes(raw.getATR() or b"")
        except Exception:  # noqa: BLE001
            atr = b""
        if atr_lsi_supported(atr) is False:
            if port in (0, ISDR_PORT):
                return raw
            try:
                raw.disconnect()
            except Exception:  # noqa: BLE001
                pass
            raise EsimPortError(
                f"{reader}: the card's ATR offers no LSIs (TS 102 221 v18.4 Table 6.7); it is a single-interface card"
            )
        session = EsimCardSession(
            raw,
            reader,
            modes=modes,
            enabled_max=enabled_max,
            preagreed=preagreed,
            hold_reader_lock=hold_reader_lock,
        )
        register_session(session)
        session.ensure_begun()
    view = session.view(port if port is not None else 0)
    view.connect()
    return view
