# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""eSIM ports on the bridges: a bridge channel as a card session's raw connection, and the modem's LSIs.

The card bridge (``--esim``) and the HIL bridge's port binding run a card session
(yggdrasim_common/esim_ports.py) over the channel they already hold; the session
drives a pyscard-shaped connection, which :class:`ChannelRawConnection` makes of
the channel. In the HIL bridge's pass-through mode the modem is the LSI terminal
(ETSI TS 102 221 v18.4 clause 11.1.25): :class:`ModemLsiTracker` reads each MANAGE
LSI the modem sends and its answer, so that the bridge knows whether the modem has
configured LSIs in this card session and which LSI it has selected.
"""

from __future__ import annotations

import threading
from typing import Any, Callable

from yggdrasim_common import esim_ports
from yggdrasim_common.apdu_chunking import get_response_cla

_GET_RESPONSE_INS = 0xC0
# A relayed command's own '61xx' and '6Cxx' are answered in the same unit, so the
# wire is free again when the unit ends (TS 102 221 v18.4 clause 12.1.1). Bounded:
# a card that keeps answering '61xx' ends the unit after this many.
MAX_GET_RESPONSES = 16
_MEP_A_MODES = (esim_ports.MEP_A1, esim_ports.MEP_A2)


def is_manage_lsi(apdu: bytes) -> bool:
    """A MANAGE LSI command: INS '7C' in a proprietary class (TS 102 221 v18.4 clause 11.1.25.2, clause 10.1.1)."""
    command = bytes(apdu or b"")
    return len(command) >= 4 and (command[0] & 0x80) != 0 and command[1] == esim_ports.MANAGE_LSI_INS


def manage_lsi_apdu(operation: int, lsi: int) -> bytes:
    """MANAGE LSI (select LSI) or (reset LSE) for *lsi* (TS 102 221 v18.4 Table 11.34c).

    Select LSI has neither Lc nor Le; reset LSE has Le '00'.
    """
    header = bytes([esim_ports.MANAGE_LSI_CLA, esim_ports.MANAGE_LSI_INS, operation & 0xFF, lsi & 0x1F])
    if operation == esim_ports.LSI_SELECT:
        return header
    return header + b"\x00"


class ChannelRawConnection:
    """A bridge card channel in the shape a card session drives (pyscard's ``transmit`` and ``getATR``).

    *transmit* takes and returns bytes ``(data, sw1, sw2)``; it is the channel's own
    transmit with the bridge's timeout. A physical reset is the channel's, given to
    the card session as its ``physical_reset``.
    """

    def __init__(self, channel: Any, transmit: Callable[[bytes], tuple[bytes, int, int]]) -> None:
        self._channel = channel
        self._transmit = transmit

    def transmit(self, apdu: Any, *_args: Any, **_kwargs: Any) -> tuple[list[int], int, int]:
        data, sw1, sw2 = self._transmit(bytes(apdu))
        return list(bytes(data or b"")), int(sw1), int(sw2)

    def getATR(self) -> list[int]:
        get_atr = getattr(self._channel, "get_atr", None)
        if callable(get_atr):
            return list(bytes(get_atr() or b""))
        return list(self._channel.getATR() or [])

    def getProtocol(self) -> Any:
        return None

    def connect(self, *_args: Any, **_kwargs: Any) -> None:
        self._channel.connect()

    def disconnect(self, *_args: Any, **_kwargs: Any) -> None:
        # The bridge closes its channel itself when it stops; a card session
        # closing never takes the reader from under the bridge.
        return


def resolve_target_port(port: int | str | None, *, mode: int | None, modem_lsi: int = 0) -> int:
    """The LSI a relayed request for *port* is sent on.

    No port is port 0 (the LSI selected at the start of a card session, TS 102 221
    v18.4 clause 11.1.25.1). The ISD-R is on port 0 under MEP-A1 and MEP-A2 (SGP.22
    v3.1 clause 2.12); under MEP-B it is reachable on every LSI, so the modem's
    selected LSI is used and no select is needed.
    """
    if port is None:
        return 0
    if port == esim_ports.ISDR_PORT:
        if mode is None or mode in _MEP_A_MODES:
            return 0
        return int(modem_lsi)
    return int(port)


def whole_exchange(
    transmit: Callable[[bytes], tuple[bytes, int, int]],
    command: bytes,
) -> tuple[bytes, int, int]:
    """*command* and the GET RESPONSEs or the re-sent command its answer asks for, as one exchange.

    TS 102 221 v18.4 clause 12.1.1: the GET RESPONSE after '61xx', and the command
    again with Le = 'xx' after '6Cxx', belong to the same exchange, so the bridge
    does not switch LSIs in between.
    """
    data, sw1, sw2 = transmit(command)
    if sw1 == 0x6C and len(command) >= 5:
        data, sw1, sw2 = transmit(bytes(command[:-1]) + bytes([sw2]))
    collected = bytearray(data)
    rounds = 0
    while sw1 == 0x61 and rounds < MAX_GET_RESPONSES:
        rounds += 1
        more, sw1, sw2 = transmit(bytes([get_response_cla(command[0]), _GET_RESPONSE_INS, 0x00, 0x00, int(sw2)]))
        collected.extend(bytes(more))
    return bytes(collected), int(sw1), int(sw2)


class ModemLsiTracker:
    """The modem's LSI state in the current card session, read from its MANAGE LSI commands and their answers.

    Fed on the card worker's thread, in the order the commands reached the card, so
    a unit that runs between two modem exchanges sees the state the first one left.
    Reset at every reset of the card the modem sees. Selection by NAD byte under
    T = 1 (TS 102 221 v18.4 clause 7.2.3.2.1.1) is not tracked: the modem link of
    the bridge is T = 0.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.configured = False
        self.selected_lsi = 0
        self.highest_lsi: int | None = None
        self.mode: int | None = None
        self.modem_lsis: set[int] = {0}
        self._awaiting_configure_answer: int | None = None

    def reset(self) -> None:
        """A new card session: LSI 0 selected, nothing configured (TS 102 221 v18.4 clause 11.1.25.1)."""
        with self._lock:
            self.configured = False
            self.selected_lsi = 0
            self.highest_lsi = None
            self.mode = None
            self.modem_lsis = {0}
            self._awaiting_configure_answer = None

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "modemConfigured": self.configured,
                "modemSelectedLsi": self.selected_lsi,
                "highestLsi": self.highest_lsi,
                "mode": esim_ports.MEP_MODE_LABELS.get(self.mode, "") if self.mode is not None else "",
                "modemLsis": sorted(self.modem_lsis),
            }

    def _apply_configure_answer(self, data: bytes, proposed: int) -> None:
        if len(data) == 0:
            return
        config = esim_ports.parse_configure_lsis_answer(data, proposed)
        if config.lsi_used:
            self.highest_lsi = config.highest_lsi
        self.mode = config.mode

    def note_exchange(self, command: bytes, response: bytes) -> None:
        """One modem command and the card's answer (data and status word)."""
        command = bytes(command or b"")
        response = bytes(response or b"")
        if len(command) < 4 or len(response) < 2:
            return
        sw1 = response[-2]
        data = response[:-2]
        with self._lock:
            awaiting = self._awaiting_configure_answer
            self._awaiting_configure_answer = None
            if awaiting is not None and command[1] == _GET_RESPONSE_INS:
                if sw1 in (0x90, 0x91):
                    self._apply_configure_answer(data, awaiting)
                return
            if is_manage_lsi(command) is False:
                return
            # '9000' and '91xx' end the command normally (TS 102 221 v18.4 clause 10.2.1.1);
            # under T = 0 '61xx' says the answer waits for GET RESPONSE (clause 7.2.2.3.1,
            # Table 7.1), so the command ran; '6Cxx' asks for it again and it did not.
            if sw1 not in (0x90, 0x91, 0x61):
                return
            operation = command[2]
            lsi = command[3] & 0x1F
            if operation in (esim_ports.LSI_SELECT, esim_ports.LSI_RESET_LSE, esim_ports.LSI_ASSIGN_SWP):
                # Select LSI selects; reset LSE and assign SWP select and reset the LSE (clause 11.1.25.1).
                self.selected_lsi = lsi
                self.modem_lsis.add(lsi)
                return
            if operation == esim_ports.LSI_CONFIGURE:
                self.configured = True
                proposed = _proposed_highest(command)
                if sw1 == 0x61:
                    self._awaiting_configure_answer = proposed
                else:
                    self._apply_configure_answer(data, proposed)


def _proposed_highest(command: bytes) -> int:
    """'80' of a configure LSIs command (TS 102 221 v18.4 clause 11.1.25.2), the maximum when absent."""
    if len(command) < 5:
        return esim_ports.LSI_MAX
    body = command[5:5 + command[4]]
    position = 0
    while position + 1 < len(body):
        tag, length = body[position], body[position + 1]
        if tag == 0x80 and length == 1 and position + 2 < len(body):
            return min(body[position + 2], esim_ports.LSI_MAX)
        position += 2 + length
    return esim_ports.LSI_MAX


def lse_atr_from_answer(data: bytes) -> bytes:
    """The LSE's ATR, tag '80', from a reset LSE answer (TS 102 221 v18.4 clause 11.1.25.1, output)."""
    raw = bytes(data or b"")
    position = 0
    while position + 1 < len(raw):
        tag, length = raw[position], raw[position + 1]
        if position + 2 + length > len(raw):
            break
        if tag == 0x80:
            return raw[position + 2:position + 2 + length]
        position += 2 + length
    return b""


class PortBoundCardChannel:
    """The card the modem sees in port binding: one port of the bridge's own card session.

    Every modem command goes to *port*; a modem reset is reset LSE on it, whose
    ATR is what the board hands the modem. The modem sees a single-interface card,
    so a MANAGE LSI of the modem's is answered '6D00' (instruction not supported,
    TS 102 221 v18.4 clause 10.2.1.5) and never reaches the card: the LSIs are the
    bridge's (clause 11.1.25.1, one terminal per card session).
    """

    def __init__(self, session: Any, port: int) -> None:
        self.session = session
        self.port = int(port)

    def transmit(self, apdu: bytes, *, timeout_ms: int | None = None) -> tuple[bytes, int, int]:
        del timeout_ms
        command = bytes(apdu)
        if is_manage_lsi(command):
            return b"", 0x6D, 0x00
        self.session.open_port(self.port)
        return self.session.transmit_port(self.port, command)

    def reset_lse(self) -> bytes:
        """Reset LSE on the bound port; opens the port when the card session is new."""
        self.session.ensure_begun()
        if self.port not in self.session.ports:
            return bytes(self.session.open_port(self.port).atr)
        return bytes(self.session.reset_port(self.port))

    def get_atr(self) -> bytes:
        state = self.session.ports.get(self.port)
        if state is not None and len(state.atr) > 0:
            return bytes(state.atr)
        return bytes(self.session.physical_atr)
