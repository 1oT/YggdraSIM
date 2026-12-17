# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""HIL-Bridge APDU router: dispatches incoming C-APDUs to the registered handler (relay, recorder, or simulated card)."""
from __future__ import annotations

import inspect
import logging
import os
import queue
import selectors
import socket
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from yggdrasim_common import reader_locks
from yggdrasim_common.apdu_chunking import get_response_cla
from yggdrasim_common.card_backend import (
    card_relay_marker_path,
    clear_card_relay_marker,
    describe_card_backend,
    is_simulated_card_backend,
    read_card_relay_marker,
    write_card_relay_marker,
)

from yggdrasim_common.card_bridge_auth import (
    default_token_file_for_port,
    generate_token,
    is_loopback_host,
    read_token_file,
    write_token_file,
)

from .apdu_relay import ApduRelayConfig, HilBridgeApduRelayService, RelayPortRefused
from .esim_link import (
    ChannelRawConnection,
    ModemLsiTracker,
    PortBoundCardChannel,
    is_manage_lsi,
    lse_atr_from_answer,
    manage_lsi_apdu,
    resolve_target_port,
    whole_exchange,
)
from yggdrasim_common import esim_ports
from .envelope_inject import EnvelopeInjectionRefused, sms_pp_envelope_refusal
from .atr_speed import DEFAULT_MODEM_MAX_TA1, offered_atr
from .pcsc import DEFAULT_APDU_TIMEOUT_MS, PcscBridgeError, PcscCardChannel, resolve_apdu_timeout_ms
from .proactive import FETCH_INS, TERMINAL_RESPONSE_INS, ProactiveRefreshBroker
from .remote_card import (
    RemoteRelayCardChannel,
    resolve_remote_card_token,
    resolve_remote_card_url,
)
from .sim_modem import SimulatedModemCardChannel
from .protocol import (
    COMPONENT_REMSIM_BANKD,
    COMPONENT_REMSIM_SERVER,
    GSMTAP_COMPAT_NATIVE,
    GsmtapTap,
    IpaFrame,
    IpaFrameParser,
    IPA_EXT_RSPRO,
    IPA_MSGT_PING,
    IPA_MSGT_PONG,
    IPA_PROTO_CCM,
    IPA_PROTO_OSMO,
    REFRESH_MODE_QUALIFIERS,
    REFRESH_MODE_UICC_RESET,
    SlotPhysStatus,
    build_client_slot,
    build_component_identity,
    build_config_client_bank_req,
    build_config_client_id_req,
    build_connect_client_res,
    build_ipa_frame,
    build_ipa_pong,
    build_reset_state_res,
    build_set_atr_req,
    build_tpdu_card_to_modem,
    decode_rspro_pdu,
    decode_slot_phys_status,
    encode_rspro_pdu,
    ensure_bytes,
    get_pdu_message_body,
    get_pdu_message_name,
    get_pdu_tag,
    load_rspro_codec,
    refresh_mode_from_fetch_response,
)

LOGGER = logging.getLogger(__name__)
CARD_TRACE_ENV = "YGGDRASIM_HIL_CARD_TRACE"
RELAY_SESSION_RESET_ENV = "YGGDRASIM_HIL_RELAY_SESSION_RESET"
_MALFORMED_ENVELOPE_STATUS = b"\x6F\x00"
# An injected ENVELOPE waits this long behind the modem's queued commands.
ENVELOPE_INJECTION_TIMEOUT_MS = 30_000
# Bound on the GET RESPONSEs that collect an injected ENVELOPE's answer.
_ENVELOPE_INJECTION_MAX_GET_RESPONSES = 16
# Status words that leave the modem's next command bound to the last answer:
# after '61xx' and '6Cxx' the card has not completed the command (TS 102 221
# V18.4.0 clause 7.3.1.1.0; GET RESPONSE or the command again follows), and
# '9Fxx' asks for the GET RESPONSE of a class 'A0' command (TS 51.011 V4.15.0
# clause 9.4.1).
_MODEM_ANSWER_PENDING_SW1 = frozenset({0x61, 0x6C, 0x9F})
# Pass-through: a relayed request for an LSI other than 0 before the modem's
# configure LSIs (TS 102 221 v18.4 clause 11.1.25.1: configure comes first, and
# it is the modem's to send, once per card session).
MODEM_NOT_CONFIGURED_REFUSAL = "the modem has not configured LSIs in this card session"


def _reset_lse_operation(transmit: Callable[[bytes], tuple[bytes, int, int]], target: int) -> bytes:
    """MANAGE LSI (reset LSE) on *target* in pass-through, whole; returns the LSE's ATR."""
    data, sw1, sw2 = whole_exchange(transmit, manage_lsi_apdu(esim_ports.LSI_RESET_LSE, target))
    if (sw1, sw2) != (0x90, 0x00):
        raise RelayPortRefused(f"MANAGE LSI (reset LSE) {target} answered {sw1:02X}{sw2:02X}")
    return lse_atr_from_answer(data)
# How long after a REFRESH in "UICC Reset" mode the modem gets to reset
# the UICC before the bridge reports that no reset reached the card.
UICC_RESET_GRACE_SECONDS = 10.0
MODEM_RESET_EDGE_RST_ASSERTED = "RST asserted"
MODEM_RESET_EDGE_VCC_REMOVED = "VCC removed"
# TS 102 221 V18.4.0 clause 10.1.2, table 10.5. Each continues an exchange
# begun earlier: FETCH and TERMINAL RESPONSE a proactive command, which no
# card holds before TERMINAL PROFILE (TS 102 223 V18.3.0 clause 5.1), and
# GET RESPONSE the data of a previous command. None can open a card session.
GET_RESPONSE_INS = 0xC0
_SESSION_CONTINUATION_INS = frozenset({FETCH_INS, TERMINAL_RESPONSE_INS, GET_RESPONSE_INS})
# TS 102 221 V18.4.0 clause 10.2.1.5.0, table 10.11: "Technical problem, no
# precise diagnosis". The modem's answer to a TPDU whose card transmit failed.
TECHNICAL_PROBLEM_SW = bytes.fromhex("6F00")
# SIMtrace2 cardem RX-DATA framing: an 8-byte message header and a 6-byte
# rx_data header ahead of the command data, on a 64-byte bulk endpoint.
_SIMTRACE2_RX_DATA_OVERHEAD = 14
_SIMTRACE2_BULK_PACKET_SIZE = 64


def _simtrace2_unterminated_message_size(apdu: bytes) -> int:
    """Size of the cardem USB message that carried *apdu*'s data, when it ends unterminated.

    SIMtrace2 firmware sends a zero-length packet after an IN message that
    fills whole packets only when it is one packet long, so a 128-, 192-
    or 256-byte message sits on the host until the board sends another.
    Evidence and the firmware patch: upstream_patches/osmocom-simtrace2-cardem-zlp.
    Returns 0 for every other command, so the check retires itself on
    fixed firmware: such a TPDU then never arrives late.
    """
    if len(apdu) <= 5 or apdu[4] != len(apdu) - 5:
        return 0
    size = _SIMTRACE2_RX_DATA_OVERHEAD + apdu[4]
    if size > _SIMTRACE2_BULK_PACKET_SIZE and size % _SIMTRACE2_BULK_PACKET_SIZE == 0:
        return size
    return 0


def _describe_flag(value: bool | None, when_true: str, when_false: str) -> str:
    if value is None:
        return "unreported"
    return when_true if value else when_false


class ConnectionRole(str, Enum):
    CONTROL = "control"
    BANKD = "bankd"


def _create_simulated_card_connection() -> Any:
    from SIMCARD.connection import SimulatedCardConnection

    connection = SimulatedCardConnection()
    connection.connect()
    return connection


_PCSC_CONNECT_MAX_RETRIES = 5
_PCSC_CONNECT_BACKOFF_BASE = 0.5
# How long the bridge waits for a short holder of its reader in another
# process (a GUI card read finishing); one that runs until stopped is not
# waited for (yggdrasim_common.reader_locks).
_READER_HOLD_WAIT_S = 5.0


def _transmit_with_timeout(channel: Any, apdu: bytes, timeout_ms: int) -> tuple[bytes, int, int]:
    transmit = getattr(channel, "transmit")
    try:
        signature = inspect.signature(transmit)
    except (TypeError, ValueError):
        response_data, sw1, sw2 = transmit(bytes(apdu))
    else:
        if "timeout_ms" in signature.parameters:
            response_data, sw1, sw2 = transmit(bytes(apdu), timeout_ms=timeout_ms)
        else:
            response_data, sw1, sw2 = transmit(bytes(apdu))
    return bytes(response_data), int(sw1), int(sw2)


def resolve_card_trace_enabled(value: Any = None) -> bool:
    """Return whether physical-card boundary APDU tracing should be enabled."""
    if value is not None:
        return bool(value)
    text = str(os.environ.get(CARD_TRACE_ENV, "") or "").strip().lower()
    return text in {"1", "true", "yes", "on", "debug"}


def resolve_relay_session_reset_enabled(value: Any = None) -> bool:
    """Return whether relay-session boundaries power-cycle the card.

    Enabled unless explicitly switched off, because leaving a shell's
    secure-channel state on the card is the failure this guards.
    """
    if value is not None:
        return bool(value)
    text = str(os.environ.get(RELAY_SESSION_RESET_ENV, "") or "").strip().lower()
    if len(text) == 0:
        return True
    return text not in {"0", "false", "no", "off", "disable", "disabled"}


def _extract_apdu_data_field(apdu: bytes) -> tuple[bytes, str | None]:
    if len(apdu) < 5:
        return b"", None

    p3 = apdu[4]
    if p3 != 0:
        data_end = 5 + p3
        if len(apdu) < data_end:
            return b"", f"short APDU Lc={p3} exceeds payload length {len(apdu)}"
        if len(apdu) not in (data_end, data_end + 1):
            return b"", "short APDU has trailing bytes after data/Le"
        return apdu[5:data_end], None

    if len(apdu) == 5:
        return b"", None
    if len(apdu) < 7:
        return b"", "extended APDU is missing two-byte Lc/Le"

    lc = int.from_bytes(apdu[5:7], "big")
    if lc == 0:
        return b"", None
    data_end = 7 + lc
    if len(apdu) < data_end:
        return b"", f"extended APDU Lc={lc} exceeds payload length {len(apdu)}"
    if len(apdu) not in (data_end, data_end + 1, data_end + 2):
        return b"", "extended APDU has trailing bytes after data/Le"
    return apdu[7:data_end], None


def _ber_tlv_sequence_error(data: bytes) -> str | None:
    pos = 0
    while pos < len(data):
        first_tag_byte = data[pos]
        pos += 1

        if first_tag_byte & 0x1F == 0x1F:
            while True:
                if pos >= len(data):
                    return "truncated high-tag-number field"
                tag_byte = data[pos]
                pos += 1
                if tag_byte & 0x80 == 0:
                    break

        if pos >= len(data):
            return "missing length field"
        first_length_byte = data[pos]
        pos += 1

        if first_length_byte == 0x80:
            return "indefinite length is not valid in ENVELOPE BER-TLV"
        if first_length_byte & 0x80:
            length_len = first_length_byte & 0x7F
            if length_len == 0:
                return "invalid long-form length field"
            if pos + length_len > len(data):
                return "truncated long-form length field"
            value_len = int.from_bytes(data[pos : pos + length_len], "big")
            pos += length_len
        else:
            value_len = first_length_byte

        if pos + value_len > len(data):
            remaining = len(data) - pos
            return f"TLV value length {value_len} exceeds remaining data {remaining}"
        pos += value_len

    return None


def _malformed_envelope_rejection_reason(apdu: bytes) -> str | None:
    if len(apdu) < 2 or apdu[1] != 0xC2:
        return None

    data, apdu_error = _extract_apdu_data_field(apdu)
    if apdu_error is not None:
        return apdu_error
    if len(data) == 0:
        return None

    tlv_error = _ber_tlv_sequence_error(data)
    if tlv_error is None:
        return None
    return f"invalid ENVELOPE BER-TLV: {tlv_error}"


def _resolve_relay_auth_token(
    *, host: str, port: int, token_file: str
) -> tuple[str, str]:
    """Return the bearer token for this bridge's own relay and its file.

    A loopback bind with no token file stays unauthenticated, which is
    what every single-machine deployment has always done and what the
    in-tree consumers reading the relay marker expect.

    Anything else gets a token. A named file is read when it exists and
    written when it does not; a non-loopback bind with no file named
    generates one at the conventional path for the port, because the
    relay refuses to serve a routable address unauthenticated and an
    operator asking for one means to be reachable, not to crash.
    """
    named = str(token_file or "").strip()
    wants_token = len(named) > 0 or is_loopback_host(str(host or "")) is False
    if wants_token is False:
        return "", ""

    path = (
        Path(named).expanduser()
        if len(named) > 0
        else default_token_file_for_port(int(port or 0))
    )
    if path.is_file() is True:
        try:
            existing = read_token_file(path)
        except OSError as read_error:
            raise PcscBridgeError(
                f"Cannot read the APDU relay token file {path}: {read_error}"
            ) from read_error
        if len(existing) == 0:
            raise PcscBridgeError(
                f"The APDU relay token file {path} is empty. Delete it or "
                "name a different path."
            )
        return existing, str(path)

    fresh = generate_token()
    try:
        written = write_token_file(path, fresh)
    except OSError as write_error:
        raise PcscBridgeError(
            f"Cannot write the APDU relay token file {path}: {write_error}"
        ) from write_error
    return fresh, str(written)


@dataclass(slots=True)
class BackendCardChannel:
    reader_index: int = 0
    reader_name: str = ""
    # Remote-relay overrides -- when ``remote_card_url`` (or the matching
    # env var, see :func:`resolve_remote_card_url`) resolves to a non-empty
    # value the channel switches from local PC/SC to a network-backed
    # :class:`RemoteRelayCardChannel`. The local-PC/SC + simulator paths
    # stay byte-for-byte identical when no remote URL is configured.
    remote_card_url: str = ""
    remote_card_auth_token: str = ""
    remote_card_token_file: str = ""
    remote_card_lease_file: str = ""
    apdu_timeout_ms: int = DEFAULT_APDU_TIMEOUT_MS
    _backend_name: str = field(default="", init=False, repr=False)
    _channel: Any = field(default=None, init=False, repr=False)
    _reader_label: str = field(default="", init=False, repr=False)
    _reader_hold: Any = field(default=None, init=False, repr=False)

    @property
    def backend_name(self) -> str:
        if len(self._backend_name) > 0:
            return self._backend_name
        if is_simulated_card_backend():
            return "sim"
        return "reader"

    @property
    def reader_label(self) -> str:
        return self._reader_label

    def _resolved_remote_url(self) -> str:
        return resolve_remote_card_url(self.remote_card_url)

    def connect(self) -> None:
        """Open the active card channel.

        Selection order:
          1. Simulated card backend (``YGGDRASIM_CARD_BACKEND=sim``)
             → :class:`SimulatedModemCardChannel`. Unchanged.
          2. Remote relay configured (CLI flag or
             ``YGGDRASIM_HIL_REMOTE_CARD_URL``) → stream APDUs to a
             remote :class:`RemoteRelayCardChannel`. Local PC/SC is
             not opened in this mode -- the card lives elsewhere.
          3. Local PC/SC reader → :class:`PcscCardChannel`. The
             default; mirrors the existing physically-connected
             topology byte-for-byte. Transient reader-busy conditions
             (e.g. a just-exited SCP11 session) are retried with
             backoff before giving up.
        """
        self._connect_inner()

    def _connect_inner(self) -> None:
        backend_name = self.backend_name
        if backend_name == "sim":
            connection = _create_simulated_card_connection()
            self._channel = SimulatedModemCardChannel(connection)
            self._backend_name = "sim"
            self._reader_label = describe_card_backend()
            return

        remote_url = self._resolved_remote_url()
        if len(remote_url) > 0:
            token = resolve_remote_card_token(
                explicit_token=self.remote_card_auth_token,
                explicit_token_file=self.remote_card_token_file,
            )
            timeout_ms = resolve_apdu_timeout_ms(self.apdu_timeout_ms)
            channel = RemoteRelayCardChannel(
                url=remote_url,
                auth_token=token,
                timeout_seconds=max(1, (timeout_ms + 999) // 1000),
                lease_token_file=self.remote_card_lease_file,
            )
            channel.connect()
            self._channel = channel
            self._backend_name = "remote"
            self._reader_label = str(channel.reader_label or "").strip() or remote_url
            return

        # PC/SC reader -- held against other YggdraSIM processes for the
        # bridge's life, and retried on transient sharing violations.
        last_exc: Exception | None = None
        for attempt in range(_PCSC_CONNECT_MAX_RETRIES):
            try:
                channel = PcscCardChannel(reader_index=self.reader_index, reader_name=self.reader_name)
                self._hold_local_reader(channel)
                channel.connect()
            except Exception as exc:
                if isinstance(exc.__cause__, reader_locks.ReaderBusyError):
                    # Another YggdraSIM process keeps the reader; a retry cannot help.
                    raise
                last_exc = exc
                if attempt < _PCSC_CONNECT_MAX_RETRIES - 1:
                    delay = _PCSC_CONNECT_BACKOFF_BASE * (2 ** attempt)
                    LOGGER.warning(
                        "PC/SC connect attempt %d/%d failed (%s), retrying in %.1fs...",
                        attempt + 1,
                        _PCSC_CONNECT_MAX_RETRIES,
                        exc,
                        delay,
                    )
                    time.sleep(delay)
                continue
            self._channel = channel
            self._backend_name = "reader"
            self._reader_label = str(channel.reader_label or "").strip() or "PC/SC reader"
            return

        self._release_local_reader()
        raise PcscBridgeError(
            f"PC/SC connect failed after {_PCSC_CONNECT_MAX_RETRIES} attempts"
        ) from last_exc

    def _hold_local_reader(self, channel: PcscCardChannel) -> None:
        """Hold the local reader against other YggdraSIM processes until :meth:`disconnect`.

        The bridge resets the card for every modem session and keeps the
        reader across its own reconnects and resets, so one hold spans them
        all. A console command in a terminal, a GUI card read or an MCP card session on the
        same reader would reset the card under the modem and lose it to the
        bridge's resets in turn (yggdrasim_common.reader_locks); a holder
        there that runs until stopped refuses the bridge at once.
        """
        if self._reader_hold is not None:
            return
        reader = channel.selected_reader_name()
        try:
            self._reader_hold = reader_locks.acquire(
                reader, "HIL bridge", long_running=True, wait_s=_READER_HOLD_WAIT_S
            )
        except reader_locks.ReaderBusyError as busy:
            raise PcscBridgeError(str(busy)) from busy

    def _release_local_reader(self) -> None:
        hold = self._reader_hold
        self._reader_hold = None
        if hold is not None:
            hold.release()

    def reconnect(self) -> None:
        """Close and re-open the WebSocket connection."""
        channel = self._require_channel()
        if self.backend_name == "reader" and hasattr(channel, "reconnect"):
            channel.reconnect()
            self._reader_label = str(channel.reader_label or "").strip() or "PC/SC reader"
            return
        self.disconnect()
        self.connect()

    def reset_card(self) -> dict[str, Any]:
        """Reset the card slot when the active backend supports it."""
        channel = self._require_channel()
        reset_method = getattr(channel, "reset_card", None)
        if callable(reset_method):
            reset_payload = reset_method()
            self._reader_label = str(channel.reader_label or "").strip() or self._reader_label
            if isinstance(reset_payload, dict):
                return dict(reset_payload)
            return {"mode": "backend-reset"}
        self.reconnect()
        return {"mode": "backend-reconnect"}

    def disconnect(self) -> None:
        """Close the active channel and give the local reader back to other processes."""
        channel = self._channel
        self._channel = None
        try:
            if channel is not None:
                try:
                    channel.disconnect()
                except (OSError, RuntimeError):
                    pass
        finally:
            self._release_local_reader()

    def get_atr(self) -> bytes:
        channel = self._require_channel()
        if hasattr(channel, "get_atr"):
            return bytes(channel.get_atr())
        return bytes(channel.getATR())

    def transmit(self, apdu: bytes, *, timeout_ms: int | None = None) -> tuple[bytes, int, int]:
        channel = self._require_channel()
        effective_timeout_ms = resolve_apdu_timeout_ms(
            self.apdu_timeout_ms if timeout_ms is None else timeout_ms
        )
        return _transmit_with_timeout(channel, bytes(apdu), effective_timeout_ms)

    def proactive_status_payload(self) -> dict[str, Any]:
        channel = self._require_channel()
        status_method = getattr(channel, "proactive_status_payload", None)
        if callable(status_method) is False:
            return {}
        return dict(status_method())

    def _require_channel(self) -> Any:
        if self._channel is None:
            raise PcscBridgeError("Configured card backend is not connected.")
        return self._channel


@dataclass(slots=True)
class BridgeConfig:
    listen_host: str = "127.0.0.1"
    listen_port: int = 9997
    advertise_host: str = "127.0.0.1"
    apdu_relay_host: str = "127.0.0.1"
    apdu_relay_port: int = 0
    apdu_relay_enabled: bool = True
    apdu_relay_token_file: str = ""
    reader_index: int = 0
    reader_name: str = ""
    # Streaming card-source: when set, the bridge consumes a remote
    # relay (operator's laptop running ``yggdrasim-card-bridge``)
    # over the SSH tunnel instead of opening the local PC/SC reader.
    # ``reader_index`` / ``reader_name`` are ignored in this mode.
    remote_card_url: str = ""
    remote_card_token_file: str = ""
    remote_card_lease_file: str = ""
    apdu_timeout_ms: int = DEFAULT_APDU_TIMEOUT_MS
    client_id: int = 0
    client_slot: int = 0
    bank_id: int = 1
    bank_slot: int = 0
    bridge_name: str = "yggdrasim-hil-bridge"
    bridge_software: str = "YggdraSIM HIL bridge"
    bridge_version: str = "0.1"
    gsmtap_host: str = "127.0.0.1"
    gsmtap_port: int = 4729
    gsmtap_enabled: bool = True
    gsmtap_compat_mode: str = GSMTAP_COMPAT_NATIVE
    gsmtap_capture_path: str = ""
    gsmtap_capture_mirror_fifo_path: str = ""
    card_trace_enabled: bool = False
    # Power-cycle the card when a relay session starts, is replaced, or
    # ends. Operator shells leave secure-channel and logical-channel
    # state on the card that the SIMtrace2 board reset cannot clear,
    # because the card sits in the PC/SC reader rather than on the
    # board. Disable only when a workflow deliberately spans sessions.
    relay_session_reset_enabled: bool = True
    # The relay's POST /envelope puts a workstation's ENVELOPE (SMS-PP
    # DOWNLOAD) on the card while a board is in a card session. Off unless
    # the bridge is started with --allow-envelope-injection.
    envelope_injection_enabled: bool = False
    # TA1 the ATR handed to the board may carry at most (atr_speed); None
    # hands the card's ATR over as it is.
    modem_max_ta1: int | None = DEFAULT_MODEM_MAX_TA1
    # Port binding (--esim-port N): the bridge is the LSI terminal toward the
    # card and the modem sees port N as a single-interface card. None is
    # pass-through: the modem is the LSI terminal and the bridge tracks it.
    esim_port: int | None = None


@dataclass(slots=True)
class ConnectionContext:
    sock: socket.socket
    address: tuple[str, int]
    parser: IpaFrameParser = field(default_factory=IpaFrameParser)
    send_buffer: bytearray = field(default_factory=bytearray)
    role: ConnectionRole | None = None
    closed: bool = False

    @property
    def label(self) -> str:
        if self.role is None:
            return f"pending@{self.address[0]}:{self.address[1]}"
        return f"{self.role.value}@{self.address[0]}:{self.address[1]}"


@dataclass(frozen=True, slots=True)
class SlotStatusTransition:
    """What one ``clientSlotStatusInd`` changed: the reset edge, if any, and whether RST or VCC moved."""

    edge: str = ""
    changed: bool = False


@dataclass(slots=True)
class BridgeSession:
    config: BridgeConfig
    card: BackendCardChannel
    gsmtap: GsmtapTap
    control: ConnectionContext | None = None
    bankd: ConnectionContext | None = None
    control_stage: str = "idle"
    atr_sent: bool = False
    atr_bytes: bytes = b""
    next_tag: int = 1
    proactive: ProactiveRefreshBroker = field(default_factory=ProactiveRefreshBroker)
    # Last modem-side slot state the remsim client reported. A
    # clientSlotStatusInd is acted on as an edge, the way osmo-remsim
    # bankd does it: RST rising or VCC falling means the modem reset the
    # emulated UICC, and the card in the reader has to follow.
    modem_reset_active: bool = False
    modem_vcc_present: bool | None = None
    # Set when the card issued a REFRESH the terminal answers with a UICC
    # reset (TS 102 223 V18.3.0 clause 6.4.7); cleared by the reset that
    # follows, or reported when none comes.
    pending_uicc_reset_reason: str = ""
    pending_uicc_reset_deadline: float = 0.0
    # osmo-remsim-client-st2 hands the card's next answer to whatever
    # command the modem is on, so answering a TPDU the modem has
    # abandoned shifts every later answer by one. A modem TPDU records
    # the card session (one per reset) and its own sequence number; the
    # answer to anything but the latest TPDU of the current session is
    # never forwarded.
    card_session: int = 0
    modem_tpdu_sequence: int = 0
    # From a reset until the modem's first TPDU of the new session.
    awaiting_first_tpdu: bool = False
    # Modem TPDUs in a row whose card transmit PC/SC reported as failed.
    # The first is answered with '6F00'; the second resets the card side.
    failed_card_transmits: int = 0
    client_slot: dict[str, Any] = field(init=False)
    bank_slot: dict[str, Any] = field(init=False)

    def __post_init__(self) -> None:
        self.client_slot = build_client_slot(self.config.client_id, self.config.client_slot)
        self.bank_slot = {
            "bankId": int(self.config.bank_id),
            "slotNr": int(self.config.bank_slot),
        }

    def allocate_tag(self) -> int:
        tag = self.next_tag
        self.next_tag += 1
        return tag

    def reset_runtime_state(self) -> None:
        self.control = None
        self.bankd = None
        self.control_stage = "idle"
        self.atr_sent = False
        self.modem_reset_active = False
        self.modem_vcc_present = None
        self.failed_card_transmits = 0
        self.take_pending_uicc_reset()

    def note_modem_slot_status(self, status: SlotPhysStatus) -> SlotStatusTransition:
        """Record the modem-side slot state and name the reset edge it carries.

        The rule is osmo-remsim bankd's: a VCC falling edge is a card
        power-off, a RST rising edge with VCC present or unreported is a
        warm reset, and a level that merely persists is no edge, so a
        client repeating one state never resets the card twice.
        """
        edge = ""
        if status.vcc_present is False:
            if self.modem_vcc_present is True:
                edge = MODEM_RESET_EDGE_VCC_REMOVED
        elif status.reset_active and self.modem_reset_active is False:
            edge = MODEM_RESET_EDGE_RST_ASSERTED
        changed = status.reset_active != self.modem_reset_active or (
            status.vcc_present is not None and status.vcc_present != self.modem_vcc_present
        )
        if status.vcc_present is not None:
            self.modem_vcc_present = status.vcc_present
        self.modem_reset_active = bool(status.reset_active)
        return SlotStatusTransition(edge=edge, changed=changed)

    def start_card_session(self) -> None:
        """Begin a card session; every TPDU sent before it is abandoned."""
        self.card_session += 1
        self.awaiting_first_tpdu = True
        self.failed_card_transmits = 0

    def expect_uicc_reset(self, reason: str, *, deadline: float) -> None:
        self.pending_uicc_reset_reason = str(reason or "").strip()
        self.pending_uicc_reset_deadline = float(deadline)

    def take_pending_uicc_reset(self) -> str:
        """Clear the expected UICC reset and return what raised it."""
        reason = self.pending_uicc_reset_reason
        self.pending_uicc_reset_reason = ""
        self.pending_uicc_reset_deadline = 0.0
        return reason

    def server_identity(self) -> dict[str, Any]:
        """Return the server identity string (URL + session token) for logging purposes."""
        return build_component_identity(
            COMPONENT_REMSIM_SERVER,
            name=self.config.bridge_name,
            software=self.config.bridge_software,
            sw_version=self.config.bridge_version,
        )

    def bankd_identity(self) -> dict[str, Any]:
        """Return the RSPRO ComponentIdentity dict for the bank-daemon role."""
        return build_component_identity(
            COMPONENT_REMSIM_BANKD,
            name=f"{self.config.bridge_name}-bankd",
            software=self.config.bridge_software,
            sw_version=self.config.bridge_version,
        )


@dataclass(slots=True)
class _PendingApduExchange:
    context: ConnectionContext
    tag: int
    bank_slot: dict[str, Any]
    client_slot: dict[str, Any]
    request_apdu: bytes
    card_session: int = 0
    sequence: int = 0


@dataclass(slots=True)
class _CompletedApduExchange:
    response: bytes
    error: Exception | None
    pending: _PendingApduExchange


_DRAIN_SENTINEL = object()


@dataclass(frozen=True, slots=True)
class _CardUnit:
    """Several card exchanges the worker runs back to back, under one hold of the card lock."""

    run: Callable[[Any, int, int], Any]


class CardWorker:
    """Serializes physical card APDU access through a dedicated thread.

    The event-loop thread submits APDUs via :meth:`submit_async` and
    picks up completed responses via :meth:`poll_responses` -- it never
    blocks on card I/O.  The relay HTTP thread uses :meth:`submit_sync`
    which blocks its own thread (not the event loop) until the card
    responds.
    """

    def __init__(
        self,
        card: BackendCardChannel,
        card_lock: threading.Lock,
        *,
        apdu_timeout_ms: int = DEFAULT_APDU_TIMEOUT_MS,
        card_trace_enabled: bool = False,
        abandoned_reason: Callable[[_PendingApduExchange], str] | None = None,
        modem_exchange_hook: Callable[[bytes, bytes], None] | None = None,
    ) -> None:
        self._card = card
        # Told every modem TPDU and the card's answer, on this thread and in the
        # order they reached the card (the modem's MANAGE LSI tracking).
        self._modem_exchange_hook = modem_exchange_hook
        self._card_lock = card_lock
        self._apdu_timeout_ms = resolve_apdu_timeout_ms(apdu_timeout_ms)
        self._card_trace_enabled = bool(card_trace_enabled)
        # Asked again just before a queued modem TPDU goes to the card:
        # one the modem has abandoned by then never reaches it.
        self._abandoned_reason = abandoned_reason
        self._wakeup_r, self._wakeup_w = os.pipe()
        os.set_blocking(self._wakeup_r, False)
        self._shutdown = threading.Event()
        self._lock = threading.Lock()
        self._request_queue: queue.Queue = queue.Queue()
        self._completed: list[_CompletedApduExchange] = []
        # SW1 of the card's last answer to a modem TPDU, read and written on
        # the worker thread only: a unit sees the modem's exchange as it
        # stands when the unit reaches the card.
        self._last_modem_sw1: int | None = None
        self._thread = threading.Thread(
            target=self._run,
            daemon=True,
            name="hilbridge-card-worker",
        )
        self._thread.start()

    @property
    def wakeup_fileno(self) -> int:
        return self._wakeup_r

    def nudge(self) -> None:
        """Wake the event loop without submitting an APDU.

        Lets a non-event-loop thread hand deferred work to the loop:
        it writes to the same pipe :meth:`poll_responses` drains, so the
        loop runs its post-wakeup pass promptly instead of waiting out
        the selector timeout. Safe to call from any thread, and a
        failed write only costs promptness, never correctness.
        """
        try:
            os.write(self._wakeup_w, b"\x00")
        except (OSError, ValueError):
            pass

    def submit_async(
        self,
        apdu: bytes,
        *,
        context: ConnectionContext,
        tag: int,
        bank_slot: dict[str, Any],
        client_slot: dict[str, Any],
        card_session: int = 0,
        sequence: int = 0,
    ) -> None:
        """Enqueue *apdu* for the worker; the response lands in :meth:`poll_responses`.

        Called from the event-loop thread.  Returns immediately.
        """
        pending = _PendingApduExchange(
            context=context,
            tag=tag,
            bank_slot=dict(bank_slot),
            client_slot=dict(client_slot),
            request_apdu=apdu,
            card_session=card_session,
            sequence=sequence,
        )
        self._request_queue.put((None, apdu, pending))

    def submit_sync(
        self,
        apdu: bytes,
        *,
        timeout_ms: int | None = None,
    ) -> tuple[bytes, int, int]:
        """Submit *apdu* and block the calling thread until the card responds.

        Only called from the relay HTTP thread (or any non-event-loop
        thread).  The event loop must never call this.
        """
        effective_timeout_ms = resolve_apdu_timeout_ms(
            self._apdu_timeout_ms if timeout_ms is None else timeout_ms
        )
        result_q: queue.Queue = queue.Queue(maxsize=1)
        self._request_queue.put((result_q, apdu, None))
        try:
            result = result_q.get(timeout=max(0.1, effective_timeout_ms / 1000.0))
        except queue.Empty:
            raise PcscBridgeError(
                f"Card APDU transmit timed out after {effective_timeout_ms}ms."
            )
        response_data, sw1, sw2, error = result
        if error is not None:
            raise PcscBridgeError("Card APDU transmit failed.") from error
        return response_data, sw1, sw2

    def submit_sync_unit(
        self,
        run: Callable[[Any, int, int], Any],
        *,
        timeout_ms: int | None = None,
    ) -> Any:
        """Run ``run(card, apdu_timeout_ms, last_modem_sw1)`` on the worker with the card lock held.

        The unit takes its turn behind every TPDU queued before it, and no
        modem TPDU reaches the card between its exchanges. Only called from
        a non-event-loop thread.
        """
        effective_timeout_ms = resolve_apdu_timeout_ms(
            self._apdu_timeout_ms if timeout_ms is None else timeout_ms
        )
        result_q: queue.Queue = queue.Queue(maxsize=1)
        self._request_queue.put((result_q, _CardUnit(run), None))
        try:
            result, error = result_q.get(timeout=max(0.1, effective_timeout_ms / 1000.0))
        except queue.Empty:
            raise PcscBridgeError(
                f"Card unit timed out after {effective_timeout_ms}ms."
            )
        if error is not None:
            if isinstance(error, (EnvelopeInjectionRefused, RelayPortRefused)):
                raise error
            raise PcscBridgeError("Card unit failed.") from error
        return result

    def drain(self, timeout: float = 5.0) -> None:
        """Block until all previously submitted requests have completed.

        Called before touching the card connection (reconnect, get-atr)
        so the worker thread is guaranteed idle and won't race on the
        underlying PC/SC handle.
        """
        event = threading.Event()
        self._request_queue.put((_DRAIN_SENTINEL, event, None))
        event.wait(timeout=timeout)

    def poll_responses(self) -> list[_CompletedApduExchange]:
        """Drain the wakeup pipe and return every completed async exchange.

        Must be called from the event-loop thread.
        """
        try:
            while True:
                os.read(self._wakeup_r, 4096)
        except BlockingIOError:
            pass
        with self._lock:
            completed = list(self._completed)
            self._completed.clear()
        return completed

    def shutdown(self) -> None:
        """Signal the worker thread to exit and wait for it to finish."""
        self._shutdown.set()
        self._request_queue.put((None, b"", None))
        self._thread.join(timeout=5.0)
        os.close(self._wakeup_r)
        os.close(self._wakeup_w)

    # -- internals -------------------------------------------------------

    def _run(self) -> None:
        while not self._shutdown.is_set():
            try:
                result_q, apdu, pending = self._request_queue.get(timeout=1.0)
            except queue.Empty:
                continue
            if result_q is None and pending is None:
                break

            if result_q is _DRAIN_SENTINEL:
                # apdu is the threading.Event to signal
                apdu.set()
                continue

            if isinstance(apdu, _CardUnit):
                try:
                    with self._card_lock:
                        unit_result = apdu.run(self._card, self._apdu_timeout_ms, self._last_modem_sw1)
                    unit_error = None
                except Exception as exc:
                    unit_result, unit_error = None, exc
                try:
                    result_q.put_nowait((unit_result, unit_error))
                except queue.Full:
                    pass
                continue

            if pending is not None and self._abandoned_reason is not None:
                reason = self._abandoned_reason(pending)
                if len(reason) > 0:
                    LOGGER.warning(
                        "Not sending modem APDU %s to the card: %s",
                        bytes(apdu).hex().upper(),
                        reason,
                    )
                    continue

            trace_label = self._trace_label(pending)
            start_time = time.monotonic()
            try:
                if self._card_trace_enabled:
                    LOGGER.info(
                        "Card boundary -> card [%s] APDU %s",
                        trace_label,
                        bytes(apdu).hex().upper(),
                    )
                with self._card_lock:
                    response_data, sw1, sw2 = self._card.transmit(
                        apdu,
                        timeout_ms=self._apdu_timeout_ms,
                    )
                full_response = response_data + bytes((sw1, sw2))
                error = None
                if pending is not None:
                    self._last_modem_sw1 = int(sw1)
                    if self._modem_exchange_hook is not None:
                        self._modem_exchange_hook(bytes(apdu), full_response)
            except Exception as exc:
                response_data = b""
                full_response = b""
                sw1, sw2 = 0, 0
                error = exc
            finally:
                elapsed_ms = (time.monotonic() - start_time) * 1000.0

            if self._card_trace_enabled:
                if error is None:
                    LOGGER.info(
                        "Card boundary <- card [%s] APDU %s (%.1f ms)",
                        trace_label,
                        full_response.hex().upper(),
                        elapsed_ms,
                    )
                else:
                    LOGGER.error(
                        "Card boundary <- card [%s] error %s: %s (%.1f ms)",
                        trace_label,
                        error.__class__.__name__,
                        error,
                        elapsed_ms,
                    )

            if result_q is not None:
                try:
                    result_q.put_nowait((response_data, sw1, sw2, error))
                except queue.Full:
                    pass
                continue

            with self._lock:
                self._completed.append(
                    _CompletedApduExchange(
                        response=full_response,
                        error=error,
                        pending=pending,
                    )
                )
            try:
                os.write(self._wakeup_w, b"\x01")
            except BlockingIOError:
                pass

    def _trace_label(self, pending: _PendingApduExchange | None) -> str:
        if pending is None:
            return "relay"
        return f"modem tag={int(pending.tag)}"


class HilBridgeServer:
    # eSIM ports (yggdrasim-mep design 6.7). Class defaults, so a server made
    # without __init__ (the unit tests) is a pass-through bridge with no tracking.
    _lsi_tracker: ModemLsiTracker | None = None
    _esim_session: Any = None
    _esim_bound: PortBoundCardChannel | None = None
    _esim_reset_payload: dict[str, Any] = {}

    def __init__(self, config: BridgeConfig) -> None:
        self._config = config
        load_rspro_codec()

        self._selector = selectors.DefaultSelector()
        self._listen_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listen_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listen_socket.bind((config.listen_host, config.listen_port))
        self._listen_socket.listen(8)
        self._listen_socket.setblocking(False)
        self._selector.register(self._listen_socket, selectors.EVENT_READ, None)

        self._card = BackendCardChannel(
            reader_index=config.reader_index,
            reader_name=config.reader_name,
            remote_card_url=config.remote_card_url,
            remote_card_token_file=config.remote_card_token_file,
            remote_card_lease_file=config.remote_card_lease_file,
            apdu_timeout_ms=config.apdu_timeout_ms,
        )
        self._card.connect()

        self._lsi_tracker = ModemLsiTracker()
        self._esim_session: Any = None
        self._esim_bound: PortBoundCardChannel | None = None
        if config.esim_port is not None:
            self._bind_esim_port(int(config.esim_port))

        self._card_lock = threading.Lock()
        self._proactive_lock = threading.Lock()
        self._card_worker = CardWorker(
            self._esim_bound if self._esim_bound is not None else self._card,
            self._card_lock,
            apdu_timeout_ms=config.apdu_timeout_ms,
            card_trace_enabled=config.card_trace_enabled,
            abandoned_reason=self._abandoned_reason,
            modem_exchange_hook=self._lsi_tracker.note_exchange if self._esim_bound is None else None,
        )
        self._wakeup_sentinel = object()
        self._selector.register(
            self._card_worker.wakeup_fileno,
            selectors.EVENT_READ,
            self._wakeup_sentinel,
        )
        # Relay-session bookkeeping. The id is written from the relay
        # HTTP thread; the queue hands the socket half of a card
        # power-cycle back to the event loop, which owns the selector.
        self._relay_session_id = ""
        self._relay_session_lock = threading.Lock()
        self._pending_card_resync: queue.SimpleQueue = queue.SimpleQueue()

        self._gsmtap = GsmtapTap(
            host=config.gsmtap_host,
            port=config.gsmtap_port,
            enabled=config.gsmtap_enabled,
            compat_mode=config.gsmtap_compat_mode,
            capture_path=config.gsmtap_capture_path,
            capture_mirror_fifo_path=config.gsmtap_capture_mirror_fifo_path,
        )
        self._session = BridgeSession(config=config, card=self._card, gsmtap=self._gsmtap)
        self._refresh_card(reconnect=False)
        self._relay_auth_token, self._relay_token_file = _resolve_relay_auth_token(
            host=config.apdu_relay_host,
            port=config.apdu_relay_port,
            token_file=config.apdu_relay_token_file,
        )
        self._apdu_relay = HilBridgeApduRelayService(
            ApduRelayConfig(
                host=config.apdu_relay_host,
                port=config.apdu_relay_port,
                enabled=config.apdu_relay_enabled,
                auth_token=self._relay_auth_token,
            ),
            exchange_callback=self._handle_relay_apdu,
            status_callback=self._build_relay_status_payload,
            card_reset_callback=self._handle_relay_card_reset,
            envelope_callback=self.inject_envelope,
        )
        self._apdu_relay.start()
        self._publish_card_relay_marker()

        LOGGER.info(
            "Listening on %s:%d and advertising bankd at %s:%d",
            config.listen_host,
            config.listen_port,
            config.advertise_host,
            config.listen_port,
        )
        LOGGER.info(
            "Card source: %s (%s)",
            self._card.backend_name,
            self._card.reader_label or "unknown",
        )
        if config.apdu_relay_enabled:
            LOGGER.info("Card relay available at %s", self._apdu_relay.apdu_url)
        if config.card_trace_enabled:
            LOGGER.info(
                "Physical-card boundary APDU trace is enabled (%s=1 or --card-trace)",
                CARD_TRACE_ENV,
            )

    def serve_forever(self, *, stop_event: threading.Event | None = None) -> None:
        """Accept connections and route RSPRO messages until the stop event fires."""
        while True:
            if stop_event is not None:
                if stop_event.is_set():
                    return
            for key, mask in self._selector.select(timeout=1.0):
                if key.fileobj is self._listen_socket:
                    self._accept_connection()
                    continue

                if key.data is self._wakeup_sentinel:
                    self._process_completed_exchanges()
                    continue

                context = key.data
                if isinstance(context, ConnectionContext) is False or context.closed:
                    continue
                self._service_connection(context, mask)

    def close(self) -> None:
        """Signal the router to stop and close all managed connections."""
        self._remove_card_relay_marker()
        self._apdu_relay.stop()
        self._reset_session("server shutdown", refresh_card=False)
        self._card_worker.shutdown()
        try:
            self._selector.unregister(self._card_worker.wakeup_fileno)
        except (KeyError, ValueError, OSError):
            pass
        try:
            self._selector.unregister(self._listen_socket)
        except (KeyError, ValueError, OSError):
            pass
        try:
            self._listen_socket.close()
        except OSError:
            pass
        self._selector.close()
        self._gsmtap.close()
        self._card.disconnect()

    def _accept_connection(self) -> None:
        client_socket, address = self._listen_socket.accept()
        client_socket.setblocking(False)
        context = ConnectionContext(sock=client_socket, address=address)
        self._selector.register(client_socket, selectors.EVENT_READ, context)
        LOGGER.info("Accepted TCP connection from %s:%d", address[0], address[1])

    def _service_connection(self, context: ConnectionContext, mask: int) -> None:
        # Flush pending writes before reading so responses are delivered
        # to the modem before the bridge processes the next command.
        if mask & selectors.EVENT_WRITE:
            self._flush_connection(context)
        if context.closed:
            return
        if mask & selectors.EVENT_READ:
            self._read_from_connection(context)

    def _read_from_connection(self, context: ConnectionContext) -> None:
        try:
            payload = context.sock.recv(65535)
        except BlockingIOError:
            return
        except OSError as exc:
            self._handle_connection_loss(context, f"socket read failed: {exc}")
            return

        if len(payload) == 0:
            self._handle_connection_loss(context, "peer closed socket")
            return

        try:
            frames = context.parser.feed(payload)
        except ValueError as exc:
            self._handle_connection_loss(context, f"IPA parser error: {exc}")
            return

        for frame in frames:
            if context.closed:
                break
            self._handle_ipa_frame(context, frame)

    def _flush_connection(self, context: ConnectionContext) -> None:
        if len(context.send_buffer) == 0:
            self._update_selector_interest(context)
            return

        try:
            sent = context.sock.send(context.send_buffer)
        except BlockingIOError:
            return
        except OSError as exc:
            self._handle_connection_loss(context, f"socket write failed: {exc}")
            return

        if sent <= 0:
            self._handle_connection_loss(context, "socket write returned zero bytes")
            return

        del context.send_buffer[:sent]
        self._update_selector_interest(context)

    def _update_selector_interest(self, context: ConnectionContext) -> None:
        if context.closed:
            return
        events = selectors.EVENT_READ
        if len(context.send_buffer) > 0:
            events |= selectors.EVENT_WRITE
        self._selector.modify(context.sock, events, context)

    def _handle_ipa_frame(self, context: ConnectionContext, frame: IpaFrame) -> None:
        if frame.proto == IPA_PROTO_CCM:
            self._handle_ccm_frame(context, frame)
            return

        if frame.proto != IPA_PROTO_OSMO or frame.ext != IPA_EXT_RSPRO:
            self._handle_connection_loss(context, f"unsupported IPA frame proto={frame.proto} ext={frame.ext}")
            return

        try:
            pdu = decode_rspro_pdu(frame.payload)
        except Exception as exc:
            self._handle_connection_loss(context, f"RSPRO decode failed: {exc}")
            return

        self._handle_rspro_pdu(context, pdu)

    def _handle_ccm_frame(self, context: ConnectionContext, frame: IpaFrame) -> None:
        if frame.ext == IPA_MSGT_PING:
            LOGGER.debug("Rx IPA PING from %s", context.label)
            self._queue_raw_frame(context, build_ipa_pong())
            return

        if frame.ext == IPA_MSGT_PONG:
            LOGGER.debug("Rx IPA PONG from %s", context.label)
            return

        LOGGER.debug("Ignoring unsupported IPA CCM message type 0x%02x from %s", frame.ext, context.label)

    def _handle_rspro_pdu(self, context: ConnectionContext, pdu: dict[str, Any]) -> None:
        message_name = get_pdu_message_name(pdu)
        LOGGER.debug("Rx %s on %s", message_name, context.label)

        if context.role is None:
            self._classify_connection(context, message_name)
            if context.closed:
                return

        if context.role == ConnectionRole.CONTROL:
            self._handle_control_pdu(context, pdu)
            return
        if context.role == ConnectionRole.BANKD:
            self._handle_bankd_pdu(context, pdu)
            return

        self._handle_connection_loss(context, "connection role could not be determined")

    def _classify_connection(self, context: ConnectionContext, message_name: str) -> None:
        """Give a new connection the role that is still open: control first, then bankd.

        osmo-remsim-client-st2 1.2.0 sends byte-identical connectClientReq
        PDUs on its server and bankd links (the bankd connection copies the
        server connection's component identity and both carry the client
        slot), and checks the identity type in the answer. A link that gets
        the other role's answer is closed by the client and never re-dialled
        on its own, so a client re-dialling both links at once, with its
        bankd link first, was left with neither.

        Nothing in the first PDU tells the links apart, so the order has to
        hold by construction: the close paths drop one link at a time, and
        no connection takes the bankd role until the control link has
        answered configClientIdReq, which only the client's server link does.
        An arrival before that is closed unanswered; the client re-dials it
        at once, and by then the roles are settled.
        """
        if message_name != "connectClientReq":
            self._handle_connection_loss(context, f"first PDU was not connectClientReq: {message_name}")
            return

        if self._session.control is None:
            context.role = ConnectionRole.CONTROL
            self._session.control = context
            LOGGER.info("Assigned %s as control connection", context.label)
            self._publish_card_relay_marker()
            return

        if self._session.control_stage == "await_config_id_res":
            self._handle_connection_loss(
                context,
                "control link not confirmed yet; the client re-dials this link",
            )
            return

        if self._session.bankd is None:
            context.role = ConnectionRole.BANKD
            self._session.bankd = context
            LOGGER.info("Assigned %s as bankd connection", context.label)
            self._publish_card_relay_marker()
            return

        self._handle_connection_loss(context, "unexpected third RSPRO connection")

    def _handle_control_pdu(self, context: ConnectionContext, pdu: dict[str, Any]) -> None:
        message_name = get_pdu_message_name(pdu)

        if message_name == "connectClientReq":
            self._queue_rspro_pdu(
                context,
                build_connect_client_res(
                    tag=get_pdu_tag(pdu),
                    component_identity=self._session.server_identity(),
                ),
            )
            self._queue_rspro_pdu(
                context,
                build_config_client_id_req(
                    tag=self._session.allocate_tag(),
                    client_slot=self._session.client_slot,
                ),
            )
            self._session.control_stage = "await_config_id_res"
            return

        if message_name == "configClientIdRes":
            body = get_pdu_message_body(pdu)
            result = str(body.get("result", ""))
            if result != "ok":
                self._close_control_side(f"configClientIdRes rejected: {result}")
                return
            self._queue_rspro_pdu(
                context,
                build_config_client_bank_req(
                    tag=self._session.allocate_tag(),
                    bank_slot=self._session.bank_slot,
                    bank_host=self._config.advertise_host,
                    bank_port=self._config.listen_port,
                ),
            )
            self._session.control_stage = "await_config_bank_res"
            return

        if message_name == "configClientBankRes":
            body = get_pdu_message_body(pdu)
            result = str(body.get("result", ""))
            if result != "ok":
                self._close_control_side(f"configClientBankRes rejected: {result}")
                return
            self._session.control_stage = "configured"
            LOGGER.info("Control connection configured; waiting for bankd connect")
            return

        if message_name == "resetStateReq":
            self._queue_rspro_pdu(
                context,
                build_reset_state_res(tag=get_pdu_tag(pdu)),
            )
            self._close_bankd_side("peer requested resetState on control channel")
            return

        LOGGER.warning("Ignoring unsupported control PDU %s", message_name)

    def _handle_bankd_pdu(self, context: ConnectionContext, pdu: dict[str, Any]) -> None:
        message_name = get_pdu_message_name(pdu)

        if message_name == "connectClientReq":
            self._queue_rspro_pdu(
                context,
                build_connect_client_res(
                    tag=get_pdu_tag(pdu),
                    component_identity=self._session.bankd_identity(),
                ),
            )
            return

        if message_name == "clientSlotStatusInd":
            status = decode_slot_phys_status(get_pdu_message_body(pdu))
            transition = self._session.note_modem_slot_status(status)
            LOGGER.log(
                logging.INFO if transition.changed else logging.DEBUG,
                "Modem slot status: RST %s, VCC %s, CLK %s, card %s",
                "active" if status.reset_active else "inactive",
                _describe_flag(status.vcc_present, "present", "absent"),
                _describe_flag(status.clk_active, "active", "inactive"),
                _describe_flag(status.card_present, "present", "absent"),
            )
            if self._session.atr_sent is False:
                # First indication on this bankd connection. The handshake
                # power-cycles the card itself, so an edge it carries is
                # served by that and not a second time.
                self._reset_card_for_modem_session()
                modem_atr = self._modem_atr(self._session.atr_bytes)
                self._queue_rspro_pdu(
                    context,
                    build_set_atr_req(
                        tag=self._session.allocate_tag(),
                        client_slot=self._session.client_slot,
                        atr=modem_atr,
                    ),
                )
                self._session.gsmtap.send_atr(modem_atr)
                self._session.atr_sent = True
                LOGGER.info("Sent ATR %s", self._describe_modem_atr(self._session.atr_bytes, modem_atr))
                return
            if len(transition.edge) > 0:
                self._reset_card_for_modem_reset(context, transition.edge)
            return

        if message_name == "setAtrRes":
            body = get_pdu_message_body(pdu)
            result = str(body.get("result", ""))
            if result != "ok":
                self._close_bankd_side(f"setAtrRes rejected: {result}")
            return

        if message_name == "tpduModemToCard":
            try:
                self._handle_apdu_exchange(context, pdu)
            except PcscBridgeError as exc:
                self._reset_card_side(f"PC/SC bridge failure: {exc}")
            except Exception as exc:
                self._reset_card_side(f"APDU relay failure: {exc}")
            return

        if message_name == "resetStateReq":
            self._queue_rspro_pdu(
                context,
                build_reset_state_res(tag=get_pdu_tag(pdu)),
            )
            self._session.atr_sent = False
            return

        LOGGER.warning("Ignoring unsupported bankd PDU %s", message_name)

    def _handle_apdu_exchange(self, context: ConnectionContext, pdu: dict[str, Any]) -> None:
        body = get_pdu_message_body(pdu)
        request_data = ensure_bytes(body.get("data", b""))
        if len(request_data) == 0:
            raise PcscBridgeError("Received empty tpduModemToCard payload.")

        LOGGER.info("Modem -> bridge APDU %s", request_data.hex().upper())
        self._session.modem_tpdu_sequence += 1
        if self._session.awaiting_first_tpdu:
            if len(request_data) >= 2 and request_data[1] in _SESSION_CONTINUATION_INS:
                # Unanswered on purpose: the board already discarded it, so
                # an answer would land on the modem's next command.
                stuck_size = _simtrace2_unterminated_message_size(request_data)
                LOGGER.warning(
                    "Dropping modem APDU %s: the modem sent it before resetting the "
                    "UICC, and it cannot open a card session%s",
                    request_data.hex().upper(),
                    (
                        f"; its {stuck_size}-byte SIMtrace2 USB message fills whole "
                        "packets and the board firmware ends it without a zero-length "
                        "packet, so the host only saw it after the reset"
                    )
                    if stuck_size > 0
                    else "",
                )
                return
            self._session.awaiting_first_tpdu = False
        self._warn_if_uicc_reset_overdue()

        envelope_rejection_reason = _malformed_envelope_rejection_reason(request_data)
        if envelope_rejection_reason is not None:
            full_response = _MALFORMED_ENVELOPE_STATUS
            LOGGER.error(
                "Rejecting malformed modem ENVELOPE APDU before card: %s (%s)",
                request_data.hex().upper(),
                envelope_rejection_reason,
            )
            LOGGER.info("Bridge -> modem APDU %s", full_response.hex().upper())
            self._session.gsmtap.mirror_exchange(request_data, full_response)
            reply_bank_slot = body.get("toBankSlot", self._session.bank_slot)
            reply_client_slot = body.get("fromClientSlot", self._session.client_slot)
            self._queue_rspro_pdu(
                context,
                build_tpdu_card_to_modem(
                    tag=get_pdu_tag(pdu),
                    bank_slot=reply_bank_slot,
                    client_slot=reply_client_slot,
                    data=full_response,
                ),
            )
            return

        proactive_decision = None
        if self._card.backend_name != "sim":
            with self._proactive_lock:
                proactive_decision = self._session.proactive.handle_apdu(request_data)

        if proactive_decision is not None:
            full_response = proactive_decision.response
            self._note_card_response(request_data, full_response)
            LOGGER.info(
                "Bridge -> modem proactive %s (%s, %d bytes)",
                proactive_decision.action,
                proactive_decision.command.mode_name,
                len(full_response),
            )
            self._session.gsmtap.mirror_exchange(request_data, full_response)
            reply_bank_slot = body.get("toBankSlot", self._session.bank_slot)
            reply_client_slot = body.get("fromClientSlot", self._session.client_slot)
            self._queue_rspro_pdu(
                context,
                build_tpdu_card_to_modem(
                    tag=get_pdu_tag(pdu),
                    bank_slot=reply_bank_slot,
                    client_slot=reply_client_slot,
                    data=full_response,
                ),
            )
            return

        # Offload card I/O to the worker thread so the event loop stays
        # responsive while the physical card processes the command.
        reply_bank_slot = body.get("toBankSlot", self._session.bank_slot)
        reply_client_slot = body.get("fromClientSlot", self._session.client_slot)
        self._card_worker.submit_async(
            request_data,
            context=context,
            tag=get_pdu_tag(pdu),
            bank_slot=reply_bank_slot,
            client_slot=reply_client_slot,
            card_session=self._session.card_session,
            sequence=self._session.modem_tpdu_sequence,
        )

    def _abandoned_reason(self, pending: _PendingApduExchange) -> str:
        """Why the modem no longer waits for the answer to *pending*, or ""."""
        if pending.card_session != self._session.card_session:
            return "the modem reset the UICC after sending it"
        if pending.sequence != self._session.modem_tpdu_sequence:
            return "the modem has sent another command since"
        return ""

    def _process_completed_exchanges(self) -> None:
        """Pick up every finished async APDU exchange and forward the response.

        Called from the event loop when the CardWorker signals the
        wakeup pipe.  Each completed exchange has its R-APDU queued on
        the originating bankd socket.
        """
        # Card power-cycles requested from the relay thread land here
        # first: their responses are already void, so the bankd side
        # must go before any of them is forwarded.
        self._drain_pending_card_resync()
        for completed in self._card_worker.poll_responses():
            pending = completed.pending
            if pending.context.closed:
                continue
            abandoned = self._abandoned_reason(pending)
            if len(abandoned) > 0:
                # The card ran it, so the SIM-side trace keeps the exchange;
                # the modem never sees the answer.
                LOGGER.warning(
                    "Not forwarding the card's answer %s to modem APDU %s: %s",
                    completed.response.hex().upper() if completed.error is None else completed.error,
                    pending.request_apdu.hex().upper(),
                    abandoned,
                )
                if completed.error is None:
                    self._session.gsmtap.mirror_exchange(pending.request_apdu, completed.response)
                continue
            if completed.error is not None:
                cause = completed.error.__cause__
                LOGGER.error(
                    "Card APDU transmit failed for %s: %s%s",
                    pending.request_apdu.hex().upper(),
                    completed.error,
                    "" if cause is None else f" ({type(cause).__name__}: {cause})",
                )
                # A failure PC/SC reports (it carries the reader's error as its
                # cause) ends the exchange at the reader, so the card can take
                # the modem's next command; osmo-remsim-client-st2 1.2.0 forwards
                # a TPDU whose APDU case it cannot tell as a bare header, which
                # ends this way. A bridge timeout leaves the call outstanding.
                if cause is not None and self._session.failed_card_transmits == 0:
                    self._session.failed_card_transmits = 1
                    LOGGER.warning(
                        "Answering modem APDU %s with %s; a second failed transmit in a row "
                        "resets the card side",
                        pending.request_apdu.hex().upper(),
                        TECHNICAL_PROBLEM_SW.hex().upper(),
                    )
                    self._forward_to_modem(pending, TECHNICAL_PROBLEM_SW)
                    continue
                self._reset_card_side(
                    f"Card APDU transmit failed: {completed.error}"
                )
                return
            self._session.failed_card_transmits = 0
            LOGGER.info("Card -> modem APDU %s", completed.response.hex().upper())
            self._forward_to_modem(pending, completed.response)

    def _forward_to_modem(self, pending: _PendingApduExchange, response: bytes) -> None:
        """Queue *response* to the modem as the answer to *pending*, on its bankd link."""
        self._note_card_response(pending.request_apdu, response)
        self._session.gsmtap.mirror_exchange(pending.request_apdu, response)
        self._queue_rspro_pdu(
            pending.context,
            build_tpdu_card_to_modem(
                tag=pending.tag,
                bank_slot=pending.bank_slot,
                client_slot=pending.client_slot,
                data=response,
            ),
        )

    def _handle_relay_apdu(
        self, apdu: bytes, *, session_id: str = "", port: int | str | None = None
    ) -> tuple[bytes, int, int]:
        if len(apdu) == 0:
            raise PcscBridgeError("Received empty relay APDU payload.")
        if is_manage_lsi(bytes(apdu)) and (
            port is not None or self._esim_bound is not None or self._lsi_tracker is not None
        ):
            # The LSIs are the modem's (pass-through) or the bridge's card
            # session's (port binding); a relay client never selects them.
            raise RelayPortRefused(esim_ports.RAW_MANAGE_LSI_REFUSAL)
        if port is not None:
            # A port is shared with the modem's card session, never reset under
            # it: no whole-card reset at a session boundary (design 6.7).
            if len(session_id) > 0:
                LOGGER.info("Relay[%s] -> card port %s APDU %s", session_id, port, apdu.hex().upper())
            else:
                LOGGER.info("Relay -> card port %s APDU %s", port, apdu.hex().upper())
            return self._relay_port_exchange(bytes(apdu), port)

        self._note_relay_session_activity(session_id)
        if self._esim_bound is not None or (self._lsi_tracker is not None and self._lsi_tracker.configured):
            # No port in a card session with LSIs is port 0 (design 7.5).
            LOGGER.info("Relay -> card APDU %s (port 0)", apdu.hex().upper())
            return self._relay_port_exchange(bytes(apdu), None)

        if len(session_id) > 0:
            LOGGER.info("Relay[%s] -> card APDU %s", session_id, apdu.hex().upper())
        else:
            LOGGER.info("Relay -> card APDU %s", apdu.hex().upper())

        response_data, sw1, sw2 = self._card_worker.submit_sync(apdu)

        full_response = response_data + bytes((sw1, sw2))
        if len(session_id) > 0:
            LOGGER.info("Card -> relay[%s] APDU %s", session_id, full_response.hex().upper())
        else:
            LOGGER.info("Card -> relay APDU %s", full_response.hex().upper())
        return response_data, sw1, sw2

    def inject_envelope(self, apdu: bytes) -> dict[str, Any]:
        """Put one ENVELOPE (SMS-PP DOWNLOAD) of the workstation's on the card in a live session.

        Called from the relay thread (POST /envelope). Refused, with the
        reason, unless the bridge was started with --allow-envelope-injection,
        the command is an SMS-PP download (``sms_pp_envelope_refusal``), a
        board is connected on the bankd link with a card session under way,
        and the modem's last command is not waiting on its answer ('61xx',
        '6Cxx', '9Fxx'). The ENVELOPE and the GET RESPONSEs that collect its
        answer reach the card as one unit between two modem TPDUs; nothing
        of it is forwarded to the modem. A '91xx' answer leaves the
        proactive command (the PoR or the session the packet asks for, 3GPP
        TS 31.111 v19.4 clause 7.1.1.1) with the card, which can answer the
        modem's next command that ends normally with '91xx' (ETSI TS 102 221
        V18.4.0 clause 7.4.2.1); the modem then fetches it.
        """
        command = bytes(apdu or b"")
        if self._config.envelope_injection_enabled is False:
            raise EnvelopeInjectionRefused(
                "ENVELOPE injection is off: the bridge was not started with "
                "--allow-envelope-injection.",
                http_status=403,
            )
        refusal = sms_pp_envelope_refusal(command)
        if refusal is not None:
            raise EnvelopeInjectionRefused(refusal, http_status=400)
        bankd = self._session.bankd
        if bankd is None or bankd.closed:
            raise EnvelopeInjectionRefused(
                "No live session: no board is connected on the bankd link.",
                http_status=409,
            )
        if self._session.atr_sent is False or self._session.awaiting_first_tpdu:
            raise EnvelopeInjectionRefused(
                "No card session yet: the modem has not sent its first command since the ATR.",
                http_status=409,
            )

        # Set when the caller has stopped waiting: a unit that reaches the card
        # after that sends nothing, so a request reported as failed never runs.
        abandoned = threading.Event()

        def run(card: Any, apdu_timeout_ms: int, last_modem_sw1: int | None) -> tuple[bytes, int, int, int]:
            if abandoned.is_set():
                raise EnvelopeInjectionRefused("The request timed out before the card was free.", http_status=503)
            if last_modem_sw1 in _MODEM_ANSWER_PENDING_SW1:
                raise EnvelopeInjectionRefused(
                    f"The modem's last command was answered '{last_modem_sw1:02X}xx' and its "
                    "next command depends on it; try again after it.",
                    http_status=409,
                )
            response_data, sw1, sw2 = card.transmit(command, timeout_ms=apdu_timeout_ms)
            collected = bytes(response_data)
            get_responses = 0
            while sw1 == 0x61 and get_responses < _ENVELOPE_INJECTION_MAX_GET_RESPONSES:
                get_responses += 1
                # TS 102 221 V18.4.0 table 10.5: GET RESPONSE '0X' on the ENVELOPE's channel.
                more, sw1, sw2 = card.transmit(
                    bytes([get_response_cla(command[0]), GET_RESPONSE_INS, 0x00, 0x00, int(sw2)]),
                    timeout_ms=apdu_timeout_ms,
                )
                collected += bytes(more)
            return collected, int(sw1), int(sw2), get_responses

        LOGGER.warning("Injecting ENVELOPE %s on the card (relay POST /envelope)", command.hex().upper())
        try:
            response_data, sw1, sw2, get_responses = self._card_worker.submit_sync_unit(
                run, timeout_ms=ENVELOPE_INJECTION_TIMEOUT_MS
            )
        except PcscBridgeError:
            abandoned.set()
            raise
        LOGGER.warning(
            "Card -> injected ENVELOPE %s (%d GET RESPONSE)",
            (response_data + bytes((sw1, sw2))).hex().upper(),
            get_responses,
        )
        note = ""
        if sw1 == 0x91:
            note = (
                "The card holds a proactive command; the modem fetches it once its "
                "next command is answered '91xx'."
            )
        elif sw1 == 0x93:
            note = "The card's toolkit is busy ('9300'); nothing was taken in."
        return {
            "data": response_data.hex().upper(),
            "sw1": f"{sw1:02X}",
            "sw2": f"{sw2:02X}",
            "getResponses": get_responses,
            "proactiveCommandPending": sw1 == 0x91,
            "note": note,
        }

    # -- eSIM ports (design yggdrasim-mep.md 6.7) ---------------------------------

    def _bind_esim_port(self, port: int) -> None:
        """Port binding: the bridge's own card session, configure LSIs, and reset LSE on *port*.

        Only for a card whose session can configure LSIs (the simulator,
        urdos-host, a PC/SC reader that indicated them in PPS2, TS 102 221 v18.4
        clause 7.5); any other refuses to start with the card session's reason.
        """
        card = self._card
        session = esim_ports.EsimCardSession(
            ChannelRawConnection(card, lambda apdu: card.transmit(apdu)),
            f"hil-bridge:{card.reader_label or card.backend_name}",
            physical_reset=self._esim_physical_reset,
        )
        try:
            session.ensure_begun()
            if session.lsi_usable() is False:
                raise esim_ports.EsimPortError(
                    session.config.reason or "the card session has no LSIs in use"
                )
            session.check_port(port)
            bound = PortBoundCardChannel(session, port)
            atr = bound.reset_lse()
        except esim_ports.EsimPortError as refused:
            raise PcscBridgeError(f"--esim-port {port}: {refused}") from refused
        self._esim_session = session
        self._esim_bound = bound
        LOGGER.info(
            "Port binding: the modem sees port %d (%s, highest LSI %d); LSE ATR %s",
            port,
            session.config.mode_label(),
            session.config.highest_lsi,
            atr.hex().upper(),
        )

    def _esim_physical_reset(self, _raw: Any) -> None:
        """The card session's physical reset in port binding: the backend's own reset of the card."""
        self._esim_reset_payload = dict(self._card.reset_card() or {})

    def _modem_card_atr(self) -> bytes:
        """The card's ATR as the modem's card has it: the bound port's LSE ATR in port binding."""
        if self._esim_bound is not None:
            return self._esim_bound.get_atr()
        return self._card.get_atr()

    def _modem_reset_locked(self) -> dict[str, Any]:
        """The reset a modem reset means, with the card lock held: reset LSE on the bound port, else the card's."""
        if self._esim_bound is not None:
            self._esim_bound.reset_lse()
            reset_payload: dict[str, Any] = {"mode": "reset-lse", "port": self._esim_bound.port}
        else:
            reset_payload = self._card.reset_card()
            if self._lsi_tracker is not None:
                self._lsi_tracker.reset()
        self._session.atr_bytes = self._modem_card_atr()
        return reset_payload

    def _physical_reset_locked(self) -> dict[str, Any]:
        """A reset of the whole card, with the card lock held; in port binding a new card session follows."""
        if self._esim_bound is not None:
            self._esim_reset_payload = {}
            self._esim_bound.session.physical_reset()
            self._esim_bound.reset_lse()
            reset_payload = dict(self._esim_reset_payload or {"mode": "backend-reset"})
        else:
            reset_payload = self._card.reset_card()
            if self._lsi_tracker is not None:
                self._lsi_tracker.reset()
        self._session.atr_bytes = self._modem_card_atr()
        return reset_payload

    def _relay_port_unit(
        self, port: int | str | None, operation: Callable[[Callable[[bytes], tuple[bytes, int, int]], int], Any]
    ) -> Callable[[Any, int, int | None], Any]:
        """A card unit that runs *operation* on the LSI of *port*, between two whole modem exchanges.

        Pass-through: select the LSI when it is not the modem's, run, and select
        the modem's LSI back before the unit ends, so the modem's next command
        finds its own LSI (TS 102 221 v18.4 clause 11.1.25.1). Port binding: the
        bridge's card session selects, and the bound port is selected again by
        the modem's next command. Refused while the modem's last command waits
        on its answer (clause 12.1.1: no command between it and its GET RESPONSE).
        """

        def run(card: Any, apdu_timeout_ms: int, last_modem_sw1: int | None) -> Any:
            if last_modem_sw1 in _MODEM_ANSWER_PENDING_SW1:
                raise RelayPortRefused(
                    f"The modem's last command was answered '{last_modem_sw1:02X}xx' and its "
                    "next command depends on it; try again after it."
                )
            if self._esim_bound is not None:
                session = self._esim_bound.session
                if port == esim_ports.ISDR_PORT:
                    target = esim_ports.isdr_port_for(session)
                else:
                    target = resolve_target_port(port, mode=None)
                try:
                    if operation is _reset_lse_operation:
                        if target == self._esim_bound.port:
                            raise RelayPortRefused(
                                f"port {target} is bound to the modem; a modem reset resets it"
                            )
                        return target, session.reset_port(target)
                    session.open_port(target)
                    return target, operation(lambda command: session.transmit_port(target, command), target)
                except esim_ports.EsimPortError as refused:
                    raise RelayPortRefused(str(refused)) from refused
            tracker = self._lsi_tracker or ModemLsiTracker()
            target = resolve_target_port(port, mode=tracker.mode, modem_lsi=tracker.selected_lsi)
            if tracker.configured is False and (target != 0 or operation is _reset_lse_operation):
                raise RelayPortRefused(MODEM_NOT_CONFIGURED_REFUSAL)
            if tracker.highest_lsi is not None and target > tracker.highest_lsi:
                raise RelayPortRefused(
                    f"port {target} is above the highest LSI the modem configured ({tracker.highest_lsi})"
                )
            if operation is _reset_lse_operation and target in tracker.modem_lsis:
                raise RelayPortRefused(
                    f"LSI {target} is the modem's in this card session; its LSE is not reset under it"
                )
            modem_lsi = tracker.selected_lsi

            def transmit(command: bytes) -> tuple[bytes, int, int]:
                return card.transmit(command, timeout_ms=apdu_timeout_ms)

            if target != modem_lsi and operation is not _reset_lse_operation:
                _, sw1, sw2 = transmit(manage_lsi_apdu(esim_ports.LSI_SELECT, target))
                if (sw1, sw2) != (0x90, 0x00):
                    raise RelayPortRefused(f"MANAGE LSI (select LSI) {target} answered {sw1:02X}{sw2:02X}")
            try:
                return target, operation(transmit, target)
            finally:
                if target != modem_lsi:
                    _, sw1, sw2 = transmit(manage_lsi_apdu(esim_ports.LSI_SELECT, modem_lsi))
                    if (sw1, sw2) != (0x90, 0x00):
                        LOGGER.error(
                            "MANAGE LSI (select LSI) %d back to the modem's LSI answered %02X%02X",
                            modem_lsi,
                            sw1,
                            sw2,
                        )

        return run

    def _relay_port_exchange(self, apdu: bytes, port: int | str | None) -> tuple[bytes, int, int]:
        """A relayed command for an eSIM port, whole (its GET RESPONSEs with it), between modem exchanges."""

        def operation(transmit: Callable[[bytes], tuple[bytes, int, int]], _target: int) -> tuple[bytes, int, int]:
            return whole_exchange(transmit, bytes(apdu))

        _target, result = self._card_worker.submit_sync_unit(self._relay_port_unit(port, operation))
        return result

    def _relay_port_reset(self, session_id: str, port: int | str, *, boundary: str = "") -> dict[str, Any]:
        """Reset LSE on a port for the relay (TS 102 221 v18.4 clause 11.1.25), never the modem's."""
        target, answer = self._card_worker.submit_sync_unit(self._relay_port_unit(port, _reset_lse_operation))
        atr = answer if isinstance(answer, (bytes, bytearray)) else b""
        LOGGER.info("Relay reset LSE on LSI %d (port %s); LSE ATR %s", target, port, bytes(atr).hex().upper())
        payload: dict[str, Any] = {
            "status": "reset",
            "sessionId": str(session_id or "").strip(),
            "port": port,
            "lsi": target,
            "atr": bytes(atr).hex().upper(),
            "reader": self._card.reader_label,
            "reset": {"mode": "reset-lse"},
        }
        if len(boundary) > 0:
            payload["boundary"] = boundary
        if self._esim_bound is not None:
            payload["generation"] = self._esim_bound.session.generation
        return payload

    def _esim_status_payload(self) -> dict[str, Any]:
        if self._esim_bound is not None:
            session = self._esim_bound.session
            payload = dict(session.status())
            payload["binding"] = "port"
            payload["boundPort"] = self._esim_bound.port
            payload["atrs"] = {
                str(port): bytes(state.atr).hex().upper() for port, state in sorted(dict(session.ports).items())
            }
            return payload
        payload = {"binding": "pass-through", "generation": int(self._session.card_session)}
        if self._lsi_tracker is not None:
            payload.update(self._lsi_tracker.snapshot())
        return payload

    def _modem_atr(self, card_atr: bytes) -> bytes:
        """The ATR handed to the board for *card_atr*: TA1 capped for the modem link (atr_speed)."""
        return offered_atr(card_atr, self._session.config.modem_max_ta1)

    @staticmethod
    def _describe_modem_atr(card_atr: bytes, modem_atr: bytes) -> str:
        if modem_atr == card_atr:
            return modem_atr.hex().upper()
        return f"{modem_atr.hex().upper()} (card ATR {card_atr.hex().upper()}, TA1 capped for the modem link)"

    def _reset_card_for_modem_session(self) -> None:
        self._session.start_card_session()
        self._card_worker.drain(timeout=5.0)
        with self._card_lock:
            reset_payload = self._modem_reset_locked()
        self._session.proactive.clear()
        # A handshake power-cycle is the reset a pending REFRESH asked for.
        self._session.take_pending_uicc_reset()
        LOGGER.info(
            "Reset card for modem session; reader %s ATR %s reset=%s",
            self._card.reader_label,
            self._session.atr_bytes.hex().upper(),
            reset_payload,
        )

    def _reset_card_for_modem_reset(self, context: ConnectionContext, edge: str) -> None:
        """Follow a modem-side UICC reset through to the card in the reader.

        The cardem firmware answers the modem's RST with the ATR it was
        given and reports the edge afterwards; nothing on the board
        reaches the card. Without this the modem re-initialises against
        a card that was never reset, which is how an eUICC kept serving
        the profile a REFRESH in "UICC Reset" mode (TS 102 223 V18.3.0
        clause 6.4.7, the mode SGP.02 uses for a profile switch) had just
        disabled: the switch takes effect at the next reset, and that
        reset stopped at the board. A cold reset is the one primitive
        every card backend offers, and the eUICC applies the pending
        switch on either kind.

        Runs on the event-loop thread, ahead of the modem's first
        post-reset TPDU, which arrives on this same connection behind
        the indication. A TPDU the modem sent before the reset can arrive
        there too, when the board held it; the new card session set here
        keeps it, and the card's answer to anything in flight, away from
        the modem.
        """
        previous_atr = self._session.atr_bytes
        # Before the drain, so a TPDU still queued is skipped, not sent.
        self._session.start_card_session()
        self._card_worker.drain(timeout=5.0)
        with self._card_lock:
            reset_payload = self._modem_reset_locked()
        self._session.proactive.clear()
        pending = self._session.take_pending_uicc_reset()
        LOGGER.info(
            "Modem reset the UICC (%s%s); card power-cycled, reader %s ATR %s reset=%s",
            edge,
            f", after {pending}" if len(pending) > 0 else "",
            self._card.reader_label,
            self._session.atr_bytes.hex().upper(),
            reset_payload,
        )
        # The board replays the ATR it holds, so that is what this
        # activation put on the wire.
        if len(previous_atr) > 0:
            self._session.gsmtap.send_atr(self._modem_atr(previous_atr))
        if self._session.atr_bytes == previous_atr:
            return
        self._queue_rspro_pdu(
            context,
            build_set_atr_req(
                tag=self._session.allocate_tag(),
                client_slot=self._session.client_slot,
                atr=self._modem_atr(self._session.atr_bytes),
            ),
        )
        LOGGER.warning(
            "ATR changed across the reset (%s -> %s); the board answered this "
            "activation with the previous ATR and holds the new one for the next reset",
            previous_atr.hex().upper(),
            self._session.atr_bytes.hex().upper(),
        )

    def _note_card_response(self, request_apdu: bytes, response: bytes) -> None:
        """Watch FETCH responses for a REFRESH the terminal answers with a UICC reset."""
        if len(request_apdu) < 2 or request_apdu[1] != FETCH_INS:
            return
        refresh = refresh_mode_from_fetch_response(response)
        if refresh is None:
            return
        mode_name, qualifier = refresh
        if qualifier != REFRESH_MODE_QUALIFIERS[REFRESH_MODE_UICC_RESET]:
            LOGGER.info("Card issued REFRESH (%s); no UICC reset follows this mode", mode_name)
            return
        self._session.expect_uicc_reset(
            f"REFRESH ({mode_name})",
            deadline=time.monotonic() + UICC_RESET_GRACE_SECONDS,
        )
        LOGGER.info(
            "Card issued REFRESH (%s): the terminal resets the UICC instead of "
            "answering with TERMINAL RESPONSE; the card is power-cycled when the "
            "remsim client reports that reset",
            mode_name,
        )

    def _warn_if_uicc_reset_overdue(self) -> None:
        """Report, once, a REFRESH whose UICC reset never reached the bridge."""
        reason = self._session.pending_uicc_reset_reason
        if len(reason) == 0 or time.monotonic() < self._session.pending_uicc_reset_deadline:
            return
        self._session.take_pending_uicc_reset()
        LOGGER.warning(
            "%s was served more than %.0f s ago and the remsim client reported no "
            "UICC reset since; the modem is talking to a card that was never reset, "
            "which still serves the pre-REFRESH profile. Check that "
            "osmo-remsim-client-st2 forwards clientSlotStatusInd (osmo-remsim 1.2.0 "
            "does), or reset the board with yggdrasim-hil-reset to force a re-attach.",
            reason,
            UICC_RESET_GRACE_SECONDS,
        )

    def _note_relay_session_activity(self, session_id: str) -> None:
        """Cold-reset the card when the active relay session changes.

        Operator shells (SCP03 / SCP11 / SCP80) drive the card through
        the relay while a modem session may be live, and they leave
        real state behind: a selected AID, open logical channels, an
        established SCP03 / SCP11 secure channel, PIN verification
        status. None of that is cleared by the SIMtrace2 board reset --
        the card lives in the PC/SC reader, not on the board -- so
        without this a shell session leaks its state into whatever
        touches the card next.

        The first APDU of a session id we have not seen is the session
        boundary. ``_reset_card_and_resync`` power-cycles the card
        before that APDU reaches it.
        """
        if self._config.relay_session_reset_enabled is False:
            return
        normalized_id = str(session_id or "").strip()
        if len(normalized_id) == 0:
            # Unidentified callers (older clients, ad-hoc curl) cannot
            # be tracked; resetting on every such APDU would be absurd,
            # so they keep the pre-existing shared-card behaviour.
            return
        # The relay serves concurrent HTTP threads, so claiming the
        # session has to be atomic: two shells arriving together must
        # produce one reset for the winner, not two interleaved ones.
        with self._relay_session_lock:
            if normalized_id == self._relay_session_id:
                return
            previous_id = self._relay_session_id
            self._relay_session_id = normalized_id
        boundary = "start" if len(previous_id) == 0 else "switch"
        self._reset_card_and_resync(
            reason=f"relay session {boundary} ({normalized_id})",
        )

    def _reset_card_and_resync(self, *, reason: str) -> dict[str, Any]:
        """Power-cycle the card and make every consumer re-read it.

        A cold reset drops the card's session state, so any modem
        already attached is holding a stale view -- stale ATR, stale
        channel state. Dropping the bankd side makes
        ``osmo-remsim-client-st2`` re-handshake, which routes through
        :meth:`_reset_card_for_modem_session` and re-sends the ATR the
        card reports after this power-up. Yanking the card without that
        resync is what leaves a modem talking to a card it no longer
        understands.

        Runs on the relay HTTP thread. The card half is safe there --
        ``CardWorker`` serialises it -- but the socket half is not: the
        selector belongs to the event loop, so the bankd close is
        queued for :meth:`_process_completed_exchanges` instead of
        being done here.
        """
        self._card_worker.drain(timeout=5.0)
        with self._card_lock:
            reset_payload = self._physical_reset_locked()
        self._session.proactive.clear()
        # Clear the flag before handing off, so a ``clientSlotStatusInd``
        # racing us cannot re-use an ATR captured before this power-up.
        self._session.atr_sent = False
        LOGGER.info(
            "Card power-cycled (%s); reader %s ATR %s reset=%s",
            reason,
            self._card.reader_label,
            self._session.atr_bytes.hex().upper(),
            reset_payload,
        )
        self._pending_card_resync.put(str(reason))
        self._card_worker.nudge()
        return dict(reset_payload)

    def _drain_pending_card_resync(self) -> None:
        """Close the bankd side for card power-cycles queued off-thread.

        Must run on the event-loop thread -- it touches the selector.
        """
        reasons: list[str] = []
        while True:
            try:
                reasons.append(str(self._pending_card_resync.get_nowait()))
            except queue.Empty:
                break
        if len(reasons) == 0:
            return
        if self._session.bankd is None:
            # No modem attached; ``atr_sent`` was already cleared, so
            # the next attach reads the post-power-up ATR.
            return
        self._close_bankd_side(f"card power-cycled: {reasons[-1]}")

    def end_relay_session(self, session_id: str) -> dict[str, Any]:
        """Close a relay session and hand a clean card back.

        Called when an operator shell disconnects. Without it the card
        keeps whatever secure channel or channel state that shell left
        open, and the next modem session inherits it.
        """
        normalized_id = str(session_id or "").strip()
        if len(normalized_id) == 0:
            return {"status": "ignored", "reason": "No session id supplied."}
        with self._relay_session_lock:
            if normalized_id != self._relay_session_id:
                # Already superseded by another session, which reset the
                # card on its own way in.
                return {
                    "status": "ignored",
                    "reason": "Session is not the active relay session.",
                }
            self._relay_session_id = ""
        reset_payload = self._reset_card_and_resync(
            reason=f"relay session end ({normalized_id})",
        )
        return {
            "status": "reset",
            "sessionId": normalized_id,
            "boundary": "end",
            "atr": self._session.atr_bytes.hex().upper(),
            "reader": self._card.reader_label,
            "reset": reset_payload,
        }

    def _handle_relay_card_reset(
        self,
        *,
        session_id: str = "",
        boundary: str = "",
        port: int | str | None = None,
    ) -> dict[str, Any]:
        if port is not None:
            normalized_boundary = str(boundary or "").strip().lower()
            if normalized_boundary == "end":
                # A port client's end: its LSE is reset unless it is the modem's,
                # which stays as the modem left it.
                try:
                    return self._relay_port_reset(session_id, port, boundary="end")
                except RelayPortRefused as refused:
                    return {
                        "status": "ignored",
                        "sessionId": str(session_id or "").strip(),
                        "port": port,
                        "boundary": "end",
                        "reason": str(refused),
                    }
            return self._relay_port_reset(session_id, port)
        if str(boundary or "").strip().lower() == "end":
            return self.end_relay_session(session_id)

        self._card_worker.drain(timeout=5.0)
        with self._card_lock:
            reset_payload = self._physical_reset_locked()
        self._session.proactive.clear()
        LOGGER.info(
            "Relay requested card reset; reader %s ATR %s",
            self._card.reader_label,
            self._session.atr_bytes.hex().upper(),
        )
        return {
            "status": "reset",
            "sessionId": str(session_id or "").strip(),
            "atr": self._session.atr_bytes.hex().upper(),
            "reader": self._card.reader_label,
            "reset": dict(reset_payload),
        }

    def _build_relay_status_payload(self) -> dict[str, Any]:
        payload = {
            "status": "ok",
            "url": self._apdu_relay.apdu_url,
            "apduUrl": self._apdu_relay.apdu_url,
            "statusUrl": self._apdu_relay.status_url,
            "cardBackend": self._card.backend_name,
            "reader": self._card.reader_label,
            "atr": self._session.atr_bytes.hex().upper(),
            "apduTimeoutMs": int(self._config.apdu_timeout_ms),
            "controlConnected": self._session.control is not None and self._session.control.closed is False,
            "bankdConnected": self._session.bankd is not None and self._session.bankd.closed is False,
            "bridgeHost": self._config.listen_host,
            "bridgePort": self._config.listen_port,
            "envelopeInjection": bool(self._config.envelope_injection_enabled),
            "esim": self._esim_status_payload(),
        }
        if self._card.backend_name == "sim":
            payload.update(self._card.proactive_status_payload())
        else:
            payload.update(self._session.proactive.status_payload())
        return payload

    def _card_relay_marker_path(self) -> str:
        return card_relay_marker_path()

    def _publish_card_relay_marker(self) -> None:
        if self._config.apdu_relay_enabled is False:
            return

        marker_payload = self._build_relay_status_payload()
        marker_payload["pid"] = os.getpid()
        # Name the token file, never the token. The marker is how an
        # in-tree consumer discovers this relay, and it has to keep
        # working once the relay is authenticated; the consumer side
        # already reads tokenFile, it was simply never written.
        if len(self._relay_token_file) > 0:
            marker_payload["tokenFile"] = self._relay_token_file
        write_card_relay_marker(marker_payload)

    def _remove_card_relay_marker(self) -> None:
        payload = read_card_relay_marker()
        marker_pid = int(payload.get("pid", 0) or 0)
        if marker_pid not in (0, os.getpid()):
            return
        clear_card_relay_marker()

    def _queue_rspro_pdu(self, context: ConnectionContext, pdu: dict[str, Any]) -> None:
        message_name = get_pdu_message_name(pdu)
        encoded = encode_rspro_pdu(pdu)
        frame = build_ipa_frame(IPA_PROTO_OSMO, encoded, IPA_EXT_RSPRO)
        self._queue_raw_frame(context, frame)
        LOGGER.debug("Tx %s on %s", message_name, context.label)

    def _queue_raw_frame(self, context: ConnectionContext, frame: bytes) -> None:
        context.send_buffer.extend(frame)
        self._update_selector_interest(context)

    def _handle_connection_loss(self, context: ConnectionContext, reason: str) -> None:
        LOGGER.warning("Closing %s: %s", context.label, reason)
        # Only the link that failed: the client re-dials it alone, and
        # _classify_connection gives it the one role left open.
        if context is self._session.control:
            self._close_control_side(reason)
            return
        if context is self._session.bankd:
            self._close_bankd_side(reason)
            return
        self._close_socket(context)

    def _close_control_side(self, reason: str) -> None:
        LOGGER.warning("Closing control side: %s", reason)
        control = self._session.control
        self._session.control = None
        self._session.control_stage = "idle"
        if control is not None:
            self._close_socket(control)
        self._publish_card_relay_marker()

    def _reset_card_side(self, reason: str) -> None:
        """After a card-side failure: drop the bankd link and re-open the reader, keep control.

        The client then re-establishes bankd alone and the modem's next
        activation gets the card's ATR again; the control link it keeps is
        what lets the new bankd connection be classified.
        """
        self._session.failed_card_transmits = 0
        self._close_bankd_side(reason)
        self._refresh_card(reconnect=True)

    def _close_bankd_side(self, reason: str) -> None:
        LOGGER.warning("Closing bankd side: %s", reason)
        bankd = self._session.bankd
        self._session.bankd = None
        self._session.atr_sent = False
        if bankd is not None:
            self._close_socket(bankd)
        self._publish_card_relay_marker()

    def _reset_session(self, reason: str, *, refresh_card: bool = True) -> None:
        LOGGER.warning("Resetting bridge session: %s", reason)
        control = self._session.control
        bankd = self._session.bankd
        self._session.reset_runtime_state()
        if control is not None:
            self._close_socket(control)
        if bankd is not None and bankd is not control:
            self._close_socket(bankd)
        if refresh_card:
            self._refresh_card(reconnect=True)

    def _close_socket(self, context: ConnectionContext) -> None:
        if context.closed:
            return
        context.closed = True
        try:
            self._selector.unregister(context.sock)
        except (KeyError, ValueError, OSError):
            pass
        try:
            context.sock.close()
        except OSError:
            pass

    def _refresh_card(self, *, reconnect: bool) -> None:
        # Drain the worker before touching the card connection so
        # the event loop never blocks on _card_lock -- the worker
        # is guaranteed idle by the time we acquire it.
        if reconnect:
            self._card_worker.drain(timeout=5.0)
        with self._card_lock:
            if reconnect:
                if self._esim_bound is not None:
                    # The card session's own physical reset, then reset LSE on the
                    # bound port: a reconnect alone would leave the session stale.
                    self._physical_reset_locked()
                else:
                    self._card.reconnect()
                    if self._lsi_tracker is not None:
                        self._lsi_tracker.reset()
            self._session.atr_bytes = self._modem_card_atr()
        LOGGER.info(
            "Reader %s ATR %s",
            self._card.reader_label,
            self._session.atr_bytes.hex().upper(),
        )
        if hasattr(self, "_apdu_relay"):
            self._publish_card_relay_marker()
