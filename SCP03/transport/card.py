# -----------------------------------------------------------------------------
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
# -----------------------------------------------------------------------------

"""Physical card transport: PCSC and serial backend abstraction for C-APDU / R-APDU exchange."""

import dataclasses
import threading
from dataclasses import dataclass
from typing import Any, Callable, List, Optional, Tuple


from SCP03.config import Config
from SCP03.core.utils import HexUtils
from SCP03.crypto.session import Scp03ResponseProtectionError, Scp03Session
from yggdrasim_common.card_backend import (
    active_plugin_card_backend,
    create_card_connection,
    is_simulated_card_backend,
)
from yggdrasim_common.apdu_chunking import get_response_cla as shared_get_response_cla
from yggdrasim_common.iso7816_speed import DI_TABLE as ISO7816_DI_TABLE
from yggdrasim_common.iso7816_speed import FI_TABLE as ISO7816_FI_TABLE


def atr_lsi_supported(atr: bytes) -> bool:
    """True when the ATR offers LSIs: b8 and b1 of the first TB(i), i > 2, after T = 15.

    TS 102 221 v18.4 §6.3.3, Table 6.7 (global interface bytes); the same reading
    as ``CardTransporter._decode_global_interface_tb``. A truncated ATR offers none.
    """
    raw = bytes(atr or b"")
    if len(raw) < 2:
        return False
    y = raw[1] >> 4
    index = 2
    group = 1
    previous_protocol: Optional[int] = None
    while True:
        if y & 0x1:
            index += 1
        if y & 0x2:
            if index >= len(raw):
                return False
            if group > 2 and previous_protocol == 15:
                value = raw[index]
                return (value & 0x81) == 0x81
            index += 1
        if y & 0x4:
            index += 1
        if (y & 0x8) == 0 or index >= len(raw):
            return False
        td = raw[index]
        index += 1
        previous_protocol = td & 0x0F
        y = td >> 4
        group += 1


@dataclass(frozen=True)
class ApduTransportPolicy:
    """Safety and trace policy for one logical command exchange."""

    max_followups: int = 64
    capture_apdu_bytes: bool = False
    retry_wrong_length: bool = True
    follow_response_data: bool = True

    def __post_init__(self) -> None:
        if not 1 <= int(self.max_followups) <= 256:
            raise ValueError("max_followups must be in range 1..256.")


@dataclass(frozen=True)
class ApduExchangeTrace:
    """One physical command/response pair within a logical exchange."""

    sequence: int
    phase: str
    command_length: int
    wire_command_length: int
    response_length: int
    clear_response_length: int
    sw1: int
    sw2: int
    secure_messaging: bool
    response_verified: Optional[bool]
    command_hex: Optional[str] = None
    wire_command_hex: Optional[str] = None
    wire_response_hex: Optional[str] = None
    clear_response_hex: Optional[str] = None
    error: Optional[str] = None


@dataclass(frozen=True)
class ApduTransmitResult:
    """Result and trace for a complete logical APDU exchange."""

    data: bytes
    sw1: int
    sw2: int
    trace: Tuple[ApduExchangeTrace, ...]
    session_invalidated: bool = False
    invalidation_reason: Optional[str] = None

    def as_tuple(self) -> Tuple[bytes, int, int]:
        return self.data, self.sw1, self.sw2


class ApduTransportError(RuntimeError):
    """Local transport/secure-messaging failure with completed trace entries."""

    def __init__(
        self,
        message: str,
        *,
        trace: Tuple[ApduExchangeTrace, ...] = (),
        cause_type: Optional[str] = None,
    ):
        super().__init__(message)
        self.trace = trace
        self.cause_type = cause_type


class CardTransporter:
    # TS 102 221 v18.4 §6.3.2 speed enhancement; the tables live in
    # yggdrasim_common.iso7816_speed, shared with the HIL bridge's TA1 cap.
    FI_TABLE = ISO7816_FI_TABLE
    DI_TABLE = ISO7816_DI_TABLE

    @property
    def connection(self) -> Optional[Any]:
        return getattr(self, "_connection", None)

    @connection.setter
    def connection(self, value: Optional[Any]) -> None:
        previous = getattr(self, "_connection", None)
        session = getattr(self, "session", None)
        has_session_state = False
        if session is not None:
            has_session_state = bool(getattr(session, "is_authenticated", False))
            has_session_state = has_session_state or bool(
                int(getattr(session, "ssc", 0) or 0)
            )
            has_session_state = has_session_state or any(
                bytes(getattr(session, "chaining_value", b"") or b"")
            )
        if previous is not None and previous is not value and has_session_state:
            # A Secure Channel is scoped to one card/application session.
            # Replacing the underlying transport must never carry its state
            # over to a different card or reader.
            self._reset_session_state()
        self._connection = value

    def __init__(self, reader_index: int = 0, reader_name: str = ""):
        # ``reader_name`` names a registered remote reader, which carries
        # ``REMOTE_READER_INDEX`` and selects its relay, or a PC/SC reader by
        # its exact name, which is resolved to its index at each connect.
        self.reader_index = int(reader_index)
        self.reader_name = str(reader_name or "").strip()
        self.connection: Optional[Any] = None
        self.session = Scp03Session({"kenc": b"", "kmac": b"", "dek": b""})
        self.verbose = False
        self.debug = False
        self.last_trace: Tuple[ApduExchangeTrace, ...] = ()
        self.last_error: Optional[str] = None
        self.last_session_invalidation: Optional[str] = None
        # SCP03 STK mode: fetches and answers the proactive commands a '91 XX'
        # announces, returning the status word the drain ends on.
        self.proactive_handler: Optional[Callable[[int, int], Tuple[int, int]]] = None
        # One card, several callers: the SCP03 shell and a terminal simulator's
        # scheduler thread can share this transporter, so an exchange -- with
        # the proactive commands it pulls in -- completes before the next
        # starts. Re-entrant because the proactive handler exchanges again.
        self.exchange_lock = threading.RLock()
        if not self.connect():
            raise RuntimeError("Could not connect to a smart card reader.")

    def connect(self) -> bool:
        """Connect to the physical card using the configured PCSC or serial backend."""
        if hasattr(self, "session"):
            self._reset_session_state()
        try:
            self._resolve_local_reader()
            self.connection = create_card_connection(
                reader_index=getattr(self, "reader_index", 0),
                reader_name=getattr(self, "reader_name", ""),
            )
            plugin_backend = active_plugin_card_backend()
            if is_simulated_card_backend():
                print(
                    f"{Config.Colors.CYAN}[*] CONNECTED (SIMULATED CARD){Config.Colors.ENDC}"
                )
            elif plugin_backend is not None:
                print(
                    f"{Config.Colors.CYAN}[*] CONNECTED ({plugin_backend.label}){Config.Colors.ENDC}"
                )
            else:
                print(f"{Config.Colors.CYAN}[*] CONNECTED{Config.Colors.ENDC}")
            return True
        except Exception as e:
            print(f"{Config.Colors.FAIL}[!] Connection failed: {e}{Config.Colors.ENDC}")
            self.connection = None
            return False

    def _resolve_local_reader(self) -> None:
        """Point ``reader_index`` at the PC/SC reader ``reader_name`` names.

        The same rule as the shells' ``--reader`` (``resolve_reader_name``):
        an exact name, looked up again at every connect since the PC/SC order
        changes as readers come and go; a name no reader has is refused, and
        the connection never falls back to index 0. A remote reader keeps its
        binding, and the simulated card has no readers to name.
        """
        name = getattr(self, "reader_name", "")
        if len(name) == 0 or is_simulated_card_backend():
            return
        from yggdrasim_common.remote_readers import is_remote_reader, resolve_reader_name

        if is_remote_reader(name):
            return
        self.reader_index, self.reader_name = resolve_reader_name(name)

    def disconnect(self):
        self._reset_session_state()
        if self.connection:
            self.connection.disconnect()

    def logout(self) -> bool:
        if not self.session:
            return False
        was_active = bool(self.session.is_authenticated)
        self._reset_session_state()
        return was_active

    def _reset_session_state(self) -> None:
        if not self.session:
            return
        has_method = False
        if hasattr(self.session, "reset_state"):
            has_method = True
        if has_method:
            self.session.reset_state()
            return
        self.session.is_authenticated = False
        if hasattr(self.session, "chaining_value"):
            self.session.chaining_value = b"\x00" * 16
        if hasattr(self.session, "ssc"):
            self.session.ssc = 0

    def reset_session_state(self) -> None:
        self._reset_session_state()

    def _lock(self) -> threading.RLock:
        lock = getattr(self, "exchange_lock", None)
        if lock is None:
            lock = threading.RLock()
            self.exchange_lock = lock
        return lock

    def reset(self) -> bool:
        """Issue a card reset and return the ATR bytes."""
        with self._lock():
            return self._reset_unlocked()

    def _reset_unlocked(self) -> bool:
        # A physical reset terminates the Card Session and therefore every
        # Secure Channel Session, regardless of whether reconnect succeeds.
        self._reset_session_state()
        if self.connection is None:
            return self.connect()
        from yggdrasim_common.esim_ports import port_view_of

        view = port_view_of(self.connection)
        if view is not None:
            # A port of a card session: reset LSE on that port only (TS 102 221 v18.4
            # §11.1.25), never a reset of the card under the other ports.
            try:
                view.esim_port_reset()
                return True
            except Exception as e:
                print(f"{Config.Colors.FAIL}[-] Reset Error: {e}{Config.Colors.ENDC}")
                return False
        try:
            self.connection.disconnect()
            self.connection.connect()
            return True
        except Exception as e:
            print(f"{Config.Colors.FAIL}[-] Reset Error: {e}{Config.Colors.ENDC}")
            return False

    def get_atr_bytes(self) -> bytes:
        """Return the ATR bytes from the most recent reset."""
        if self.connection is None:
            return b""
        try:
            return bytes(self.connection.getATR())
        except Exception:
            return b""

    @staticmethod
    def _atr_layout(atr_bytes: bytes) -> Tuple[Tuple[int, ...], bytes]:
        """Split an ATR into its offered protocols and its historical bytes.

        TS 102 221 v18.4 §6.3.0 defers the ATR structure to
        ISO/IEC 7816-3: the low nibble of every TD(i) names a protocol and
        the high nibble announces the next interface bytes, while T0's low
        nibble gives the historical byte count. An ATR without a TD(1)
        offers T = 0 only. A truncated ATR yields ``((), b"")`` so callers
        cannot mistake a parse failure for a declaration.
        """
        raw = bytes(atr_bytes or b"")
        if len(raw) < 2:
            return (), b""
        next_interface = raw[1] >> 4
        historical_count = raw[1] & 0x0F
        index = 2
        protocols: List[int] = []
        while next_interface:
            for interface_bit in (0x1, 0x2, 0x4):
                if next_interface & interface_bit:
                    index += 1
            if index > len(raw):
                return (), b""
            if next_interface & 0x8:
                if index >= len(raw):
                    return (), b""
                td_value = raw[index]
                index += 1
                protocol = td_value & 0x0F
                if protocol not in protocols:
                    protocols.append(protocol)
                next_interface = td_value >> 4
                continue
            next_interface = 0
        if index + historical_count > len(raw):
            return (), b""
        if len(protocols) == 0:
            protocols.append(0)
        historical = raw[index : index + historical_count]
        return tuple(protocols), historical

    @property
    def active_protocol(self) -> Optional[int]:
        """Return 0 for T = 0, 1 for T = 1, or ``None`` when it is unknown.

        The reader's negotiated protocol decides; the ATR settles the
        question only when its TD chain offers a single transmission
        protocol, because a UICC offering both leaves the choice to the
        terminal (TS 102 221 v18.4 §6.3.0). T = 15 is a global-parameter
        indication, not a transmission protocol, so it is not counted.
        """
        connection = self.connection
        if connection is not None:
            get_protocol = getattr(connection, "getProtocol", None)
            if callable(get_protocol):
                try:
                    reported = get_protocol()
                except Exception:
                    reported = None
                # pyscard reports the PC/SC mask: T0_protocol '01',
                # T1_protocol '02'. A mask naming both is not a decision.
                if reported == 0x01:
                    return 0
                if reported == 0x02:
                    return 1
        protocols, _historical = self._atr_layout(self.get_atr_bytes())
        transmission = [value for value in protocols if value != 15]
        if len(transmission) != 1:
            return None
        if transmission[0] in (0, 1):
            return transmission[0]
        return None

    def supports_extended_length(self) -> bool:
        """Report whether the card declares extended Lc and Le fields.

        TS 102 221 v18.4 §6.3.1 requires the "card capabilities" COMPACT-TLV
        data object (tag '73') in the ATR historical bytes; its third
        software-function byte carries the ISO/IEC 7816-4 "Extended Lc and
        Le fields" bit (b7). Annex D of the same specification shows the
        reference UICC ATRs declaring '15' / '17' there, i.e. no extended
        Lc and Le, so the answer is False unless the card says otherwise.
        """
        _protocols, historical = self._atr_layout(self.get_atr_bytes())
        if len(historical) < 2 or historical[0] != 0x80:
            return False
        offset = 1
        while offset < len(historical):
            tag = historical[offset] >> 4
            length = historical[offset] & 0x0F
            offset += 1
            if offset + length > len(historical):
                return False
            if tag == 0x7 and length >= 3:
                return bool(historical[offset + 2] & 0x40)
            offset += length
        return False

    @staticmethod
    def _format_atr_bytes(atr_bytes: bytes) -> str:
        return " ".join(f"{b:02X}" for b in atr_bytes)

    @classmethod
    def _decode_ta1(cls, value: int) -> List[str]:
        lines: List[str] = []
        fi_idx = (value >> 4) & 0x0F
        di_idx = value & 0x0F
        fi_entry = cls.FI_TABLE.get(fi_idx)
        di_entry = cls.DI_TABLE.get(di_idx)
        if fi_entry is None or di_entry is None:
            lines.append(f"    TA(1) raw decode unavailable for {value:02X}")
            return lines

        fi, fmax = fi_entry
        di = di_entry
        etu_cycles = fi / di
        nominal_rate = (di * 4000000) / fi
        max_rate = (di * (fmax * 1000000)) / fi
        lines.append(
            f"    TA(1) = {value:02X} --> Fi={fi}, Di={di}, {etu_cycles:g} cycles/ETU"
        )
        lines.append(
            f"      {nominal_rate:g} bits/s at 4 MHz, fMax for Fi = {fmax:g} MHz => {max_rate:g} bits/s"
        )
        return lines

    @staticmethod
    def _decode_global_interface_ta(group: int, value: int) -> str:
        """Decode the first TA(i), i > 2, following a T = 15 indication.

        TS 102 221 v18.4 §6.3.3 places the global interface bytes after the
        TD(i-1) that announces T = 15 and leaves the coding of that TA(i) to
        ISO/IEC 7816-3; Annex D example 1 reads '42' as "clock stop supported
        (low electrical state), 3V UICC".
        """
        clock_stop_bits = (value >> 6) & 0x03
        clock_stop = "not supported"
        if clock_stop_bits == 1:
            clock_stop = "state L"
        if clock_stop_bits == 2:
            clock_stop = "state H"
        if clock_stop_bits == 3:
            clock_stop = "no preference"

        classes: List[str] = []
        if value & 0x01:
            classes.append("A 5V")
        if value & 0x02:
            classes.append("B 3V")
        if value & 0x04:
            classes.append("C 1.8V")

        class_text = "not indicated"
        if len(classes) > 0:
            class_text = "(3G) " + " ".join(classes)
        return (
            f"  TA({group}) = {value:02X} --> Clock stop: {clock_stop} - "
            f"Class accepted by the card: {class_text}"
        )

    @classmethod
    def _decode_ta3(cls, value: int) -> str:
        return cls._decode_global_interface_ta(3, value)

    @staticmethod
    def _decode_global_interface_tb(group: int, value: int) -> List[str]:
        """Decode the first TB(i), i > 2, after T = 15 (TS 102 221 v18.4 Table 6.7)."""
        lines: List[str] = [
            f"  TB({group}) = {value:02X} --> Global interface parameters (TS 102 221 Table 6.7)"
        ]
        if value == 0x00:
            lines.append("      - No additional global interface parameters supported")
            return lines
        if (value & 0x80) == 0:
            lines.append("      - RFU coding (b8 = 0)")
            return lines
        if value & 0x10:
            lines.append(
                "      - Low impedance drivers and protocol available on the I/O line"
            )
        if value & 0x40:
            lines.append("      - Inter-Chip USB UICC-Terminal interface supported")
        if value & 0x20:
            lines.append("      - UICC-CLF interface supported")
        if value & 0x08:
            if value & 0x04:
                lines.append("      - Secured APDU - Platform to Platform required")
            else:
                lines.append("      - Secure Channel supported")
        if value & 0x02:
            lines.append("      - eUICC-related functions supported (SGP.22 / SGP.32)")
        if value & 0x01:
            lines.append("      - LSIs supported")
        return lines

    @staticmethod
    def _protocol_label(protocol: int) -> str:
        if protocol == 15:
            return "15 - Global interface bytes following"
        return str(protocol)

    @staticmethod
    def _decode_card_service_data(value: int) -> List[str]:
        lines: List[str] = []
        lines.append(f"      Card service data byte: {value:02X}")
        if value & 0x80:
            lines.append("        - Application selection: by full DF name")
        if value & 0x40:
            lines.append("        - Application selection: by partial DF name")
        if value & 0x20:
            lines.append("        - BER-TLV data objects available in EF.DIR")
        if value & 0x10:
            lines.append(
                "        - EF.DIR and EF.ATR access services: by GET RECORD(s) command"
            )
        if value & 0x08:
            lines.append("        - Card with MF")
        return lines

    @staticmethod
    def _decode_selection_methods(value: int) -> List[str]:
        lines: List[str] = []
        lines.append(f"      Selection methods: {value:02X}")
        if value & 0x80:
            lines.append("        - DF selection by full DF name")
        if value & 0x40:
            lines.append("        - DF selection by partial DF name")
        if value & 0x20:
            lines.append("        - DF selection by path")
        if value & 0x10:
            lines.append("        - DF selection by file identifier")
        if value & 0x08:
            lines.append("        - Implicit DF selection")
        if value & 0x04:
            lines.append("        - Short EF identifier supported")
        if value & 0x02:
            lines.append("        - Record number supported")
        if value & 0x01:
            lines.append("        - Record identifier supported")
        return lines

    @staticmethod
    def _decode_data_coding(value: int) -> List[str]:
        lines: List[str] = []
        lines.append(f"      Data coding byte: {value:02X}")
        write_mode = {0: "one-time write", 1: "proprietary", 2: "OR", 3: "AND"}.get(
            (value >> 5) & 0x03, "unknown"
        )
        lines.append(f"        - Behaviour of write functions: {write_mode}")
        ff_rule = "invalid"
        if value & 0x10:
            ff_rule = "valid"
        lines.append(
            f"        - Value 'FF' for the first byte of BER-TLV tag fields: {ff_rule}"
        )
        unit_power = value & 0x0F
        data_unit = 1 << unit_power
        lines.append(f"        - Data unit in quartets: {data_unit}")
        return lines

    @staticmethod
    def _decode_card_capabilities(value: int) -> List[str]:
        lines: List[str] = []
        lines.append(
            f"      Command chaining, length fields and logical channels: {value:02X}"
        )
        assignment_bits = (value >> 3) & 0x03
        if assignment_bits == 0x02:
            lines.append("        - Logical channel number assignment: by the card")
        elif assignment_bits == 0x01:
            lines.append(
                "        - Logical channel number assignment: by the interface device"
            )
        elif assignment_bits == 0x00:
            lines.append("        - Logical channels: not supported")
        else:
            lines.append("        - Logical channel number assignment: RFU coding")
        channel_bits = value & 0x07
        max_channels = str(channel_bits + 1) if channel_bits != 0x07 else "8 or more"
        if assignment_bits != 0x00:
            lines.append(f"        - Maximum number of logical channels: {max_channels}")
        if value & 0x80:
            lines.append("        - Command chaining supported")
        if value & 0x40:
            lines.append("        - Extended Lc and Le fields supported")
        return lines

    @classmethod
    def _decode_compact_tlv_historical(cls, historical: bytes) -> List[str]:
        lines: List[str] = []
        if len(historical) == 0:
            return lines
        category = historical[0]
        if category != 0x80:
            lines.append(f"  Category indicator byte: {category:02X}")
            return lines

        lines.append("  Category indicator byte: 80 (compact TLV data object)")
        index = 1
        while index < len(historical):
            descriptor = historical[index]
            index += 1
            if descriptor == 0x00:
                break
            tag = (descriptor >> 4) & 0x0F
            length = descriptor & 0x0F
            if index + length > len(historical):
                remaining = len(historical) - index
                lines.append(
                    f"    Malformed compact TLV: tag {tag} declares {length} byte(s), "
                    f"only {remaining} remain"
                )
                break
            value = historical[index : index + length]
            index += length
            if tag == 0x3 and length == 1:
                lines.append("    Tag: 3, len: 1 (card service data byte)")
                lines.extend(cls._decode_card_service_data(value[0]))
                continue
            if tag == 0x7 and length == 3:
                lines.append("    Tag: 7, len: 3 (card capabilities)")
                lines.extend(cls._decode_selection_methods(value[0]))
                lines.extend(cls._decode_data_coding(value[1]))
                lines.extend(cls._decode_card_capabilities(value[2]))
                continue
            if tag == 0x6:
                lines.append(f"    Tag: 6, len: {length} (pre-issuing data)")
                lines.append(f"      Data: {value.hex().upper()}")
                continue
            lines.append(f"    Tag: {tag}, len: {length}")
            lines.append(f"      Data: {value.hex().upper()}")
        return lines

    def describe_atr(self) -> List[str]:
        """Return a human-readable description of the ATR byte string."""
        atr_bytes = self.get_atr_bytes()
        lines: List[str] = []
        if len(atr_bytes) == 0:
            lines.append("ATR unavailable.")
            return lines

        lines.append(f"ATR: {self._format_atr_bytes(atr_bytes)}")
        ts = atr_bytes[0]
        convention = "Unknown Convention"
        if ts == 0x3B:
            convention = "Direct Convention"
        if ts == 0x3F:
            convention = "Inverse Convention"
        lines.append(f"+ TS = {ts:02X} --> {convention}")

        if len(atr_bytes) < 2:
            return lines

        t0 = atr_bytes[1]
        y = t0 >> 4
        k = t0 & 0x0F
        lines.append(f"+ T0 = {t0:02X}, Y(1): {y:04b}, K: {k} (historical bytes)")

        index = 2
        group = 1
        protocols: List[int] = []
        truncated_interface = ""
        # The meaning of TA(i)/TB(i) for i > 2 depends on the protocol that
        # TD(i-1) announced: T = 15 introduces the global interface bytes
        # (TS 102 221 v18.4 §6.3.3), T = 1 the IFSC and waiting integers
        # (Annex D examples 2 and 3).
        previous_protocol: Optional[int] = None
        global_ta_seen = False
        global_tb_seen = False
        while True:
            if y & 0x1:
                if index >= len(atr_bytes):
                    truncated_interface = f"TA({group})"
                    break
                ta_value = atr_bytes[index]
                index += 1
                if group == 1:
                    lines.extend(self._decode_ta1(ta_value))
                elif group > 2 and previous_protocol == 15 and not global_ta_seen:
                    global_ta_seen = True
                    lines.append(self._decode_global_interface_ta(group, ta_value))
                elif group > 2 and previous_protocol == 1:
                    lines.append(
                        f"  TA({group}) = {ta_value:02X} --> IFSC is {ta_value} bytes long"
                    )
                else:
                    lines.append(f"  TA({group}) = {ta_value:02X}")
            if y & 0x2:
                if index >= len(atr_bytes):
                    truncated_interface = f"TB({group})"
                    break
                tb_value = atr_bytes[index]
                index += 1
                if group > 2 and previous_protocol == 15 and not global_tb_seen:
                    global_tb_seen = True
                    lines.extend(self._decode_global_interface_tb(group, tb_value))
                elif group > 2 and previous_protocol == 1:
                    lines.append(
                        f"  TB({group}) = {tb_value:02X} --> T = 1 block/character waiting integers"
                    )
                else:
                    lines.append(f"  TB({group}) = {tb_value:02X}")
            if y & 0x4:
                if index >= len(atr_bytes):
                    truncated_interface = f"TC({group})"
                    break
                tc_value = atr_bytes[index]
                index += 1
                lines.append(f"  TC({group}) = {tc_value:02X}")
            if y & 0x8:
                if index >= len(atr_bytes):
                    truncated_interface = f"TD({group})"
                    break
                td_value = atr_bytes[index]
                index += 1
                next_y = (td_value >> 4) & 0x0F
                protocol = td_value & 0x0F
                protocols.append(protocol)
                protocol_label = self._protocol_label(protocol)
                lines.append(
                    f"  TD({group}) = {td_value:02X} --> Y(i+1) = {next_y:04b}, Protocol T = {protocol_label} "
                )
                lines.append("-----")
                y = next_y
                previous_protocol = protocol
                group += 1
                continue
            break

        if len(truncated_interface) > 0:
            lines.append(
                f"! ATR truncated: T0/TD chain announces {truncated_interface}, "
                "but no byte is available."
            )
            return lines

        remaining = len(atr_bytes) - index
        historical_length = min(k, remaining)
        historical = atr_bytes[index : index + historical_length]
        if len(historical) > 0:
            lines.append(f"+ Historical bytes: {self._format_atr_bytes(historical)}")
            lines.extend(self._decode_compact_tlv_historical(historical))
        index += historical_length

        if historical_length < k:
            lines.append(
                f"! ATR truncated: T0 announces {k} historical byte(s), "
                f"but only {historical_length} are available."
            )
            return lines

        tck_required = any(protocol != 0 for protocol in protocols)
        if tck_required and index >= len(atr_bytes):
            lines.append("! ATR truncated: checksum byte TCK is required but missing.")
            return lines

        if tck_required:
            tck = atr_bytes[index]
            checksum = 0
            for byte in atr_bytes[1 : index + 1]:
                checksum ^= byte
            if checksum == 0:
                lines.append(f"+ TCK = {tck:02X} (correct checksum)")
            else:
                lines.append(f"+ TCK = {tck:02X} (checksum mismatch)")
            index += 1

        if index < len(atr_bytes):
            trailing = atr_bytes[index:]
            lines.append(
                f"! ATR contains {len(trailing)} unexpected trailing byte(s): "
                f"{self._format_atr_bytes(trailing)}"
            )
        return lines

    @staticmethod
    def _trace_entry(
        *,
        sequence: int,
        phase: str,
        command: bytes,
        wire_command: bytes,
        wire_response: bytes,
        clear_response: Optional[bytes],
        sw1: int,
        sw2: int,
        secure_messaging: bool,
        response_verified: Optional[bool],
        policy: ApduTransportPolicy,
        error: Optional[str] = None,
    ) -> ApduExchangeTrace:
        capture = bool(policy.capture_apdu_bytes)
        return ApduExchangeTrace(
            sequence=sequence,
            phase=phase,
            command_length=len(command),
            wire_command_length=len(wire_command),
            response_length=len(wire_response),
            clear_response_length=len(clear_response)
            if clear_response is not None
            else 0,
            sw1=sw1,
            sw2=sw2,
            secure_messaging=secure_messaging,
            response_verified=response_verified,
            command_hex=command.hex().upper() if capture else None,
            wire_command_hex=wire_command.hex().upper() if capture else None,
            wire_response_hex=wire_response.hex().upper() if capture else None,
            clear_response_hex=(
                clear_response.hex().upper()
                if capture and clear_response is not None
                else None
            ),
            error=error,
        )

    def _exchange_once(
        self,
        command: bytes,
        *,
        phase: str,
        sequence: int,
        policy: ApduTransportPolicy,
        trace: List[ApduExchangeTrace],
        plain: bool = False,
    ) -> Tuple[bytes, int, int]:
        """Wrap, transmit, and unwrap exactly one physical APDU exchange.

        *plain* sends *command* as it is and returns the response as it came:
        a T=0 transport exchange (GET RESPONSE, or the '6C' retry of a command
        already wrapped) that is no command of the secure channel.
        """
        session = getattr(self, "session", None)
        authenticated = bool(
            session is not None and getattr(session, "is_authenticated", False)
        )
        if plain:
            session = None
            authenticated = False
        wire_command = command
        if session is not None and hasattr(session, "wrap_apdu"):
            wire_command = bytes(session.wrap_apdu(list(command)))
        secure_messaging = wire_command != command
        self._last_wire_command = wire_command

        try:
            response_data, sw1, sw2 = self.connection.transmit(list(wire_command))
        except Exception:
            # Once a protected command may have reached the card, the host
            # cannot know whether the card advanced its MAC chain/counter.
            if authenticated and secure_messaging:
                self._reset_session_state()
            raise
        try:
            wire_response = bytes(response_data)
            sw1 = int(sw1)
            sw2 = int(sw2)
            if not 0 <= sw1 <= 0xFF or not 0 <= sw2 <= 0xFF:
                raise ValueError("Card returned invalid status bytes.")
        except Exception as exc:
            if authenticated and secure_messaging:
                self._reset_session_state()
            raise ValueError(
                "Card returned a malformed response or invalid status bytes."
            ) from exc

        requires_verification = False
        if authenticated and hasattr(session, "response_requires_rmac"):
            requires_verification = bool(session.response_requires_rmac(sw1, sw2))
        clear_response = wire_response
        try:
            if authenticated and hasattr(session, "unwrap_response"):
                clear_response = bytes(session.unwrap_response(wire_response, sw1, sw2))
        except Exception as exc:
            trace.append(
                self._trace_entry(
                    sequence=sequence,
                    phase=phase,
                    command=command,
                    wire_command=wire_command,
                    wire_response=wire_response,
                    clear_response=None,
                    sw1=sw1,
                    sw2=sw2,
                    secure_messaging=secure_messaging,
                    response_verified=False if requires_verification else None,
                    policy=policy,
                    error=type(exc).__name__,
                )
            )
            raise

        trace.append(
            self._trace_entry(
                sequence=sequence,
                phase=phase,
                command=command,
                wire_command=wire_command,
                wire_response=wire_response,
                clear_response=clear_response,
                sw1=sw1,
                sw2=sw2,
                secure_messaging=secure_messaging,
                response_verified=True if requires_verification else None,
                policy=policy,
            )
        )
        return clear_response, sw1, sw2

    def _unwrap_reassembled(
        self, data: bytes, sw1: int, sw2: int, trace: List[ApduExchangeTrace]
    ) -> bytes:
        """Verify and unwrap a response reassembled from T=0 exchanges.

        The status is the command's own (GPCS v2.4 clause 11.1.5.2
        puts the R-MAC over the response the command produced); the last trace
        entry records whether it verified.
        """
        session = getattr(self, "session", None)
        if session is None or not hasattr(session, "unwrap_response"):
            return data
        requires_verification = False
        if hasattr(session, "response_requires_rmac"):
            requires_verification = bool(session.response_requires_rmac(sw1, sw2))
        try:
            clear = bytes(session.unwrap_response(data, sw1, sw2))
        except Exception as exc:
            if trace and requires_verification:
                trace[-1] = dataclasses.replace(
                    trace[-1], response_verified=False, error=type(exc).__name__
                )
            raise
        if trace and requires_verification:
            trace[-1] = dataclasses.replace(trace[-1], response_verified=True)
        return clear

    def transmit_detailed(
        self,
        apdu_hex: str,
        *,
        policy: Optional[ApduTransportPolicy] = None,
    ) -> ApduTransmitResult:
        """Transmit one logical APDU and return per-exchange trace metadata."""
        with self._lock():
            return self._transmit_detailed_unlocked(apdu_hex, policy=policy)

    def _transmit_detailed_unlocked(
        self,
        apdu_hex: str,
        *,
        policy: Optional[ApduTransportPolicy] = None,
        beside_session: bool = False,
    ) -> ApduTransmitResult:
        """Transmit one logical APDU and return per-exchange trace metadata.

        Under T=0 the ``6C`` retry and the ``61``/``9F`` GET RESPONSE are the
        transport's (TS 102 221 v18.4 clause 7.3.1.1.4), not commands of the
        secure channel: they go out plain (the retry repeats the wrapped
        command with Le corrected), and the response they reassemble is
        unwrapped once, with the command's own status, since GPCS v2.4
        clause 11.1.5.2 computes the R-MAC "over the non-segmented response
        data". A wrapped GET RESPONSE moved the host's MAC chain where the
        card's did not.

        *beside_session* sends every exchange plain and leaves the session
        as it is (``transmit_beside_session`` checks the command first).
        """
        effective_policy = policy or ApduTransportPolicy()
        trace: List[ApduExchangeTrace] = []
        self.last_trace = ()
        self.last_error = None
        self.last_session_invalidation = None

        try:
            if self.connection is None and not self.connect():
                raise RuntimeError("Could not connect to a smart card reader.")
            command = bytes(HexUtils.to_bytes(apdu_hex))
            if len(command) < 4:
                raise ValueError(
                    "Command APDU must contain at least CLA, INS, P1, and P2."
                )

            session = None if beside_session else getattr(self, "session", None)
            authenticated_at_start = bool(
                session is not None and getattr(session, "is_authenticated", False)
            )
            bound_channel = getattr(session, "authenticated_channel", None)
            original_channel = (
                session.logical_channel_from_cla(command[0])
                if session is not None and hasattr(session, "logical_channel_from_cla")
                else (
                    4 + (command[0] & 0x0F) if command[0] & 0x40 else command[0] & 0x03
                )
            )
            original_ins = command[1]

            accumulated = bytearray()
            current_command = command
            phase = "command"
            followups = 0
            sequence = 0
            # TS 102 221 v18.4 §7.3.1.1.4 step 4b applies to case-4 commands
            # under T = 0 only; T = 1 returns the data with the status
            # (§7.3.2.0), so the fetch is armed once and only there.
            case4_fetch_armed = (
                self._apdu_case(command) == 4 and self.active_protocol == 0
            )
            # §11.1.7.1: after the warning '6282' from SEARCH RECORD (INS
            # 'A2') the response is empty, and that clause states the
            # terminal might not send the GET RESPONSE step 4b calls for.
            search_record_no_match = original_ins == 0xA2
            pending_data_status: Optional[Tuple[int, int]] = None
            # The wrapped command as it went on the wire; set after the first
            # exchange, when every further exchange is the transport's.
            wire_command: Optional[bytes] = None
            deferred_unwrap = False
            while True:
                sequence += 1
                clear_data, sw1, sw2 = self._exchange_once(
                    current_command,
                    phase=phase,
                    sequence=sequence,
                    policy=effective_policy,
                    trace=trace,
                    plain=beside_session or wire_command is not None,
                )
                if wire_command is None:
                    wire_command = bytes(getattr(self, "_last_wire_command", current_command))
                    deferred_unwrap = authenticated_at_start and wire_command != command

                if sw1 == 0x6C and effective_policy.retry_wrong_length:
                    followups += 1
                    if followups > effective_policy.max_followups:
                        raise RuntimeError(
                            "Card returned too many APDU continuation responses."
                        )
                    if phase == "command":
                        # The same wrapped command again: Le is outside the
                        # C-MAC (Amendment D v1.1.2 clause 6.2.4).
                        current_command = bytes(
                            self._correct_apdu_le(list(wire_command), sw2)
                        )
                    else:
                        current_command = bytes(
                            self._correct_apdu_le(list(current_command), sw2)
                        )
                    phase = "correct-le"
                    continue

                if sw1 in (0x61, 0x9F) and effective_policy.follow_response_data:
                    accumulated.extend(clear_data)
                    followups += 1
                    if followups > effective_policy.max_followups:
                        raise RuntimeError(
                            "Card returned too many APDU continuation responses."
                        )
                    get_response_cla = self._get_response_cla(current_command[0])
                    current_command = bytes([get_response_cla, 0xC0, 0x00, 0x00, sw2])
                    phase = "get-response"
                    # §7.3.1.1.4 step 4b answers the case-4 command's own
                    # status. Once the '61xx' chain of step 4a has started,
                    # every further status belongs to a GET RESPONSE, which
                    # step 5 processes under the case-2 rules instead.
                    case4_fetch_armed = False
                    continue

                if (
                    case4_fetch_armed
                    and effective_policy.follow_response_data
                    and self._is_case4_pending_data_status(sw1, sw2)
                    and not (search_record_no_match and (sw1, sw2) == (0x62, 0x82))
                ):
                    # §7.3.1.1.4 step 4b: GET RESPONSE with Le = '00'. The
                    # warning or application status describes the command and
                    # is what the caller branches on, so it is restored below
                    # instead of being replaced by the GET RESPONSE trailer.
                    accumulated.extend(clear_data)
                    case4_fetch_armed = False
                    pending_data_status = (sw1, sw2)
                    followups += 1
                    if followups > effective_policy.max_followups:
                        raise RuntimeError(
                            "Card returned too many APDU continuation responses."
                        )
                    get_response_cla = self._get_response_cla(command[0])
                    current_command = bytes([get_response_cla, 0xC0, 0x00, 0x00, 0x00])
                    phase = "get-response-pending"
                    continue

                accumulated.extend(clear_data)
                if pending_data_status is not None:
                    sw1, sw2 = pending_data_status
                if deferred_unwrap and sequence > 1:
                    accumulated = bytearray(
                        self._unwrap_reassembled(bytes(accumulated), sw1, sw2, trace)
                    )
                invalidated = False
                invalidation_reason = None
                if authenticated_at_start and (sw1, sw2) in (
                    (0x69, 0x82),
                    (0x69, 0x88),
                ):
                    self._reset_session_state()
                    invalidated = True
                    invalidation_reason = (
                        f"Card returned secure-messaging status {sw1:02X}{sw2:02X}; "
                        "the SCP session was invalidated and must be re-authenticated."
                    )
                    self.last_session_invalidation = invalidation_reason
                elif (
                    authenticated_at_start
                    and original_ins == 0xA4
                    and bound_channel is not None
                    and original_channel == int(bound_channel)
                    and (sw1, sw2) == (0x90, 0x00)
                ):
                    self._reset_session_state()
                    invalidated = True
                    invalidation_reason = (
                        "Successful SELECT on the authenticated logical channel "
                        "terminated the SCP03 session; re-authentication is required."
                    )
                    self.last_session_invalidation = invalidation_reason
                elif (
                    authenticated_at_start
                    and original_ins == 0x70
                    and command[2] == 0x80
                    and command[3] != 0x00
                    and bound_channel is not None
                    and command[3] == int(bound_channel)
                    and (sw1, sw2) == (0x90, 0x00)
                ):
                    # GPC v2.3.1 §10.2.3: explicitly closing the associated logical
                    # channel terminates the Secure Channel Session. TS 102 221
                    # v18.4 §11.1.17 codes the close as P1 '80' with the channel
                    # number in P2.
                    self._reset_session_state()
                    invalidated = True
                    invalidation_reason = (
                        "MANAGE CHANNEL closed the authenticated logical channel; "
                        "the SCP03 session was terminated and re-authentication is required."
                    )
                    self.last_session_invalidation = invalidation_reason

                # TS 102 221 V18.4 §7.4.2.1: '91 XX' ends the command normally
                # with a proactive command pending. With STK mode on, the
                # terminal fetches and answers it (on the basic channel,
                # outside any secure messaging) before the caller sees the
                # status word, as a handset would.
                proactive_handler = getattr(self, "proactive_handler", None)
                if sw1 == 0x91 and callable(proactive_handler):
                    sw1, sw2 = proactive_handler(sw1, sw2)
                result = ApduTransmitResult(
                    data=bytes(accumulated),
                    sw1=sw1,
                    sw2=sw2,
                    trace=tuple(trace),
                    session_invalidated=invalidated,
                    invalidation_reason=invalidation_reason,
                )
                self.last_trace = result.trace
                return result
        except Exception as exc:
            if isinstance(exc, Scp03ResponseProtectionError):
                self._reset_session_state()
            message = str(exc).strip() or type(exc).__name__
            if len(message) > 400:
                message = message[:397] + "..."
            wrapped = ApduTransportError(
                message,
                trace=tuple(trace),
                cause_type=type(exc).__name__,
            )
            self.last_trace = wrapped.trace
            self.last_error = message
            raise wrapped from exc

    def transmit(self, apdu_hex: str, silent: bool = False) -> Tuple[bytes, int, int]:
        """Transmit a logical APDU while preserving the legacy tuple API."""
        try:
            result = self.transmit_detailed(apdu_hex)
            if not silent:
                print(
                    f"{Config.Colors.BLUE}[<--]{Config.Colors.ENDC} "
                    f"{result.data.hex().upper()} {result.sw1:02X}{result.sw2:02X}"
                )
                if result.session_invalidated:
                    print(
                        f"{Config.Colors.CYAN}[*] "
                        f"{result.invalidation_reason}{Config.Colors.ENDC}"
                    )
            return result.as_tuple()
        except ApduTransportError as exc:
            if not silent:
                print(
                    f"{Config.Colors.FAIL}[!] Transmit Error: {exc}{Config.Colors.ENDC}"
                )
            # Compatibility: legacy callers expect a tuple on local failure.
            # No unverified response bytes are ever returned.
            return b"", 0x6F, 0x00

    def transmit_beside_session(
        self, apdu_hex: str, silent: bool = False
    ) -> Tuple[bytes, int, int]:
        """Send one command plain, outside the open Secure Channel Session, which stays as it is.

        A Secure Channel Session is bound to the logical channel it was opened
        on (GPC v2.3.1 clause 10.2.3), so a command on another channel is no
        command of it. MANAGE CHANNEL is processed by the OPEN and never
        dispatched to the selected Security Domain (clauses 6.4.2.3 and
        11.7.1), and its CLA carries no secure messaging (Table 11-61), so
        it goes plain on any channel, except a close of the session's own
        channel, which would end the session. Anything else on the
        session's channel is refused (``ValueError``): it belongs to the
        session and goes through ``transmit``.
        """
        command = bytes(HexUtils.to_bytes(apdu_hex))
        if len(command) < 4:
            raise ValueError("Command APDU must contain at least CLA, INS, P1, and P2.")
        session = getattr(self, "session", None)
        if session is not None and getattr(session, "is_authenticated", False):
            bound = getattr(session, "authenticated_channel", None)
            bound = 0 if bound is None else int(bound)
            channel = 4 + (command[0] & 0x0F) if command[0] & 0x40 else command[0] & 0x03
            manage_channel = command[1] == 0x70 and (command[0] & 0x80) == 0
            if manage_channel and command[2] == 0x80 and command[3] == bound:
                raise ValueError(
                    f"MANAGE CHANNEL would close channel {bound}, the secure session's own."
                )
            if not manage_channel and channel == bound:
                raise ValueError(
                    f"Channel {bound} carries the secure session; this command belongs to it."
                )
        try:
            with self._lock():
                result = self._transmit_detailed_unlocked(apdu_hex, beside_session=True)
        except ApduTransportError as exc:
            if not silent:
                print(
                    f"{Config.Colors.FAIL}[!] Transmit Error: {exc}{Config.Colors.ENDC}"
                )
            return b"", 0x6F, 0x00
        if not silent:
            print(
                f"{Config.Colors.BLUE}[<--]{Config.Colors.ENDC} "
                f"{result.data.hex().upper()} {result.sw1:02X}{result.sw2:02X}"
            )
        return result.as_tuple()

    @staticmethod
    def _correct_apdu_le(apdu: List[int], correct_le: int) -> List[int]:
        """Return *apdu* with the ISO 7816 short/extended Le corrected.

        ``6C00`` means 256 bytes.  That is encoded as ``00`` in a short
        APDU but as ``0100`` in an extended APDU (``0000`` would mean
        65536).  Commands without an Le are promoted to case 2/4 while
        their data field is preserved.
        """
        command = [int(byte) & 0xFF for byte in apdu]
        if len(command) < 4:
            raise ValueError("Cannot correct Le on an APDU shorter than four bytes.")

        short_le = int(correct_le) & 0xFF
        extended_le = 256 if short_le == 0 else short_le

        if len(command) == 4:
            return command + [short_le]
        if len(command) == 5:
            command[4] = short_le
            return command

        first_length = command[4]
        if first_length != 0:
            data_end = 5 + first_length
            if len(command) < data_end:
                raise ValueError("Cannot correct Le on a truncated short APDU.")
            if len(command) == data_end:
                return command + [short_le]
            if len(command) == data_end + 1:
                command[-1] = short_le
                return command
            raise ValueError("Cannot correct Le on a malformed short APDU.")

        if len(command) < 7:
            raise ValueError("Cannot correct Le on a truncated extended APDU.")
        encoded_extended_le = list(extended_le.to_bytes(2, "big"))
        if len(command) == 7:
            command[5:7] = encoded_extended_le
            return command

        extended_lc = (command[5] << 8) | command[6]
        if extended_lc == 0:
            raise ValueError("Extended Lc=0 is invalid outside case 2E.")
        data_end = 7 + extended_lc
        if len(command) < data_end:
            raise ValueError("Cannot correct Le on a truncated extended APDU.")
        if len(command) == data_end:
            return command + encoded_extended_le
        if len(command) == data_end + 2:
            command[-2:] = encoded_extended_le
            return command
        raise ValueError("Cannot correct Le on a malformed extended APDU.")

    @staticmethod
    def _apdu_case(command: bytes) -> int:
        """Classify a C-APDU per TS 102 221 v18.4 table 10.2, or 0 if malformed.

        Table 10.1 sizes Lc and Le at 0 or 1 bytes; the three-byte extended
        form of ISO/IEC 7816-4 is still classified here so that a caller
        using it against a card that declares it is not misread as case 3.
        """
        body = bytes(command)
        length = len(body)
        if length < 4:
            return 0
        if length == 4:
            return 1
        if length == 5:
            return 2
        short_lc = body[4]
        if short_lc != 0:
            data_end = 5 + short_lc
            if length == data_end:
                return 3
            if length == data_end + 1:
                return 4
            return 0
        if length < 7:
            return 0
        if length == 7:
            return 2
        extended_lc = (body[5] << 8) | body[6]
        if extended_lc == 0:
            return 0
        data_end = 7 + extended_lc
        if length == data_end:
            return 3
        if length == data_end + 2:
            return 4
        return 0

    @staticmethod
    def _is_case4_pending_data_status(sw1: int, sw2: int) -> bool:
        """Report the step 4b statuses of TS 102 221 v18.4 §7.3.1.1.4.

        A case-4 command under T = 0 whose abnormal processing returns a
        warning ('62xx' or '63xx') or an application-related status ('9xxx'
        but not '9000') still has response data waiting, which the terminal
        collects with GET RESPONSE and Le = '00'.
        """
        status1 = int(sw1) & 0xFF
        status2 = int(sw2) & 0xFF
        if status1 in (0x62, 0x63):
            return True
        if (status1 & 0xF0) == 0x90 and (status1, status2) != (0x90, 0x00):
            return True
        return False

    @staticmethod
    def _get_response_cla(command_cla: int) -> int:
        """Preserve the logical channel while clearing command-specific CLA bits.

        One implementation for every transport: yggdrasim_common.apdu_chunking
        get_response_cla (TS 102 221 v18.4 Table 10.5 and clause 10.1.1; TS
        51.011 v4.15 clause 9.4.1 for class 'A0').
        """
        return shared_get_response_cla(command_cla)

    def _transmit_recursive(self, apdu: List[int]) -> Tuple[List[int], int, int]:
        command = [int(byte) & 0xFF for byte in apdu]
        data, sw1, sw2 = self.connection.transmit(command)
        if sw1 == 0x6C:
            command = self._correct_apdu_le(command, sw2)
            data, sw1, sw2 = self.connection.transmit(command)
        if sw1 == 0x61 or sw1 == 0x9F:
            accumulated = list(data)
            get_response_cla = self._get_response_cla(command[0])
            followups = 0
            while sw1 == 0x61 or sw1 == 0x9F:
                followups += 1
                if followups > 64:
                    raise RuntimeError(
                        "Card returned too many GET RESPONSE continuations."
                    )
                get_response = [get_response_cla, 0xC0, 0x00, 0x00, sw2]
                chunk, sw1, sw2 = self.connection.transmit(get_response)
                if sw1 == 0x6C:
                    followups += 1
                    if followups > 64:
                        raise RuntimeError(
                            "Card returned too many GET RESPONSE continuations."
                        )
                    get_response = self._correct_apdu_le(get_response, sw2)
                    chunk, sw1, sw2 = self.connection.transmit(get_response)
                accumulated.extend(chunk)
            return accumulated, sw1, sw2
        return data, sw1, sw2
