# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""The simulated card's LSE base: MANAGE LSI and the logical secure elements behind it.

ETSI TS 102 221 v18.4 §8.10 gives each logical secure element (LSE) its own file
system, applications, security status, CAT session and runtime, and §11.0 makes
MANAGE LSI the base's own command: "MANAGE LSI applies to the LSE base as it is used
to manage LSEs". The engine keeps one ``SimCardState``; the fields an LSE owns
(``LSE_FIELDS``) and its sub-modules' session attributes (``LSE_MODULE_ATTRIBUTES``)
are swapped in when the selected LSI changes and kept in a ``SimLseContext`` while
another LSE is selected. The swap moves references, not copies; a new LSE starts from
deep copies, so no two LSEs share a mutable object.

Off while ``SimMepConfig.modes`` is empty: no context exists, MANAGE LSI is an
instruction the card does not know, and every path is the single-interface card's.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable

from SIMCARD.etsi_fs import build_default_state
from SIMCARD.sgp32_packages import encode_der_integer
from SIMCARD.state import (
    LSE_FIELDS,
    LSE_MODULE_ATTRIBUTES,
    SimLseSession,
)
from SIMCARD.utils import read_tlv, tlv
from yggdrasim_common.apdu_chunking import logical_channel_from_cla

if TYPE_CHECKING:
    from SIMCARD.engine import SimulatedSimCardEngine

ApduResult = tuple[bytes, int, int]

# TS 102 221 v18.4 §11.1.25.2 Command parameters and data, Table 11.34c: P1 of MANAGE LSI (CLA '80', INS '7C').
MANAGE_LSI_INS = 0x7C
P1_SELECT_LSI = 0x00
P1_RESET_LSE = 0x01
P1_ASSIGN_SWP = 0x02
P1_RETRIEVE_SWP = 0x03
P1_CONFIGURE_LSIS = 0x04
TABLE_11_34C: dict[int, str] = {
    P1_SELECT_LSI: "Select LSI",
    P1_RESET_LSE: "Reset LSE",
    P1_ASSIGN_SWP: "Assign SWP",
    P1_RETRIEVE_SWP: "Retrieve SWP",
    P1_CONFIGURE_LSIS: "Configure LSIs",
}
# Rows of Table 11.34c the simulated card does not carry out, with the reason. The
# simulated card has no UICC-CLF interface (no LSE's ATR sets Table 6.7 b6), and
# "The terminal shall not assign that interface to an LSE, if the UICC-CLF interface
# is not indicated as supported in the ATR of that specific LSE" (§11.1.25.1).
NOT_SUPPORTED_P1: dict[int, str] = {
    P1_ASSIGN_SWP: "no UICC-CLF interface (TS 102 221 v18.4 Table 6.7 b6 clear in every LSE's ATR)",
}
# §7.5: "The maximum value for the LSI is '1F'."
LSI_MAX = 0x1F
# Table 11.34d: b1, LSI indication via the NAD byte.
LSI_OPTION_NAD = 0x01
# SGP.22 v3.1 §3.4.1.1, Tables 6d and 6e: the MEP modes and their tags.
MEP_A1 = 0x01
MEP_A2 = 0x02
MEP_B = 0x03
MEP_MODES = (MEP_A1, MEP_A2, MEP_B)
TAG_HIGHEST_LSI = 0x80
TAG_LSI_OPTIONS = 0x81
TAG_MEP_MODES = 0x90
TAG_MEP_ENABLED_MAX = 0x91
# TS 102 221 v18.4 Table 6.7: b8 set with b1, "LSIs supported".
ATR_TB_LSI_BITS = 0x81

_SW_OK = (0x90, 0x00)
_SW_CONDITIONS = (0x69, 0x85)
_SW_INCORRECT_DATA = (0x6A, 0x80)
_SW_FUNCTION_NOT_SUPPORTED = (0x6A, 0x81)
_SW_INCORRECT_P1P2 = (0x6A, 0x86)


def _answer(sw: tuple[int, int], data: bytes = b"") -> ApduResult:
    return bytes(data), sw[0], sw[1]


def _atr_interface_bytes(atr: bytes) -> tuple[list[tuple[int, int, int]], int, int] | None:
    """The interface bytes of an ATR: [(group, Y, offset of TDi or -1)], end offset, K; None when malformed."""
    data = bytes(atr or b"")
    if len(data) < 2:
        return None
    y = data[1] >> 4
    k = data[1] & 0x0F
    position = 2
    groups: list[tuple[int, int, int]] = []
    group = 1
    while True:
        td_offset = -1
        for bit in (0x1, 0x2, 0x4):
            if y & bit:
                position += 1
        if y & 0x8:
            td_offset = position
            position += 1
        if position > len(data):
            return None
        groups.append((group, y, td_offset))
        if td_offset < 0:
            break
        y = data[td_offset] >> 4
        group += 1
    return groups, position, k


def atr_lsi_supported(atr: bytes) -> bool:
    """True when the first tBi (i > 2) after T = 15 sets b8 and b1 (TS 102 221 v18.4 Table 6.7)."""
    tb = _first_global_tb(atr)
    return tb is not None and (tb & ATR_TB_LSI_BITS) == ATR_TB_LSI_BITS


def _first_global_tb(atr: bytes) -> int | None:
    parsed = _atr_interface_bytes(atr)
    if parsed is None:
        return None
    data = bytes(atr)
    groups, _end, _k = parsed
    for index, (group, _y, td_offset) in enumerate(groups):
        if td_offset < 0 or (data[td_offset] & 0x0F) != 0x0F or index + 1 >= len(groups):
            continue
        next_group, next_y, _ = groups[index + 1]
        if next_group < 3 or (next_y & 0x2) == 0:
            continue
        return data[td_offset + 1 + (1 if next_y & 0x1 else 0)]
    return None


def atr_with_lsis(atr: bytes) -> bytes:
    """The ATR with b8 and b1 set in the first tBi (i > 2) after T = 15, TCK recomputed.

    The global interface bytes are added when the ATR has none: a TDi naming T = 15
    and the tBi after it. An ATR the parser does not understand comes back as it was.
    """
    data = bytearray(bytes(atr or b""))
    parsed = _atr_interface_bytes(bytes(data))
    if parsed is None:
        return bytes(atr or b"")
    groups, end, k = parsed
    has_tck = False
    for _group, y, td_offset in groups:
        if td_offset >= 0 and (data[td_offset] & 0x0F) != 0:
            has_tck = True
    for index, (group, _y, td_offset) in enumerate(groups):
        if td_offset < 0 or (data[td_offset] & 0x0F) != 0x0F or index + 1 >= len(groups):
            continue
        next_group, next_y, _ = groups[index + 1]
        if next_group < 3:
            continue
        tb_offset = td_offset + 1 + (1 if next_y & 0x1 else 0)
        if next_y & 0x2:
            data[tb_offset] |= ATR_TB_LSI_BITS
        else:
            data[td_offset] |= 0x20
            data.insert(tb_offset, ATR_TB_LSI_BITS)
            end += 1
        return _with_tck(bytes(data), end + k, has_tck)
    # No T = 15 group yet: chain a TD naming T = 15 after the last group, then its TB.
    last_group, last_y, last_td = groups[-1]
    if last_td >= 0:
        return bytes(atr)
    insert_at = end
    if last_group == 1:
        # TD1 names T = 0; then TD2 names T = 15, TB3 after it (the global bytes start at i = 3).
        data[1] |= 0x80
        data.insert(insert_at, 0x80)
        data.insert(insert_at + 1, 0x2F)
        data.insert(insert_at + 2, ATR_TB_LSI_BITS)
        end += 3
    else:
        data[_td_offset_of(groups, last_group - 1)] |= 0x80
        data.insert(insert_at, 0x2F)
        data.insert(insert_at + 1, ATR_TB_LSI_BITS)
        end += 2
    return _with_tck(bytes(data), end + k, True)


def _td_offset_of(groups: list[tuple[int, int, int]], group: int) -> int:
    for number, _y, td_offset in groups:
        if number == group:
            return td_offset
    return -1


def _with_tck(data: bytes, body_end: int, has_tck: bool) -> bytes:
    """ISO/IEC 7816-3 §8.2.5: TCK makes the XOR of T0 to TCK zero; present when a T other than 0 is named."""
    body = bytes(data[:body_end])
    if has_tck is False:
        return body
    check = 0
    for value in body[1:]:
        check ^= value
    return body + bytes([check])


def _parse_simple_tlvs(data: bytes) -> list[tuple[int, bytes]] | None:
    objects: list[tuple[int, bytes]] = []
    position = 0
    while position < len(data):
        if position + 2 > len(data):
            return None
        tag = data[position]
        length = data[position + 1]
        start = position + 2
        if length > 0x7F or start + length > len(data):
            return None
        objects.append((tag, bytes(data[start:start + length])))
        position = start + length
    return objects


@dataclass
class SimLseContext:
    """An LSE that is not selected: its ``LSE_FIELDS`` and its sub-modules' session attributes."""

    fields: dict[str, Any] = field(default_factory=dict)
    modules: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass
class SimLseConfigureResult:
    """What one configure LSIs agreed (TS 102 221 v18.4 §11.1.25 MANAGE LSI; SGP.22 v3.1 §3.4.1.1 Additional TLVs for MANAGE LSI)."""

    highest: int
    nad: bool
    mode: int
    enabled_max: int
    response: bytes


def configure_lsis(
    data: bytes,
    *,
    card_highest: int,
    card_modes: list[int],
    card_enabled_max: int,
    card_nad: bool = False,
) -> SimLseConfigureResult | None:
    """The card's answer to configure LSIs, None when the command data is malformed.

    TS 102 221 v18.4 §11.1.25.2 (command parameters and data): '80' (mandatory) is the terminal's highest LSI, read
    as '1F' when above it, '81' its options; the answer's highest LSI is not above the
    terminal's; NAD indication is used when both support it; other TLVs are ignored.
    SGP.22 v3.1 §3.4.1.1: '90' lists the Device's modes in priority order and '91' its
    maximum of LSIs for Enabled Profiles; the answer gives the jointly supported mode
    ('00' for none) followed by all the eUICC's modes, and the joint maximum. The
    joint mode is the Device's first mode the eUICC supports that leaves room for one
    Enabled Profile; MEP-A1 and MEP-A2 use port 0 for the ISD-R besides the Profiles'
    ports (NOTE 3), so their maximum is bounded by the highest LSI, MEP-B's by the
    number of LSIs.
    """
    objects = _parse_simple_tlvs(bytes(data or b""))
    if objects is None:
        return None
    values: dict[int, bytes] = {}
    for tag, value in objects:
        if tag in values:
            return None
        values[tag] = value
    proposed = values.get(TAG_HIGHEST_LSI)
    if proposed is None or len(proposed) != 1:
        return None
    options_value = values.get(TAG_LSI_OPTIONS)
    if options_value is not None and len(options_value) != 1:
        return None
    terminal_nad = options_value is not None and (options_value[0] & LSI_OPTION_NAD) != 0
    highest = min(min(proposed[0], LSI_MAX), max(0, min(int(card_highest), LSI_MAX)))
    nad = bool(card_nad) and terminal_nad
    response = bytes([TAG_HIGHEST_LSI, 0x01, highest])
    if options_value is not None or nad:
        response += bytes([TAG_LSI_OPTIONS, 0x01, LSI_OPTION_NAD if nad else 0x00])
    device_modes = values.get(TAG_MEP_MODES)
    device_max = values.get(TAG_MEP_ENABLED_MAX)
    mode = 0
    enabled_max = 0
    if device_modes is not None or device_max is not None:
        if device_modes is None or device_max is None or len(device_max) != 1 or len(device_modes) == 0:
            return None
        for candidate in device_modes:
            if candidate not in card_modes or candidate not in MEP_MODES:
                continue
            room = highest if candidate in (MEP_A1, MEP_A2) else highest + 1
            joint = min(device_max[0], int(card_enabled_max), room)
            if joint > 0:
                mode = candidate
                enabled_max = joint
                break
        if mode == 0:
            enabled_max = min(device_max[0], int(card_enabled_max))
        modes_value = bytes([mode]) + bytes(card_modes)
        response += bytes([TAG_MEP_MODES, len(modes_value)]) + modes_value
        response += bytes([TAG_MEP_ENABLED_MAX, 0x01, enabled_max])
    return SimLseConfigureResult(highest=highest, nad=nad, mode=mode, enabled_max=enabled_max, response=response)


# The LSE fields a new LSE takes from a newly built card rather than from the LSE it
# is copied from: its security status and what a session left behind.
_FRESH_LSE_FIELDS: tuple[str, ...] = (
    "chv_references",
    "gba_key_material",
    "terminated_card_usage",
    "last_challenge_bytes",
    "last_suspend_token",
    "last_suspend_duration_seconds",
    "last_response_buffer",
    "current_node_id",
)


class SimLseBase:
    """The LSE base of one engine: the selected LSI, the card session's agreement, the LSEs not selected."""

    def __init__(self, engine: "SimulatedSimCardEngine") -> None:
        self._engine = engine
        self.contexts: dict[int, SimLseContext] = {}
        # Called with (port) after a new LSE's fields are loaded and before its file
        # system is built, so the LSE can be given the Profile enabled on its port.
        self.prepare_new_lse: Callable[[int], None] | None = None
        self._fresh: Any = None

    def _fresh_state(self) -> Any:
        if self._fresh is None:
            self._fresh = build_default_state()
        return self._fresh

    @property
    def state(self):
        return self._engine.state

    def enabled(self) -> bool:
        return self.state.mep.enabled()

    @property
    def selected(self) -> int:
        return int(self.state.esim_port)

    def known_lsis(self) -> list[int]:
        return sorted(set(self.contexts) | {self.selected})

    # The swap ---------------------------------------------------------------

    def _module_owner(self, name: str) -> Any:
        return getattr(self._engine, name)

    def _capture(self) -> SimLseContext:
        state = self.state
        context = SimLseContext()
        for name in LSE_FIELDS:
            context.fields[name] = getattr(state, name)
        for module_name, attributes in LSE_MODULE_ATTRIBUTES.items():
            owner = self._module_owner(module_name)
            context.modules[module_name] = {attribute: getattr(owner, attribute) for attribute in attributes}
        return context

    def _load(self, context: SimLseContext) -> None:
        state = self.state
        for name in LSE_FIELDS:
            setattr(state, name, context.fields[name])
        for module_name, attributes in context.modules.items():
            owner = self._module_owner(module_name)
            for attribute, value in attributes.items():
                setattr(owner, attribute, value)

    def save_current(self) -> None:
        self.contexts[self.selected] = self._capture()

    def select(self, lsi: int) -> None:
        """Make *lsi*'s LSE the one whose fields are loaded, creating it on first use."""
        lsi = int(lsi)
        if lsi == self.selected:
            self.state.lse_session.selected = lsi
            return
        self.save_current()
        if lsi in self.contexts:
            self._load(self.contexts[lsi])
        else:
            self._create(lsi)
        self.state.esim_port = lsi
        self.state.lse_session.selected = lsi

    def _create(self, lsi: int) -> None:
        """A new LSE: deep copies of the selected LSE's objects, then a file system of its own."""
        source = self._capture()
        context = SimLseContext(
            fields={
                name: (None if name == "nodes" else copy.deepcopy(value))
                for name, value in source.fields.items()
            },
            modules=copy.deepcopy(source.modules),
        )
        context.fields["nodes"] = {}
        # Security status is the LSE's own (§8.10): a new LSE starts from the card's
        # default PIN table, which its Profile's pinCodes replace when it has them
        # (rebuild_runtime_filesystem), never from the PIN state of the LSE it was
        # copied from.
        fresh = self._fresh_state()
        for name in _FRESH_LSE_FIELDS:
            context.fields[name] = copy.deepcopy(getattr(fresh, name))
        self._load(context)
        self.state.esim_port = lsi
        if self.prepare_new_lse is not None:
            self.prepare_new_lse(lsi)
        self._engine.rebuild_lse_filesystem()
        self._engine.reset_lse_session_state()
        self.contexts[lsi] = self._capture()

    def for_each_lse(self, action: Callable[[int], None]) -> None:
        """Run *action* with each known LSE loaded in turn, then reload the one that was selected."""
        current = self.selected
        for lsi in self.known_lsis():
            self.select(lsi)
            action(lsi)
            self.save_current()
        self.select(current)

    # Resets -----------------------------------------------------------------

    def physical_reset(self) -> None:
        """A reset of the physical interface resets every LSE and forgets the configuration (§8.10).

        LSI 0 is selected at the beginning of the card session (§7.5); LSIs count as
        indicated for the session when the MEP capability is on, standing in for the
        PPS2 a PC/SC-shaped facade cannot carry.
        """
        if len(self.contexts) > 0:
            self.save_current()
            for lsi in sorted(self.contexts):
                self._load(self.contexts[lsi])
                self.state.esim_port = lsi
                self._engine.reset_lse_session_state()
                self.contexts[lsi] = self._capture()
            self._load(self.contexts[0])
            self.state.esim_port = 0
        else:
            self._engine.reset_lse_session_state()
        mep = self.state.mep
        self.state.lse_session = SimLseSession(used=mep.enabled() and bool(mep.lsi_used_without_pps))

    def reset_lse(self, lsi: int) -> None:
        """MANAGE LSI (reset LSE): selects the LSE and gives it a warm reset; the other LSEs are untouched."""
        self.select(lsi)
        self._engine.reset_lse_session_state()
        self.save_current()

    # MANAGE LSI -------------------------------------------------------------

    def handle_manage_lsi(self, p1: int, p2: int, data: bytes, le: int | None) -> ApduResult:
        """TS 102 221 v18.4 §11.1.25 MANAGE LSI, Table 11.34c row by row."""
        session = self.state.lse_session
        if p1 not in TABLE_11_34C:
            # NOTE 1 of Table 11.34c: "All other values are RFU."
            return _answer(_SW_INCORRECT_P1P2)
        if p1 == P1_CONFIGURE_LSIS:
            if len(data) == 0:
                return _answer(_SW_INCORRECT_DATA)
        elif len(data) > 0:
            return _answer(_SW_INCORRECT_P1P2 if p1 == P1_SELECT_LSI else _SW_INCORRECT_DATA)
        if p2 > LSI_MAX or (p1 in (P1_RETRIEVE_SWP, P1_CONFIGURE_LSIS) and p2 != 0):
            return _answer(_SW_INCORRECT_P1P2)
        if session.used is False:
            return _answer(_SW_CONDITIONS)
        if p1 == P1_CONFIGURE_LSIS:
            # "not more than once in a card session".
            if session.configured:
                return _answer(_SW_CONDITIONS)
            mep = self.state.mep
            result = configure_lsis(
                data,
                card_highest=mep.highest_lsi,
                card_modes=list(mep.modes),
                card_enabled_max=mep.enabled_max,
                card_nad=bool(mep.nad),
            )
            if result is None:
                return _answer(_SW_INCORRECT_DATA)
            session.configured = True
            session.highest = result.highest
            session.nad = result.nad
            session.mode = result.mode
            session.enabled_max = result.enabled_max
            self._engine.lse_configured()
            return _answer(_SW_OK, result.response)
        # "MANAGE LSI (configure LSIs) shall be used for LSI configuration before ...
        # a different MANAGE LSI command."
        if session.configured is False:
            return _answer(_SW_CONDITIONS)
        if p1 != P1_RETRIEVE_SWP and p2 > session.highest:
            return _answer(_SW_INCORRECT_P1P2)
        if p1 == P1_SELECT_LSI:
            self.select(p2)
            return _answer(_SW_OK)
        if p1 == P1_RETRIEVE_SWP:
            # "'FF' if none is assigned".
            return _answer(_SW_OK, bytes([0x80, 0x01, 0xFF]))
        if p1 in NOT_SUPPORTED_P1:
            return _answer(_SW_FUNCTION_NOT_SUPPORTED)
        self._engine.reset_lse(p2)
        atr = self._engine.get_atr()
        return _answer(_SW_OK, bytes([0x80, len(atr)]) + atr)


# SGP.22 v3.1 §5.7.16 EnableProfile (EnableResult) and §5.7.17 DisableProfile (DisableResult): the codes the port rules give.
RESULT_OK = 0
RESULT_ICCID_OR_AID_NOT_FOUND = 1
RESULT_PROFILE_NOT_IN_STATE = 2
RESULT_CAT_BUSY = 5
RESULT_COMMAND_ERROR = 7
RESULT_NO_ESIM_PORT_AVAILABLE = 10
# TS 102 223 V18.3 §8.6 Command details: REFRESH modes the eUICC picks between (SGP.22 v3.1 §5.7.16 EnableProfile).
REFRESH_UICC_RESET = 0x04
REFRESH_EUICC_PROFILE_STATE_CHANGE = 0x09
LSI_COMMAND_PROACTIVE_SESSION_REQUEST = 0x00
LSI_COMMAND_UICC_PLATFORM_RESET = 0x01
# ES10 commands of an RSP session (SGP.22 v3.1 §3.0.3): GetEUICCChallenge opens it,
# AuthenticateServer, PrepareDownload, LoadBoundProfilePackage and CancelSession use it.
_RSP_SESSION_TAGS = (b"\xBF\x38", b"\xBF\x21", b"\xBF\x36", b"\xBF\x41")
_MEMORY_RESET_TAGS = (b"\xBF\x34", b"\xBF\x64")


@dataclass
class SimMepPendingChange:
    """A Profile change marked "to be enabled" / "to be disabled" until its REFRESH is answered (SGP.22 v3.1 §5.7.16 EnableProfile)."""

    target_port: int
    enable_aid: str
    disable_aid: str
    refresh: bytes


def _profile_state(profile: Any) -> str:
    return str(getattr(profile, "state", "") or "").strip().lower()


def _read_simple_ber(data: bytes) -> list[tuple[bytes, bytes]] | None:
    """Top-level BER-TLVs of *data* as (tag, value); None when malformed."""
    objects: list[tuple[bytes, bytes]] = []
    offset = 0
    while offset < len(data):
        try:
            tag, value, _raw, offset = read_tlv(data, offset)
        except ValueError:
            return None
        objects.append((bytes(tag), bytes(value)))
    return objects


def _decode_integer(value: bytes) -> int | None:
    if len(value) == 0 or len(value) > 2:
        return None
    return int.from_bytes(value, "big", signed=True)


def parse_profile_state_request(payload: bytes) -> tuple[bytes, bool | None, int | None] | None:
    """EnableProfileRequest / DisableProfileRequest (SGP.22 v3.1 §5.7.16 EnableProfile, §5.7.17 DisableProfile).

    Automatic tags: profileIdentifier 'A0', refreshFlag '81', targetEsimPort '82'
    (Enable only). Returns (profileIdentifier TLV value, refreshFlag, targetEsimPort);
    None when the request does not decode.
    """
    outer = _read_simple_ber(bytes(payload or b""))
    if outer is None or len(outer) != 1:
        return None
    inner = _read_simple_ber(outer[0][1])
    if inner is None:
        return None
    identifier = b""
    refresh: bool | None = None
    target: int | None = None
    for tag, value in inner:
        if tag == b"\xA0":
            identifier = value
        elif tag == b"\x81" and len(value) == 1:
            refresh = value != b"\x00"
        elif tag == b"\x82":
            target = _decode_integer(value)
            if target is None:
                return None
    if len(identifier) == 0:
        return None
    return identifier, refresh, target


class SimMepCard:
    """The eUICC's side of Multiple Enabled Profiles on the simulated card (SGP.22 v3.1 §2.12).

    Active once configure LSIs agreed MEP-A1, MEP-A2 or MEP-B for the card session.
    Each eSIM Port is an LSI; the Profile enabled on a port is its LSE's
    ``active_profile_aid`` and the Profile's ``esim_port``. Enable and Disable follow
    §3.2.1, §3.2.2, §5.7.16 and §5.7.17 per mode; GetProfilesInfo reports '9F24'
    (§5.7.15); the RSP session is the eUICC's one (§3.0.3).
    """

    def __init__(self, engine: "SimulatedSimCardEngine") -> None:
        self._engine = engine
        self.pending: SimMepPendingChange | None = None
        # (port, logical channel) holding the ISD-R under MEP-B; it is not
        # multi-selectable (SGP.22 v3.1 §3.4.1 eUICC Initialisation).
        self.isdr_holder: tuple[int, int] | None = None

    @property
    def state(self):
        return self._engine.state

    @property
    def lse(self) -> SimLseBase:
        return self._engine.lse

    def active(self) -> bool:
        session = self.state.lse_session
        return bool(self.state.mep.enabled() and session.configured and session.mode in MEP_MODES)

    @property
    def mode(self) -> int:
        return int(self.state.lse_session.mode)

    # Ports -------------------------------------------------------------------

    def profile_ports(self) -> list[int]:
        """The eSIM Ports that can hold a Profile: 1 and up for MEP-A1 and MEP-A2 (port 0 is the ISD-R's), 0 and up for MEP-B."""
        session = self.state.lse_session
        first = 1 if self.mode in (MEP_A1, MEP_A2) else 0
        return [port for port in range(first, first + int(session.enabled_max)) if port <= int(session.highest)]

    def profile_on_port(self, port: int) -> Any:
        for profile in self.state.profiles:
            if _profile_state(profile) == "enabled" and profile.esim_port == port:
                return profile
        return None

    def free_ports(self) -> list[int]:
        return [port for port in self.profile_ports() if self.profile_on_port(port) is None]

    def assign_ports(self) -> bool:
        """Give every Enabled Profile without a valid port the lowest free one; True when one changed."""
        ports = self.profile_ports()
        taken: set[int] = set()
        changed = False
        for profile in self.state.profiles:
            if _profile_state(profile) != "enabled":
                if profile.esim_port is not None:
                    profile.esim_port = None
                    changed = True
                continue
            if profile.esim_port in ports and profile.esim_port not in taken:
                taken.add(int(profile.esim_port))
        for profile in self.state.profiles:
            if _profile_state(profile) != "enabled":
                continue
            if profile.esim_port in taken and self._first_holder(int(profile.esim_port)) is profile:
                continue
            free = [port for port in ports if port not in taken]
            profile.esim_port = free[0] if free else None
            if profile.esim_port is not None:
                taken.add(profile.esim_port)
            changed = True
        return changed

    def _first_holder(self, port: int) -> Any:
        for profile in self.state.profiles:
            if _profile_state(profile) == "enabled" and profile.esim_port == port:
                return profile
        return None

    def expected_aid(self, port: int) -> str:
        profile = self.profile_on_port(port)
        return str(profile.aid).upper() if profile is not None else ""

    def prepare_new_lse(self, port: int) -> None:
        if self.active():
            self.state.active_profile_aid = self.expected_aid(port)

    def sync_filesystems(self, *, force: bool = False) -> None:
        """Rebuild every known LSE whose Profile is not the one enabled on its port (all of them with *force*)."""
        current = self.lse.selected
        for port in self.lse.known_lsis():
            self.lse.select(port)
            if force or str(self.state.active_profile_aid or "").upper() != self.expected_aid(port):
                self._rebuild_loaded(self.expected_aid(port), reset_session=True)
            self.lse.save_current()
        self.lse.select(current)

    def _rebuild_loaded(self, aid: str, *, reset_session: bool) -> None:
        self.state.active_profile_aid = aid
        self.state.current_node_id = "3F00"
        self._engine.rebuild_lse_filesystem()
        if reset_session:
            self._engine.reset_lse_session_state()
        else:
            # SGP.22 v3.1 §5.7.16 EnableProfile: the PIN status of the Target Port is reset and the
            # MF selected on the basic logical channel; the port's other channels and
            # its CAT session stay.
            self._engine.naa.reset()
            self._engine.scp03.reset()
            self.state.current_node_id = "3F00"

    def _lse_value(self, port: int, name: str) -> Any:
        if port == self.lse.selected:
            return getattr(self.state, name)
        context = self.lse.contexts.get(port)
        if context is None:
            return None
        return context.fields.get(name)

    def cat_initialised(self, port: int) -> bool:
        """A TERMINAL PROFILE went out on this port in its LSE session."""
        toolkit = self._lse_value(port, "toolkit")
        return toolkit is not None and len(bytes(toolkit.terminal_profile or b"")) > 0

    def proactive_session_open(self, port: int) -> bool:
        toolkit = self._lse_value(port, "toolkit")
        return toolkit is not None and len(bytes(toolkit.active_proactive_command or b"")) > 0

    def refresh_qualifier(self, port: int) -> int:
        """'eUICC Profile State Change' when the port's TERMINAL PROFILE declares it, else 'UICC Reset' (SGP.22 v3.1 §5.7.16 EnableProfile).

        TS 102 223 V18.3 §5.2: byte 34 b6 is REFRESH with "eUICC Profile State Change".
        """
        toolkit = self._lse_value(port, "toolkit")
        profile = bytes(getattr(toolkit, "terminal_profile", b"") or b"")
        if len(profile) >= 34 and profile[33] & 0x20:
            return REFRESH_EUICC_PROFILE_STATE_CHANGE
        return REFRESH_UICC_RESET

    def _on_port(self, port: int, action: Callable[[], Any]) -> Any:
        current = self.lse.selected
        self.lse.select(port)
        try:
            return action()
        finally:
            self.lse.save_current()
            self.lse.select(current)

    # Enable and Disable --------------------------------------------------------

    def _answer(self, response_tag: str, result: int, target: int | None = None) -> ApduResult:
        body = tlv("80", encode_der_integer(result))
        if target is not None:
            body += tlv("81", encode_der_integer(target))
        return tlv(response_tag, body), 0x90, 0x00

    def _resolve(self, identifier: bytes) -> Any:
        return self._engine.sgp._resolve_profile_reference(identifier)

    def enable(self, payload: bytes) -> ApduResult:
        """ES10c.EnableProfile under the agreed mode (SGP.22 v3.1 §3.2.1, §5.7.16)."""
        parsed = parse_profile_state_request(payload)
        if parsed is None:
            return self._answer("BF31", RESULT_COMMAND_ERROR)
        identifier, refresh, requested = parsed
        profile = self._resolve(identifier)
        if profile is None:
            return self._answer("BF31", RESULT_ICCID_OR_AID_NOT_FOUND)
        if _profile_state(profile) != "disabled":
            return self._answer("BF31", RESULT_PROFILE_NOT_IN_STATE)
        command_port = self.lse.selected
        mode = self.mode
        ports = self.profile_ports()
        if mode == MEP_A1:
            # The LPA provides targetEsimPort for MEP-A1; without one, or with a port
            # that cannot hold a Profile, the behaviour is the eUICC's (§5.7.16 NOTE):
            # the lowest free port, else commandError.
            if requested is None:
                free = self.free_ports()
                if len(free) == 0:
                    return self._answer("BF31", RESULT_NO_ESIM_PORT_AVAILABLE)
                target = free[0]
            elif requested in ports:
                target = int(requested)
            else:
                return self._answer("BF31", RESULT_COMMAND_ERROR)
        elif mode == MEP_A2:
            free = self.free_ports()
            if len(free) == 0:
                return self._answer("BF31", RESULT_NO_ESIM_PORT_AVAILABLE)
            target = free[0]
        else:
            # MEP-B: the Command Port is the Target Port (§3.2.1).
            if command_port not in ports:
                return self._answer("BF31", RESULT_COMMAND_ERROR)
            target = command_port
        current = self.profile_on_port(target)
        change = SimMepPendingChange(
            target_port=target,
            enable_aid=str(profile.aid).upper(),
            disable_aid=str(current.aid).upper() if current is not None else "",
            refresh=b"",
        )
        use_refresh = bool(refresh)
        if use_refresh and mode == MEP_A2 and self.state.mep.a2_refresh_command_error:
            # "For MEP-A2, the eUICC MAY return an error code commandError."
            return self._answer("BF31", RESULT_COMMAND_ERROR)
        if use_refresh:
            # "If CAT is not initialised, the eUICC SHALL return an error code
            # commandError." The clause names no port; the simulator checks the Target
            # Port and, for MEP-A1, the Command Port its LSI COMMAND goes to.
            if self.cat_initialised(target) is False:
                return self._answer("BF31", RESULT_COMMAND_ERROR)
            if mode == MEP_A1 and self.cat_initialised(command_port) is False:
                return self._answer("BF31", RESULT_COMMAND_ERROR)
            if self.proactive_session_open(target):
                return self._answer("BF31", RESULT_CAT_BUSY)
            self._queue_refresh(change, command_port)
            return self._answer("BF31", RESULT_OK)
        # Not set: a proactive session open on the Target Port is ended (the clause
        # allows catBusy instead; the simulator ends it).
        self._end_proactive_session(target)
        self.apply(change, reset_session=target != command_port)
        return self._answer("BF31", RESULT_OK, target if mode == MEP_A2 else None)

    def disable(self, payload: bytes) -> ApduResult:
        """ES10c.DisableProfile under the agreed mode (SGP.22 v3.1 §3.2.2, §5.7.17)."""
        parsed = parse_profile_state_request(payload)
        if parsed is None:
            return self._answer("BF32", RESULT_COMMAND_ERROR)
        identifier, refresh, _ = parsed
        profile = self._resolve(identifier)
        if profile is None:
            return self._answer("BF32", RESULT_ICCID_OR_AID_NOT_FOUND)
        if _profile_state(profile) != "enabled":
            return self._answer("BF32", RESULT_PROFILE_NOT_IN_STATE)
        command_port = self.lse.selected
        mode = self.mode
        target = profile.esim_port
        change = SimMepPendingChange(
            target_port=int(target) if target is not None else -1,
            enable_aid="",
            disable_aid=str(profile.aid).upper(),
            refresh=b"",
        )
        if bool(refresh):
            if mode == MEP_A2 and self.state.mep.a2_refresh_command_error:
                return self._answer("BF32", RESULT_COMMAND_ERROR)
            if target is not None and self.cat_initialised(int(target)):
                if self.proactive_session_open(int(target)):
                    return self._answer("BF32", RESULT_CAT_BUSY)
                self._queue_refresh(change, command_port)
                return self._answer("BF32", RESULT_OK)
            # "... or immediately if CAT has not been initialised on the Target Port".
        elif target is not None:
            self._end_proactive_session(int(target))
        self.apply(change, reset_session=target is not None and int(target) != command_port)
        return self._answer("BF32", RESULT_OK)

    def _end_proactive_session(self, port: int) -> None:
        def end() -> None:
            self.state.toolkit.active_proactive_command = b""
            self.state.pending_fetch_queue.clear()

        self._on_port(port, end)

    def _queue_refresh(self, change: SimMepPendingChange, command_port: int) -> None:
        """REFRESH on the Target Port; for MEP-A1 first an LSI COMMAND on the Command Port (§5.7.16, §5.7.17)."""
        target = change.target_port
        qualifier = self.refresh_qualifier(target)

        def queue() -> bytes:
            toolkit = self._engine.toolkit
            toolkit.queue_refresh(qualifier, source="mep-profile-change")
            return bytes(toolkit._find_refresh_command(qualifier))

        change.refresh = self._on_port(target, queue)
        self.pending = change
        if self.mode == MEP_A1 and target != command_port and self.cat_initialised(command_port):
            # TS 102 223 V18.3 §6.6.45: the LSI numbers name only LSIs where CAT is initialised.
            self._on_port(
                command_port,
                lambda: self._engine.toolkit.queue_lsi_command(LSI_COMMAND_PROACTIVE_SESSION_REQUEST, [target]),
            )

    def apply(self, change: SimMepPendingChange, *, reset_session: bool, rebuild: bool = True) -> None:
        """Make the change: the old Profile disabled, the new one enabled on the Target Port, Notifications raised."""
        sgp = self._engine.sgp
        disabled = None
        enabled = None
        for profile in self.state.profiles:
            aid = str(profile.aid).upper()
            if len(change.disable_aid) > 0 and aid == change.disable_aid and _profile_state(profile) == "enabled":
                profile.state = "disabled"
                profile.esim_port = None
                disabled = profile
            elif len(change.enable_aid) > 0 and aid == change.enable_aid:
                profile.state = "enabled"
                profile.esim_port = change.target_port
                enabled = profile
        sgp._sync_profile_store()
        if disabled is not None:
            sgp._enqueue_notification(operation=sgp.NOTIF_DISABLE, profile=disabled)
        if enabled is not None:
            sgp._enqueue_notification(operation=sgp.NOTIF_ENABLE, profile=enabled)
        if rebuild and change.target_port >= 0:
            self._on_port(
                change.target_port,
                lambda: self._rebuild_loaded(change.enable_aid, reset_session=reset_session),
            )
        if self.pending is change:
            self.pending = None

    # Hooks from the engine -----------------------------------------------------

    def after_terminal_response(self, active: bytes, payload: bytes) -> None:
        """The TERMINAL RESPONSE to the REFRESH of a pending change (SGP.22 v3.1 §5.7.16 EnableProfile)."""
        change = self.pending
        if change is None or self.lse.selected != change.target_port or len(change.refresh) == 0:
            return
        if bytes(active) != change.refresh:
            return
        result = None
        for tag, value in _proactive_objects_of(payload):
            if tag in (0x03, 0x83) and len(value) > 0:
                result = value[0]
                break
        if result is not None and result < 0x10:
            # "command performed successfully" and its variants: the change is made and
            # the port's LSE session starts again; "The eUICC MAY start a new proactive
            # UICC session on the Target Port only after a new TERMINAL PROFILE command
            # is executed" (SGP.22 v3.1 §5.7.16 EnableProfile).
            self.apply(change, reset_session=True)
            return
        # "temporary problem" ('2X') or "permanent problem" ('3X'): both Profiles stay.
        self.pending = None

    def after_reset_lse(self, port: int) -> None:
        change = self.pending
        if change is not None and change.target_port == port:
            self.apply(change, reset_session=True)

    def after_physical_reset(self) -> None:
        """A reset of the eUICC makes a pending change; the LSEs' file systems follow at the next configure."""
        self.isdr_holder = None
        change = self.pending
        if change is not None:
            self.apply(change, reset_session=True, rebuild=False)

    def after_configure(self) -> None:
        if self.active() is False:
            return
        if self.assign_ports():
            self._engine.sgp._sync_profile_store()
        # The LSEs opened before configure saw the single-interface card's view.
        self.sync_filesystems(force=True)

    def store_data_guard(self, payload: bytes) -> ApduResult | None:
        """Refusals and session rules before an ES10 STORE DATA reaches the ISD-R."""
        if self.active() is False:
            return None
        port = self.lse.selected
        if self.mode == MEP_B and self.state.mep.strict_isdr_port and self.cat_initialised(port) is False:
            # SGP.22 v3.1 §2.12 Multiple Enabled Profiles: under MEP-B other ES10 commands "can be
            # sent on any eSIM Port where CAT is initialised".
            return b"", 0x69, 0x85
        head = bytes(payload[:2])
        rsp_port = self._engine.rsp_session_port
        if head in _RSP_SESSION_TAGS and rsp_port is not None and rsp_port != port and self.mode == MEP_B:
            # §3.0.3: for MEP-B a change of eSIM Port within an RSP session is an
            # error and the session's state is discarded; the command then meets no
            # session and is answered with its own error.
            self._engine.sgp.reset()
            self._engine.rsp_session_port = None
        return None

    def after_store_data(self, payload: bytes, result: ApduResult, enabled_before: set[str]) -> ApduResult:
        if self.active() is False:
            return result
        head = bytes(payload[:2])
        data, sw1, sw2 = result
        if (sw1, sw2) != (0x90, 0x00):
            return result
        if head == b"\xBF\x2E":
            self._engine.rsp_session_port = self.lse.selected
        if head in _MEMORY_RESET_TAGS:
            remaining = {str(profile.aid).upper() for profile in self.state.profiles}
            if any(aid not in remaining for aid in enabled_before):
                # SGP.22 v3.1 §3.3.2: for MEP the eUICC asks for a UICC Platform Reset
                # (TS 102 223 V18.3 §6.4.45), on the port the command came on.
                self._engine.toolkit.queue_lsi_command(LSI_COMMAND_UICC_PLATFORM_RESET)
        announced = self._engine.toolkit._pending_status()
        if announced[1] == 0x91:
            return bytes(data), announced[1], announced[2]
        return result

    def select_guard(self, cla: int, p1: int, data: bytes) -> ApduResult | None:
        """SELECT of the ISD-R by AID under the agreed mode (SGP.22 v3.1 §2.12 Multiple Enabled Profiles, §3.4.1 eUICC Initialisation)."""
        if self.active() is False or p1 != 0x04 or self._is_isdr(data) is False:
            return None
        port = self.lse.selected
        if self.mode in (MEP_A1, MEP_A2) and port != 0:
            # "the ISD-R is selected on eSIM Port 0 only"; the status is the simulator's.
            return b"", 0x6A, 0x82
        if self.mode == MEP_B and self.isdr_holder is not None and self.isdr_holder[0] != port:
            # "The Device SHALL NOT expect the ISD-R to be multi-selectable" (§3.4.1).
            return b"", 0x69, 0x85
        return None

    def after_select(self, cla: int, p1: int, data: bytes, result: ApduResult) -> None:
        if self.active() is False or self.mode != MEP_B or (result[1], result[2]) != (0x90, 0x00):
            return
        holder = (self.lse.selected, logical_channel_from_cla(cla))
        if p1 == 0x04 and self._is_isdr(data):
            self.isdr_holder = holder
        elif self.isdr_holder == holder:
            # Another file or application made current on the channel releases the ISD-R.
            self.isdr_holder = None

    def after_channel_close(self, channel: int) -> None:
        if self.isdr_holder == (self.lse.selected, int(channel)):
            self.isdr_holder = None

    def after_lse_reset(self, port: int) -> None:
        if self.isdr_holder is not None and self.isdr_holder[0] == port:
            self.isdr_holder = None

    def _is_isdr(self, data: bytes) -> bool:
        aid = str(self.state.isdr_aid or "").strip().upper()
        requested = bytes(data or b"").hex().upper()
        return len(requested) >= 10 and len(aid) > 0 and aid.startswith(requested)


def _proactive_objects_of(payload: bytes) -> list[tuple[int, bytes]]:
    data = bytes(payload or b"")
    objects: list[tuple[int, bytes]] = []
    position = 0
    while position + 1 < len(data):
        tag = data[position]
        length = data[position + 1]
        start = position + 2
        if length == 0x81 and start < len(data):
            length = data[start]
            start += 1
        if start + length > len(data):
            break
        objects.append((tag, data[start:start + length]))
        position = start + length
    return objects
