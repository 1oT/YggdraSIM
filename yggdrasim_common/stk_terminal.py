# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""Terminal side of the SIM toolkit bring-up, shared by every shell that sends one.

One TERMINAL PROFILE for the whole toolchain: every facility ETSI TS 102 223
V18.3.0 §5.2 (pp. 27-35) and 3GPP TS 31.111 V19.4.0 §5.2 (bytes 36-39, p. 28)
define is claimed, so no card withholds a service -- or switches a card-resident
application off because a facility it needs, such as PROVIDE LOCAL INFORMATION
(location), was not declared -- for want of a declared capability. What stays clear:
the bits the clause codes "RFU, bit = 0" and "Deprecated, bit = 0", byte 32 b7
(CAT service list for eCAT client: "It shall not be set in the command defined
in this clause"), the two negative bits of byte 14 (no display, no keypad,
which would contradict DISPLAY TEXT and GET INKEY), and bytes 19-20, which
belong to TIA/EIA-136-270 and 3GPP2 C.S0035-B CCAT rather than to a 3GPP
terminal. Count fields carry their largest legal value.

TERMINAL CAPABILITY is deliberately not here: its tags '83' and '84' select the
device-side LPA and IPA, and each shell keeps the declaration its role needs.
"""
from __future__ import annotations

from typing import Callable

MAXIMAL_TERMINAL_PROFILE = bytes.fromhex(
    "FF"  # 1: download (profile download, SMS-PP, CB, menu selection, timer expiration, CC)
    "FF"  # 2: other (command result, call control, MO SM control, UCS2, display text)
    "FF"  # 3: DISPLAY TEXT .. REFRESH
    "FF"  # 4: SELECT ITEM .. PLI (MCC, MNC, LAC, Cell ID & IMEI), PLI (NMR)
    "FF"  # 5: SET UP EVENT LIST, MT call .. Location status .. Card reader status
    "FF"  # 6: Language selection .. Data available, Channel status .. Network Search Mode
    "1F"  # 7: multiple card commands b1-b5; b6-b8 RFU
    "FF"  # 8: TIMER MANAGEMENT, PLI (date, time and time zone) .. Call Control by NAA
    "FF"  # 9: DISPLAY TEXT, SEND DTMF, PLI (NMR, language, TA, access technology) ..
    "03"  # 10: soft keys for SELECT ITEM and SET UP MENU; b3-b8 RFU
    "FE"  # 11: maximum number of soft keys; 'FF' is reserved
    "FF"  # 12: OPEN / CLOSE CHANNEL, RECEIVE / SEND DATA .. DECLARE SERVICE
    "FF"  # 13: CSD, GPRS, Bluetooth, IrDA, RS232; b6-b8 channels (7)
    "9F"  # 14: 31 characters down, b8 screen sizing; b6 no display and b7 no keypad clear
    "FF"  # 15: 127 characters across, b8 variable size fonts
    "EF"  # 16: resize, wrap, scroll, attributes; b5 RFU; b6-b8 width reduction (7)
    "FF"  # 17: TCP/UDP client remote and local, TCP server, direct, E-UTRAN, HSDPA
    "FF"  # 18: variable timeouts, USB, PLI (ESN, IMEISV, search mode change) ..
    "00"  # 19: TIA/EIA-136-270 protocol version; b5-b8 RFU
    "00"  # 20: 3GPP2 C.S0035-B CCAT
    "0F"  # 21: WML, XHTML, HTML, CHTML; b5-b8 RFU
    "FF"  # 22: PLI (battery state) .. DISPLAY MULTIMEDIA MESSAGE
    "FF"  # 23: SET FRAMES .. PLI (MEID), PLI (NMR UTRAN/E-UTRAN/NG-RAN) ..
    "0F"  # 24: maximum number of frames (15); b5-b8 RFU
    "FF"  # 25: Browsing status .. Network Rejection .. multiple access technologies
    "03"  # 26: CSG cell selection, contactless state request; b3-b8 RFU
    "00"  # 27: RFU
    "3F"  # 28: alignment and font size; b7-b8 RFU
    "7F"  # 29: text styles and colours; b8 RFU
    "FF"  # 30: I-WLAN .. ACTIVATE .. PLI (Broadcast Network Information) ..
    "FF"  # 31: Contactless State Changed .. CAT over the modem interface ..
    "BF"  # 32: b7 CAT service list for eCAT client forbidden in this command
    "FF"  # 33: DNS server address request, NAN reuse .. PLI (supported RATs) ..
    "7F"  # 34: .. REFRESH "eUICC Profile State Change"; b8 deprecated
    "3F"  # 35: GET INPUT variable timeout .. LSI COMMAND; b7-b8 RFU
    "FF"  # 36: PDU connection .. Network Rejection NG-RAN .. Slices Status Change
    "0F"  # 37: rejected slices, extended PLI, chaining, 5G ProSe; b5-b8 unassigned
    "00"  # 38: unassigned (TS 31.111 V19.4.0: for future usage)
    "01"  # 39: PLI (NG-RAN timing advance); b2-b8 unassigned
)

# ETSI TS 102 221 V18.4 §11.2.1 TERMINAL PROFILE: INS '10', P1 = P2 = '00'.
_INS_TERMINAL_PROFILE = 0x10
_INS_FETCH = 0x12
_INS_TERMINAL_RESPONSE = 0x14


def terminal_profile_apdu(cla: int = 0x80) -> bytes:
    """TERMINAL PROFILE carrying ``MAXIMAL_TERMINAL_PROFILE``."""
    return (
        bytes([int(cla) & 0xFF, _INS_TERMINAL_PROFILE, 0x00, 0x00, len(MAXIMAL_TERMINAL_PROFILE)])
        + MAXIMAL_TERMINAL_PROFILE
    )


# TS 102 223 V18.3 §8.6: type of command '01' is REFRESH; its qualifier is the mode.
_COMMAND_TYPE_REFRESH = 0x01
REFRESH_QUALIFIER_UICC_RESET = 0x04
REFRESH_QUALIFIER_EUICC_PROFILE_STATE_CHANGE = 0x09
REFRESH_QUALIFIER_APPLICATION_UPDATE = 0x0A
# TS 102 223 V18.3 §8.12 general results this terminal sends.
RESULT_PERFORMED_SUCCESSFULLY = 0x00
RESULT_COMMAND_DATA_NOT_UNDERSTOOD = 0x32
RESULT_TERMINAL_UNABLE = 0x20
RESULT_REQUIRED_VALUES_MISSING = 0x36
# TS 102 223 V18.3 §8.12.2: "terminal currently unable to process command" carries a cause.
ADDITIONAL_NO_SPECIFIC_CAUSE = 0x00

# What a REFRESH mode asks of this terminal, which runs no NAA and keeps no image of
# card files (TS 102 223 V18.3 §6.4.7). Every qualifier of §8.6 is named; the NAA and
# file-change modes ('00' to '03', '05', '06') and the two modes 3GPP reserves ('07',
# '08') leave nothing to do and are answered performed, as before. Values '0B' to 'FF'
# are reserved and get the same answer.
REFRESH_ACTION_ACKNOWLEDGE = "acknowledge"
REFRESH_ACTION_RESET = "reset"
REFRESH_ACTION_REACTIVATE = "reactivate"
REFRESH_ACTION_NOT_INTERESTED = "not interested"
REFRESH_MODE_ACTIONS: dict[int, str] = {
    0x00: REFRESH_ACTION_ACKNOWLEDGE,
    0x01: REFRESH_ACTION_ACKNOWLEDGE,
    0x02: REFRESH_ACTION_ACKNOWLEDGE,
    0x03: REFRESH_ACTION_ACKNOWLEDGE,
    # "UICC Reset": the terminal performs a reset and starts a new card session, and
    # "shall not send the TERMINAL RESPONSE"; the card takes the reset for it.
    REFRESH_QUALIFIER_UICC_RESET: REFRESH_ACTION_RESET,
    0x05: REFRESH_ACTION_ACKNOWLEDGE,
    0x06: REFRESH_ACTION_ACKNOWLEDGE,
    0x07: REFRESH_ACTION_ACKNOWLEDGE,
    0x08: REFRESH_ACTION_ACKNOWLEDGE,
    # "eUICC Profile State Change": the terminal sends the TERMINAL RESPONSE; the card
    # then closes every logical channel but 0 and returns to the state after ATR, and the
    # terminal runs the UICC activation procedure again (TS 102 221 v18.4 §14.5.1).
    REFRESH_QUALIFIER_EUICC_PROFILE_STATE_CHANGE: REFRESH_ACTION_REACTIVATE,
    # "Application Update" for an application the terminal has no interest in "shall
    # fail with TERMINAL RESPONSE (command data not understood by terminal)".
    REFRESH_QUALIFIER_APPLICATION_UPDATE: REFRESH_ACTION_NOT_INTERESTED,
}


# TS 102 223 V18.3 §6.4.45 LSI COMMAND, type of command '79' (§9.4); its qualifier
# (§8.6): '00' Proactive Session Request, '01' UICC Platform Reset, '02' to 'FF' reserved.
_COMMAND_TYPE_LSI_COMMAND = 0x79
LSI_COMMAND_PROACTIVE_SESSION_REQUEST = 0x00
LSI_COMMAND_UICC_PLATFORM_RESET = 0x01
# TS 102 221 v18.4 §11.1.25 MANAGE LSI: an LSI is '00' to '1F'.
_LSI_MAX = 0x1F
# TS 101 220 v19 §7.2: the LSI numbers object of TS 102 223 V18.3 §8.108 is tag '12'
# ('92' with the comprehension bit), shared with File List and CAT service list, so
# it is read as LSI numbers only inside an LSI COMMAND.
_LSI_NUMBERS_TAGS = (0x12, 0x92)

# What an LSI COMMAND asks of this terminal (TS 102 223 V18.3 §6.4.45):
# - Proactive Session Request: a TERMINAL RESPONSE (OK) on the LSI the command came on
#   and a STATUS or FETCH on each LSI named; an LSI the terminal cannot reach is answered
#   "terminal currently unable to process command", a missing LSI numbers object "error,
#   required values are missing", an LSI number out of range "command data not understood".
# - UICC Platform Reset: no TERMINAL RESPONSE; the terminal resets the whole UICC.
# - A reserved qualifier is a reserved value in a data object: "command data not
#   understood by terminal" (§6.7, permanent problems).
REFRESH_ACTION_LSI_SESSION_REQUEST = "lsi_session_request"
REFRESH_ACTION_PLATFORM_RESET = "platform_reset"
REFRESH_ACTION_DATA_NOT_UNDERSTOOD = "data not understood"
REFRESH_ACTION_VALUES_MISSING = "values missing"


def _proactive_objects(fetch_data: bytes) -> list[tuple[int, bytes]]:
    """The SIMPLE-TLV objects of a fetched command, past the 'D0' template; stops at a truncated one."""
    data = bytes(fetch_data or b"")
    offset = 0
    if len(data) > 1 and data[0] == 0xD0:
        offset = 2 + (data[1] & 0x7F) if data[1] & 0x80 else 2
    objects: list[tuple[int, bytes]] = []
    position = offset
    while position + 1 < len(data):
        tag = data[position]
        length = data[position + 1]
        header = 2
        # TS 102 223 V18.3 Annex C: lengths above 127 are coded '81' then the length.
        if length == 0x81:
            if position + 2 >= len(data):
                break
            length = data[position + 2]
            header = 3
        elif length > 0x7F:
            break
        start = position + header
        if start + length > len(data):
            break
        objects.append((tag, data[start:start + length]))
        position = start + length
    return objects


def _lsi_numbers_object(fetch_data: bytes) -> bytes | None:
    for tag, value in _proactive_objects(fetch_data):
        if tag in _LSI_NUMBERS_TAGS:
            return value
    return None


def lsi_numbers(fetch_data: bytes) -> list[int]:
    """The LSIs an LSI COMMAND names (TS 102 223 V18.3 §8.108); empty for any other command or without the object."""
    details = proactive_command_details(fetch_data)
    if details is None or details[0] != _COMMAND_TYPE_LSI_COMMAND:
        return []
    value = _lsi_numbers_object(fetch_data)
    if value is None:
        return []
    return list(value)


def _lsi_command_action(fetch_data: bytes, qualifier: int) -> str:
    if qualifier == LSI_COMMAND_UICC_PLATFORM_RESET:
        return REFRESH_ACTION_PLATFORM_RESET
    if qualifier != LSI_COMMAND_PROACTIVE_SESSION_REQUEST:
        return REFRESH_ACTION_DATA_NOT_UNDERSTOOD
    value = _lsi_numbers_object(fetch_data)
    if value is None:
        return REFRESH_ACTION_VALUES_MISSING
    if len(value) == 0 or any(number > _LSI_MAX for number in value):
        return REFRESH_ACTION_DATA_NOT_UNDERSTOOD
    return REFRESH_ACTION_LSI_SESSION_REQUEST


def proactive_command_details(fetch_data: bytes) -> tuple[int, int] | None:
    """(type of command, qualifier) of a fetched proactive command, None when it has no Command details."""
    for tag, value in _proactive_objects(fetch_data):
        if tag in (0x01, 0x81) and len(value) == 3:
            return value[1], value[2]
    return None


def refresh_action(fetch_data: bytes) -> str:
    """What the terminal owes a fetched proactive command.

    A REFRESH by its mode, an LSI COMMAND by its qualifier, anything else acknowledged.
    """
    details = proactive_command_details(fetch_data)
    if details is None:
        return REFRESH_ACTION_ACKNOWLEDGE
    if details[0] == _COMMAND_TYPE_LSI_COMMAND:
        return _lsi_command_action(fetch_data, details[1])
    if details[0] != _COMMAND_TYPE_REFRESH:
        return REFRESH_ACTION_ACKNOWLEDGE
    return REFRESH_MODE_ACTIONS.get(details[1], REFRESH_ACTION_ACKNOWLEDGE)


def proactive_terminal_response_apdu(
    fetch_data: bytes,
    cla: int = 0x80,
    *,
    lsi_reachable: bool = False,
) -> bytes | None:
    """The TERMINAL RESPONSE this terminal sends for a fetched command, None when it owes a reset instead.

    ``lsi_reachable`` says whether the caller checks the LSIs a Proactive Session Request
    names; without that the request is answered "terminal currently unable to process
    command" (TS 102 223 V18.3 §6.4.45), never a plain OK.
    """
    action = refresh_action(fetch_data)
    if action in (REFRESH_ACTION_RESET, REFRESH_ACTION_PLATFORM_RESET):
        return None
    if action == REFRESH_ACTION_LSI_SESSION_REQUEST and lsi_reachable is False:
        return generic_terminal_response_apdu(
            fetch_data, cla, result=RESULT_TERMINAL_UNABLE, additional=bytes([ADDITIONAL_NO_SPECIFIC_CAUSE])
        )
    result = RESULT_PERFORMED_SUCCESSFULLY
    if action in (REFRESH_ACTION_NOT_INTERESTED, REFRESH_ACTION_DATA_NOT_UNDERSTOOD):
        result = RESULT_COMMAND_DATA_NOT_UNDERSTOOD
    elif action == REFRESH_ACTION_VALUES_MISSING:
        result = RESULT_REQUIRED_VALUES_MISSING
    return generic_terminal_response_apdu(fetch_data, cla, result=result)


def generic_terminal_response_apdu(
    fetch_data: bytes,
    cla: int = 0x80,
    *,
    result: int = 0x00,
    additional: bytes = b"",
) -> bytes:
    """TERMINAL RESPONSE acknowledging any proactive command as performed.

    TS 102 223 §6.8: the Command details object is echoed, Device identities
    goes from the terminal ('82') to the UICC ('81') under the tag the card
    used for its own (so its comprehension-required convention is kept), and
    the Result is ``result``, '00' (command performed successfully) unless the
    caller names another general result of §8.12, followed by ``additional``
    information where §8.12 asks for it. A command that cannot be parsed still
    gets a well-formed response, so the proactive cycle never stalls on it.
    """
    command_details = bytes.fromhex("8103010000")
    device_identities_tag = 0x82
    for tag, value in _proactive_objects(fetch_data):
        if tag in (0x01, 0x81) and len(value) == 3:
            command_details = bytes([tag, 0x03]) + value
        elif tag in (0x02, 0x82) and len(value) == 2:
            device_identities_tag = tag
    result_value = bytes([int(result) & 0xFF]) + bytes(additional or b"")
    body = (
        command_details
        + bytes([device_identities_tag, 0x02, 0x82, 0x81])
        + bytes([0x83, len(result_value)])
        + result_value
    )
    return bytes([int(cla) & 0xFF, _INS_TERMINAL_RESPONSE, 0x00, 0x00, len(body)]) + body


def answer_proactive_command(
    exchange: Callable[[bytes, str], tuple[bytes, int, int]],
    fetch_data: bytes,
    log_name: str,
    *,
    cla: int = 0x80,
    on_uicc_reset: Callable[[], object] | None = None,
    on_lsi_session_request: Callable[[list[int]], object] | None = None,
    on_platform_reset: Callable[[], object] | None = None,
    lsi_reachable: Callable[[list[int]], bool] | None = None,
    terminal_response_label: str = "",
    announce: Callable[[str], object] = print,
) -> tuple[str, int | None, int | None]:
    """Answer one fetched proactive command: (action, status of the TERMINAL RESPONSE or None when none went).

    The one place the REFRESH and LSI COMMAND rules are applied, shared by every
    proactive loop. A REFRESH in UICC Reset mode gets no TERMINAL RESPONSE and
    calls ``on_uicc_reset`` (TS 102 223 V18.3 §6.4.7). An LSI COMMAND (§6.4.45):
    Proactive Session Request with ``on_lsi_session_request`` is answered OK on
    this LSI first, then the callback checks the LSIs named (the clause allows
    either order); without it, "terminal currently unable to process command".
    ``lsi_reachable`` says whether the LSIs named can be checked now; an LSI the
    terminal cannot reach makes the answer "unable" as well, and no check follows.
    UICC Platform Reset gets no TERMINAL RESPONSE and calls ``on_platform_reset``,
    else ``on_uicc_reset``: a single-interface terminal resets the card either way.
    """
    action = refresh_action(fetch_data)
    if action == REFRESH_ACTION_RESET:
        announce(f"[*] {log_name}: REFRESH (UICC Reset) fetched; no TERMINAL RESPONSE, the card waits for its reset.")
        if on_uicc_reset is not None:
            on_uicc_reset()
        return action, None, None
    if action == REFRESH_ACTION_PLATFORM_RESET:
        announce(f"[*] {log_name}: LSI COMMAND (UICC Platform Reset) fetched; no TERMINAL RESPONSE, "
                 "the whole card is reset.")
        callback = on_platform_reset if on_platform_reset is not None else on_uicc_reset
        if callback is not None:
            callback()
        return action, None, None
    reachable = action == REFRESH_ACTION_LSI_SESSION_REQUEST and on_lsi_session_request is not None
    if reachable and lsi_reachable is not None and lsi_reachable(lsi_numbers(fetch_data)) is False:
        reachable = False
    terminal_response = proactive_terminal_response_apdu(fetch_data, cla, lsi_reachable=reachable)
    if terminal_response is None:
        return action, None, None
    label = terminal_response_label or f"{log_name} [TERMINAL RESPONSE]"
    _, sw1, sw2 = exchange(terminal_response, label)
    if reachable and on_lsi_session_request is not None:
        on_lsi_session_request(lsi_numbers(fetch_data))
    return action, sw1, sw2


def drain_proactive_commands(
    exchange: Callable[[bytes, str], tuple[bytes, int, int]],
    sw1: int,
    sw2: int,
    log_name: str,
    *,
    limit: int = 8,
    cla: int = 0x80,
    on_uicc_reset: Callable[[], object] | None = None,
    on_lsi_session_request: Callable[[list[int]], object] | None = None,
    on_platform_reset: Callable[[], object] | None = None,
    lsi_reachable: Callable[[list[int]], bool] | None = None,
) -> tuple[int, int, int]:
    """FETCH and acknowledge the proactive commands a status word announces.

    A card answering '91 xx' holds a proactive command of xx bytes, and until
    the terminal fetches and answers it the proactive cycle stays open -- an
    eUICC then refuses ES10 STORE DATA with '69 85'. Each command is fetched
    and answered by ``answer_proactive_command``; the loop stops at ``limit``
    commands or on a FETCH that fails. A REFRESH in UICC Reset mode and an LSI
    COMMAND UICC Platform Reset get no TERMINAL RESPONSE (TS 102 223 V18.3
    §6.4.7, §6.4.45): the loop ends there and calls ``on_uicc_reset`` (or
    ``on_platform_reset``), which owes the card its reset. Returns the last
    status word and the number of commands answered.
    """
    answered = 0
    while sw1 == 0x91 and sw2 > 0 and answered < limit:
        fetch_data, fetch_sw1, fetch_sw2 = exchange(
            bytes([int(cla) & 0xFF, _INS_FETCH, 0x00, 0x00, sw2]),
            f"{log_name} [FETCH proactive #{answered + 1}]",
        )
        if fetch_sw1 != 0x90 or fetch_sw2 != 0x00:
            return fetch_sw1, fetch_sw2, answered
        _action, tr_sw1, tr_sw2 = answer_proactive_command(
            exchange,
            fetch_data,
            log_name,
            cla=cla,
            on_uicc_reset=on_uicc_reset,
            on_lsi_session_request=on_lsi_session_request,
            on_platform_reset=on_platform_reset,
            lsi_reachable=lsi_reachable,
            terminal_response_label=f"{log_name} [TERMINAL RESPONSE proactive #{answered + 1}]",
        )
        if tr_sw1 is None or tr_sw2 is None:
            return fetch_sw1, fetch_sw2, answered
        sw1, sw2 = tr_sw1, tr_sw2
        answered += 1
    return sw1, sw2, answered
