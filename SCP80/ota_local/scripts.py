# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Remote management scripts (TS 102 226 v19 clause 5) and the SCP81 parameter objects (GP Amendment B v1.2).

A script is text: one C-APDU per line in hex, ``#`` comments, and three
directives for the Command TLVs of the expanded format that are not C-APDUs
(``@immediate <hex>``, ``@error-action <hex>``, ``@chain <hex>``, TS 102 226
v19 clauses 5.2.1.2, 5.2.1.3, 5.2.1.4). The same commands become the secured data of
a Command Packet in the compact format (clause 5.1.1) or the expanded one,
definite ('AA') or indefinite ('AE') length coding (clause 5.2.1, TS 101 220
v19 Tables 7.18 and 7.19). The Amendment B objects are the triggering message
of clause 3.7 (Table 3-3) and the Administration Session Parameters of a
security domain (clause 3.8, Table 3-4) that a STORE DATA sets.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

FORMAT_COMPACT = "compact"
FORMAT_EXPANDED = "expanded"
FORMAT_INDEFINITE = "expanded-indefinite"
FORMATS = (FORMAT_COMPACT, FORMAT_EXPANDED, FORMAT_INDEFINITE)

KIND_RFM = "rfm"
KIND_RAM = "ram"
KIND_TRIGGER = "trigger"
KINDS = (KIND_RFM, KIND_RAM, KIND_TRIGGER)

# TS 101 220 v19 Table 7.18 (templates) and Table 7.19 (their Command TLVs, CR flag 0).
TAG_COMMAND_DEFINITE = 0xAA
TAG_COMMAND_INDEFINITE = 0xAE
TAG_C_APDU = 0x22
TAG_IMMEDIATE_ACTION = 0x81
TAG_ERROR_ACTION = 0x82
TAG_SCRIPT_CHAINING = 0x83
# Table 7.18: '81' is GP Amendment B's (the Administration Session Triggering Parameters, clause 3.7).
TAG_TRIGGER = 0x81

_DIRECTIVES = {
    "@immediate": TAG_IMMEDIATE_ACTION,
    "@error-action": TAG_ERROR_ACTION,
    "@chain": TAG_SCRIPT_CHAINING,
}

# INS of the case 2 commands of TS 102 221 v18.4 clause 10 a compact script may carry (READ BINARY, READ RECORD,
# GET RESPONSE, GET DATA, RETRIEVE DATA), and GET RESPONSE itself (TS 102 226 v19 clause 5.1.1).
_CASE_2_INS = (0xB0, 0xB2, 0xC0, 0xCA, 0xCB)
_GET_RESPONSE_INS = 0xC0
_RETRIEVE_SET_DATA_INS = (0xCB, 0xDB)


class ScriptError(ValueError):
    """A script that does not read, or a command the chosen format cannot carry."""


@dataclass
class ScriptItem:
    """One Command TLV: a C-APDU (tag '22') or one of the three other Command TLVs."""

    tag: int
    value: bytes
    line: int = 0


@dataclass
class Script:
    items: list[ScriptItem] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def apdus(self) -> list[bytes]:
        return [item.value for item in self.items if item.tag == TAG_C_APDU]


def ber_length(length: int) -> bytes:
    """BER length octets (TS 101 220 v19 clause 7.1.2): up to three octets after '82'."""
    if length < 0x80:
        return bytes([length])
    if length <= 0xFF:
        return bytes([0x81, length])
    if length <= 0xFFFF:
        return bytes([0x82]) + length.to_bytes(2, "big")
    raise ScriptError(f"a length of {length} octets does not fit two length octets.")


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + ber_length(len(value)) + bytes(value)


def _hex(text: str, line: int) -> bytes:
    cleaned = "".join(text.split())
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ScriptError(f"line {line}: not hex: {text.strip()!r}") from exc
    return raw


def apdu_parts(apdu: bytes) -> tuple[int, bytes, bool]:
    """``(Lc, data, has_Le)`` of a short C-APDU (ISO/IEC 7816-4 cases 1 to 4); ScriptError when it reads as none."""
    if len(apdu) < 4:
        raise ScriptError(f"C-APDU {apdu.hex().upper()} is shorter than its header.")
    body = apdu[4:]
    if len(body) == 0:
        return 0, b"", False
    if len(body) == 1:
        return 0, b"", True
    lc = body[0]
    if lc == 0:
        raise ScriptError(f"C-APDU {apdu.hex().upper()}: extended lengths are not carried (TS 102 223 v18.3 clause 8.35).")
    if len(body) == 1 + lc:
        return lc, body[1:], False
    if len(body) == 2 + lc:
        return lc, body[1:-1], True
    raise ScriptError(f"C-APDU {apdu.hex().upper()}: Lc {lc} does not match the {len(body) - 1} octets after it.")


def parse_script(text: str) -> Script:
    """Read a script: one C-APDU per line, ``#`` comments, the ``@`` directives of the expanded format."""
    script = Script()
    for number, raw in enumerate(str(text or "").splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        word = line.split(None, 1)[0].lower()
        if word.startswith("@"):
            if word not in _DIRECTIVES:
                raise ScriptError(f"line {number}: unknown directive {word}; one of {', '.join(_DIRECTIVES)}.")
            value = _hex(line[len(word):], number)
            if len(value) == 0:
                raise ScriptError(f"line {number}: {word} needs a value.")
            script.items.append(ScriptItem(_DIRECTIVES[word], value, number))
            continue
        apdu = _hex(line, number)
        apdu_parts(apdu)
        script.items.append(ScriptItem(TAG_C_APDU, apdu, number))
    if not script.items:
        raise ScriptError("the script holds no command.")
    chaining = [index for index, item in enumerate(script.items) if item.tag == TAG_SCRIPT_CHAINING]
    if chaining and chaining != [0]:
        # TS 102 226 v19 clause 5.2.1.0: "A script Chaining TLV as first Command TLV".
        raise ScriptError("a Script Chaining TLV may only be the first Command TLV (TS 102 226 v19 clause 5.2.1.0).")
    return script


def script_from_apdus(apdus: list[str]) -> Script:
    return parse_script("\n".join(apdus))


def compact_command(apdu: bytes) -> bytes:
    """The T=0 TPDU a compact script carries for a C-APDU (TS 102 226 v19 clause 5.1.1).

    Case 1 gets P3 '00'; case 4 loses its Le, and its response is fetched by a
    GET RESPONSE that follows it in the script.
    """
    lc, data, has_le = apdu_parts(apdu)
    header = apdu[:4]
    if lc == 0 and not has_le:
        return header + b"\x00"
    if lc == 0:
        return bytes(apdu)
    return header + bytes([lc]) + data


def build_compact(script: Script) -> bytes:
    """The secured data of a compact script (TS 102 226 v19 clause 5.1.1).

    Clause 5.1.1: a GET RESPONSE or a case 2 command occurs once, as the last
    command; RETRIEVE DATA and SET DATA should not be used here (a warning).
    """
    if any(item.tag != TAG_C_APDU for item in script.items):
        raise ScriptError("Immediate Action, Error Action and Script Chaining exist in the expanded format only.")
    commands = [compact_command(item.value) for item in script.items]
    for index, command in enumerate(commands):
        last = index == len(commands) - 1
        ins = command[1]
        outgoing = len(command) == 5 and ins in _CASE_2_INS
        if (outgoing or ins == _GET_RESPONSE_INS) and not last:
            raise ScriptError(
                f"command {index + 1} ({command.hex().upper()}) reads data: in the compact format a case 2 command "
                "or GET RESPONSE may only be the last one (TS 102 226 v19 clause 5.1.1)."
            )
        if ins in _RETRIEVE_SET_DATA_INS:
            script.warnings.append(
                f"command {index + 1} is RETRIEVE DATA or SET DATA, which TS 102 226 v19 clause 5.1.1 advises "
                "against in the compact format."
            )
    return b"".join(commands)


def build_expanded(script: Script, *, indefinite: bool = False) -> bytes:
    """The Command Scripting template (TS 102 226 v19 Tables 5.2 and 5.2a)."""
    body = b"".join(tlv(item.tag, item.value) for item in script.items)
    if indefinite:
        return bytes([TAG_COMMAND_INDEFINITE, 0x80]) + body + b"\x00\x00"
    return bytes([TAG_COMMAND_DEFINITE]) + ber_length(len(body)) + body


def build_secured_data(script: Script, fmt: str) -> bytes:
    if fmt == FORMAT_COMPACT:
        return build_compact(script)
    if fmt == FORMAT_EXPANDED:
        return build_expanded(script)
    if fmt == FORMAT_INDEFINITE:
        return build_expanded(script, indefinite=True)
    raise ScriptError(f"unknown format {fmt!r}; one of {', '.join(FORMATS)}.")


# -- GP Amendment B v1.2 ------------------------------------------------------

# Clause 3.8.1: the COMPREHENSION-TLVs of OPEN CHANNEL (TS 102 223 v18.3 clauses 8.58 and 8.59), CR flag 0.
TAG_TRANSPORT_LEVEL = 0x3C
TAG_OTHER_ADDRESS = 0x3E
TAG_TIMER_VALUE = 0x25
TRANSPORT_TCP_CLIENT_REMOTE = 0x02
ADDRESS_IPV4 = 0x21
ADDRESS_IPV6 = 0x57

# Table 3-3 and Table 3-4.
TAG_SESSION_PARAMETERS = 0x83
TAG_RAS_CONNECTION = 0x84
TAG_SECURITY = 0x85
TAG_RETRY_POLICY = 0x86
TAG_HTTP_POST = 0x89
TAG_HOST = 0x8A
TAG_AGENT_ID = 0x8B
TAG_URI = 0x8C
TAG_RAS_IP_RETRY = 0x8A
TAG_INACTIVITY_TIMEOUT = 0x8B
TAG_SD_PARAMETERS = 0x85


def timer_value(seconds: int) -> bytes:
    """Timer value COMPREHENSION-TLV (TS 102 223 v18.3 clause 8.38): hour, minute, second as TP-SCTS semi-octets."""
    seconds = int(seconds)
    if seconds < 0 or seconds > 99 * 3600 + 59 * 60 + 59:
        raise ScriptError(f"a timer value of {seconds} s is outside 0 to 99:59:59.")

    def semi_octets(value: int) -> int:
        # TS 23.040 v19 clause 9.2.3.11, semi-octets: the tens digit in bits 4-1, the units in bits 8-5.
        return ((value % 10) << 4) | (value // 10)

    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    return bytes([TAG_TIMER_VALUE, 0x03, semi_octets(hours), semi_octets(minutes), semi_octets(secs)])


def timer_seconds(value: bytes) -> int:
    """Seconds of a Timer value TLV built by ``timer_value``."""
    if len(value) != 5 or value[0] & 0x7F != TAG_TIMER_VALUE or value[1] != 3:
        raise ScriptError(f"not a Timer value TLV: {value.hex().upper()}")

    def digits(octet: int) -> int:
        return (octet & 0x0F) * 10 + (octet >> 4)

    return digits(value[2]) * 3600 + digits(value[3]) * 60 + digits(value[4])


def ras_connection(host: str = "", port: int = 0) -> bytes:
    """RAS Connection Parameters' value (clause 3.8.1): transport level and Data Destination Address.

    *host* is an IP address; a name is DNS Resolution's (clause 3.11), which
    the platform does not build.
    """
    value = b""
    if port:
        value += bytes([TAG_TRANSPORT_LEVEL, 0x03, TRANSPORT_TCP_CLIENT_REMOTE]) + int(port).to_bytes(2, "big")
    if host:
        try:
            address = ipaddress.ip_address(host)
        except ValueError as exc:
            raise ScriptError(f"{host!r} is not an IP address (a RAS FQDN is DNS Resolution's, clause 3.11).") from exc
        kind = ADDRESS_IPV4 if address.version == 4 else ADDRESS_IPV6
        value += tlv(TAG_OTHER_ADDRESS, bytes([kind]) + address.packed)
    return value


def security_parameters(identity: str, kvn: int, kid: int) -> bytes:
    """Security Parameters' value (clause 3.8.2, Table 3-6): the PSK Identity and the key's KVN and KID."""
    raw = str(identity).encode("ascii")
    if not 1 <= len(raw) <= 0xFF:
        raise ScriptError("the PSK Identity takes 1 to 255 octets.")
    return bytes([len(raw)]) + raw + bytes([2, int(kvn) & 0xFF, int(kid) & 0xFF])


def retry_policy(counter: int, delay_seconds: int) -> bytes:
    """Session Retry Policy's value (clause 3.8.3, Table 3-7): counter over two octets, then a Timer value."""
    if not 0 <= int(counter) <= 0xFFFF:
        raise ScriptError("the retry counter takes two octets.")
    return int(counter).to_bytes(2, "big") + timer_value(delay_seconds)


def http_post_parameters(host: str = "", agent_id: str = "", uri: str = "") -> bytes:
    """HTTP POST Parameters' value (clauses 3.8.4 to 3.8.6)."""
    value = b""
    for tag, text in ((TAG_HOST, host), (TAG_AGENT_ID, agent_id), (TAG_URI, uri)):
        if text:
            value += tlv(tag, str(text).encode("ascii"))
    return value


@dataclass
class SessionParameters:
    """What the platform puts into Table 3-3's '83' or Table 3-4's '85' for one security domain."""

    ras_host: str = ""
    ras_port: int = 0
    psk_identity: str = ""
    kvn: int = 0x40
    kid: int = 0x01
    retry_counter: int | None = None
    retry_delay: int = 0
    http_host: str = ""
    agent_id: str = ""
    uri: str = ""
    ras_ip_retry: tuple[int, int] | None = None
    inactivity_timeout: int | None = None

    def objects(self, *, stored: bool) -> bytes:
        value = b""
        connection = ras_connection(self.ras_host, self.ras_port)
        if connection:
            value += tlv(TAG_RAS_CONNECTION, connection)
        if self.psk_identity:
            value += tlv(TAG_SECURITY, security_parameters(self.psk_identity, self.kvn, self.kid))
        if self.retry_counter is not None:
            value += tlv(TAG_RETRY_POLICY, retry_policy(self.retry_counter, self.retry_delay))
        post = http_post_parameters(self.http_host, self.agent_id, self.uri)
        if post:
            value += tlv(TAG_HTTP_POST, post)
        if stored:
            # Table 3-4 only: the RAS IP Retry Policy (clause 3.8.7) and the Inactivity Timeout (clause 3.8.8).
            if self.ras_ip_retry is not None:
                value += tlv(TAG_RAS_IP_RETRY, retry_policy(*self.ras_ip_retry))
            if self.inactivity_timeout is not None:
                value += tlv(TAG_INACTIVITY_TIMEOUT, timer_value(self.inactivity_timeout))
        return value


def trigger_message(parameters: SessionParameters | None = None) -> bytes:
    """The Administration Session Triggering Message (clause 3.7, Table 3-3): '81' with an optional '83'.

    Sent as the secured data of a Command Packet to the domain's TAR (SGP.02
    v4.3 clause 2.4.3.1); an empty '81' leaves every parameter to the
    domain, then the ISD, then the defaults of clause 3.12.
    """
    inner = parameters.objects(stored=False) if parameters is not None else b""
    value = tlv(TAG_SESSION_PARAMETERS, inner) if inner else b""
    return tlv(TAG_TRIGGER, value)


def store_session_parameters_apdu(parameters: SessionParameters, *, cla: int = 0x80) -> bytes:
    """STORE DATA of the domain's Administration Session Parameters (clause 3.8): tag '85' in TLV mode.

    GP Card Specification v2.4 clause 11.11.2.1: P1 b8 last block, b5-b4
    '10' BER-TLV data; P2 block number 0. The value replaces the whole set.
    """
    data = tlv(TAG_SD_PARAMETERS, parameters.objects(stored=True))
    if len(data) > 0xFF:
        raise ScriptError("the parameters exceed one STORE DATA block; split them over two (clause 3.8).")
    return bytes([cla, 0xE2, 0x90, 0x00, len(data)]) + data
