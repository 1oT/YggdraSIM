# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Private-class alternatives of SGP.32 v1.3's Psmo, Eco and EuiccResultData, as data.

SGP.32 v1.3's ASN.1 module (SGP32Definitions) is EXTENSIBILITY IMPLIED, so its
CHOICE types Psmo, Eco and EuiccResultData take alternatives it does not
define. A card may define its own under PRIVATE-class tags, which no
alternative of those types bears, and carry them in SGP.32's own
EuiccPackageRequest: signed by the eIM, counted and verified as every eUICC
Package is (SGP.32 v1.3 clause 5.9.1), their results inside the
EuiccPackageResult the eUICC signs (clause 2.11.2.1).

This module holds such alternatives as tables, one ``PrivateModule`` per card
module. Nothing else in the Local eIM names one: ``psmo_builders`` takes each
alternative into PSMO_OPERATIONS or ECO_OPERATIONS (so the package lint, the
package import and the queue build it through ``build_psmo`` / ``build_eco``),
the catalogue makes a queue operation of it, the codec decodes its result tag,
and the traffic view names its command tag.

Another card's alternatives are added the same way: write a ``PrivateModule``
with its ``Alternative`` rows (list kind, PRIVATE command tag, fields by
context tag number, result tag and shape, code names) and its capability
element if it has one, and pass it to ``register`` (or append it to
``MODULES`` below). ``register`` refuses a tag that is not PRIVATE class, a
tag another registered module uses in the same CHOICE, and a type name, verb
or builder operation already taken. Fields are INTEGERs, named BIT STRINGs or
INTEGERs that name another field; the result shapes are an INTEGER with named
numbers, a SEQUENCE of fields, and a SEQUENCE whose field [0] is a coded
result. A module needing another shape adds it here, once, for every card.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "Alternative",
    "Field",
    "MODULES",
    "PrivateAlternativeError",
    "PrivateModule",
    "ResultShape",
    "alternatives",
    "by_operation",
    "by_type",
    "capability_warnings",
    "command",
    "decode_capability",
    "decode_result",
    "describe_command",
    "describe_params",
    "encode_command",
    "range_warnings",
    "register",
    "result_shape",
]

LIST_PSMO = "psmo"
LIST_ECO = "eco"

FIELD_INT = "int"
FIELD_BITS = "bits"
# An INTEGER whose value is the tag number of another field (refusedSetting names the member refused).
FIELD_MEMBER = "member"

RESULT_INTEGER = "integer"
RESULT_FIELDS = "fields"
RESULT_CODED = "coded"


class PrivateAlternativeError(ValueError):
    """A private alternative cannot be encoded, decoded or registered as asked."""


@dataclass(frozen=True)
class Field:
    """One member [number] of an alternative's SEQUENCE (IMPLICIT context tag, AUTOMATIC TAGS module)."""

    number: int
    name: str
    param: str
    kind: str = FIELD_INT
    low: int | None = None
    high: int | None = None
    bits: tuple[str, ...] = ()
    codes: dict[int, str] = field(default_factory=dict)
    help: str = ""

    def in_range(self, value: int) -> bool:
        return (self.low is None or value >= self.low) and (self.high is None or value <= self.high)

    def range_text(self) -> str:
        return f"{self.low}..{self.high}"


@dataclass(frozen=True)
class ResultShape:
    """An alternative of EuiccResultData: its tag, its name and how its contents read."""

    tag: bytes
    name: str
    form: str
    codes: dict[int, str] = field(default_factory=dict)
    ok_codes: tuple[int, ...] = (0,)
    fields: tuple[Field, ...] = ()


@dataclass(frozen=True)
class Alternative:
    """An alternative of Psmo or Eco: the command the eIM builds and the result the eUICC returns."""

    name: str
    operation: str
    type_name: str
    verb: str
    title: str
    list_kind: str
    tag: bytes
    result: ResultShape
    fields: tuple[Field, ...] = ()
    capability_bit: int | None = None
    note: str = ""


@dataclass(frozen=True)
class PrivateModule:
    """A card's module of private alternatives, and the EUICCInfo2 member that declares them."""

    label: str
    asn1_module: str
    alternatives: tuple[Alternative, ...]
    capability_tag: bytes = b""
    capability_version: int = 1
    capability_name: str = ""

    def alternative(self, name: str) -> Alternative | None:
        return next((alt for alt in self.alternatives if alt.name == name), None)


# ---------------------------------------------------------------------------
# DER helpers (the eIM side keeps its own, as psmo_builders does)
# ---------------------------------------------------------------------------


def _length(size: int) -> bytes:
    if size < 0x80:
        return bytes([size])
    body = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: bytes, value: bytes) -> bytes:
    return bytes(tag) + _length(len(value)) + bytes(value)


def _integer_octets(value: int) -> bytes:
    width = 1
    while True:
        try:
            return int(value).to_bytes(width, "big", signed=True)
        except OverflowError:
            width += 1


def _children(data: bytes) -> list[tuple[bytes, bytes]]:
    """The TLVs of *data*, one level: (tag, value). Multi-octet tags and long-form lengths are read."""
    out: list[tuple[bytes, bytes]] = []
    at = 0
    while at < len(data):
        start = at
        if data[at] & 0x1F == 0x1F:
            at += 1
            while at < len(data) and data[at] & 0x80:
                at += 1
        at += 1
        if at >= len(data):
            raise PrivateAlternativeError(f"a TLV at offset {start} has no length")
        size = data[at]
        at += 1
        if size & 0x80:
            count = size & 0x7F
            if count == 0 or at + count > len(data):
                raise PrivateAlternativeError(f"a TLV at offset {start} has a length that does not read")
            size = int.from_bytes(data[at:at + count], "big")
            at += count
        if at + size > len(data):
            raise PrivateAlternativeError(f"a TLV at offset {start} runs past the data")
        tag_end = start + 1
        if data[start] & 0x1F == 0x1F:
            while data[tag_end] & 0x80:
                tag_end += 1
            tag_end += 1
        out.append((bytes(data[start:tag_end]), bytes(data[at:at + size])))
        at += size
    return out


def _context_tag(number: int) -> bytes:
    if not 0 <= number <= 30:
        raise PrivateAlternativeError(f"field number {number} needs a multi-octet tag; not supported")
    return bytes([0x80 | number])


def _signed_int(value: bytes) -> int:
    if len(value) == 0:
        raise PrivateAlternativeError("an INTEGER with no contents octets")
    return int.from_bytes(value, "big", signed=True)


def _bit_names(value: Any, names: tuple[str, ...], label: str) -> list[int]:
    """Positions of the named bits *value* gives: names (ASN.1 or snake case) separated by commas or '|'."""
    if isinstance(value, (list, tuple)):
        parts = [str(part) for part in value]
    else:
        text = str(value or "").strip()
        parts = [] if text.lower() in ("", "none", "-") else text.replace("|", ",").split(",")
    folded = {_fold(name): index for index, name in enumerate(names)}
    positions: list[int] = []
    for part in parts:
        key = _fold(part)
        if len(key) == 0:
            continue
        if key not in folded:
            raise PrivateAlternativeError(f"{label}: unknown bit {part.strip()!r}; known: {', '.join(names)}, or none")
        positions.append(folded[key])
    return sorted(set(positions))


def _fold(text: str) -> str:
    return "".join(character for character in str(text).lower() if character.isalnum())


def _bits_contents(positions: list[int]) -> bytes:
    """DER named BIT STRING contents: trailing zero bits removed (X.690 clause 11.2.2), '00' for none."""
    if len(positions) == 0:
        return b"\x00"
    width = max(positions) // 8 + 1
    octets = bytearray(width)
    for position in positions:
        octets[position // 8] |= 0x80 >> (position % 8)
    return bytes([width * 8 - (max(positions) + 1)]) + bytes(octets)


def _bits_positions(value: bytes) -> list[int]:
    if len(value) == 0:
        raise PrivateAlternativeError("a BIT STRING with no contents octets")
    unused, octets = value[0], value[1:]
    total = len(octets) * 8 - unused
    return [index for index in range(total) if octets[index // 8] & (0x80 >> (index % 8))]


# ---------------------------------------------------------------------------
# The modules
# ---------------------------------------------------------------------------

_SECONDS_HELP = "seconds, 1..86400"
_IPAE_FLAGS = ("lossRollback", "lossFallback", "mccPoll")
_IPAE_SETTINGS = (
    Field(0, "firstSeconds", "first_seconds", low=1, high=86400, help="the first attempt of a CAT session; " + _SECONDS_HELP),
    Field(1, "pollSeconds", "poll_seconds", low=1, high=86400, help="the poll interval; " + _SECONDS_HELP),
    Field(2, "retrySeconds", "retry_seconds", low=1, high=86400,
          help="the wait after a failed attempt, not above pollSeconds; " + _SECONDS_HELP),
    Field(3, "waitSeconds", "wait_seconds", low=1, high=86400, help="the watchdog of a wait for data; " + _SECONDS_HELP),
    Field(4, "lostPollSeconds", "lost_poll_seconds", low=1, high=86400,
          help="the poll while the network is lost, not above pollSeconds; " + _SECONDS_HELP),
    Field(5, "rollbackAfter", "rollback_after", low=0, high=255,
          help="attempts that did not reach the eIM before the Profile Rollback, 0..255 (0 never)"),
    Field(6, "lossAttempts", "loss_attempts", low=0, high=255,
          help="failed attempts while the network is lost before rollback or fallback, 0..255 (0 never)"),
    Field(7, "flags", "flags", kind=FIELD_BITS, bits=_IPAE_FLAGS,
          help="named bits, comma separated: lossRollback, lossFallback, mccPoll; none for no bit"),
)

# The SGP.32 extensions module of an external card OS, version 1. The names are YggdraSIM's: an ASN.1
# module or member name is not in the BER, so only the tags and their shapes have to agree with the card.
CARD_OS_EXTENSIONS_V1 = PrivateModule(
    label="Card OS extensions v1",
    asn1_module="CardOsSgp32ExtensionsV1",
    capability_tag=b"\xF4",
    capability_version=1,
    capability_name="cardOsExtensions",
    alternatives=(
        Alternative(
            name="ipaeReadSettings", operation="ipae_read_settings", type_name="IPAE_READ_SETTINGS",
            verb="IPAE-READ-SETTINGS", title="Read the IPAe's settings", list_kind=LIST_ECO, tag=b"\xF0",
            result=ResultShape(b"\xF0", "ipaeReadSettingsResult", RESULT_FIELDS, fields=_IPAE_SETTINGS),
            capability_bit=0,
        ),
        Alternative(
            name="ipaeSetSettings", operation="ipae_set_settings", type_name="IPAE_SET_SETTINGS",
            verb="IPAE-SET-SETTINGS", title="Set the IPAe's settings", list_kind=LIST_ECO, tag=b"\xF1",
            fields=_IPAE_SETTINGS,
            result=ResultShape(
                b"\xF1", "ipaeSetSettingsResult", RESULT_CODED,
                codes={0: "ok", 1: "outOfRange", 2: "notConsistent", 3: "nothingToSet", 127: "undefinedError"},
                fields=(Field(1, "refusedSetting", "refused_setting", kind=FIELD_MEMBER),),
            ),
            capability_bit=1,
            note="the members sent, at least one; the members not sent keep their values",
        ),
        Alternative(
            name="ipaeExecuteFallback", operation="ipae_execute_fallback", type_name="IPAE_EXECUTE_FALLBACK",
            verb="IPAE-FALLBACK", title="Start the Fallback Mechanism (signed)", list_kind=LIST_PSMO, tag=b"\xF2",
            result=ResultShape(
                b"\xD2", "ipaeExecuteFallbackResult", RESULT_INTEGER,
                codes={0: "ok", 2: "profileNotInDisabledState", 5: "catBusy", 6: "fallbackNotAvailable",
                       7: "commandError", 104: "ecallActive", 127: "undefinedError"},
            ),
            capability_bit=2,
            note="under the conditions of SGP.32 v1.3 clause 5.9.20",
        ),
        Alternative(
            name="ipaeProfileRollback", operation="ipae_profile_rollback", type_name="IPAE_PROFILE_ROLLBACK",
            verb="IPAE-ROLLBACK", title="Start the Profile Rollback (signed)", list_kind=LIST_PSMO, tag=b"\xF3",
            result=ResultShape(
                b"\xD3", "ipaeProfileRollbackResult", RESULT_INTEGER,
                codes={0: "ok", 1: "rollbackNotAllowed", 5: "catBusy", 7: "commandError", 127: "undefinedError"},
            ),
            capability_bit=3,
            note="under the conditions of SGP.32 v1.3 clause 5.9.16",
        ),
    ),
)

MODULES: list[PrivateModule] = []
_COMMANDS: dict[tuple[str, bytes], tuple[PrivateModule, Alternative]] = {}
_RESULTS: dict[bytes, tuple[PrivateModule, Alternative]] = {}
_TYPES: dict[str, tuple[PrivateModule, Alternative]] = {}
_OPERATIONS: dict[str, tuple[PrivateModule, Alternative]] = {}
_VERBS: dict[str, str] = {}


def _private(tag: bytes) -> bool:
    return len(tag) > 0 and tag[0] & 0xC0 == 0xC0


def register(module: PrivateModule) -> None:
    """Add *module*'s alternatives to the tables; refuses tags, names and verbs that collide."""
    staged: list[tuple[str, Any, tuple[PrivateModule, Alternative]]] = []
    seen: set[tuple[str, Any]] = set()
    for alt in module.alternatives:
        if alt.list_kind not in (LIST_PSMO, LIST_ECO):
            raise PrivateAlternativeError(f"{alt.name}: list kind {alt.list_kind!r} is neither psmo nor eco")
        if not _private(alt.tag) or not _private(alt.result.tag):
            raise PrivateAlternativeError(f"{alt.name}: command and result tags must be PRIVATE class")
        pair = (module, alt)
        for key in (("command", (alt.list_kind, alt.tag)), ("result", alt.result.tag), ("type", alt.type_name),
                    ("operation", alt.operation), ("verb", alt.verb)):
            table = {"command": _COMMANDS, "result": _RESULTS, "type": _TYPES, "operation": _OPERATIONS,
                     "verb": _VERBS}[key[0]]
            if key[1] in table or key in seen:
                raise PrivateAlternativeError(f"{module.label} {alt.name}: {key[0]} {key[1]!r} is taken already")
            seen.add(key)
            staged.append((key[0], key[1], pair))
    for kind, key, pair in staged:
        if kind == "command":
            _COMMANDS[key] = pair
        elif kind == "result":
            _RESULTS[key] = pair
        elif kind == "type":
            _TYPES[key] = pair
        elif kind == "operation":
            _OPERATIONS[key] = pair
        else:
            _VERBS[key] = pair[1].type_name
    MODULES.append(module)


register(CARD_OS_EXTENSIONS_V1)


def alternatives(list_kind: str | None = None) -> list[tuple[PrivateModule, Alternative]]:
    """Every registered alternative, in registration order; only one list kind when given."""
    return [(module, alt) for module in MODULES for alt in module.alternatives
            if list_kind is None or alt.list_kind == list_kind]


def by_type(type_name: str) -> tuple[PrivateModule, Alternative] | None:
    return _TYPES.get(str(type_name or ""))


def by_operation(operation: str) -> tuple[PrivateModule, Alternative] | None:
    return _OPERATIONS.get(str(operation or "").strip().lower())


def command(list_kind: str, tag: bytes) -> tuple[PrivateModule, Alternative] | None:
    return _COMMANDS.get((list_kind, bytes(tag)))


def result_shape(tag: bytes) -> tuple[PrivateModule, Alternative] | None:
    return _RESULTS.get(bytes(tag))


def verbs() -> dict[str, str]:
    """Shell verb -> operation type name, for every registered alternative."""
    return dict(_VERBS)


# ---------------------------------------------------------------------------
# Encoding the command
# ---------------------------------------------------------------------------


def _given(spec: dict[str, Any], item: Field) -> Any:
    for key in (item.param, item.name):
        if key in spec and spec[key] is not None and not (isinstance(spec[key], str) and len(spec[key].strip()) == 0):
            return spec[key]
    return None


def _as_int(value: Any, label: str) -> int:
    if isinstance(value, bool):
        raise PrivateAlternativeError(f"{label} takes a number, got {value!r}")
    if isinstance(value, int):
        return value
    text = str(value).strip()
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError as error:
        raise PrivateAlternativeError(f"{label} takes a number, got {value!r}") from error


def encode_command(alt: Alternative, spec: dict[str, Any]) -> bytes:
    """The command TLV of *alt*: its PRIVATE tag around the fields *spec* gives, in field order.

    A value outside its field's range is encoded as given (a test eIM sends
    what it is asked to); ``range_warnings`` names it.
    """
    body = b""
    for item in alt.fields:
        value = _given(spec, item)
        if value is None:
            continue
        if item.kind == FIELD_BITS:
            body += _tlv(_context_tag(item.number), _bits_contents(_bit_names(value, item.bits, item.name)))
        else:
            body += _tlv(_context_tag(item.number), _integer_octets(_as_int(value, item.name)))
    return _tlv(alt.tag, body)


def range_warnings(alt: Alternative, params: dict[str, Any]) -> list[str]:
    """What the card will refuse by its own module's ranges; never a refusal here."""
    warnings: list[str] = []
    sent = 0
    for item in alt.fields:
        value = _given(params, item)
        if value is None:
            continue
        sent += 1
        if item.kind != FIELD_INT:
            continue
        try:
            number = _as_int(value, item.name)
        except PrivateAlternativeError as error:
            warnings.append(str(error))
            continue
        if not item.in_range(number):
            warnings.append(f"{alt.name}: {item.name} {number} is outside {item.range_text()} "
                            f"(expect a refusal naming field {item.number})")
    if alt.fields and sent == 0:
        warnings.append(f"{alt.name} with no member: the card's module asks for at least one")
    return warnings


def describe_params(alt: Alternative, params: dict[str, Any]) -> str:
    parts = []
    for item in alt.fields:
        value = _given(params, item)
        if value is not None:
            parts.append(f"{item.name} {value}")
    return ", ".join(parts)


def describe_command(alt: Alternative, value: bytes) -> list[str]:
    """The fields of a command as built, by name, for the traffic view."""
    try:
        return [text for text in (_field_text(alt.fields, tag, inner) for tag, inner in _children(value)) if text]
    except PrivateAlternativeError as error:
        return [f"not readable: {error}"]


def _field_text(fields: tuple[Field, ...], tag: bytes, value: bytes) -> str:
    item = next((entry for entry in fields if _context_tag(entry.number) == tag), None)
    if item is None:
        return f"{tag.hex().upper()} {value.hex().upper()}"
    shown = _field_value(item, value, fields)
    return f"{item.name} {_show(shown)}"


def _field_value(item: Field, value: bytes, siblings: tuple[Field, ...]) -> Any:
    if item.kind == FIELD_BITS:
        positions = _bits_positions(value)
        return [item.bits[position] if position < len(item.bits) else f"bit{position}" for position in positions]
    number = _signed_int(value)
    if item.codes:
        return item.codes.get(number, number)
    return number


def _show(value: Any) -> str:
    if isinstance(value, list):
        return "|".join(str(part) for part in value) or "none"
    return str(value)


# ---------------------------------------------------------------------------
# Decoding the result
# ---------------------------------------------------------------------------


def decode_result(tag: bytes, value: bytes) -> dict[str, Any] | None:
    """Read one EuiccResultData alternative of a registered module; None for a tag none registered.

    The answer is the fields of the codec's ResultItem: name, ok, code, text,
    detail (``module``, ``values`` by ASN.1 member name).
    """
    found = result_shape(tag)
    if found is None:
        return None
    module, alt = found
    shape = alt.result
    detail: dict[str, Any] = {"module": module.label, "operation": alt.name}
    if shape.form == RESULT_INTEGER:
        code = _signed_int(value)
        return {"name": shape.name, "ok": code in shape.ok_codes, "code": code,
                "text": shape.codes.get(code, "unknown"), "detail": detail}
    members = _children(value)
    if shape.form == RESULT_FIELDS:
        values: dict[str, Any] = {}
        for member_tag, member_value in members:
            item = next((entry for entry in shape.fields if _context_tag(entry.number) == member_tag), None)
            if item is None:
                values[member_tag.hex().upper()] = member_value.hex().upper()
                continue
            values[item.name] = _field_value(item, member_value, shape.fields)
        missing = [entry.name for entry in shape.fields if entry.name not in values]
        detail["values"] = values
        if missing:
            detail["missing"] = missing
        text = ", ".join(f"{name} {_show(shown)}" for name, shown in values.items())
        return {"name": shape.name, "ok": True, "code": None, "text": text or "empty", "detail": detail}
    if shape.form == RESULT_CODED:
        code: int | None = None
        values = {}
        notes: list[str] = []
        for member_tag, member_value in members:
            if member_tag == b"\x80":
                code = _signed_int(member_value)
                continue
            item = next((entry for entry in shape.fields if _context_tag(entry.number) == member_tag), None)
            if item is None:
                values[member_tag.hex().upper()] = member_value.hex().upper()
                continue
            number = _signed_int(member_value)
            if item.kind == FIELD_MEMBER:
                named = next((entry.name for entry in alt.fields if entry.number == number), str(number))
                values[item.name] = number
                notes.append(f"{item.name} {named} ({number})")
            else:
                values[item.name] = number
                notes.append(f"{item.name} {number}")
        if code is None:
            raise PrivateAlternativeError(f"{shape.name} holds no result code [0]")
        detail["values"] = values
        text = shape.codes.get(code, "unknown") + (", " + ", ".join(notes) if notes else "")
        return {"name": shape.name, "ok": code in shape.ok_codes, "code": code, "text": text, "detail": detail}
    raise PrivateAlternativeError(f"{shape.name}: result form {shape.form!r} is not known")


# ---------------------------------------------------------------------------
# The capability element in EUICCInfo2
# ---------------------------------------------------------------------------


def decode_capability(module: PrivateModule, element: bytes) -> dict[str, Any]:
    """Read *module*'s capability element (its whole TLV): version and the alternatives it declares.

    The element is a SEQUENCE { version [0] INTEGER, operations [1] BIT STRING, ... } (the shape both
    the card OS module and the register page give); members after [1] are named by tag.
    """
    found = _children(element)
    if len(found) != 1 or found[0][0] != module.capability_tag:
        raise PrivateAlternativeError(f"not a {module.capability_name or module.label} element")
    answer: dict[str, Any] = {"module": module.label, "version": None, "operations": [], "other": {}}
    for tag, value in _children(found[0][1]):
        if tag == b"\x80":
            answer["version"] = _signed_int(value)
        elif tag == b"\x81":
            positions = _bits_positions(value)
            answer["operations"] = [alt.name for alt in module.alternatives if alt.capability_bit in positions]
        else:
            answer["other"][tag.hex().upper()] = value.hex().upper()
    return answer


def _euicc_info2_members(euicc_info2: bytes) -> list[tuple[bytes, bytes]]:
    outer = _children(euicc_info2)
    if len(outer) != 1:
        raise PrivateAlternativeError("EUICCInfo2 is not one TLV")
    return _children(outer[0][1])


def capability_warnings(module: PrivateModule, alt: Alternative, euicc_info2: bytes) -> list[str]:
    """Whether the EUICCInfo2 on record declares *alt*; warnings only (an absent record says nothing)."""
    if not module.capability_tag or len(euicc_info2) == 0:
        return []
    try:
        members = _euicc_info2_members(euicc_info2)
    except PrivateAlternativeError:
        return []
    element = next((tag + _length(len(value)) + value for tag, value in members if tag == module.capability_tag), None)
    name = module.capability_name or module.label
    if element is None:
        return [f"the EUICCInfo2 on record has no {name} ({module.capability_tag.hex().upper()}): the card may not "
                f"run {alt.name} (expect processingTerminated unknownOrDamagedCommand)"]
    try:
        declared = decode_capability(module, element)
    except PrivateAlternativeError as error:
        return [f"the {name} element on record does not read: {error}"]
    warnings: list[str] = []
    if declared["version"] != module.capability_version:
        warnings.append(f"the card declares {name} version {declared['version']}, the eIM builds version "
                        f"{module.capability_version}")
    if alt.name not in declared["operations"]:
        warnings.append(f"the card's {name} does not declare {alt.name}")
    return warnings
