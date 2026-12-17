# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""A profile element's decoded value back from the JSON the PE detail's JSON tab shows.

The tab shows ``_jsonify_decoded`` of pySim's decoded value: bytes as hex
text, a CHOICE ``(name, value)`` as a two-item list, everything else as is.
That projection cannot be inverted by looking at the values alone (a
UTF8String of hex digits and an OCTET STRING read the same), so the way
back follows the type of every member, read from the TCA SAIP v3.3.1 module
pySim decodes with (``saip_version_tables``, pySim's member names through
``DECODER_RENAMES``). A key the type does not define is refused; a key that
starts with ``_`` is a summary the server adds for display and is skipped.
"""

from __future__ import annotations

from collections import OrderedDict
from typing import Any

from Tools.ProfilePackage.saip_version_tables import DECODER_RENAMES, TYPES

# pySim's SAIP module is the TCA v3.3.1 one (pySim/esim/asn1/saip/PE_Definitions-3.3.1.asn).
_DECODER_DOCUMENT = "3.3.1"
_TCA_TO_DECODER = {(type_name, tca): ours for (type_name, ours), tca in DECODER_RENAMES.items()}


class PeJsonError(ValueError):
    """The JSON does not fit the profile element's type; ``path`` names where."""

    def __init__(self, path: str, message: str) -> None:
        super().__init__(f"{path}: {message}" if path else message)
        self.path = path


def _spec(type_name: str) -> tuple | None:
    for held, spec in TYPES.get(type_name, ()):
        if _DECODER_DOCUMENT in held:
            return spec
    return None


def _resolve(type_name: str) -> tuple[str, tuple | None]:
    seen: set[str] = set()
    spec = _spec(type_name)
    while spec is not None and spec[0] == "ALIAS" and type_name not in seen:
        seen.add(type_name)
        type_name = spec[1]
        spec = _spec(type_name)
    return type_name, spec


def _leaf(value: Any, type_name: str, path: str) -> Any:
    if type_name == "OCTET STRING":
        if not isinstance(value, str):
            raise PeJsonError(path, f"expected hex text, got {type(value).__name__}")
        text = "".join(value.split())
        if len(text) % 2:
            raise PeJsonError(path, "hex text has an odd number of digits")
        try:
            return bytes.fromhex(text)
        except ValueError as error:
            raise PeJsonError(path, f"not hex text ({error})") from error
    if type_name == "INTEGER":
        if isinstance(value, bool) or not isinstance(value, int):
            raise PeJsonError(path, f"expected an integer, got {type(value).__name__}")
        return value
    if type_name in ("UTF8String", "OBJECT IDENTIFIER"):
        if not isinstance(value, str):
            raise PeJsonError(path, f"expected text, got {type(value).__name__}")
        return value
    if type_name == "NULL":
        if value is not None:
            raise PeJsonError(path, "expected null")
        return None
    raise PeJsonError(path, f"type {type_name} is not editable as JSON")


def _value(value: Any, type_name: str, path: str) -> Any:
    type_name, spec = _resolve(type_name)
    if spec is None:
        return _leaf(value, type_name, path)
    kind = spec[0]
    if kind in ("SEQUENCE", "SET"):
        if not isinstance(value, dict):
            raise PeJsonError(path, f"expected an object, got {type(value).__name__}")
        members = {member[0]: (member[1], member[2]) for member in spec[1]}
        out: OrderedDict[str, Any] = OrderedDict()
        for key, item in value.items():
            key = str(key)
            if key.startswith("_"):
                continue
            tca = DECODER_RENAMES.get((type_name, key), key)
            if tca not in members:
                raise PeJsonError(f"{path}.{key}", f"{type_name} has no member '{key}'")
            out[key] = _value(item, members[tca][0], f"{path}.{key}")
        for name, (_member_type, optional) in members.items():
            decoder_name = _TCA_TO_DECODER.get((type_name, name), name)
            if not optional and decoder_name not in out:
                raise PeJsonError(f"{path}.{decoder_name}", f"{type_name} needs '{decoder_name}'")
        return out
    if kind == "CHOICE":
        if not (isinstance(value, list) and len(value) == 2 and isinstance(value[0], str)):
            raise PeJsonError(path, "expected a [alternative, value] pair")
        alternatives = {member[0]: member[1] for member in spec[1]}
        name = value[0]
        tca = DECODER_RENAMES.get((type_name, name), name)
        if tca not in alternatives:
            raise PeJsonError(path, f"{type_name} has no alternative '{name}'")
        return (name, _value(value[1], alternatives[tca], f"{path}.{name}"))
    if kind in ("SEQUENCE OF", "SET OF"):
        if not isinstance(value, list):
            raise PeJsonError(path, f"expected a list, got {type(value).__name__}")
        return [_value(item, spec[1], f"{path}[{index}]") for index, item in enumerate(value)]
    raise PeJsonError(path, f"type {type_name} ({kind}) is not editable as JSON")


def decoded_from_json(pe_type: str, payload: Any) -> OrderedDict[str, Any]:
    """pySim's decoded value of a ``pe_type`` profile element from its JSON projection."""

    _name, profile_element = _resolve("ProfileElement")
    alternatives = {member[0]: member[1] for member in profile_element[1]}
    if pe_type not in alternatives:
        raise PeJsonError("", f"'{pe_type}' is no profile element of TCA SAIP v{_DECODER_DOCUMENT}")
    decoded = _value(payload, alternatives[pe_type], pe_type)
    if not isinstance(decoded, OrderedDict):
        raise PeJsonError(pe_type, "a profile element is an object")
    return decoded
