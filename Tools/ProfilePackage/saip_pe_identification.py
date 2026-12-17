# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""PEHeader identification numbers of a profile package.

TCA SAIP v3.4.1 §8.1.3: every PE but the ProfileHeader opens with a PEHeader
whose identification (UInt15) is unique within the profile, and an eUICC names
that number in PEStatus (§8.11) when it reports an error. The tools keep the
number the issuer gave each PE: a PE added, imported or pasted into a package
takes a number no other PE uses, and no move, removal or edit renumbers the
rest. Two cases are numbered 1..n: a profile built from nothing, and a package
read with a number missing, zero or repeated (``saip_json_codec``'s
``_identifications_are_usable``), whose numbering cannot stand.
"""

from __future__ import annotations

from typing import Any, Iterable


# TCA SAIP v3.4.1 ASN.1 module: UInt15 ::= INTEGER (0..maxUInt15), 32767.
PE_IDENTIFICATION_MAX = 32767


def pe_header_dict(pe: Any) -> dict[str, Any] | None:
    """Return the PEHeader dict of ``pe`` (``<type>-header`` / ``-Header``)."""
    decoded = getattr(pe, "decoded", None)
    if not isinstance(decoded, dict):
        return None
    header_name = getattr(pe, "header_name", None)
    if isinstance(header_name, str) and isinstance(decoded.get(header_name), dict):
        return decoded[header_name]
    for key, value in decoded.items():
        if str(key).lower().endswith("header") and isinstance(value, dict):
            return value
    return None


def pe_identification(pe: Any) -> int | None:
    """The PEHeader identification of ``pe``, or None when it has none."""
    header = pe_header_dict(pe)
    if header is None:
        return None
    value = header.get("identification")
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def assign_free_identification(
    new_pe: Any,
    siblings: Iterable[Any],
    *,
    keep_own: bool = True,
) -> int | None:
    """Give ``new_pe`` an identification no sibling uses and return it.

    With ``keep_own`` a PE that arrives with a number no sibling uses keeps it
    (an imported or pasted PE); a copy of a PE already in the package arrives
    with its sibling's number and takes the next one. Without it the PE takes
    the next number whatever it carries: a blank PE's number is the
    constructor's, not an issuer's. The next number is one above the highest
    in use, so every other PE keeps the number it has. Returns None for a PE
    without a PEHeader, or when the next number would pass UInt15.
    """
    header = pe_header_dict(new_pe)
    if header is None:
        return None
    used: set[int] = set()
    for sibling in siblings:
        if sibling is new_pe:
            continue
        value = pe_identification(sibling)
        if value is not None:
            used.add(value)
    current = header.get("identification")
    if (
        keep_own
        and isinstance(current, int)
        and not isinstance(current, bool)
        and 0 < current <= PE_IDENTIFICATION_MAX
        and current not in used
    ):
        return current
    candidate = (max(used) if used else 0) + 1
    if candidate > PE_IDENTIFICATION_MAX:
        return None
    header["identification"] = candidate
    return candidate
