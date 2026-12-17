# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Command line for the PEStatus offset locator.

``python -m SCP11.shared.sima_locate_cli <profile> [<answer>]`` names the
element of an unprotected profile package that a card's ``EUICCResponse``
points at. The profile is a file (hex text or DER) or the package hex itself;
the answer is the EUICCResponse hex, a ProfileInstallationResult that carries
one, a log line with ``simaResponse=<hex>`` or ``identification=N offset=M``,
or the two numbers. Without an answer the text is read from stdin when piped,
else from the clipboard. The offset is read twice: from the PE's first byte
(TCA eUICC Profile Package V3.4.1 section 8.11) and from the first byte after
the PE's tag and length, since cards differ in where they start counting.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from SCP11.shared.sima_locator import (
    PeOutline,
    PeSpan,
    describe_pe_status_location,
    outline_profile_package,
)
from SCP11.shared.sima_response import decode_sima_response

# Bytes of the located element are printed up to this many octets.
MAX_SHOWN_OCTETS = 48
# PIN and PUK values stay masked on every surface.
# The schema does not always name the members inside these PEs, so everything
# after their PE header is masked, except the filePath of a shared PIN, which
# carries no value.
_MASKED_PE_TYPES = ("pinCodes", "pukCodes")

_HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")
_SIMA_FIELD_RE = re.compile(r"simaResponse=([0-9A-Fa-f]+)")
_IDENT_RE = re.compile(r"\b(?:identification|id)\s*[=:]\s*(\d+|none|header)\b", re.IGNORECASE)
_OFFSET_RE = re.compile(r"\boffset\s*[=:]\s*(\d+)\b", re.IGNORECASE)
_STATUS_RE = re.compile(r"\bstatus\s*[=:]\s*([A-Za-z-]+\(\d+\)|\d+)")


@dataclass(frozen=True)
class Located:
    """One PEStatus entry to place: identification ``None`` is the Profile header."""

    identification: int | None
    offset: int
    label: str


def _compact_hex(text: str) -> str:
    return re.sub(r"[\s:]", "", text.strip()).removeprefix("0x").removeprefix("0X")


def _read_profile_file(path: Path) -> bytes:
    raw = path.read_bytes()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw
    compact = _compact_hex(text)
    if len(compact) > 0 and len(compact) % 2 == 0 and _HEX_RE.match(compact):
        return bytes.fromhex(compact)
    return raw


def _hex_bytes(text: str) -> bytes | None:
    compact = _compact_hex(text)
    if len(compact) == 0 or len(compact) % 2 != 0 or not _HEX_RE.match(compact):
        return None
    return bytes.fromhex(compact)


def _ident_value(text: str) -> int | None:
    if text.lower() in ("none", "header"):
        return None
    return int(text)


def _entries_from_octets(octets: bytes) -> tuple[list[Located], str]:
    decoded = decode_sima_response(octets)
    semantic = decoded.get("semantic")
    statuses = semantic.get("pe_status") if isinstance(semantic, dict) else None
    located: list[Located] = []
    for entry in statuses if isinstance(statuses, list) else []:
        offset = entry.get("offset") if isinstance(entry, dict) else None
        if isinstance(offset, bool) or not isinstance(offset, int):
            continue
        label = f"{entry.get('status_name', '')}({entry.get('status')})"
        located.append(Located(entry.get("identification"), offset, label))
    summary = str(decoded.get("summary") or decoded.get("error") or "")
    if len(located) == 0:
        raise ValueError(f"the answer carries no PEStatus offset ({summary or 'not an EUICCResponse'})")
    return located, summary


def entries_from_answer(text: str) -> tuple[list[Located], str]:
    """PEStatus entries from the card's answer text, and the decoded summary.

    Read in this order: a ``simaResponse=<hex>`` field, two numbers
    (``<id> <offset>``, ``header`` for the Profile header), named
    ``identification=`` / ``offset=`` fields, then the text as hex. Raises
    ``ValueError`` when the text names no offset.
    """
    found = _SIMA_FIELD_RE.search(text)
    if found is not None and len(found.group(1)) % 2 == 0:
        return _entries_from_octets(bytes.fromhex(found.group(1)))
    numbers = text.split()
    if len(numbers) == 2 and all(re.fullmatch(r"\d+|none|header", n, re.IGNORECASE) for n in numbers):
        return [Located(_ident_value(numbers[0]), int(numbers[1]), "status not given")], ""
    offset_match = _OFFSET_RE.search(text)
    if offset_match is not None:
        ident_match = _IDENT_RE.search(text)
        status_match = _STATUS_RE.search(text)
        label = status_match.group(1) if status_match is not None else "status not given"
        identification = _ident_value(ident_match.group(1)) if ident_match is not None else None
        return [Located(identification, int(offset_match.group(1)), label)], ""
    octets = _hex_bytes(text)
    if octets is not None:
        return _entries_from_octets(octets)
    raise ValueError("no EUICCResponse, simaResponse=, identification/offset or '<id> <offset>' in the answer")


def _innermost(outline: PeOutline, offset: int) -> tuple[PeSpan | None, PeSpan | None]:
    ending = [span for span in outline.spans if span.end == offset]
    holding = [span for span in outline.spans if span.start <= offset < span.end]
    end_span = max(ending, key=lambda span: span.depth) if ending else None
    hold_span = max(holding, key=lambda span: span.depth) if holding else None
    return end_span, hold_span


def _header_end(outline: PeOutline) -> int:
    firsts = [span for span in outline.spans if span.depth == 1]
    return min(firsts, key=lambda span: span.start).end if firsts else 0


def _octets_line(package: bytes, outline: PeOutline, span: PeSpan, role: str) -> str:
    shared_path = span.path.endswith("filePath")
    if outline.pe_type in _MASKED_PE_TYPES and span.start >= _header_end(outline) and not shared_path:
        return f"    {role} octets: masked (PIN / PUK value)"
    start = outline.package_start + span.start
    data = package[start:outline.package_start + span.end]
    shown = data[:MAX_SHOWN_OCTETS].hex().upper()
    more = f" ... ({len(data)} octets)" if len(data) > MAX_SHOWN_OCTETS else ""
    return f"    {role} octets: {shown}{more}"


def _value_start(outline: PeOutline) -> int:
    firsts = [span.start for span in outline.spans if span.depth == 1]
    return min(firsts) if firsts else 0


def describe(package: bytes, outlines: list[PeOutline], entry: Located) -> list[str]:
    """Lines naming the element ``entry`` points at, read in both offset frames."""
    lines = describe_pe_status_location(outlines, entry.identification, entry.offset)
    outline = next((item for item in outlines if item.identification == entry.identification), None)
    if outline is None or len(lines) < 2:
        return lines
    header, body = lines[:2], lines[2:]
    out = [header[0], f"  status={entry.label} offset={entry.offset} of {outline.length}"]
    out.append("  counted from the PE's first byte (its tag):")
    out.extend(f"  {line}" for line in body)
    end_span, hold_span = _innermost(outline, entry.offset)
    for span, role in ((end_span, "endsAt"), (hold_span, "at")):
        if span is not None:
            out.append(_octets_line(package, outline, span, role))
    shift = _value_start(outline)
    shifted = entry.offset + shift
    if shift > 0 and shifted <= outline.length:
        out.append(f"  counted from the PE's value (offset + {shift}, the PE's tag and length):")
        again = describe_pe_status_location(outlines, entry.identification, shifted)
        out.extend(f"  {line}" for line in again[2:])
        end_span, hold_span = _innermost(outline, shifted)
        for span, role in ((end_span, "endsAt"), (hold_span, "at")):
            if span is not None:
                out.append(_octets_line(package, outline, span, role))
    return out


def _clipboard_text() -> str:
    for command in (["wl-paste", "-n"], ["xclip", "-selection", "clipboard", "-o"]):
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=5, check=False)
        except (OSError, subprocess.SubprocessError):
            continue
        if result.returncode == 0 and len(result.stdout.strip()) > 0:
            return result.stdout
    return ""


def _schema() -> Any:
    try:
        from pySim.esim import saip
    except ImportError:
        return None
    return getattr(saip, "asn1", None)


def _is_file(argument: str) -> bool:
    # A pasted package is longer than any file name the system accepts.
    try:
        return Path(argument).expanduser().is_file()
    except (OSError, ValueError):
        return False


def _split_arguments(arguments: Sequence[str]) -> tuple[bytes | None, str, str]:
    """(package, profile label, answer text) from the positional arguments."""
    package: bytes | None = None
    label = ""
    rest: list[str] = []
    for argument in arguments:
        path = Path(argument).expanduser()
        if package is None and _is_file(argument):
            package = _read_profile_file(path)
            label = str(path)
            continue
        if package is None and len(rest) == 0:
            candidate = _hex_bytes(argument)
            if candidate is not None and len(outline_profile_package(candidate)) > 1:
                package = candidate
                label = "<hex>"
                continue
        rest.append(argument)
    return package, label, " ".join(rest)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sima",
        description=(
            "Name the profile package element a card's EUICCResponse (PEStatus offset) points at. "
            "PROFILE: a file (hex text or DER) or the package hex. ANSWER: EUICCResponse or "
            "ProfileInstallationResult hex, a log line with simaResponse=<hex> (quote it), "
            "'identification=7 offset=17', or '7 17'. No ANSWER: stdin when piped, else the clipboard."
        ),
    )
    parser.add_argument("items", nargs="*", metavar="PROFILE|ANSWER")
    options = parser.parse_args(argv)
    package, label, answer = _split_arguments(options.items)
    source = ""
    if len(answer.strip()) == 0:
        if not sys.stdin.isatty():
            answer, source = sys.stdin.read(), "stdin"
        elif os.environ.get("SIMA_NO_CLIPBOARD") is None:
            answer, source = _clipboard_text(), "the clipboard"
    if len(answer.strip()) == 0:
        parser.print_usage(sys.stderr)
        print("sima: no card answer given (argument, stdin or clipboard)", file=sys.stderr)
        return 2
    try:
        entries, summary = entries_from_answer(answer)
    except ValueError as exc:
        print(f"sima: {exc}" + (f" (read from {source})" if source else ""), file=sys.stderr)
        return 1
    if source:
        print(f"answer read from {source}")
    if summary:
        print(f"EUICCResponse: {summary}")
    if package is None:
        for entry in entries:
            who = "Profile header" if entry.identification is None else f"PE identification {entry.identification}"
            print(f"{who}: status={entry.label} offset={entry.offset} (give the profile to locate it)")
        return 0
    outlines = outline_profile_package(package, _schema())
    if len(outlines) == 0:
        print(
            f"sima: {label} is not an unprotected profile package "
            "(a bound BF36 package, a .varder or ASN.1 value notation is not read)",
            file=sys.stderr,
        )
        return 1
    print(f"profile: {label}, {len(package)} octets, {len(outlines)} PEs")
    for entry in entries:
        for line in describe(package, outlines, entry):
            print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
