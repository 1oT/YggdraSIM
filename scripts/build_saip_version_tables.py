# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Generate the per-version SAIP grammar and template tables.

Reads every TCA / SIMalliance Profile Package specification the library
holds (``docs/tel-docs/converted/<slug>/`` and the ASN.1 module beside it
under ``docs/tel-docs/converted/_assets/<slug>/``) and writes
``Tools/ProfilePackage/saip_version_tables.py``, which is tracked and
packaged because ``docs/`` is not.

Per version the table carries the PE-Header version pair the module
prescribes, the ProfileElement alternatives, every type of the module
(constructed types with their members, named bits, aliases), the template
OIDs the text defines and the clause numbers the checker cites. A type
identical across versions is stored once with the versions it holds for.

asn1tools does not parse a SEQUENCE OF value (SequenceOfValue, ITU-T X.680
(02/2021) §26), so the script rewrites the two places the modules write one
before parsing (evidence: ``upstream_patches/eerimoq-asn1tools-sequence-of-value/``):

* a SEQUENCE OF member's ``DEFAULT { ... }`` value list: the DEFAULT clause
  is dropped before parsing and its hex values are recorded as the member's
  default;
* the example values of type ProfileElement at the end of the 2.x and 3.1
  modules: cut, after checking that no type is defined behind them.

Run after adding a version to the library:

    python scripts/build_saip_version_tables.py
    python scripts/build_saip_version_tables.py --check   # exit 1 when stale
"""

from __future__ import annotations

import argparse
import hashlib
import pprint
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
LIBRARY = REPO_ROOT / "docs" / "tel-docs" / "converted"
OUTPUT_PATH = REPO_ROOT / "Tools" / "ProfilePackage" / "saip_version_tables.py"

# Document version -> library folder, in publication order. TCA SAIP
# v3.4.1 §16 (Annex H) lists V1.0, V1.01, V2.0, V2.1, V2.2, V2.3, V3.0,
# V3.1, V3.2, V3.3, V3.3.1, V3.4 and V3.4.1; a point release stands for
# the release it corrects, and V3.0 is withdrawn (no text to read).
DOCUMENTS: tuple[tuple[str, str], ...] = (
    ("1.0.1", "Profile_interoperability_technical_specification_V1.0.1"),
    ("2.0", "Profile_interoperability_technical_specification_V2.0"),
    ("2.1", "Profile_interoperability_technical_specification_V2.1"),
    ("2.2", "Profile_interoperability_technical_specification_V2.2"),
    ("2.3.1", "eUICC_Profile_Package_Interoperable_Format_Technical_Specification_v2.3.1"),
    ("3.1", "Profile_interoperability_technical_specification_V3.1"),
    ("3.2", "Profile_interoperability_technical_specification_V3.2"),
    ("3.3.1", "Profile_interoperability_technical_specification_V3.3.1"),
    ("3.4.1", "Profile_interoperability_technical_specification_V3.4.1"),
)

# Headings the checker cites, found by title in each document.
CLAUSE_TITLES: dict[str, tuple[str, ...]] = {
    "asn1_module": ("ASN.1 Module",),
    "profile_header": ("Profile header",),
    "file_system_templates": ("File system templates",),
}

_TEMPLATE_OID_RE = re.compile(r"\b2\.23\.143\.1\.2\.\d+(?:\.\d+)?\b")
_SET_TO_RE = r"{name}\s+UInt8\s*,\s*--\s*set to (\d+) for this version"


def _module_path(slug: str) -> Path:
    found = sorted((LIBRARY / "_assets" / slug).glob("*.asn"))
    if len(found) != 1:
        raise SystemExit(f"{slug}: expected one ASN.1 module under _assets, found {len(found)}")
    return found[0]


def _module_text(path: Path) -> str:
    raw = path.read_bytes().decode("utf-8", "replace")
    # The 2.1 module ends its lines with CR LF NEL.
    return raw.replace("\r", "").replace("\u0085", "\n")


def _strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"--.*?(?:--|$)", "", text, flags=re.M)


def _parseable(text: str) -> tuple[str, dict[str, tuple[str, ...]]]:
    """The module text asn1tools can parse, plus the dropped SEQUENCE OF defaults by member."""

    text = _strip_comments(text)
    example = re.search(r"^\s*[a-z][\w-]*\s+ProfileElement\s*::=", text, re.M)
    if example:
        if re.search(r"^\s*[A-Z][\w-]*\s*::=", text[example.start():], re.M):
            raise SystemExit("a type is defined after the ProfileElement example values")
        text = text[: example.start()] + "\nEND\n"
    dropped: dict[str, tuple[str, ...]] = {}

    def drop(match: re.Match[str]) -> str:
        start = max(text.rfind(",", 0, match.start()), text.rfind("{", 0, match.start()))
        member = text[start + 1 : match.start()]
        if not re.search(r"\bOF\b", member):
            return match.group(0)
        items = re.findall(r"'([0-9A-Fa-f]*)'H", match.group(0))
        if len(items) != match.group(0).count(",") + 1:
            raise SystemExit(f"default of '{member.split()[0]}' is not a list of hex values")
        dropped[member.split()[0]] = tuple(item.upper() for item in items)
        return ""

    text = re.sub(r"DEFAULT\s*\{[^{}]*\}", drop, text)
    return text, dropped


def _header_pair(text: str, slug: str) -> tuple[int, int]:
    values = []
    for name in ("major-version", "minor-version"):
        match = re.search(_SET_TO_RE.format(name=re.escape(name)), text)
        if match is None:
            raise SystemExit(f"{slug}: no '{name} ... set to N' comment in the module")
        values.append(int(match.group(1)))
    return values[0], values[1]


def _default(member: dict[str, Any], dropped: dict[str, tuple[str, ...]]) -> Any:
    """A member's DEFAULT as the checker compares it: hex text, an integer, a hex tuple."""

    if member["name"] in dropped and member["type"] in ("SEQUENCE OF", "SET OF"):
        return dropped[member["name"]]
    if "default" not in member:
        return None
    value = member["default"]
    if isinstance(value, str) and value.startswith("0x"):
        return value[2:].upper()
    if isinstance(value, (bool, int, str)):
        return value
    raise SystemExit(f"default of '{member['name']}' has no comparable form: {value!r}")


def _normalise(
    name: str, node: dict[str, Any], out: dict[str, tuple], defaults: dict[str, tuple[str, ...]]
) -> str:
    """Store ``node`` under ``name`` (inline children get dotted names); return its reference."""

    kind = node["type"]
    if kind in ("SEQUENCE", "SET", "CHOICE"):
        members = []
        for member in node.get("members") or []:
            if not isinstance(member, dict):
                continue
            child = f"{name}.{member['name']}"
            ref = _normalise(child, member, out, defaults)
            default = _default(member, defaults)
            optional = bool(member.get("optional") or default is not None)
            members.append((member["name"], ref, optional, default))
        out[name] = (kind, tuple(members))
        return name
    if kind in ("SEQUENCE OF", "SET OF"):
        element = _normalise(f"{name}[]", node["element"], out, defaults)
        out[name] = (kind, element)
        return name
    if kind == "BIT STRING" and node.get("named-bits"):
        bits = tuple((str(bit), int(pos)) for bit, pos in node["named-bits"])
        out[name] = ("BIT STRING", bits)
        return name
    if kind == "ENUMERATED":
        values = tuple(str(value[0] if isinstance(value, (list, tuple)) else value)
                       for value in node.get("values") or [] if value is not None)
        out[name] = ("ENUMERATED", values)
        return name
    return kind


def module_types(raw: str, label: str) -> tuple[dict[str, tuple], dict[str, tuple[str, ...]]]:
    """The normalised types of one module text, plus the dropped SEQUENCE OF defaults."""

    import asn1tools

    text, dropped = _parseable(raw)
    parsed = asn1tools.parse_string(text)
    if len(parsed) != 1:
        raise SystemExit(f"{label}: expected one module, found {len(parsed)}")
    module = next(iter(parsed.values()))
    types: dict[str, tuple] = {}
    for name, node in module["types"].items():
        ref = _normalise(name, node, types, dropped)
        if ref != name:
            types[name] = ("ALIAS", ref)
    return types, dropped


def decoder_renames(tca_types: dict[str, tuple]) -> dict[tuple[str, str], str]:
    """Members pySim's SAIP module names differently from the TCA module it copies.

    Names do not travel in DER, so a member at the same position of the same
    type is the same member; the checker reads pySim's decoded names through
    this map. Compared against the TCA v3.3.1 module, the one pySim carries.
    """

    import pySim

    path = Path(pySim.__file__).parent / "esim" / "asn1" / "saip" / "PE_Definitions-3.3.1.asn"
    pysim_types, _dropped = module_types(_module_text(path), "pySim")
    renames: dict[tuple[str, str], str] = {}
    for name, spec in pysim_types.items():
        theirs = tca_types.get(name)
        if theirs is None or spec[0] not in ("SEQUENCE", "SET", "CHOICE"):
            continue
        if theirs[0] != spec[0] or len(theirs[1]) != len(spec[1]):
            raise SystemExit(f"pySim's {name} differs from TCA v3.3.1 beyond names")
        for ours, tca in zip(spec[1], theirs[1]):
            if ours[0] != tca[0]:
                renames[(name, ours[0])] = tca[0]
    return renames


def _parse_module(slug: str) -> dict[str, Any]:
    path = _module_path(slug)
    raw = _module_text(path)
    types, dropped = module_types(raw, slug)
    for member, value in dropped.items():
        if not any(
            kind in ("SEQUENCE", "SET") and any(m[0] == member and m[3] == value for m in body)
            for kind, body in types.values()
        ):
            raise SystemExit(f"{slug}: dropped DEFAULT of '{member}' is in no member")
    profile_element = types.get("ProfileElement")
    if not profile_element or profile_element[0] != "CHOICE":
        raise SystemExit(f"{slug}: no ProfileElement CHOICE")
    return {
        "module_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "header": _header_pair(raw, slug),
        "profile_elements": tuple(member[0] for member in profile_element[1]),
        "types": types,
    }


def _template_oids(slug: str) -> tuple[str, ...]:
    oids: set[str] = set()
    for page in sorted((LIBRARY / slug / "pages").glob("page-*.md")):
        oids.update(_TEMPLATE_OID_RE.findall(page.read_text(encoding="utf-8")))
    return tuple(sorted(oids, key=lambda oid: tuple(int(part) for part in oid.split("."))))


def _clauses(slug: str) -> dict[str, str]:
    sys.path.insert(0, str(REPO_ROOT))
    from Tools.YggdraMCP.server import _library_headings

    headings = _library_headings(slug)
    found: dict[str, str] = {}
    for key, titles in CLAUSE_TITLES.items():
        for clause, title, _page in headings:
            if title.strip().lower() in {t.lower() for t in titles}:
                found[key] = clause
                break
        else:
            raise SystemExit(f"{slug}: no heading titled {titles[0]!r}")
    return found


def build() -> str:
    versions: list[dict[str, Any]] = []
    type_versions: dict[str, list[tuple[list[str], tuple]]] = {}
    renames: dict[tuple[str, str], str] = {}
    for document, slug in DOCUMENTS:
        module = _parse_module(slug)
        if document == "3.3.1":
            renames = decoder_renames(module["types"])
        versions.append({
            "document": document,
            "slug": slug,
            "header": module["header"],
            "module_sha256": module["module_sha256"],
            "clauses": _clauses(slug),
            "profile_elements": module["profile_elements"],
            "template_oids": _template_oids(slug),
        })
        for name, spec in module["types"].items():
            entries = type_versions.setdefault(name, [])
            for held, existing in entries:
                if existing == spec:
                    held.append(document)
                    break
            else:
                entries.append(([document], spec))
    types = {
        name: tuple((tuple(held), spec) for held, spec in entries)
        for name, entries in sorted(type_versions.items())
    }
    header = (
        "# SPDX-License-Identifier: GPL-3.0-or-later\n"
        "# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.\n"
        "\n"
        '"""TCA SAIP grammar and template tables, one entry per published version.\n'
        "\n"
        "Generated by ``scripts/build_saip_version_tables.py`` from the ASN.1\n"
        "modules and texts in the specification library; do not edit by hand.\n"
        "``VERSIONS`` is in publication order. ``TYPES`` maps a type name (an\n"
        "inline type is named ``<parent>.<member>``, a SEQUENCE OF element\n"
        "``<parent>[]``) to ``((documents...), spec)`` pairs, where spec is\n"
        "``(kind, members)`` for SEQUENCE / SET / CHOICE with ``(name, type,\n"
        "optional, default)`` members (default: None, hex text, an integer or a\n"
        "tuple of hex texts), ``(kind, element)`` for SEQUENCE OF / SET OF,\n"
        "``('BIT STRING', ((bit, position), ...))``, ``('ENUMERATED', values)``\n"
        "or ``('ALIAS', type)``. A type name absent from ``TYPES`` is a\n"
        "built-in or imported leaf. ``DECODER_RENAMES`` maps a member name\n"
        "pySim's module uses to the name the TCA module gives it.\n"
        '"""\n'
        "\n"
        "from __future__ import annotations\n"
        "\n"
    )
    body = (
        "VERSIONS = " + pprint.pformat(tuple(versions), width=96, sort_dicts=False) + "\n\n"
        "TYPES = " + pprint.pformat(types, width=96, sort_dicts=True) + "\n\n"
        "# pySim's decoded member name -> the TCA name, per type (scripts/build_saip_version_tables.py\n"
        "# decoder_renames).\n"
        "DECODER_RENAMES = " + pprint.pformat(renames, width=96, sort_dicts=True) + "\n"
    )
    return header + body


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="exit 1 when the table is stale")
    args = parser.parse_args(argv)
    text = build()
    if args.check:
        current = OUTPUT_PATH.read_text(encoding="utf-8") if OUTPUT_PATH.exists() else ""
        if current != text:
            print(f"{OUTPUT_PATH.relative_to(REPO_ROOT)} is stale; run without --check")
            return 1
        print("up to date")
        return 0
    OUTPUT_PATH.write_text(text, encoding="utf-8")
    print(f"wrote {OUTPUT_PATH.relative_to(REPO_ROOT)} ({len(text.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
