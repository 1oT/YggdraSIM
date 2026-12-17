# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""TCA SAIP versions: which document a PE-Header version pair names, and what that version defines.

The PE-Header carries ``major-version`` / ``minor-version``. Every version
from TCA SAIP v1.0.1 to v3.4.1 (§8.2 in each) has the eUICC check the major
version only and reject a profile whose major version it does not support;
the minor version is informative, and elements a version does not define
are ignored by an eUICC of that version. So an element a later major version
introduces is a profile an eUICC of the declared major version cannot take,
and one a later minor version introduces is ignored by an eUICC that
implements only the declared minor.

The grammar each version defines is ``saip_version_tables`` (generated from
the library by ``scripts/build_saip_version_tables.py``). ``check_document``
walks a decoded profile (pySim's decoded values, or the JSON form the
codec writes) against the grammar of the version its header names.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from Tools.ProfilePackage.saip_version_tables import DECODER_RENAMES, TYPES, VERSIONS

# TCA SAIP v3.4.1 §16 (Annex H) lists V3.0 (12/05/2021); its text is not
# published any more, so a 3.0 header has no grammar to be checked against.
WITHDRAWN: dict[tuple[int, int], str] = {
    (3, 0): "TCA SAIP v3.0 (12/05/2021) is withdrawn; its text is not available",
}

_TEMPLATE_ARC = "2.23.143.1.2."


@dataclass(frozen=True)
class SaipDocument:
    """One published TCA SAIP document and the header version pair it prescribes."""

    document: str
    slug: str
    header: tuple[int, int]
    clauses: dict[str, str]
    profile_elements: tuple[str, ...]
    template_oids: frozenset[str]

    @property
    def label(self) -> str:
        return f"TCA SAIP v{self.document}"

    def cite(self, clause_key: str) -> str:
        return f"{self.label} §{self.clauses[clause_key]}"


DOCUMENTS: tuple[SaipDocument, ...] = tuple(
    SaipDocument(
        document=entry["document"],
        slug=entry["slug"],
        header=tuple(entry["header"]),
        clauses=dict(entry["clauses"]),
        profile_elements=tuple(entry["profile_elements"]),
        template_oids=frozenset(entry["template_oids"]),
    )
    for entry in VERSIONS
)
_ORDER = {doc.document: index for index, doc in enumerate(DOCUMENTS)}


@dataclass(frozen=True)
class HeaderVersion:
    """What a PE-Header version pair resolves to.

    ``documents`` lists every document that prescribes the pair, oldest
    first (3.3 is prescribed by both v3.3.1 and v3.4.1); the grammar
    checked is the oldest of them, and an element only a newer one of them
    defines is reported as ignored by an eUICC built to the older one.
    """

    major: int
    minor: int
    documents: tuple[SaipDocument, ...]
    withdrawn: str = ""

    @property
    def text(self) -> str:
        return f"{self.major}.{self.minor}"

    @property
    def grammar(self) -> SaipDocument | None:
        return self.documents[0] if self.documents else None

    @property
    def known_major(self) -> bool:
        return any(doc.header[0] == self.major for doc in DOCUMENTS) or any(
            pair[0] == self.major for pair in WITHDRAWN
        )


def resolve_header_version(major: int, minor: int) -> HeaderVersion:
    documents = tuple(doc for doc in DOCUMENTS if doc.header == (major, minor))
    return HeaderVersion(major, minor, documents, WITHDRAWN.get((major, minor), ""))


def published_pairs() -> tuple[tuple[int, int], ...]:
    pairs: list[tuple[int, int]] = []
    for doc in DOCUMENTS:
        if doc.header not in pairs:
            pairs.append(doc.header)
    return tuple(pairs)


def _spec(type_name: str, document: str) -> tuple | None:
    for held, spec in TYPES.get(type_name, ()):
        if document in held:
            return spec
    return None


def _resolve_alias(type_name: str, document: str) -> tuple[str, tuple | None]:
    seen: set[str] = set()
    spec = _spec(type_name, document)
    while spec is not None and spec[0] == "ALIAS" and type_name not in seen:
        seen.add(type_name)
        type_name = spec[1]
        spec = _spec(type_name, document)
    return type_name, spec


def _member(spec: tuple, name: str) -> tuple | None:
    for member in spec[1]:
        if member[0] == name:
            return member
    return None


def _member_type(spec: tuple, name: str) -> str | None:
    member = _member(spec, name)
    return member[1] if member else None


def _comparable(value: Any) -> Any:
    """A decoded value in the form the table keeps defaults in (hex text, integer, hex tuple)."""

    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex().upper()
    if isinstance(value, dict) and len(value) <= 2:
        for key in ("hex", "__ygg_saip_bytes__"):
            if isinstance(value.get(key), str):
                return value[key].upper()
    if isinstance(value, str):
        return value.upper()
    if isinstance(value, list):
        return tuple(_comparable(item) for item in value)
    return value


def _default_of(document: str, steps: tuple[str, ...]) -> Any:
    """The DEFAULT ``document`` gives the member ``steps`` ends in, or None."""

    current = "ProfileElement"
    for index, step in enumerate(steps):
        current, spec = _resolve_alias(current, document)
        if spec is None:
            return None
        if step == "[]":
            if spec[0] not in ("SEQUENCE OF", "SET OF"):
                return None
            current = spec[1]
            continue
        member = _member(spec, step) if spec[0] in ("SEQUENCE", "SET", "CHOICE") else None
        if member is None:
            return None
        if index == len(steps) - 1:
            return member[3]
        current = member[1]
    return None


def _defines(document: str, steps: tuple[str, ...]) -> bool:
    """Whether ``document``'s grammar reaches the element named by ``steps``.

    ``steps`` starts at a ProfileElement alternative; ``[]`` steps into a
    SEQUENCE OF element.
    """

    current = "ProfileElement"
    for step in steps:
        current, spec = _resolve_alias(current, document)
        if spec is None:
            return False
        kind = spec[0]
        if step == "[]":
            if kind not in ("SEQUENCE OF", "SET OF"):
                return False
            current = spec[1]
        else:
            if kind not in ("SEQUENCE", "SET", "CHOICE"):
                return False
            member = _member_type(spec, step)
            if member is None:
                return False
            current = member
    return True


def documents_defining(steps: tuple[str, ...]) -> tuple[SaipDocument, ...]:
    return tuple(doc for doc in DOCUMENTS if _defines(doc.document, steps))


@dataclass(frozen=True)
class VersionFinding:
    """An element of the profile the declared version does not define.

    ``kind``: ``newer_major`` (first defined by a later major version),
    ``newer_minor`` (a later minor version of the declared major),
    ``newer_text`` (defined by the newest text that prescribes the same pair
    but not by an older one that does), ``removed`` (only earlier versions
    define it) or ``undefined`` (no version does). ``template`` marks a
    template OID rather than a grammar element. The one named BIT STRING of
    the modules (UICCCapability, from v3.2) is no member of any PE, so no
    bit is checked.
    """

    kind: str
    path: str
    element: str
    declared: HeaderVersion
    defined_in: tuple[SaipDocument, ...]
    template: bool = False

    @property
    def first(self) -> SaipDocument | None:
        return self.defined_in[0] if self.defined_in else None


def _classify(declared: HeaderVersion, defined_in: tuple[SaipDocument, ...]) -> str:
    if not defined_in:
        return "undefined"
    if any(doc in declared.documents for doc in defined_in):
        return "newer_text"
    newest_declared = _ORDER[declared.documents[-1].document]
    later = [doc for doc in defined_in if _ORDER[doc.document] > newest_declared]
    if later:
        return "newer_major" if later[0].header[0] > declared.major else "newer_minor"
    return "removed"


def _as_choice(value: Any) -> tuple[str, Any] | None:
    if isinstance(value, tuple) and len(value) == 2 and isinstance(value[0], str):
        return value[0], value[1]
    if isinstance(value, dict) and len(value) == 1:
        for key in ("@", "__ygg_saip_tuple__", "tuple"):
            parts = value.get(key)
            if isinstance(parts, list) and len(parts) == 2 and isinstance(parts[0], str):
                return parts[0], parts[1]
    return None


def _oid_text(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()
    return ""


@dataclass
class _Walk:
    declared: HeaderVersion
    findings: list[VersionFinding] = field(default_factory=list)

    def report(self, path: str, element: str, steps: tuple[str, ...], template: bool = False) -> None:
        defined_in = documents_defining(steps) if not template else _documents_with_template(element)
        kind = _classify(self.declared, defined_in)
        self.findings.append(
            VersionFinding(kind, path, element, self.declared, defined_in, template)
        )

    def decoder_default(self, value: Any, steps: tuple[str, ...]) -> bool:
        """Whether ``value`` is the DEFAULT of the version that introduces the member.

        The decoder fills an absent DEFAULT member in, and DER leaves a
        member out when it holds its default (ITU-T X.690 (02/2021) §11.5),
        so such a value says nothing about what the profile carries.
        """
        for doc in documents_defining(steps):
            default = _default_of(doc.document, steps)
            if default is not None:
                return _comparable(value) == default
        return False

    def template_oid(self, path: str, value: Any) -> None:
        oid = _oid_text(value)
        if not oid.startswith(_TEMPLATE_ARC):
            return
        if oid in self.declared.grammar.template_oids:
            return
        self.report(path, oid, (), template=True)

    def walk(self, value: Any, type_name: str, path: str, steps: tuple[str, ...]) -> None:
        document = self.declared.grammar.document
        type_name, spec = _resolve_alias(type_name, document)
        if spec is None:
            # Template OIDs: a file system PE's templateID and the header's
            # eUICC-Mandatory-GFSTEList entries.
            if type_name == "OBJECT IDENTIFIER" and (
                steps[-1:] == ("templateID",) or steps[-2:] == ("eUICC-Mandatory-GFSTEList", "[]")
            ):
                self.template_oid(path, value)
            return
        kind = spec[0]
        if kind in ("SEQUENCE", "SET"):
            if not isinstance(value, dict) or _as_choice(value) is not None:
                return
            for key, item in value.items():
                name = DECODER_RENAMES.get((type_name, str(key)), str(key))
                member = _member_type(spec, name)
                child_path = f"{path}.{key}"
                if member is None:
                    if not self.decoder_default(item, steps + (name,)):
                        self.report(child_path, name, steps + (name,))
                    continue
                self.walk(item, member, child_path, steps + (name,))
        elif kind == "CHOICE":
            choice = _as_choice(value)
            if choice is None:
                return
            name, item = choice
            name = DECODER_RENAMES.get((type_name, name), name)
            member = _member_type(spec, name)
            child_path = f"{path}.{name}"
            if member is None:
                self.report(child_path, name, steps + (name,))
                return
            self.walk(item, member, child_path, steps + (name,))
        elif kind in ("SEQUENCE OF", "SET OF"):
            if not isinstance(value, list):
                return
            for index, item in enumerate(value):
                self.walk(item, spec[1], f"{path}[{index}]", steps + ("[]",))


def _documents_with_template(oid: str) -> tuple[SaipDocument, ...]:
    return tuple(doc for doc in DOCUMENTS if oid in doc.template_oids)


def base_section_type(section_key: str) -> str:
    head, _sep, tail = str(section_key).rpartition("_")
    if head and tail.isdigit():
        return head
    return str(section_key)


def check_sections(sections: dict[str, Any], declared: HeaderVersion) -> list[VersionFinding]:
    """Every element of ``sections`` the declared version's grammar does not define."""

    if declared.grammar is None:
        return []
    walker = _Walk(declared)
    document = declared.grammar.document
    profile_element = _spec("ProfileElement", document)
    for section_key, value in sections.items():
        pe_type = base_section_type(section_key)
        member = _member_type(profile_element, pe_type)
        if member is None:
            walker.report(str(section_key), pe_type, (pe_type,))
            continue
        walker.walk(value, member, str(section_key), (pe_type,))
    return walker.findings


def header_version(sections: dict[str, Any]) -> HeaderVersion | None:
    header = sections.get("header") if isinstance(sections, dict) else None
    if not isinstance(header, dict):
        return None
    major = header.get("major-version")
    minor = header.get("minor-version")
    if not isinstance(major, int) or not isinstance(minor, int):
        return None
    return resolve_header_version(major, minor)
