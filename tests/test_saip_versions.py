# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""SAIP version registry, per-version grammar tables and the version lint.

The tables are generated from the library (scripts/build_saip_version_tables.py);
the drift test runs only where the library is present. The grammar facts below
were read from the modules: TCA SAIP v2.0 adds connectivityParameters to the
header, v2.2 PE-EAP and eUICC-Mandatory-AIDs, v2.3.1 PE-DF-5GS / PE-DF-SAIP,
v3.1 ProprietaryInfo.fileDetails and the second template versions, v3.3.1
PE-DF-SNPN / PE-DF-5GPROSE / PE-IoT / PE-OPT-IoT and iotOptions, v3.4.1
PE-SSIM and PE-SSIM-EAPTLSParameters in place of rfu1.
"""

from __future__ import annotations

import copy
import importlib.util
import re
import unittest
from pathlib import Path

from Tools.ProfilePackage import saip_versions as versions
from Tools.ProfilePackage.lint_engine import SaipProfileLinter
from Tools.ProfilePackage.saip_version_tables import DECODER_RENAMES, TYPES

_REPO = Path(__file__).resolve().parents[1]
_GENERATOR = _REPO / "scripts" / "build_saip_version_tables.py"
_LIBRARY = _REPO / "docs" / "tel-docs" / "converted"
_REFERENCE = _REPO / "Tools" / "ProfilePackage" / "profile" / "reference_test_profile.txt"


def _generator():
    spec = importlib.util.spec_from_file_location("build_saip_version_tables", _GENERATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _reference_sections() -> dict:
    import pySim.esim.saip as saip

    from Tools.ProfilePackage.saip_json_codec import build_decoded_document_from_sequence

    der = bytes.fromhex(re.sub(r"[^0-9A-Fa-f]", "", _REFERENCE.read_text(encoding="utf-8")))
    pes = saip.ProfileElementSequence.from_der(der)
    return build_decoded_document_from_sequence(pes)["sections"]


def _with_header(sections: dict, major: int, minor: int) -> dict:
    copied = dict(sections)
    header = dict(copied["header"])
    header["major-version"] = major
    header["minor-version"] = minor
    copied["header"] = header
    return copied


def _lint(sections: dict) -> list:
    report = SaipProfileLinter().lint_decoded_document(
        {"sections": sections}, "test", check_return_code=0, emit_missing_check_finding=False
    )
    return report.findings


class RegistryTests(unittest.TestCase):
    def test_header_pairs_follow_the_modules(self) -> None:
        # Each module's "set to N for this version" comment; v3.4.1 still writes 3.3.
        self.assertEqual(
            [(doc.document, doc.header) for doc in versions.DOCUMENTS],
            [
                ("1.0.1", (1, 0)), ("2.0", (2, 0)), ("2.1", (2, 1)), ("2.2", (2, 2)),
                ("2.3.1", (2, 3)), ("3.1", (3, 1)), ("3.2", (3, 2)), ("3.3.1", (3, 3)),
                ("3.4.1", (3, 3)),
            ],
        )

    def test_three_three_names_two_texts_and_checks_the_older(self) -> None:
        declared = versions.resolve_header_version(3, 3)
        self.assertEqual([doc.document for doc in declared.documents], ["3.3.1", "3.4.1"])
        self.assertEqual(declared.grammar.document, "3.3.1")

    def test_withdrawn_and_unprescribed_pairs(self) -> None:
        withdrawn = versions.resolve_header_version(3, 0)
        self.assertIsNone(withdrawn.grammar)
        self.assertTrue(withdrawn.withdrawn)
        for major, minor, known in ((3, 4, True), (2, 9, True), (4, 0, False), (0, 1, False)):
            declared = versions.resolve_header_version(major, minor)
            self.assertIsNone(declared.grammar)
            self.assertEqual(declared.known_major, known, (major, minor))

    def test_every_document_cites_its_own_clauses(self) -> None:
        for doc in versions.DOCUMENTS:
            self.assertEqual(
                doc.clauses,
                {"asn1_module": "7.3", "profile_header": "8.2", "file_system_templates": "8.3.1"},
                doc.document,
            )


class GrammarTableTests(unittest.TestCase):
    def _first(self, *steps: str) -> str:
        found = versions.documents_defining(tuple(steps))
        return found[0].document if found else ""

    def test_profile_elements_by_version(self) -> None:
        added = {}
        previous: tuple[str, ...] = ()
        for doc in versions.DOCUMENTS:
            new = [pe for pe in doc.profile_elements if pe not in previous]
            if previous and new:
                added[doc.document] = new
            previous = doc.profile_elements
        self.assertEqual(
            added,
            {
                "2.2": ["eap"],
                "2.3.1": ["df-5gs", "df-saip"],
                "3.3.1": ["df-snpn", "df-5gprose", "iot", "opt-iot"],
                "3.4.1": ["ssimEapTLSParameters", "ssim"],
            },
        )
        self.assertNotIn("rfu1", versions.DOCUMENTS[-1].profile_elements)

    def test_members_by_version(self) -> None:
        self.assertEqual(self._first("header", "connectivityParameters"), "2.0")
        self.assertEqual(self._first("header", "eUICC-Mandatory-AIDs"), "2.2")
        self.assertEqual(self._first("header", "iotOptions"), "3.3.1")
        self.assertEqual(
            self._first("usim", "ef-imsi", "[]", "fileDescriptor", "proprietaryEFInfo", "fileDetails"),
            "3.1",
        )
        self.assertEqual(self._first("header", "major-version"), "1.0.1")
        self.assertEqual(self._first("header", "no-such-member"), "")

    def test_template_oids_by_version(self) -> None:
        def first(oid: str) -> str:
            return next(doc.document for doc in versions.DOCUMENTS if oid in doc.template_oids)

        self.assertEqual(first("2.23.143.1.2.4"), "1.0.1")
        self.assertEqual(first("2.23.143.1.2.12"), "2.2")
        self.assertEqual(first("2.23.143.1.2.13"), "2.3.1")
        self.assertEqual(first("2.23.143.1.2.4.2"), "3.1")
        self.assertEqual(first("2.23.143.1.2.17"), "3.3.1")
        self.assertEqual(first("2.23.143.1.2.19"), "3.4.1")
        # Later versions keep every template OID an earlier one defines.
        for older, newer in zip(versions.DOCUMENTS, versions.DOCUMENTS[1:]):
            self.assertLessEqual(older.template_oids, newer.template_oids, newer.document)

    def test_pysim_template_oids_are_all_tca_ones(self) -> None:
        from pySim.esim.saip import oid

        known = set().union(*(doc.template_oids for doc in versions.DOCUMENTS))
        pysim = {
            str(value) for value in vars(oid).values()
            if isinstance(value, oid.OID) and str(value).startswith("2.23.143.1.2.")
        }
        self.assertTrue(pysim)
        self.assertLessEqual(pysim, known)

    def test_decoder_renames_match_the_installed_pysim(self) -> None:
        generator = _generator()
        tca = {
            name: spec
            for name, entries in TYPES.items()
            for held, spec in entries
            if "3.3.1" in held
        }
        self.assertEqual(generator.decoder_renames(tca), DECODER_RENAMES)
        self.assertEqual(DECODER_RENAMES, {("KeyObject", "keyComponents"): "keyCompontents"})

    @unittest.skipUnless((_LIBRARY / "_assets").is_dir(), "specification library not present")
    def test_table_is_current_with_the_library(self) -> None:
        generator = _generator()
        current = (_REPO / "Tools" / "ProfilePackage" / "saip_version_tables.py").read_text(
            encoding="utf-8"
        )
        self.assertEqual(generator.build(), current, "run scripts/build_saip_version_tables.py")


class CheckerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sections = _reference_sections()

    def _kinds(self, major: int, minor: int, sections: dict | None = None) -> set:
        declared = versions.resolve_header_version(major, minor)
        return {
            (f.kind, f.element, f.first.document if f.first else "")
            for f in versions.check_sections(sections or self.sections, declared)
        }

    def test_reference_profile_against_each_version(self) -> None:
        # The reference profile declares 2.3 and fits it. The decoder fills
        # absent DEFAULT members in (fileDetails '01' from v3.1,
        # numberOfKeccak 1 from v2.1, macLength 8 from v2.0); those are not
        # profile content and are not reported.
        self.assertEqual(self.sections["header"]["minor-version"], 3)
        self.assertEqual(self._kinds(2, 3), set())
        for minor in (0, 1, 2):
            self.assertEqual(self._kinds(2, minor), {("newer_minor", "get-identity", "2.3.1")})
        self.assertEqual(self._kinds(3, 1), set())
        self.assertEqual(self._kinds(3, 3), set())
        self.assertEqual(
            self._kinds(1, 0),
            {
                ("newer_major", "algoConfiguration", "2.0"),
                ("newer_major", "connectivityParameters", "2.0"),
                ("newer_major", "ef-umpc", "2.0"),
                ("newer_major", "get-identity", "2.3.1"),
                ("newer_major", "instanceAID", "2.0"),
            },
        )

    def test_a_member_holding_a_value_other_than_its_default_is_reported(self) -> None:
        sections = copy.deepcopy(self.sections)
        choices = sections["usim"]["ef-keys"]
        descriptor = next(value for name, value in choices if name == "fileDescriptor")
        self.assertEqual(descriptor["proprietaryEFInfo"]["fileDetails"], b"\x01")
        self.assertEqual(self._kinds(2, 3, sections), set())
        descriptor["proprietaryEFInfo"]["fileDetails"] = b"\x02"
        self.assertEqual(self._kinds(2, 3, sections), {("newer_major", "fileDetails", "3.1")})
        aka = sections["akaParameter"]
        params = aka["algoConfiguration"][1]
        self.assertEqual(params.get("numberOfKeccak", 1), 1)
        params["numberOfKeccak"] = 3
        self.assertIn(("newer_minor", "numberOfKeccak", "2.1"), self._kinds(2, 0, sections))

    def test_json_form_reads_like_the_decoded_one(self) -> None:
        from Tools.ProfilePackage.saip_json_codec import jsonify_document

        jsonified = jsonify_document({"sections": self.sections})["sections"]
        for pair in ((1, 0), (2, 1), (2, 3), (3, 3)):
            declared = versions.resolve_header_version(*pair)
            raw = [(f.kind, f.path) for f in versions.check_sections(self.sections, declared)]
            js = [(f.kind, f.path) for f in versions.check_sections(jsonified, declared)]
            self.assertEqual(raw, js, pair)

    def test_pysim_names_are_read_as_tca_names(self) -> None:
        keys = self.sections["securityDomain"]["keyList"]
        self.assertIn("keyComponents", keys[0])
        self.assertFalse(
            [f for f in versions.check_sections(self.sections, versions.resolve_header_version(3, 1))
             if "keyComponents" in f.path]
        )

    def test_profile_element_and_template_oid(self) -> None:
        self.assertEqual(
            self._kinds(2, 1, {"df-5gs": {}}), {("newer_minor", "df-5gs", "2.3.1")}
        )
        self.assertEqual(self._kinds(1, 0, {"df-5gs": {}}), {("newer_major", "df-5gs", "2.3.1")})
        self.assertEqual(self._kinds(3, 3, {"ssim": {}}), {("newer_text", "ssim", "3.4.1")})
        usim = {"templateID": "2.23.143.1.2.4.2"}
        self.assertEqual(self._kinds(2, 3, {"usim": usim}), {("newer_major", "2.23.143.1.2.4.2", "3.1")})
        self.assertEqual(self._kinds(3, 1, {"usim": usim}), set())
        # An OID outside the TCA template arc is not judged.
        self.assertEqual(self._kinds(2, 3, {"usim": {"templateID": "1.2.3.4"}}), set())

    def test_undefined_element(self) -> None:
        self.assertEqual(
            self._kinds(3, 1, {"header": {"vendorExtra": 1}}), {("undefined", "vendorExtra", "")}
        )


class LintTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sections = _reference_sections()

    def _codes(self, major: int, minor: int) -> dict[str, str]:
        findings = _lint(_with_header(self.sections, major, minor))
        return {
            f.code: f.severity for f in findings if f.code.startswith(("YRL-VER", "YRL-HDR-006"))
        }

    def test_version_findings_and_severities(self) -> None:
        self.assertEqual(self._codes(2, 3), {})
        self.assertEqual(self._codes(2, 1), {"YRL-VER-002": "WARN"})
        self.assertEqual(self._codes(1, 0), {"YRL-VER-001": "FAIL"})
        self.assertEqual(self._codes(3, 1), {})
        self.assertEqual(self._codes(3, 0), {"YRL-HDR-006": "INFO"})
        self.assertEqual(self._codes(3, 4), {"YRL-HDR-006": "WARN"})
        self.assertEqual(self._codes(4, 0), {"YRL-HDR-006": "FAIL"})

    def test_one_finding_per_element_and_pe(self) -> None:
        sections = copy.deepcopy(self.sections)
        edited = 0
        for pe in ("usim", "opt-usim"):
            for choices in sections[pe].values():
                if not isinstance(choices, list):
                    continue
                for name, value in choices:
                    info = value.get("proprietaryEFInfo") if name == "fileDescriptor" else None
                    if isinstance(info, dict) and "fileDetails" in info:
                        info["fileDetails"] = b"\x02"
                        edited += 1
        findings = [f for f in _lint(_with_header(sections, 2, 3)) if f.code == "YRL-VER-001"]
        self.assertEqual(sorted(f.path.split(".")[0] for f in findings), ["opt-usim", "usim"])
        self.assertEqual(sum(len(f.evidence["paths"]) for f in findings), edited)
        self.assertTrue(all(f.spec == "TCA SAIP v2.3.1 §8.2 / TCA SAIP v2.3.1 §7.3" for f in findings))
        self.assertTrue(all(f.evidence["defined_in"][0] == "3.1" for f in findings))


if __name__ == "__main__":
    unittest.main()
