# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""SAIP profile linter: static analysis of decoded profile documents emitting YRL-* findings (TS.48 / SGP.22 / ETSI TS 102 221)."""
import re
from dataclasses import asdict, dataclass
from typing import Any, Optional

# Lint finding ``code`` values use the project-native ``YRL-*`` scheme; see ``lint_rule_ids``.

@dataclass
class FileDefinition:
    section_key: str
    field_path: str
    payload: dict[str, Any]
    file_id: Optional[str]
    file_descriptor: Optional[str]
    ef_file_size: Optional[str]
    short_efid: Optional[str]
    link_path: Optional[str]
    maximum_file_size: Optional[str]
    file_details: Optional[str]
    security_attributes_referenced: Optional[str]
    pin_status_template_do: Optional[str]


@dataclass
class LintFinding:
    code: str
    severity: str
    spec: str
    path: str
    message: str
    recommendation: str
    evidence: Any = None


@dataclass
class LintReport:
    profile: str
    strict: bool
    score: int
    summary: dict[str, int]
    findings: list[LintFinding]
    metadata_path: Optional[str] = None
    gate: Optional[dict[str, Any]] = None

    def to_dict(self) -> dict[str, Any]:
        """Serialise the report to a JSON-safe dict for API responses."""
        return {
            "profile": self.profile,
            "strict": self.strict,
            "score": self.score,
            "summary": dict(self.summary),
            "metadata_path": self.metadata_path,
            "gate": self.gate,
            "findings": [asdict(item) for item in self.findings],
        }


class SaipProfileLinter:
    _TYPE_SUFFIX_RE = re.compile(r"_(\d+)$")
    _HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")
    _SHORT_EFID_RESERVED_LOW_BITS_MASK = 0x07

    def __init__(self, strict: bool = False) -> None:
        self.strict = strict
        self.findings: list[LintFinding] = []
        # Populated when ``lint_decoded_document`` is called with
        # ``placeholder_paths``; used by ``_add`` to skip lint findings that
        # originate from template-placeholder-bearing fields.
        self._placeholder_paths: frozenset[str] = frozenset()
        self._undefined_tokens: frozenset[str] = frozenset()
        self._inline_sentinel_hexes: frozenset[str] = frozenset()
        self._record_sizes: dict[tuple[str, str], int] = {}
        # Populated at the start of each ``lint_decoded_document`` call so
        # PE-level checks can reach into the wider profile (e.g. AKA
        # cross-references resolving against NAA AIDs).
        self._sections_cache: dict[str, Any] = {}

    def lint_decoded_document(
        self,
        decoded_document: dict[str, Any],
        profile_label: str,
        check_return_code: Optional[int] = None,
        check_stderr: str = "",
        metadata: Optional[dict[str, Any]] = None,
        metadata_path: Optional[str] = None,
        emit_missing_check_finding: bool = True,
        placeholder_paths: Optional[frozenset[str]] = None,
        undefined_tokens: Optional[frozenset[str]] = None,
        inline_sentinel_hexes: Optional[frozenset[str]] = None,
        record_sizes: Optional[dict[tuple[str, str], int]] = None,
    ) -> LintReport:
        """Run all lint passes against a decoded profile document.

        ``decoded_document`` must follow the pySim/saip-tool JSON shape
        (``sections`` dict with typed PE dicts).  Returns a ``LintReport``
        whose ``findings`` list is sorted by severity then code.
        ``placeholder_paths`` names fields whose values are unresolved template
        tokens; findings that originate from those fields are suppressed so
        template profiles do not generate spurious FAILs.
        ``inline_sentinel_hexes`` are the sentinel byte runs of inline
        placeholders still in the document, so byte-level rules skip the
        records they sit in; ``record_sizes`` maps ``(section_key, path)``
        to a record size for files whose descriptor omits it.
        """
        self.findings = []
        self._inline_sentinel_hexes = frozenset(
            str(item).strip().upper() for item in (inline_sentinel_hexes or frozenset()) if str(item).strip()
        )
        self._record_sizes = dict(record_sizes or {})
        self._placeholder_paths = frozenset(
            str(path).strip() for path in (placeholder_paths or frozenset()) if str(path).strip()
        )
        self._undefined_tokens = frozenset(
            str(name).strip() for name in (undefined_tokens or frozenset()) if str(name).strip()
        )
        sections = self._extract_sections(decoded_document)
        ordered_types = [self._base_type_from_key(key) for key in sections.keys()]
        section_items = list(sections.items())
        file_definitions = self._extract_file_definitions(section_items)
        # Stash the section map so per-PE checks that need a wider view
        # (e.g. AKA mappingSource resolving against NAA AIDs) can reach
        # back into the document without threading sections through every
        # method signature.
        self._sections_cache = sections

        self._emit_template_mode_banner()
        self._check_parser_health(section_items)
        self._check_base_structure(ordered_types)
        self._check_singleton_types(ordered_types)
        self._check_iot_exclusivity(ordered_types)
        self._check_pe_dependency_order(ordered_types)
        self._check_mandatory_services(sections)
        self._check_iccid(sections)
        self._check_iccid_consistency(sections, section_items)
        self._check_imsi_encoding(section_items)
        self._check_ef_ad_encoding(section_items)
        self._check_ef_acc_encoding(section_items)
        self._check_ef_hplmn_encoding(section_items)
        self._check_ef_spn_encoding(section_items)
        self._check_ef_smsp_encoding(section_items)
        self._check_ef_est_encoding(section_items)
        self._check_ef_loci_encoding(section_items)
        self._check_ef_epsloci_encoding(section_items)
        self._check_ef_keys_encoding(section_items)
        self._check_ef_epsnsc_encoding(section_items)
        self._check_ef_kc_encoding(section_items)
        self._check_ef_start_hfn_encoding(section_items)
        self._check_ef_fdn_bdn_encoding(section_items)
        self._check_ef_pnn_opl_encoding(section_items)
        self._check_ef_sms_cbmi_encoding(section_items)
        self._check_ef_msisdn_fplmn_ecc_encoding(section_items)
        self._check_ef_length_fields(section_items)
        self._check_ef_suci_calc_info(section_items)
        self._check_profile_header_core_fields(sections)
        self._check_saip_version_grammar(sections)
        self._check_connectivity_parameters(sections)
        self._check_identification_uniqueness(section_items)
        self._check_security_domain_integrity(sections)
        self._check_security_domain_keys_and_protocols(sections)
        self._check_application_integrity(sections)
        self._check_fs_core_constraints(file_definitions)
        self._check_fcp_record_geometry(section_items)
        self._check_arr_references(file_definitions)
        self._check_pin_puk_encoding(sections)
        self._check_pin_puk_cross_references(sections)
        self._check_naa_presence(sections)
        self._check_naa_has_aka_parameter(sections)
        self._check_sd_key_list(sections)
        self._check_aka_parameter_encoding(sections)
        self._check_cdma_parameter_encoding(sections)
        self._check_ssim_eaptls_parameters(sections)
        self._check_ber_tlv_constraints(section_items, file_definitions)
        self._check_gfm_sequences(sections)
        self._check_rfm_tar_coherence(sections)
        self._check_ram_sd_integrity(sections)
        self._check_hex_fields(section_items)
        self._check_apdu_like_fields(section_items)
        self._check_5gs_dependencies(ordered_types)
        self._check_usim_core_expectations(sections)
        self._check_service_to_file_mappings(section_items)
        self._check_metadata_alignment(sections, metadata)
        self._check_saip_tool_check_result(
            check_return_code,
            check_stderr,
            emit_missing_check_finding=emit_missing_check_finding,
        )
        self._apply_strict_policy()

        summary = self._build_summary()
        score = self._compute_score(summary)
        return LintReport(
            profile=profile_label,
            strict=self.strict,
            score=score,
            summary=summary,
            findings=list(self.findings),
            metadata_path=metadata_path,
        )

    def evaluate_gate(
        self,
        report: LintReport,
        min_score: Optional[int] = None,
        fail_on_warn: bool = False,
        fail_prefixes: Optional[list[str]] = None,
        fail_codes: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        """Evaluate release-gate thresholds against a completed ``LintReport``.

        Returns a dict with ``passed`` (bool), ``triggers`` (list of failing
        threshold descriptions), and ``thresholds`` (the input criteria).
        A gate passes when no threshold is violated: score is at or above
        ``min_score``, no WARN findings are present when ``fail_on_warn`` is
        set, and no findings match any code in ``fail_codes`` or prefix in
        ``fail_prefixes``.
        """
        thresholds: dict[str, Any] = {
            "min_score": min_score,
            "fail_on_warn": fail_on_warn,
            "fail_prefixes": list(fail_prefixes or []),
            "fail_codes": list(fail_codes or []),
        }

        triggers: list[dict[str, Any]] = []
        if min_score is not None:
            if int(report.score) < int(min_score):
                triggers.append(
                    {
                        "type": "min_score",
                        "actual_score": int(report.score),
                        "required_min_score": int(min_score),
                    }
                )

        prefixes_upper = [item.strip().upper() for item in (fail_prefixes or []) if item.strip() != ""]
        fail_codes_upper = [item.strip().upper() for item in (fail_codes or []) if item.strip() != ""]
        for finding in report.findings:
            finding_code = str(finding.code).strip().upper()
            severity = str(finding.severity).strip().upper()

            if severity == "FAIL":
                if len(prefixes_upper) == 0 and len(fail_codes_upper) == 0:
                    triggers.append(
                        {
                            "type": "fail",
                            "code": finding.code,
                            "path": finding.path,
                            "message": finding.message,
                        }
                    )
                    continue

                matched_prefix = False
                for prefix in prefixes_upper:
                    if finding_code.startswith(prefix):
                        matched_prefix = True
                        break
                matched_code = finding_code in fail_codes_upper
                if matched_prefix or matched_code:
                    triggers.append(
                        {
                            "type": "fail",
                            "code": finding.code,
                            "path": finding.path,
                            "message": finding.message,
                        }
                    )
                continue

            if fail_on_warn and severity == "WARN":
                if len(prefixes_upper) == 0 and len(fail_codes_upper) == 0:
                    triggers.append(
                        {
                            "type": "warn",
                            "code": finding.code,
                            "path": finding.path,
                            "message": finding.message,
                        }
                    )
                    continue
                matched_prefix = False
                for prefix in prefixes_upper:
                    if finding_code.startswith(prefix):
                        matched_prefix = True
                        break
                matched_code = finding_code in fail_codes_upper
                if matched_prefix or matched_code:
                    triggers.append(
                        {
                            "type": "warn",
                            "code": finding.code,
                            "path": finding.path,
                            "message": finding.message,
                        }
                    )

        passed = len(triggers) == 0
        gate_result = {
            "passed": passed,
            "thresholds": thresholds,
            "trigger_count": len(triggers),
            "triggers": triggers[:200],
        }
        report.gate = gate_result
        return gate_result

    @staticmethod
    def _extract_sections(decoded_document: dict[str, Any]) -> dict[str, Any]:
        if isinstance(decoded_document, dict) is False:
            return {}
        sections = decoded_document.get("sections", {})
        if isinstance(sections, dict) is False:
            return {}
        return sections

    def _base_type_from_key(self, key_text: str) -> str:
        cleaned = str(key_text).strip()
        if cleaned == "":
            return ""
        matched = self._TYPE_SUFFIX_RE.search(cleaned)
        if matched is None:
            return cleaned
        return cleaned[: matched.start()]

    def _path_has_placeholder(self, path: str) -> bool:
        if len(self._placeholder_paths) == 0:
            return False
        normalized = str(path or "").strip()
        if len(normalized) == 0:
            return False
        for placeholder_path in self._placeholder_paths:
            if normalized == placeholder_path:
                return True
            if normalized.startswith(placeholder_path + "."):
                return True
            if normalized.startswith(placeholder_path + "["):
                return True
        return False

    def _add(
        self,
        code: str,
        severity: str,
        spec: str,
        path: str,
        message: str,
        recommendation: str,
        evidence: Any = None,
    ) -> None:
        normalized_severity = str(severity or "").strip().upper()
        if (
            normalized_severity in {"FAIL", "WARN"}
            and self._path_has_placeholder(path)
        ):
            severity = "INFO"
            message = (
                f"Template placeholder present at {path}; skipping {code} "
                f"({normalized_severity}). Original message: {message}"
            )
            recommendation = (
                "Resolve the placeholder via APPLY-TEMPLATE or populate "
                "__ygg_token_defs__ to re-enable strict validation."
            )
            code = f"{code}/TEMPLATE"
        self.findings.append(
            LintFinding(
                code=code,
                severity=severity,
                spec=spec,
                path=path,
                message=message,
                recommendation=recommendation,
                evidence=evidence,
            )
        )

    def _emit_template_mode_banner(self) -> None:
        if len(self._placeholder_paths) == 0 and len(self._undefined_tokens) == 0:
            return
        token_summary = "none"
        if len(self._undefined_tokens) > 0:
            token_summary = ", ".join(sorted(self._undefined_tokens))
        path_summary = "none"
        if len(self._placeholder_paths) > 0:
            path_summary = ", ".join(sorted(self._placeholder_paths))

        recommendation_lines = [
            "Resolve placeholders before shipping this profile. Typical flow:",
            "  1. If an accompanying sidecar exists, merge it back:",
            "       APPLY-TOKENS <template.json> <template.tokens.json>",
            "  2. Materialise into a DER build:",
            "       APPLY-TEMPLATE <template.json> <out.der> "
            "[ICCID=<digits|AUTO>] [IMSI=<digits|AUTO>] [VERIFY]",
            "  3. Or batch-generate one DER per data record:",
            "       GENERATE-BATCH <template.json> <data_file> <out_dir>",
        ]
        if len(self._undefined_tokens) > 0:
            recommendation_lines.insert(
                1,
                "     Unresolved token names: " + token_summary + ".",
            )

        self._add(
            code="YRL-TPL-OK",
            severity="INFO",
            spec="Template authoring",
            path="sections",
            message=(
                "Profile parsed in template mode -- placeholder fields are "
                "excluded from strict hex/ICCID validation."
            ),
            recommendation="\n".join(recommendation_lines),
            evidence={
                "undefined_tokens": sorted(self._undefined_tokens),
                "placeholder_paths": sorted(self._placeholder_paths),
                "token_summary": token_summary,
                "path_summary": path_summary,
                "resolving_commands": [
                    "APPLY-TOKENS <template.json> <template.tokens.json>",
                    "APPLY-TEMPLATE <template.json> <out.der>",
                    "GENERATE-BATCH <template.json> <data_file> <out_dir>",
                ],
            },
        )

    def _check_parser_health(self, section_items: list[tuple[str, Any]]) -> None:
        if len(section_items) == 0:
            self._add(
                code="YRL-DOC-001",
                severity="FAIL",
                spec="TS.48",
                path="sections",
                message="No decoded Profile Elements were found.",
                recommendation="Confirm the profile DER payload and ASN.1 compatibility, then retry.",
            )
            return
        self._add(
            code="YRL-DOC-OK",
            severity="PASS",
            spec="TS.48",
            path="sections",
            message=(
                f"Decoded {len(section_items)} Profile Elements "
                f"(first='{section_items[0][0]}', last='{section_items[-1][0]}')."
            ),
            recommendation="None.",
            evidence={
                "decoded_pe_count": len(section_items),
                "first_pe_key": section_items[0][0],
                "last_pe_key": section_items[-1][0],
            },
        )

    def _check_base_structure(self, ordered_types: list[str]) -> None:
        if len(ordered_types) < 3:
            self._add(
                code="YRL-SEQ-001",
                severity="FAIL",
                spec="TS.48 / SAIP",
                path="PE-order",
                message="Profile contains fewer than three PEs; expected header/mf/end minimum.",
                recommendation="Regenerate package with mandatory PEs present.",
                evidence={"ordered_types": ordered_types},
            )
            return

        first_type = ordered_types[0]
        second_type = ordered_types[1]
        last_type = ordered_types[-1]

        if first_type != "header":
            self._add(
                code="YRL-SEQ-002",
                severity="FAIL",
                spec="TS.48 / SAIP",
                path="PE-order",
                message=f"First PE is '{first_type}', expected 'header'.",
                recommendation="Place Profile Header as first PE.",
            )
        else:
            self._add(
                code="YRL-SEQ-OK-HDR",
                severity="PASS",
                spec="TS.48 / SAIP",
                path="PE-order",
                message="First PE is header (position 1/sequence start).",
                recommendation="None.",
                evidence={"first_pe": first_type},
            )

        if second_type not in ("mf", "iot"):
            self._add(
                code="YRL-SEQ-003",
                severity="FAIL",
                spec="TS.48 / SAIP",
                path="PE-order",
                message=(
                    f"Second PE is '{second_type}', expected 'mf' ('iot' for an IoT "
                    "Minimal Profile, TCA SAIP v3.4.1 §7.5)."
                ),
                recommendation="Keep MF PE (or PE-IoT) as second element for interoperable profile structure.",
            )
        else:
            self._add(
                code="YRL-SEQ-OK-MF",
                severity="PASS",
                spec="TS.48 / SAIP",
                path="PE-order",
                message=f"Second PE is {second_type} (position 2; immediately after header).",
                recommendation="None.",
                evidence={"second_pe": second_type},
            )

        if last_type != "end":
            self._add(
                code="YRL-SEQ-004",
                severity="FAIL",
                spec="TS.48 / SAIP",
                path="PE-order",
                message=f"Last PE is '{last_type}', expected 'end'.",
                recommendation="Ensure End PE is present at the end of the sequence.",
            )
        else:
            self._add(
                code="YRL-SEQ-OK-END",
                severity="PASS",
                spec="TS.48 / SAIP",
                path="PE-order",
                message=f"Last PE is end (position {len(ordered_types)}).",
                recommendation="None.",
                evidence={"last_pe": last_type, "pe_count": len(ordered_types)},
            )

    def _check_singleton_types(self, ordered_types: list[str]) -> None:
        singleton_types = ("header", "mf", "end", "usim", "isim", "csim", "df-5gs", "df-saip", "iot", "opt-iot")
        for item_type in singleton_types:
            count = ordered_types.count(item_type)
            if count > 1:
                self._add(
                    code="YRL-SEQ-010",
                    severity="FAIL",
                    spec="TS.48 / SAIP",
                    path=f"PE-type:{item_type}",
                    message=f"Type '{item_type}' occurs {count} times; expected at most one.",
                    recommendation=f"Keep a single '{item_type}' PE instance.",
                )

    def _check_iot_exclusivity(self, ordered_types: list[str]) -> None:
        """YRL-SEQ-011: PE-IoT replaces PE-MF and PE-USIM.

        TCA SAIP v3.4.1 §7.5 / §8.3.4.8.1: an IoT Minimal Profile creates
        the MF and the USIM ADF from PE-IoT alone, and PE-IoT shall not be
        used in a Full Profile.
        """
        if "iot" not in ordered_types:
            return
        for clashing in ("mf", "usim"):
            if clashing in ordered_types:
                self._add(
                    code="YRL-SEQ-011",
                    severity="FAIL",
                    spec="TCA SAIP v3.4.1 §7.5",
                    path=f"PE-type:{clashing}",
                    message=(
                        f"PE-IoT is present together with PE-{clashing.upper()}; an IoT "
                        "Minimal Profile creates the MF and the USIM ADF from PE-IoT alone."
                    ),
                    recommendation=(
                        f"Drop PE-{clashing.upper()} from the IoT Minimal Profile, or drop "
                        "PE-IoT from the Full Profile."
                    ),
                )

    def _check_pe_dependency_order(self, ordered_types: list[str]) -> None:
        index_map: dict[str, list[int]] = {}
        for index, item_type in enumerate(ordered_types):
            if item_type not in index_map:
                index_map[item_type] = []
            index_map[item_type].append(index)

        # The USIM ADF comes from PE-USIM in a Full Profile and from PE-IoT
        # in an IoT Minimal Profile (TCA SAIP v3.4.1 §8.3.4.8.1).
        usim_host = ("usim", "iot")
        self._check_dependency_after(index_map, "opt-usim", "usim", "YRL-DEP-OPTUSIM-001")
        self._check_dependency_after(index_map, "opt-isim", "isim", "YRL-DEP-OPTISIM-001")
        self._check_dependency_after(index_map, "opt-iot", "iot", "YRL-DEP-OPTIOT-001")
        self._check_dependency_after(index_map, "gsm-access", usim_host, "YRL-DEP-GSM-001")
        self._check_dependency_after(index_map, "phonebook", usim_host, "YRL-DEP-PBOOK-001")
        self._check_dependency_after(index_map, "df-5gs", usim_host, "YRL-DEP-5GS-001")
        self._check_dependency_after(index_map, "df-saip", usim_host, "YRL-DEP-SAIP-001")
        # TCA PP TS DF-SNPN-001 / DF-5GPROSE-001: both DF templates shall come
        # once after the creation of an ADF USIM.
        self._check_dependency_after(index_map, "df-snpn", usim_host, "YRL-DEP-SNPN-001")
        self._check_dependency_after(index_map, "df-5gprose", usim_host, "YRL-DEP-5GPROSE-001")

    def _check_dependency_after(
        self,
        index_map: dict[str, list[int]],
        dependent: str,
        required: str | tuple[str, ...],
        code: str,
    ) -> None:
        """``dependent`` needs one of ``required`` earlier in the sequence."""
        dependent_indexes = index_map.get(dependent, [])
        if len(dependent_indexes) == 0:
            return
        required_types = (required,) if isinstance(required, str) else tuple(required)
        required_label = " or ".join(f"PE-{item.upper()}" for item in required_types)
        required_indexes = sorted(
            index for item in required_types for index in index_map.get(item, [])
        )
        if len(required_indexes) == 0:
            self._add(
                code=code,
                severity="FAIL",
                spec="TS.48 / SAIP",
                path=f"dependency:{dependent}",
                message=f"PE-{dependent.upper()} is present but {required_label} is missing.",
                recommendation=f"Add {required_label} before PE-{dependent.upper()}.",
            )
            return
        first_required = required_indexes[0]
        first_dependent = dependent_indexes[0]
        if first_dependent > first_required:
            return
        self._add(
            code=code,
            severity="FAIL",
            spec="TS.48 / SAIP",
            path=f"dependency:{dependent}",
            message=f"PE-{dependent.upper()} appears before {required_label}.",
            recommendation=f"Move PE-{dependent.upper()} after {required_label}.",
        )

    def _check_mandatory_services(self, sections: dict[str, Any]) -> None:
        header = self._first_section_by_type(sections, "header")
        if isinstance(header, dict) is False:
            return
        mandatory_services = header.get("eUICC-Mandatory-services")
        if isinstance(mandatory_services, dict) is False:
            self._add(
                code="YRL-SVC-001",
                severity="WARN",
                spec="SGP.22 / SGP.32",
                path="header.eUICC-Mandatory-services",
                message="Mandatory services list not found in header.",
                recommendation="Include mandatory services in profile header.",
            )
            return

        enabled_services: set[str] = set()
        for service_name, raw_value in mandatory_services.items():
            if raw_value is None:
                enabled_services.add(str(service_name))
                continue
            if isinstance(raw_value, bool):
                if raw_value:
                    enabled_services.add(str(service_name))
                continue
            if isinstance(raw_value, int):
                if raw_value != 0:
                    enabled_services.add(str(service_name))
                continue
            if isinstance(raw_value, str):
                normalized = raw_value.strip().lower()
                if normalized in ("1", "true", "yes", "present"):
                    enabled_services.add(str(service_name))
                continue
            if raw_value:
                enabled_services.add(str(service_name))

        types = [self._base_type_from_key(key) for key in sections.keys()]
        # PE-IoT creates the USIM ADF of an IoT Minimal Profile.
        has_usim = "usim" in types or "iot" in types
        has_isim = "isim" in types
        has_csim = "csim" in types

        self._validate_enabled_service_dependency(
            enabled_services,
            service_name="usim",
            present=has_usim,
            required_type="usim",
        )
        self._validate_enabled_service_dependency(
            enabled_services,
            service_name="isim",
            present=has_isim,
            required_type="isim",
        )
        self._validate_enabled_service_dependency(
            enabled_services,
            service_name="csim",
            present=has_csim,
            required_type="csim",
        )

        if "get-identity" in enabled_services:
            if has_usim is False and has_isim is False:
                self._add(
                    code="YRL-SVC-010",
                    severity="FAIL",
                    spec="SGP.22 / SGP.32",
                    path="header.eUICC-Mandatory-services",
                    message="'get-identity' is set but neither USIM nor ISIM PE exists.",
                    recommendation="Add USIM or ISIM PE when get-identity is mandatory.",
                )

        if "profile-a-x25519" in enabled_services:
            if has_usim is False and has_isim is False:
                self._add(
                    code="YRL-SVC-011",
                    severity="FAIL",
                    spec="SGP.32",
                    path="header.eUICC-Mandatory-services",
                    message="'profile-a-x25519' is set without USIM/ISIM PE.",
                    recommendation="Keep profile-a-x25519 only with corresponding USIM/ISIM support.",
                )

        if "profile-a-p256" in enabled_services:
            if has_usim is False and has_isim is False:
                self._add(
                    code="YRL-SVC-012",
                    severity="FAIL",
                    spec="SGP.32",
                    path="header.eUICC-Mandatory-services",
                    message="'profile-a-p256' is set without USIM/ISIM PE.",
                    recommendation="Keep profile-a-p256 only with corresponding USIM/ISIM support.",
                )

    def _validate_enabled_service_dependency(
        self,
        enabled_services: set[str],
        service_name: str,
        present: bool,
        required_type: str,
    ) -> None:
        if service_name not in enabled_services:
            return
        if present:
            self._add(
                code=f"YRL-SVC-OK-{service_name.upper()}",
                severity="PASS",
                spec="SGP.22 / SGP.32",
                path=f"service:{service_name}",
                message=f"Mandatory service '{service_name}' has PE-{required_type.upper()} present.",
                recommendation="None.",
            )
            return
        self._add(
            code=f"YRL-SVC-MIS-{service_name.upper()}",
            severity="FAIL",
            spec="SGP.22 / SGP.32",
            path=f"service:{service_name}",
            message=f"Mandatory service '{service_name}' is enabled but PE-{required_type.upper()} is missing.",
            recommendation=f"Add PE-{required_type.upper()} or remove the mandatory service flag.",
        )

    def _check_iccid(self, sections: dict[str, Any]) -> None:
        header = self._first_section_by_type(sections, "header")
        if isinstance(header, dict) is False:
            return
        iccid_value = header.get("iccid")
        if iccid_value is None:
            self._add(
                code="YRL-ICC-001",
                severity="FAIL",
                spec="ETSI TS 102 221 / TS.48",
                path="header.iccid",
                message="ICCID is missing from profile header.",
                recommendation="Set ICCID in header and keep it consistent with profile metadata.",
            )
            return

        # ICCID arrives as bytes from pySim's decoder, as a hex string
        # from operator-edited JSON, or as a tagged ``{"hex": "..."}``
        # dict from the editor projection. Normalise via the shared
        # helper so all three shapes lint identically.
        iccid_hex = self._coerce_hex_string(iccid_value)
        if iccid_hex is None:
            non_hex_chars = sorted(
                {character for character in str(iccid_value) if character not in "0123456789ABCDEFabcdef"}
            )
            self._add(
                code="YRL-ICC-003",
                severity="FAIL",
                spec="ETSI TS 102 221",
                path="header.iccid",
                message=(
                    "ICCID contains non-hex characters; only [0-9A-F] are allowed "
                    "for BCD-coded ICCID."
                ),
                recommendation="Encode ICCID as hex BCD digits only.",
                evidence={"iccid": str(iccid_value), "non_hex_characters": non_hex_chars},
            )
            return

        if len(iccid_hex) != 20:
            self._add(
                code="YRL-ICC-002",
                severity="WARN",
                spec="ETSI TS 102 221",
                path="header.iccid",
                message=(
                    f"ICCID length is {len(iccid_hex)} nibbles; expected 20 "
                    f"(10 octets BCD)."
                ),
                recommendation="Use 20-nibble ICCID encoding (BCD with filler F when needed).",
                evidence={"iccid": iccid_hex},
            )
            return

        # SAIP V3.4.1 §8.2.1: header.iccid is coded non-swapped as per ITU-T
        # E.118 and padded with trailing 'F', so the hex is the digit string.
        digits = self._iccid_digits_from_printable_hex(iccid_hex)

        if any(not c.isdigit() for c in digits):
            invalid_chars = sorted({c for c in digits if not c.isdigit()})
            self._add(
                code="YRL-ICC-004",
                severity="WARN",
                spec="SAIP V3.4.1 §8.2.1",
                path="header.iccid",
                message=(
                    "header.iccid carries non-decimal nibbles; the header holds the "
                    "ICCID digits in natural order with 'F' only as trailing filler."
                ),
                recommendation="Write one decimal digit per nibble, in order, padded with trailing F.",
                evidence={"iccid": iccid_hex, "invalid_chars": invalid_chars},
            )
            return

        remainder = self._luhn_remainder(digits)
        if remainder != 0:
            evidence: dict[str, Any] = {
                "iccid": iccid_hex,
                "natural_digits": digits,
                "luhn_remainder": remainder,
            }
            message = (
                f"ICCID fails Luhn mod-10 check digit validation "
                f"(remainder {remainder}; expected 0)."
            )
            # A header written in EF.ICCID order reads as other digits; name
            # that cause when the nibble-swapped reading passes instead.
            swapped = self._iccid_digits_from_swapped_hex(iccid_hex)
            if swapped.isdigit() and self._luhn_remainder(swapped) == 0:
                evidence["swapped_digits"] = swapped
                message += (
                    " The nibble-swapped reading passes, so the header looks "
                    "written in EF.ICCID order."
                )
            self._add(
                code="YRL-ICC-004",
                severity="WARN",
                spec="ITU-T E.118 (09/2025) §6 / ISO/IEC 7812-1 Annex B",
                path="header.iccid",
                message=message,
                recommendation=(
                    "Recalculate the ICCID check digit (the last digit). "
                    f"With the current body the check digit must make the total "
                    f"divisible by 10 (current remainder: {remainder})."
                ),
                evidence=evidence,
            )

    def _check_ef_ad_encoding(self, section_items: list[tuple[str, Any]]) -> None:
        """YRL-AD-*: EF.AD byte-level encoding checks (3GPP TS 31.102 §4.2.18).

        EF.AD carries per-subscription administrative data.  Byte 4 is the
        MNC length indicator used by the ME to split the IMSI into MCC + MNC.
        A wrong value silently causes incorrect PLMN identification.

        - ``YRL-AD-001`` (FAIL): ``mnc_length`` byte (byte 4) is not 2 or 3.
        - ``YRL-AD-002`` (WARN): EF.AD content is fewer than 4 bytes -- the
          mandatory ``mnc_length`` byte is missing.
        - ``YRL-AD-003`` (WARN): ``mnc_length`` is 3 but the IMSI MNC field
          in the same section has digit 6 (the third MNC digit) == 'F'
          (filler), suggesting the MNC is only 2 digits long.

        EF.AD is identified by FID 6FAD (3GPP TS 31.102 §4.2.18);
        EF.IMSI by FID 6F07.  Both are resolved from ``_extract_file_definitions``
        so the check is tolerant of any nesting shape.
        """
        # FID 6FAD = EF.AD, FID 6F07 = EF.IMSI (3GPP TS 31.102).
        _EF_AD_FID   = "6FAD"
        _EF_IMSI_FID = "6F07"

        file_defs = self._extract_file_definitions(section_items)

        # Group by section (USIM / OPT-USIM only).
        for section_key, payload in section_items:
            section_lo = self._base_type_from_key(section_key).lower()
            if section_lo not in ("usim", "opt-usim", "iot", "opt-iot"):
                continue

            ef_ad_hex: str | None = None
            ef_imsi_hex: str | None = None

            for fd in file_defs:
                if fd.section_key != section_key:
                    continue
                fid = (fd.file_id or "").upper().replace(" ", "")
                if fid == _EF_AD_FID:
                    raw_fill = fd.payload.get("fillFileContent")
                    ef_ad_hex = self._coerce_hex_string(raw_fill)
                    if ef_ad_hex:
                        ef_ad_hex = ef_ad_hex.upper()
                elif fid == _EF_IMSI_FID:
                    raw_fill = fd.payload.get("fillFileContent")
                    ef_imsi_hex = self._coerce_hex_string(raw_fill)
                    if ef_imsi_hex:
                        ef_imsi_hex = ef_imsi_hex.upper()

            if ef_ad_hex is None:
                continue

            ad_path = f"{section_key}.ef-ad.fillFileContent"
            ad_bytes = len(ef_ad_hex) // 2

            if ad_bytes < 4:
                self._add(
                    code="YRL-AD-002",
                    severity="WARN",
                    spec="3GPP TS 31.102 §4.2.18",
                    path=ad_path,
                    message=(
                        f"EF.AD is {ad_bytes} byte(s); the minimum is 4 bytes "
                        "(bytes 1-3 adminData + byte 4 mnc_length)."
                    ),
                    recommendation="Ensure EF.AD has at least 4 bytes including the mnc_length indicator.",
                    evidence={"hex": ef_ad_hex, "byte_length": ad_bytes},
                )
                continue

            mnc_len_byte = int(ef_ad_hex[6:8], 16)
            if mnc_len_byte not in (2, 3):
                self._add(
                    code="YRL-AD-001",
                    severity="FAIL",
                    spec="3GPP TS 31.102 §4.2.18",
                    path=ad_path,
                    message=(
                        f"EF.AD byte 4 (mnc_length) is 0x{mnc_len_byte:02X} ({mnc_len_byte}); "
                        "allowed values are 2 or 3 (3GPP TS 31.102 §4.2.18). "
                        "An incorrect value causes the ME to misparse the IMSI "
                        "MCC/MNC split, leading to PLMN attachment failure."
                    ),
                    recommendation=(
                        "Set mnc_length to 2 for 2-digit MNCs (most operators) "
                        "or 3 for 3-digit MNCs (e.g. some US / Canadian operators)."
                    ),
                    evidence={"hex": ef_ad_hex, "mnc_length_byte": f"0x{mnc_len_byte:02X}"},
                )
                continue

            # Cross-check: mnc_length=3 but IMSI 6th digit (3rd MNC nibble) is 'F'.
            if mnc_len_byte == 3 and ef_imsi_hex is not None and len(ef_imsi_hex) >= 18:
                # IMSI BCD layout (9 bytes, nibble-swapped):
                # Byte 1 = length (0x08), Byte 2 = parity|d1,
                # Bytes 3-9: d2d3 d4d5 d6d7 d8d9 d10d11 d12d13 d14d15
                # MCC = d1 d2 d3, MNC starts at d4.
                # MNC digit 3 is d6, which lives in the high nibble of
                # byte 4 (index 8:10 in hex string, high nibble = [8]).
                mnc3_nibble_hex = ef_imsi_hex[8]  # high nibble of byte 5 = d6
                if mnc3_nibble_hex.upper() == "F":
                    self._add(
                        code="YRL-AD-003",
                        severity="WARN",
                        spec="3GPP TS 31.102 §4.2.18 / §4.2.2",
                        path=ad_path,
                        message=(
                            "EF.AD mnc_length is 3 but the third MNC digit in "
                            "EF.IMSI appears to be a filler nibble (0xF), "
                            "suggesting the MNC is only 2 digits long."
                        ),
                        recommendation=(
                            "Verify whether the operator's MNC is 2 or 3 digits. "
                            "If 2-digit, set mnc_length to 2."
                        ),
                        evidence={
                            "ef_ad_hex": ef_ad_hex,
                            "ef_imsi_hex": ef_imsi_hex,
                            "mnc_length": mnc_len_byte,
                            "third_mnc_nibble": mnc3_nibble_hex.upper(),
                        },
                    )

    def _check_ef_acc_encoding(self, section_items: list[tuple[str, Any]]) -> None:
        """YRL-ACC-*: EF.ACC byte-level checks (3GPP TS 31.102 §4.2.15).

        EF.ACC (FID 6F78) is exactly 2 bytes encoding access class bits 0-15.
        Bits 0-9 are user classes; bit 11 = class 11 (PLMN use), bits 12-15
        are operator/emergency classes.

        - ``YRL-ACC-001`` (FAIL): EF.ACC is not exactly 2 bytes.
        - ``YRL-ACC-002`` (WARN): bits 0-9 are all zero -- the UE belongs to
          no user access class, which prevents class-based access barring
          override and emergency class 10 call origination.
        """
        _EF_ACC_FID = "6F78"
        file_defs = self._extract_file_definitions(section_items)

        for section_key, payload in section_items:
            section_lo = self._base_type_from_key(section_key).lower()
            if section_lo not in ("usim", "opt-usim", "iot", "opt-iot"):
                continue

            for fd in file_defs:
                if fd.section_key != section_key:
                    continue
                fid = (fd.file_id or "").upper().replace(" ", "")
                if fid != _EF_ACC_FID:
                    continue
                raw_fill = fd.payload.get("fillFileContent")
                acc_hex = self._coerce_hex_string(raw_fill)
                if acc_hex is None:
                    continue
                acc_hex = acc_hex.upper()
                acc_path = f"{section_key}.ef-acc.fillFileContent"
                acc_bytes = len(acc_hex) // 2

                if acc_bytes != 2:
                    self._add(
                        code="YRL-ACC-001",
                        severity="FAIL",
                        spec="3GPP TS 31.102 §4.2.15",
                        path=acc_path,
                        message=(
                            f"EF.ACC is {acc_bytes} byte(s); the specification "
                            "requires exactly 2 bytes (3GPP TS 31.102 §4.2.15)."
                        ),
                        recommendation="Re-encode EF.ACC as exactly 2 bytes.",
                        evidence={"hex": acc_hex, "byte_length": acc_bytes},
                    )
                    continue

                acc_val = int(acc_hex[:4], 16)
                user_classes = acc_val & 0x03FF
                if user_classes == 0:
                    self._add(
                        code="YRL-ACC-002",
                        severity="WARN",
                        spec="3GPP TS 31.102 §4.2.15",
                        path=acc_path,
                        message=(
                            f"EF.ACC user class bits 0-9 are all zero (value 0x{acc_hex[:4]}). "
                            "The UE belongs to no user access class -- "
                            "class-based access control cannot override barring."
                        ),
                        recommendation=(
                            "Set at least one user class bit (0-9) appropriate "
                            "for the subscriber's access class."
                        ),
                        evidence={"hex": acc_hex, "user_class_bits": "0x0000"},
                    )

    def _check_ef_hplmn_encoding(self, section_items: list[tuple[str, Any]]) -> None:
        """YRL-HPLMN-*: EF.HPLMNwAcT search period check (3GPP TS 31.102 §4.2.6).

        EF.HPLMNwAcT (FID 6F62) carries a 5-byte structure; byte 1 is the
        HPLMN search timer in units of 6 minutes (value 0 = disable timer,
        1-254 = 6-1524 min).  A value of 0 prevents the ME from ever
        searching for the HPLMN after it has camped on a VPLMN.

        - ``YRL-HPLMN-001`` (WARN): timer byte is 0x00 (search disabled).
        - ``YRL-HPLMN-002`` (FAIL): EF.HPLMNwAcT is fewer than 1 byte.
        """
        _EF_HPLMN_FID = "6F62"
        file_defs = self._extract_file_definitions(section_items)

        for section_key, payload in section_items:
            section_lo = self._base_type_from_key(section_key).lower()
            if section_lo not in ("usim", "opt-usim", "iot", "opt-iot"):
                continue

            for fd in file_defs:
                if fd.section_key != section_key:
                    continue
                fid = (fd.file_id or "").upper().replace(" ", "")
                if fid != _EF_HPLMN_FID:
                    continue
                raw_fill = fd.payload.get("fillFileContent")
                hplmn_hex = self._coerce_hex_string(raw_fill)
                if hplmn_hex is None:
                    continue
                hplmn_hex = hplmn_hex.upper()
                hplmn_path = f"{section_key}.ef-hplmn-wact.fillFileContent"
                hplmn_bytes = len(hplmn_hex) // 2

                if hplmn_bytes < 1:
                    self._add(
                        code="YRL-HPLMN-002",
                        severity="FAIL",
                        spec="3GPP TS 31.102 §4.2.6",
                        path=hplmn_path,
                        message="EF.HPLMNwAcT content is empty -- timer byte is absent.",
                        recommendation="Provide at least the 1-byte HPLMN search timer.",
                        evidence={"hex": hplmn_hex},
                    )
                    continue

                timer_byte = int(hplmn_hex[:2], 16)
                if timer_byte == 0:
                    self._add(
                        code="YRL-HPLMN-001",
                        severity="WARN",
                        spec="3GPP TS 31.102 §4.2.6",
                        path=hplmn_path,
                        message=(
                            "EF.HPLMNwAcT timer byte is 0x00 -- HPLMN search is disabled. "
                            "The ME will not periodically search for the HPLMN after "
                            "camping on a VPLMN, which prevents automatic return to home network."
                        ),
                        recommendation=(
                            "Set the timer byte to a non-zero value (1 = 6 min, "
                            "typical deployment value is 0x02 = 12 min or 0x05 = 30 min)."
                        ),
                        evidence={"hex": hplmn_hex, "timer_byte": "0x00"},
                    )

    def _check_ef_fdn_bdn_encoding(self, section_items: list[tuple[str, Any]]) -> None:
        """YRL-FDN-*: ADN record shape checks for EF.FDN and EF.BDN.

        Both EF.FDN (6F3B) and EF.BDN (6F4D) store ADN-format records
        (3GPP TS 31.102 §4.2.13 / §4.2.25).  Minimum record size is 14 bytes:
        alpha-ID (0 or more bytes) + ToN/NPI 1B + num-len 1B + BCD 10B + CCP 1B +
        EXT 1B.  The number length byte must not exceed 10.

        - ``YRL-FDN-001`` (FAIL): record shorter than 14 bytes.
        - ``YRL-FDN-002`` (WARN): num-len byte > 10 (max BCD number field size).
        """
        _FDN_FIDS = {"6F3B": "EF.FDN", "6F4D": "EF.BDN"}
        for _pe_type, pe in section_items:
            if not isinstance(pe, dict):
                continue
            file_obj = pe.get("file")
            if not isinstance(file_obj, dict):
                continue
            cmds = file_obj.get("fileManagementCMD", [])
            for cmd in cmds:
                block = cmd.get("@") if isinstance(cmd, dict) else None
                if not isinstance(block, list) or len(block) < 2:
                    continue
                params = block[1] if isinstance(block[1], dict) else {}
                fid_raw = params.get("fileID")
                fid_hex = self._coerce_hex_string(fid_raw)
                if fid_hex is None or fid_hex.upper() not in _FDN_FIDS:
                    continue
                ef_label = _FDN_FIDS[fid_hex.upper()]
                fill_raw = params.get("fillFileContent")
                fill_hex = self._coerce_hex_string(fill_raw)
                if fill_hex is None:
                    continue
                fill_hex = fill_hex.upper()
                byte_len = len(fill_hex) // 2
                if byte_len < 14:
                    self._add(
                        code="YRL-FDN-001",
                        severity="FAIL",
                        spec="3GPP TS 31.102 §4.2.13",
                        path=f"genericFileManagement.{ef_label}.fillFileContent",
                        message=(
                            f"{ef_label} record is {byte_len} byte(s); ADN minimum "
                            f"is 14 bytes (ToN/NPI + num-len + BCD 10B + CCP + EXT)."
                        ),
                        recommendation="Encode ADN records with at least 14 bytes.",
                        evidence={"fid": fid_hex.upper(), "byte_length": byte_len},
                    )
                    continue
                # Alpha-ID occupies all bytes before the fixed 14-byte tail.
                alpha_len = byte_len - 14
                base = alpha_len * 2
                num_len_byte = int(fill_hex[base + 2: base + 4], 16)
                if num_len_byte not in (0xFF,) and num_len_byte > 10:
                    self._add(
                        code="YRL-FDN-002",
                        severity="WARN",
                        spec="3GPP TS 31.102 §4.2.13",
                        path=f"genericFileManagement.{ef_label}.fillFileContent",
                        message=(
                            f"{ef_label} number-length byte is {num_len_byte}; "
                            f"the BCD number field is only 10 bytes."
                        ),
                        recommendation="Set the number-length byte to ≤ 10.",
                        evidence={"fid": fid_hex.upper(), "num_len": num_len_byte},
                    )

    def _check_ef_length_fields(self, section_items: list[tuple[str, Any]]) -> None:
        """YRL-LEN-*: a length byte that disagrees with the BCD field it counts.

        The dialling-number tail of EF.ADN, EF.FDN, EF.MSISDN, EF.SDN,
        EF.BDN, EF.MBDN, EF.LND, EF.ICE_DN, EF.ICI, EF.OCI and EF.CFIS,
        the two address lengths of EF.SMSP and the length byte of EF.IMSI
        each count an F-padded BCD field. The field is read the way the
        card reads it (``saip_ef_length_fields``): 'FF' never occurs inside
        the counted span, so a length byte that reaches into filler, or
        stops short of the digits, is wrong. Records that still hold an
        inline template sentinel are skipped.

        - ``YRL-LEN-001`` (WARN): dialling-number tail length byte.
        - ``YRL-LEN-002`` (WARN): EF.IMSI length byte (3GPP TS 31.102 §4.2.2).
        - ``YRL-LEN-003`` (WARN): EF.SMSP TP-Destination Address or
          TS-Service Centre Address length (3GPP TS 31.102 §4.2.27).
        - ``YRL-LEN-004`` (WARN): EF.EXT1..EXT7 additional-data length
          (3GPP TS 31.102 §4.4.2.4).
        """
        from Tools.ProfilePackage.saip_ef_length_fields import reconcile_document

        _document, found = reconcile_document(
            {"sections": dict(section_items)},
            apply=False,
            sentinel_hexes=self._inline_sentinel_hexes,
            record_sizes=self._record_sizes,
        )
        for item in found:
            edit = item.edit
            if edit.ef_name == "IMSI":
                code = "YRL-LEN-002"
            elif edit.ef_name == "SMSP":
                code = "YRL-LEN-003"
            elif edit.ef_name.startswith("EXT"):
                code = "YRL-LEN-004"
            else:
                code = "YRL-LEN-001"
            if edit.declared == 0xFF:
                reason = "marks the field unused while it holds digits"
            elif edit.declared > edit.derived:
                reason = "counts FF filler behind the digits"
            else:
                reason = "stops short of the digits"
            self._add(
                code=code,
                severity="WARN",
                spec=edit.spec,
                path=f"{item.section_key}.{item.path}.fillFileContent",
                message=f"{edit.describe()}: the length byte {reason}.",
                recommendation=(
                    f"Set the length byte to 0x{edit.derived:02X}, or bind the field "
                    "to a token so a complete export writes it."
                ),
                evidence={
                    "record": edit.record,
                    "offset": edit.offset,
                    "declared": f"0x{edit.declared:02X}",
                    "derived": f"0x{edit.derived:02X}",
                    "digits": edit.digits,
                },
            )

    _PNN_FILES = ("ef-pnn", "6FC5")
    _OPL_FILES = ("ef-opl", "6FC6")

    def _check_ef_pnn_opl_encoding(self, section_items: list[tuple[str, Any]]) -> None:
        """YRL-PNN-* / YRL-OPL-*: EF.PNN and EF.OPL content checks.

        Reads every EF.PNN and EF.OPL body the document carries, as a
        template entry (``usim.ef-pnn``) or as a generic-file-management
        file (fileID '6FC5' / '6FC6'), through ``iter_document_files``.
        An EF.PNN record (3GPP TS 31.102 v19.5 §4.2.58) holds '43' full name
        (mandatory), '45' short name and '80' PLMN Additional Information,
        unused bytes 'FF'; each name is TS 24.008 v19.5 §10.5.3.5a Network
        Name contents. One finding per file and rule names the records.

        - ``YRL-PNN-001`` (FAIL): a record in use has no '43' object.
        - ``YRL-PNN-002`` (WARN): a record is not well-formed BER-TLV, or a
          name is no readable Network Name (b8 of octet 3 clear, a reserved
          coding scheme, a GSM 7-bit or UCS2 payload that does not decode).
        - ``YRL-PNN-003`` (WARN): a GSM 7-bit name that declares no spare
          bits, leaves bits over and holds printable ASCII octets only: the
          shape of a name written one ASCII byte per character, which a
          handset unpacks into other characters ("1oT" shows as "1ÜQ").
        - ``YRL-OPL-001`` (WARN): EF.OPL created with a record length below
          8 bytes (3GPP TS 31.102 v19.5 §4.2.59: X >= 8).
        """
        from Tools.ProfilePackage.saip_asn1_decode import _decode_pnn_record
        from Tools.ProfilePackage.saip_ef_length_fields import iter_document_files
        from yggdrasim_common.gsm_alphabet import (
            ENCODING_GSM7_PACKED,
            ENCODING_UCS2_BE,
            decode_network_name_ie,
        )

        document = {"sections": dict(section_items)}
        for entry in iter_document_files(document, record_sizes=self._record_sizes):
            name = entry.path if entry.parent_fid == "" else entry.fid.upper()
            if name not in self._PNN_FILES and name not in self._OPL_FILES:
                continue
            path = f"{entry.section_key}.{entry.path}.fillFileContent"
            if name in self._OPL_FILES:
                # Record length X >= 8: PLMN 3B + LAC/TAC range start 2B + end 2B
                # + PNN record identifier 1B. The fill holds only what the
                # profile writes, so its length says nothing about the file.
                if entry.record_size is not None and entry.record_size < 8:
                    self._add(
                        code="YRL-OPL-001",
                        severity="WARN",
                        spec="3GPP TS 31.102 §4.2.59",
                        path=path,
                        message=(
                            f"EF.OPL record length is {entry.record_size} bytes; the "
                            "clause requires at least 8 (PLMN 3B + LAC range start 2B "
                            "+ end 2B + PNN record identifier 1B)."
                        ),
                        recommendation="Create EF.OPL with a record length of 8 bytes or more.",
                        evidence={"fid": "6FC6", "record_size": entry.record_size},
                    )
                continue
            image = entry.image
            if len(image) == 0:
                continue

            size = entry.record_size if entry.record_size else len(image)
            missing_full: list[int] = []
            unreadable: list[dict[str, Any]] = []
            unpacked: list[dict[str, Any]] = []
            for offset in range(0, len(image), size):
                record = image[offset: offset + size]
                number = offset // size + 1
                if all(b == 0xFF for b in record):
                    continue
                record_hex = record.hex().upper()
                if any(sentinel in record_hex for sentinel in self._inline_sentinel_hexes):
                    continue
                # One record read strictly: unused 'FF' bytes come after the
                # objects (TS 31.102 v19.5 §4.2.58), so an 'FF' in front of
                # an object is read into its tag, as a parser on the device
                # would.
                decoded = _decode_pnn_record(record_hex, skip_ff_gaps=False) or {}
                items = decoded.get("items") or []
                if not any(item.get("tag") == "43" for item in items):
                    missing_full.append(number)
                for item in items:
                    if "parseErrorOffset" in item:
                        unreadable.append({
                            "record": number,
                            "reason": f"no TLV object at byte {item['parseErrorOffset']}",
                        })
                        continue
                    tag = item.get("tag")
                    if str(tag or "").startswith("FF"):
                        unreadable.append({
                            "record": number,
                            "reason": f"'FF' bytes in front of an object (read as tag {tag})",
                        })
                        continue
                    if tag not in ("43", "45"):
                        continue
                    value = bytes.fromhex(str(item.get("raw") or ""))
                    ie = decode_network_name_ie(value)
                    if ie is None:
                        reason = "octet 3 b8 (ext) is clear" if value else "empty value"
                    elif ie.encoding not in (ENCODING_GSM7_PACKED, ENCODING_UCS2_BE):
                        reason = f"reserved coding scheme {ie.coding_scheme}"
                    elif ie.error is not None:
                        reason = ie.error
                    else:
                        reason = ""
                    if reason:
                        unreadable.append({"record": number, "tag": tag, "reason": reason})
                        continue
                    body = value[1:]
                    if (
                        ie.encoding == ENCODING_GSM7_PACKED
                        and ie.spare_bits == 0
                        and (len(body) * 8) % 7 != 0
                        and all(0x20 <= b < 0x7F for b in body)
                    ):
                        unpacked.append({
                            "record": number,
                            "tag": tag,
                            "handset": ie.text,
                            "ascii": body.decode("ascii"),
                        })

            if missing_full:
                self._add(
                    code="YRL-PNN-001",
                    severity="FAIL",
                    spec="3GPP TS 31.102 §4.2.58",
                    path=path,
                    message=(
                        "EF.PNN record(s) "
                        + ", ".join(str(n) for n in missing_full)
                        + " have no '43' object (full name for network, mandatory)."
                    ),
                    recommendation=(
                        "Give every record in use a '43' TLV with the full network name "
                        "as TS 24.008 Network Name contents, or leave the record all 'FF'."
                    ),
                    evidence={"records": missing_full, "record_size": size},
                )
            if unreadable:
                self._add(
                    code="YRL-PNN-002",
                    severity="WARN",
                    spec="3GPP TS 31.102 §4.2.58 / 3GPP TS 24.008 §10.5.3.5a",
                    path=path,
                    message=(
                        "EF.PNN holds content a handset cannot read as a network name: "
                        + "; ".join(
                            f"record {u['record']}"
                            + (f" tag {u['tag']}" if "tag" in u else "")
                            + f": {u['reason']}"
                            for u in unreadable[:4]
                        )
                        + (f" (and {len(unreadable) - 4} more)" if len(unreadable) > 4 else "")
                        + "."
                    ),
                    recommendation=(
                        "Write each name as Network Name contents: octet 3 with b8 = 1 and "
                        "coding scheme 000 (GSM 7-bit packed) or 001 (UCS2), then the text."
                    ),
                    evidence={"findings": unreadable},
                )
            if unpacked:
                first = unpacked[0]
                self._add(
                    code="YRL-PNN-003",
                    severity="WARN",
                    spec="3GPP TS 24.008 §10.5.3.5a",
                    path=path,
                    message=(
                        "EF.PNN name(s) in record(s) "
                        + ", ".join(sorted({str(u["record"]) for u in unpacked}, key=int))
                        + f" read as \"{first['handset']}\" on a handset but look like "
                        f"\"{first['ascii']}\" written one ASCII byte per character; "
                        "coding scheme 000 is GSM 7-bit packed."
                    ),
                    recommendation=(
                        "Re-encode the name packed (the SAIP Tool EF.PNN wizard does), "
                        "with the spare-bit count of the last octet in octet 3."
                    ),
                    evidence={"names": unpacked},
                )

    def _check_ef_msisdn_fplmn_ecc_encoding(self, section_items: list[tuple[str, Any]]) -> None:
        """YRL-MSISDN-* / YRL-FPLMN-* / YRL-ECC-* / YRL-EHPLMN-* / YRL-GID-*:
        ADN record and list-alignment checks for five further EFs.

        - ``YRL-MSISDN-001`` (FAIL): EF.MSISDN record shorter than 14 bytes
          (3GPP TS 31.102 §4.2.26 -- ADN record minimum).
        - ``YRL-FPLMN-001`` (WARN): EF.FPLMN length not a multiple of 3 bytes
          (3GPP TS 31.102 §4.2.20 -- each entry is 3-byte PLMN BCD).
        - ``YRL-ECC-001`` (WARN): EF.ECC record not a multiple of 4 bytes
          (3GPP TS 31.102 §4.2.21 -- each record is 3B BCD number + 1B category).
        - ``YRL-EHPLMN-001`` (WARN): EF.EHPLMN length not a multiple of 3 bytes
          (3GPP TS 31.102 §4.2.84 -- same encoding as EF.FPLMN).
        - ``YRL-GID-001`` (WARN): EF.GID1 or EF.GID2 content is all 0xFF bytes
          (3GPP TS 31.102 §4.2.10 / §4.2.11 -- not personalised).
        """
        _LIST_CHECKS = {
            "6F7B": ("YRL-FPLMN-001",  "EF.FPLMN",  "WARN", 3, "3GPP TS 31.102 §4.2.20"),
            "6FB7": ("YRL-ECC-001",    "EF.ECC",    "WARN", 4, "3GPP TS 31.102 §4.2.21"),
            "6FD9": ("YRL-EHPLMN-001", "EF.EHPLMN", "WARN", 3, "3GPP TS 31.102 §4.2.84"),
        }
        _GID_FIDS = {"6F3E": "EF.GID1", "6F3F": "EF.GID2"}
        for _pe_type, pe in section_items:
            if not isinstance(pe, dict):
                continue
            file_obj = pe.get("file")
            if not isinstance(file_obj, dict):
                continue
            for cmd in file_obj.get("fileManagementCMD", []):
                block = cmd.get("@") if isinstance(cmd, dict) else None
                if not isinstance(block, list) or len(block) < 2:
                    continue
                params = block[1] if isinstance(block[1], dict) else {}
                fid_raw = params.get("fileID")
                fid_hex = self._coerce_hex_string(fid_raw)
                if fid_hex is None:
                    continue
                fid_upper = fid_hex.upper()
                fill_raw = params.get("fillFileContent")
                fill_hex = self._coerce_hex_string(fill_raw)
                if fill_hex is None:
                    continue
                fill_hex = fill_hex.upper()
                byte_len = len(fill_hex) // 2

                if fid_upper == "6F40":
                    # EF.MSISDN -- ADN minimum is 14 bytes.
                    if byte_len < 14:
                        self._add(
                            code="YRL-MSISDN-001",
                            severity="FAIL",
                            spec="3GPP TS 31.102 §4.2.26",
                            path="genericFileManagement.EF.MSISDN.fillFileContent",
                            message=(
                                f"EF.MSISDN record is {byte_len} byte(s); ADN minimum "
                                f"is 14 bytes (ToN/NPI + num-len + BCD 10B + CCP + EXT)."
                            ),
                            recommendation="Encode EF.MSISDN with at least 14 bytes.",
                            evidence={"fid": fid_upper, "byte_length": byte_len},
                        )
                elif fid_upper in _LIST_CHECKS:
                    code, ef_label, sev, modulus, spec = _LIST_CHECKS[fid_upper]
                    if byte_len % modulus != 0:
                        self._add(
                            code=code,
                            severity=sev,
                            spec=spec,
                            path=f"genericFileManagement.{ef_label}.fillFileContent",
                            message=(
                                f"{ef_label} is {byte_len} byte(s); must be a multiple "
                                f"of {modulus} bytes (each entry is {modulus} bytes)."
                            ),
                            recommendation=f"Pad or trim {ef_label} to a multiple of {modulus} bytes.",
                            evidence={"fid": fid_upper, "byte_length": byte_len},
                        )
                elif fid_upper in _GID_FIDS:
                    ef_label = _GID_FIDS[fid_upper]
                    if byte_len > 0 and all(
                        int(fill_hex[i: i + 2], 16) == 0xFF
                        for i in range(0, len(fill_hex), 2)
                    ):
                        self._add(
                            code="YRL-GID-001",
                            severity="WARN",
                            spec="3GPP TS 31.102 §4.2.10",
                            path=f"genericFileManagement.{ef_label}.fillFileContent",
                            message=(
                                f"{ef_label} is all 0xFF -- not personalised. "
                                f"Group identifier lock will not function."
                            ),
                            recommendation=f"Set {ef_label} to the intended group identifier byte(s).",
                            evidence={"fid": fid_upper, "byte_length": byte_len},
                        )

    def _check_ef_sms_cbmi_encoding(self, section_items: list[tuple[str, Any]]) -> None:
        """YRL-SMS-001 / YRL-CBMI-*: EF.SMS record size and CB identifier list alignment.

        - ``YRL-SMS-001`` (FAIL): EF.SMS record not 176 bytes (3GPP TS 31.102 §4.2.16).
        - ``YRL-CBMI-001`` (WARN): EF.CBMI content not a multiple of 2 bytes
          (3GPP TS 31.102 §4.2.14 -- each entry is a 2-byte message identifier).
        - ``YRL-CBMI-002`` (WARN): EF.CBMIR content not a multiple of 4 bytes
          (3GPP TS 31.102 §4.2.36 -- each range is start 2B + end 2B).
        """
        _TARGETS = {
            "6F3C": ("YRL-SMS-001",  "EF.SMS",   "FAIL", 176, 176, "3GPP TS 31.102 §4.2.16"),
            "6F45": ("YRL-CBMI-001", "EF.CBMI",  "WARN",   2,   2, "3GPP TS 31.102 §4.2.14"),
            "6F50": ("YRL-CBMI-002", "EF.CBMIR", "WARN",   4,   4, "3GPP TS 31.102 §4.2.36"),
        }
        for _pe_type, pe in section_items:
            if not isinstance(pe, dict):
                continue
            file_obj = pe.get("file")
            if not isinstance(file_obj, dict):
                continue
            for cmd in file_obj.get("fileManagementCMD", []):
                block = cmd.get("@") if isinstance(cmd, dict) else None
                if not isinstance(block, list) or len(block) < 2:
                    continue
                params = block[1] if isinstance(block[1], dict) else {}
                fid_raw = params.get("fileID")
                fid_hex = self._coerce_hex_string(fid_raw)
                if fid_hex is None or fid_hex.upper() not in _TARGETS:
                    continue
                code, ef_label, sev, modulus, exact, spec = _TARGETS[fid_hex.upper()]
                fill_raw = params.get("fillFileContent")
                fill_hex = self._coerce_hex_string(fill_raw)
                if fill_hex is None:
                    continue
                byte_len = len(fill_hex) // 2
                if exact == modulus:
                    # Fixed-size check (EF.SMS) vs alignment check (CBMI/CBMIR)
                    is_bad = (byte_len != exact) if ef_label == "EF.SMS" else (byte_len % modulus != 0)
                else:
                    is_bad = byte_len % modulus != 0
                if is_bad:
                    if ef_label == "EF.SMS":
                        msg = (
                            f"{ef_label} record is {byte_len} byte(s); "
                            f"must be exactly 176 (status 1B + TPDU 175B)."
                        )
                        rec = "Ensure EF.SMS is exactly 176 bytes per record."
                    else:
                        msg = (
                            f"{ef_label} is {byte_len} byte(s); must be a multiple "
                            f"of {modulus} (each entry is {modulus} bytes)."
                        )
                        rec = f"Pad or trim {ef_label} to a multiple of {modulus} bytes."
                    self._add(
                        code=code,
                        severity=sev,
                        spec=spec,
                        path=f"genericFileManagement.{ef_label}.fillFileContent",
                        message=msg,
                        recommendation=rec,
                        evidence={"fid": fid_hex.upper(), "byte_length": byte_len},
                    )

    def _check_ef_suci_calc_info(self, section_items: list[tuple[str, Any]]) -> None:
        """YRL-SUCI-*: EF.SUCI-CALC-INFO encoding checks (3GPP TS 31.102 §4.4.11.3).

        EF.SUCI-CALC-INFO (FID 4F07) carries the SUCI computation parameters
        used by the ME to conceal the SUPI before transmission.  Key fields:

          Byte 1: Protection Scheme Identifier (PSI)
            0 = null-scheme (IMSI transmitted in the clear)
            1 = Profile A ECIES (X25519 + HKDF-SHA-256)
            2 = Profile B ECIES (NIST P-256 + HKDF-SHA-256)
          Byte 2: Home Network Public Key Identifier
          Bytes 3+: Home Network Public Key (scheme-dependent length)

        - ``YRL-SUCI-001`` (FAIL): Protection Scheme Identifier is not 0, 1, or 2.
        - ``YRL-SUCI-002`` (WARN): PSI ≠ 0 (non-null scheme) but file is shorter
          than 3 bytes -- home network public key absent; ME will fall back to
          null-scheme, defeating SUCI privacy.
        - ``YRL-SUCI-003`` (INFO): PSI = 0 (null-scheme) -- SUPI transmitted in
          the clear; acceptable for testing but inadvisable in production.
        """
        _EF_SUCI_FID = "4F07"
        _VALID_PSI = {0, 1, 2}
        file_defs = self._extract_file_definitions(section_items)

        for section_key, payload in section_items:
            if self._base_type_from_key(section_key).lower() not in ("usim", "opt-usim", "iot", "opt-iot"):
                continue
            for fd in file_defs:
                if fd.section_key != section_key:
                    continue
                if (fd.file_id or "").upper().replace(" ", "") != _EF_SUCI_FID:
                    continue
                raw_fill = fd.payload.get("fillFileContent")
                if raw_fill is None:
                    continue
                suci_hex = self._coerce_hex_string(raw_fill)
                if not suci_hex:
                    continue
                suci_hex = suci_hex.upper()
                suci_path = f"{section_key}.ef-suci-calc-info.fillFileContent"
                suci_bytes = len(suci_hex) // 2

                psi = int(suci_hex[:2], 16)

                if psi not in _VALID_PSI:
                    self._add(
                        code="YRL-SUCI-001",
                        severity="FAIL",
                        spec="3GPP TS 31.102 §4.4.11.3",
                        path=suci_path,
                        message=(
                            f"EF.SUCI-CALC-INFO Protection Scheme Identifier is 0x{psi:02X}; "
                            "only 0x00 (null), 0x01 (Profile A), and 0x02 (Profile B) are valid."
                        ),
                        recommendation="Set PSI to 0x01 (Profile A) or 0x02 (Profile B) for 5G SUCI privacy.",
                        evidence={"psi": f"0x{psi:02X}", "byte_length": suci_bytes},
                    )
                    continue

                if psi != 0 and suci_bytes < 3:
                    self._add(
                        code="YRL-SUCI-002",
                        severity="WARN",
                        spec="3GPP TS 31.102 §4.4.11.3",
                        path=suci_path,
                        message=(
                            f"EF.SUCI-CALC-INFO PSI=0x{psi:02X} (non-null scheme) "
                            f"but file is only {suci_bytes} byte(s) -- "
                            "home network public key is absent; ME will fall back to null-scheme."
                        ),
                        recommendation="Add the home network public key (bytes 3+) for the selected scheme.",
                        evidence={"psi": f"0x{psi:02X}", "byte_length": suci_bytes},
                    )

                if psi == 0:
                    self._add(
                        code="YRL-SUCI-003",
                        severity="INFO",
                        spec="3GPP TS 31.102 §4.4.11.3",
                        path=suci_path,
                        message=(
                            "EF.SUCI-CALC-INFO PSI=0x00 (null-scheme) -- "
                            "SUPI will be transmitted in the clear. "
                            "Acceptable for test profiles; not recommended for production."
                        ),
                        recommendation="Use Profile A (0x01) or Profile B (0x02) with a valid HNPK for production.",
                        evidence={"psi": "0x00"},
                    )

    def _check_ef_kc_encoding(self, section_items: list[tuple[str, Any]]) -> None:
        """YRL-KC-*: EF.KC / EF.KCGPRS byte-length checks (3GPP TS 31.102 §4.2.9b).

        Both files carry a GSM ciphering-key context: 8-byte Kc + 1-byte CKSN
        (Ciphering Key Sequence Number) = 9 bytes total.  A wrong size causes
        the ME to invalidate the key store, forcing re-authentication.

        - ``YRL-KC-001`` (FAIL): EF.KC (4F20) is not exactly 9 bytes.
        - ``YRL-KC-002`` (FAIL): EF.KCGPRS (4F52) is not exactly 9 bytes.
        """
        _KC_SIZE = 9
        _targets = [
            ("4F20", "YRL-KC-001", "EF.KC",     "ef-kc"),
            ("4F52", "YRL-KC-002", "EF.KCGPRS", "ef-kcgprs"),
        ]
        file_defs = self._extract_file_definitions(section_items)

        for section_key, payload in section_items:
            if self._base_type_from_key(section_key).lower() not in ("usim", "opt-usim", "iot", "opt-iot"):
                continue
            for fid, code, ef_name, ef_key in _targets:
                for fd in file_defs:
                    if fd.section_key != section_key:
                        continue
                    if (fd.file_id or "").upper().replace(" ", "") != fid:
                        continue
                    raw_fill = fd.payload.get("fillFileContent")
                    if raw_fill is None:
                        continue
                    kc_hex = self._coerce_hex_string(raw_fill)
                    if not kc_hex:
                        continue
                    kc_bytes = len(kc_hex) // 2
                    if kc_bytes == _KC_SIZE:
                        continue
                    self._add(
                        code=code,
                        severity="FAIL",
                        spec="3GPP TS 31.102 §4.2.9b",
                        path=f"{section_key}.{ef_key}.fillFileContent",
                        message=(
                            f"{ef_name} is {kc_bytes} byte(s); the specification "
                            f"requires exactly {_KC_SIZE} bytes (Kc 8B + CKSN 1B)."
                        ),
                        recommendation=f"Re-encode {ef_name} as exactly {_KC_SIZE} bytes.",
                        evidence={"hex": kc_hex[:18], "byte_length": kc_bytes},
                    )

    def _check_ef_start_hfn_encoding(self, section_items: list[tuple[str, Any]]) -> None:
        """YRL-STARTHFN-001: EF.START-HFN byte-length check (3GPP TS 31.102 §4.2.40).

        EF.START-HFN (FID 6F5B) carries the RRC HFN start values for CS and PS
        domains: START-CS (3B) + START-PS (3B) = 6 bytes total.  A wrong size
        prevents UTRAN cipher initialisation (TS 33.102 §6.6.2).

        - ``YRL-STARTHFN-001`` (FAIL): EF.START-HFN is not exactly 6 bytes.
        """
        _EF_STARTHFN_FID = "6F5B"
        _STARTHFN_SIZE = 6
        file_defs = self._extract_file_definitions(section_items)

        for section_key, payload in section_items:
            if self._base_type_from_key(section_key).lower() not in ("usim", "opt-usim", "iot", "opt-iot"):
                continue
            for fd in file_defs:
                if fd.section_key != section_key:
                    continue
                if (fd.file_id or "").upper().replace(" ", "") != _EF_STARTHFN_FID:
                    continue
                raw_fill = fd.payload.get("fillFileContent")
                if raw_fill is None:
                    continue
                hfn_hex = self._coerce_hex_string(raw_fill)
                if not hfn_hex:
                    continue
                hfn_bytes = len(hfn_hex) // 2
                if hfn_bytes == _STARTHFN_SIZE:
                    continue
                self._add(
                    code="YRL-STARTHFN-001",
                    severity="FAIL",
                    spec="3GPP TS 31.102 §4.2.40",
                    path=f"{section_key}.ef-start-hfn.fillFileContent",
                    message=(
                        f"EF.START-HFN is {hfn_bytes} byte(s); the specification "
                        f"requires exactly {_STARTHFN_SIZE} bytes (START-CS 3B + START-PS 3B)."
                    ),
                    recommendation=f"Re-encode EF.START-HFN as exactly {_STARTHFN_SIZE} bytes.",
                    evidence={"hex": hfn_hex[:12], "byte_length": hfn_bytes},
                )

    def _check_ef_epsnsc_encoding(self, section_items: list[tuple[str, Any]]) -> None:
        """YRL-EPSNSC-001: EF.EPSNSC byte-length check (3GPP TS 31.102 §4.2.77).

        EF.EPSNSC (FID 6FE4) must be exactly 54 bytes.  An incorrect size causes
        the ME to discard the EPS NAS security context, forcing full re-authentication
        on every attach -- a significant impact on IoT devices with large attach cycles.

        - ``YRL-EPSNSC-001`` (FAIL): EF.EPSNSC is not exactly 54 bytes.
        """
        _EF_EPSNSC_FID = "6FE4"
        _EPSNSC_SIZE = 54
        file_defs = self._extract_file_definitions(section_items)

        for section_key, payload in section_items:
            if self._base_type_from_key(section_key).lower() not in ("usim", "opt-usim", "iot", "opt-iot"):
                continue
            for fd in file_defs:
                if fd.section_key != section_key:
                    continue
                if (fd.file_id or "").upper().replace(" ", "") != _EF_EPSNSC_FID:
                    continue
                raw_fill = fd.payload.get("fillFileContent")
                if raw_fill is None:
                    continue
                epsnsc_hex = self._coerce_hex_string(raw_fill)
                if not epsnsc_hex:
                    continue
                epsnsc_bytes = len(epsnsc_hex) // 2
                if epsnsc_bytes == _EPSNSC_SIZE:
                    continue
                self._add(
                    code="YRL-EPSNSC-001",
                    severity="FAIL",
                    spec="3GPP TS 31.102 §4.2.77",
                    path=f"{section_key}.ef-epsnsc.fillFileContent",
                    message=(
                        f"EF.EPSNSC is {epsnsc_bytes} byte(s); the specification "
                        f"requires exactly {_EPSNSC_SIZE} bytes."
                    ),
                    recommendation=f"Re-encode EF.EPSNSC as exactly {_EPSNSC_SIZE} bytes.",
                    evidence={"hex": epsnsc_hex[:20], "byte_length": epsnsc_bytes},
                )

    def _check_ef_keys_encoding(self, section_items: list[tuple[str, Any]]) -> None:
        """YRL-KEYS-*: EF.KEYS and EF.KEYSPS byte-length checks (3GPP TS 31.102 §4.2.9).

        Both files must be exactly 33 bytes: 1-byte key set identifier +
        16-byte CK (Cipher Key) + 16-byte IK (Integrity Key).  A wrong size
        causes the ME to discard the key context, forcing a full re-authentication
        on the next attach and blocking handover cipher continuity.

        - ``YRL-KEYS-001`` (FAIL): EF.KEYS (6F08) is not exactly 33 bytes.
        - ``YRL-KEYS-002`` (FAIL): EF.KEYSPS (6F09) is not exactly 33 bytes.
        """
        _EF_KEYS_FID   = "6F08"
        _EF_KEYSPS_FID = "6F09"
        _KEYS_SIZE = 33
        file_defs = self._extract_file_definitions(section_items)

        _targets = [
            (_EF_KEYS_FID,   "YRL-KEYS-001", "EF.KEYS",   "6F08", "ef-keys"),
            (_EF_KEYSPS_FID, "YRL-KEYS-002", "EF.KEYSPS", "6F09", "ef-keysps"),
        ]

        for section_key, payload in section_items:
            if self._base_type_from_key(section_key).lower() not in ("usim", "opt-usim", "iot", "opt-iot"):
                continue
            for fid, code, ef_name, fid_label, ef_key in _targets:
                for fd in file_defs:
                    if fd.section_key != section_key:
                        continue
                    if (fd.file_id or "").upper().replace(" ", "") != fid:
                        continue
                    raw_fill = fd.payload.get("fillFileContent")
                    if raw_fill is None:
                        continue
                    keys_hex = self._coerce_hex_string(raw_fill)
                    if not keys_hex:
                        continue
                    keys_bytes = len(keys_hex) // 2
                    if keys_bytes == _KEYS_SIZE:
                        continue
                    self._add(
                        code=code,
                        severity="FAIL",
                        spec="3GPP TS 31.102 §4.2.9",
                        path=f"{section_key}.{ef_key}.fillFileContent",
                        message=(
                            f"{ef_name} is {keys_bytes} byte(s); the specification "
                            f"requires exactly {_KEYS_SIZE} bytes "
                            "(KSI 1B + CK 16B + IK 16B)."
                        ),
                        recommendation=f"Re-encode {ef_name} as exactly {_KEYS_SIZE} bytes.",
                        evidence={"hex": keys_hex[:10], "byte_length": keys_bytes},
                    )

    def _check_ef_loci_encoding(self, section_items: list[tuple[str, Any]]) -> None:
        """YRL-LOCI-*: EF.LOCI byte-length check (3GPP TS 31.102 §4.2.7).

        EF.LOCI (FID 6F7E) must be exactly 11 bytes.  A wrong size causes ME
        rejection of the file and prevents GSM/UMTS location registration.

        - ``YRL-LOCI-001`` (FAIL): EF.LOCI is not exactly 11 bytes.
        """
        _EF_LOCI_FID = "6F7E"
        _LOCI_SIZE = 11
        file_defs = self._extract_file_definitions(section_items)

        for section_key, payload in section_items:
            if self._base_type_from_key(section_key).lower() not in ("usim", "opt-usim", "iot", "opt-iot"):
                continue
            for fd in file_defs:
                if fd.section_key != section_key:
                    continue
                if (fd.file_id or "").upper().replace(" ", "") != _EF_LOCI_FID:
                    continue
                raw_fill = fd.payload.get("fillFileContent")
                if raw_fill is None:
                    continue
                loci_hex = self._coerce_hex_string(raw_fill)
                if not loci_hex:
                    continue
                loci_bytes = len(loci_hex) // 2
                if loci_bytes == _LOCI_SIZE:
                    continue
                self._add(
                    code="YRL-LOCI-001",
                    severity="FAIL",
                    spec="3GPP TS 31.102 §4.2.7",
                    path=f"{section_key}.ef-loci.fillFileContent",
                    message=(
                        f"EF.LOCI is {loci_bytes} byte(s); the specification "
                        f"requires exactly {_LOCI_SIZE} bytes "
                        "(TMSI 4B + LAI 5B + RFU 1B + LUS 1B)."
                    ),
                    recommendation=f"Re-encode EF.LOCI as exactly {_LOCI_SIZE} bytes.",
                    evidence={"hex": loci_hex[:22], "byte_length": loci_bytes},
                )

    def _check_ef_epsloci_encoding(self, section_items: list[tuple[str, Any]]) -> None:
        """YRL-EPSLOCI-*: EF.EPSLOCI byte-length check (3GPP TS 31.102 §4.2.76).

        EF.EPSLOCI (FID 6FE3) must be exactly 18 bytes.  A wrong size blocks
        EPS (LTE) location registration.

        - ``YRL-EPSLOCI-001`` (FAIL): EF.EPSLOCI is not exactly 18 bytes.
        """
        _EF_EPSLOCI_FID = "6FE3"
        _EPSLOCI_SIZE = 18
        file_defs = self._extract_file_definitions(section_items)

        for section_key, payload in section_items:
            if self._base_type_from_key(section_key).lower() not in ("usim", "opt-usim", "iot", "opt-iot"):
                continue
            for fd in file_defs:
                if fd.section_key != section_key:
                    continue
                if (fd.file_id or "").upper().replace(" ", "") != _EF_EPSLOCI_FID:
                    continue
                raw_fill = fd.payload.get("fillFileContent")
                if raw_fill is None:
                    continue
                epsloci_hex = self._coerce_hex_string(raw_fill)
                if not epsloci_hex:
                    continue
                epsloci_bytes = len(epsloci_hex) // 2
                if epsloci_bytes == _EPSLOCI_SIZE:
                    continue
                self._add(
                    code="YRL-EPSLOCI-001",
                    severity="FAIL",
                    spec="3GPP TS 31.102 §4.2.76",
                    path=f"{section_key}.ef-epsloci.fillFileContent",
                    message=(
                        f"EF.EPSLOCI is {epsloci_bytes} byte(s); the specification "
                        f"requires exactly {_EPSLOCI_SIZE} bytes "
                        "(GUTI 10B + Last Visited TAI 5B + EPS Update Status 1B + RFU 2B)."
                    ),
                    recommendation=f"Re-encode EF.EPSLOCI as exactly {_EPSLOCI_SIZE} bytes.",
                    evidence={"hex": epsloci_hex[:36], "byte_length": epsloci_bytes},
                )

    def _check_ef_est_encoding(self, section_items: list[tuple[str, Any]]) -> None:
        """YRL-EST-*: EF.EST encoding and UST coherence (3GPP TS 31.102 §4.2.46).

        EF.EST (FID 6F56) holds enabled-service toggle bits.  Each bit that is
        set means the ME treats the corresponding service as **active** rather
        than merely *available*.  If a bit is set in EF.EST for a service that
        is not marked available in the UST, the ME will never engage the feature
        regardless of the EST bit value.

        - ``YRL-EST-001`` (FAIL): EF.EST content is empty (no bytes).
        - ``YRL-EST-002`` (WARN): a bit is set in EF.EST for a UST service that
          is not available (or cannot be determined from UST) -- service will
          never activate on this profile.
        """
        _EF_EST_FID = "6F56"
        # EF.EST bit-index (0-based, LSB) → UST service number (1-based).
        # 3GPP TS 31.102 §4.2.46, Table 13.
        _EST_BIT_TO_UST_SERVICE = {
            0: 2,   # FDN
            1: 6,   # BDN
            2: 17,  # ACL
            3: 33,  # DCK
            4: 90,  # Emergency Call Codes
        }

        file_defs = self._extract_file_definitions(section_items)
        ust_bits: list[int] | None = self._extract_service_bits_from_payload(
            section_items, service_name="ust"
        )

        for section_key, payload in section_items:
            if self._base_type_from_key(section_key).lower() not in ("usim", "opt-usim", "iot", "opt-iot"):
                continue
            for fd in file_defs:
                if fd.section_key != section_key:
                    continue
                if (fd.file_id or "").upper().replace(" ", "") != _EF_EST_FID:
                    continue
                raw_fill = fd.payload.get("fillFileContent")
                if raw_fill is None:
                    continue
                est_hex_raw = self._coerce_hex_string(raw_fill)
                est_hex = (est_hex_raw or "").upper()
                est_path = f"{section_key}.ef-est.fillFileContent"

                if len(est_hex) == 0:
                    self._add(
                        code="YRL-EST-001",
                        severity="FAIL",
                        spec="3GPP TS 31.102 §4.2.46",
                        path=est_path,
                        message="EF.EST content is empty -- no enabled-service toggle bytes present.",
                        recommendation="Provide at least 1 byte for EF.EST (e.g. 0x00 if no services are enabled).",
                        evidence={"hex": est_hex},
                    )
                    continue

                est_bytes = [int(est_hex[i:i+2], 16) for i in range(0, len(est_hex), 2)]

                for bit_index, ust_service in _EST_BIT_TO_UST_SERVICE.items():
                    byte_pos = bit_index // 8
                    bit_pos  = bit_index % 8
                    if byte_pos >= len(est_bytes):
                        continue
                    bit_active = bool(est_bytes[byte_pos] & (1 << bit_pos))
                    if not bit_active:
                        continue
                    if ust_bits is None:
                        continue
                    ust_available = self._service_bit_is_set(ust_bits, ust_service)
                    if ust_available:
                        continue
                    self._add(
                        code="YRL-EST-002",
                        severity="WARN",
                        spec="3GPP TS 31.102 §4.2.46",
                        path=est_path,
                        message=(
                            f"EF.EST bit {bit_index} (UST service {ust_service}) is set "
                            f"but UST service {ust_service} is not available -- "
                            "the ME will never activate this feature."
                        ),
                        recommendation=(
                            f"Either enable UST service {ust_service} or clear "
                            f"EF.EST bit {bit_index}."
                        ),
                        evidence={
                            "est_byte": f"0x{est_bytes[byte_pos]:02X}",
                            "bit_index": bit_index,
                            "ust_service": ust_service,
                        },
                    )

    def _check_ef_spn_encoding(self, section_items: list[tuple[str, Any]]) -> None:
        """YRL-SPN-*: EF.SPN byte-level encoding checks (3GPP TS 31.102 §4.2.12).

        EF.SPN (FID 6F46) is exactly 17 bytes:
          Byte 1: display-conditions bitmask (bits 0-1 defined, rest reserved/0).
          Bytes 2-17: operator name, GSM7 or UCS2 default alphabet, unused bytes = 0xFF.

        - ``YRL-SPN-001`` (FAIL): EF.SPN is not exactly 17 bytes.
        - ``YRL-SPN-002`` (WARN): display-conditions byte has reserved bits 2-7 set.
        - ``YRL-SPN-003`` (WARN): bytes 2-17 are all 0xFF -- operator name not configured.
        """
        _EF_SPN_FID = "6F46"
        file_defs = self._extract_file_definitions(section_items)

        for section_key, payload in section_items:
            if self._base_type_from_key(section_key).lower() not in ("usim", "opt-usim", "iot", "opt-iot"):
                continue
            for fd in file_defs:
                if fd.section_key != section_key:
                    continue
                if (fd.file_id or "").upper().replace(" ", "") != _EF_SPN_FID:
                    continue
                raw_fill = fd.payload.get("fillFileContent")
                spn_hex = self._coerce_hex_string(raw_fill)
                if spn_hex is None:
                    continue
                spn_hex = spn_hex.upper()
                spn_path = f"{section_key}.ef-spn.fillFileContent"
                spn_bytes = len(spn_hex) // 2

                if spn_bytes != 17:
                    self._add(
                        code="YRL-SPN-001",
                        severity="FAIL",
                        spec="3GPP TS 31.102 §4.2.12",
                        path=spn_path,
                        message=(
                            f"EF.SPN is {spn_bytes} byte(s); the specification "
                            "requires exactly 17 bytes (1 display-conditions + 16 name)."
                        ),
                        recommendation="Re-encode EF.SPN as exactly 17 bytes, padding the name with 0xFF.",
                        evidence={"hex": spn_hex[:34], "byte_length": spn_bytes},
                    )
                    continue

                disp_byte = int(spn_hex[:2], 16)
                reserved_bits = disp_byte & 0xFC
                if reserved_bits != 0:
                    self._add(
                        code="YRL-SPN-002",
                        severity="WARN",
                        spec="3GPP TS 31.102 §4.2.12",
                        path=spn_path,
                        message=(
                            f"EF.SPN display-conditions byte is 0x{disp_byte:02X}; "
                            "bits 2-7 are reserved and should be zero."
                        ),
                        recommendation="Clear reserved bits 2-7 in the display-conditions byte.",
                        evidence={"display_conditions": f"0x{disp_byte:02X}"},
                    )

                name_hex = spn_hex[2:]
                if all(c == "F" for c in name_hex):
                    self._add(
                        code="YRL-SPN-003",
                        severity="WARN",
                        spec="3GPP TS 31.102 §4.2.12",
                        path=spn_path,
                        message=(
                            "EF.SPN name bytes (2-17) are all 0xFF -- "
                            "operator name is not configured."
                        ),
                        recommendation="Set bytes 2-17 to the operator name in GSM7 or UCS2 encoding.",
                        evidence={"name_hex": name_hex[:16] + "..."},
                    )

    def _check_ef_smsp_encoding(self, section_items: list[tuple[str, Any]]) -> None:
        """YRL-SMSP-*: EF.SMSP record length check (3GPP TS 31.102 §4.2.27).

        EF.SMSP (FID 6F42) is a linear-fixed EF; each record must be at least
        28 bytes (the mandatory header fields).  Records shorter than this
        indicate a truncated or incorrectly sized SMSP record which will cause
        SMS origination failures on some ME implementations.

        - ``YRL-SMSP-001`` (FAIL): a record is shorter than 28 bytes.
        - ``YRL-SMSP-002`` (WARN): the SMSC address length byte (byte 2)
          indicates a dialling number longer than 20 digits (max SC address
          in E.164 / TS 31.102).
        """
        _EF_SMSP_FID = "6F42"
        file_defs = self._extract_file_definitions(section_items)

        for section_key, payload in section_items:
            if self._base_type_from_key(section_key).lower() not in ("usim", "opt-usim", "iot", "opt-iot"):
                continue
            for fd in file_defs:
                if fd.section_key != section_key:
                    continue
                if (fd.file_id or "").upper().replace(" ", "") != _EF_SMSP_FID:
                    continue
                raw_fill = fd.payload.get("fillFileContent")
                smsp_hex = self._coerce_hex_string(raw_fill)
                if smsp_hex is None:
                    continue
                smsp_hex = smsp_hex.upper()
                smsp_path = f"{section_key}.ef-smsp.fillFileContent"
                smsp_bytes = len(smsp_hex) // 2

                if smsp_bytes < 28:
                    self._add(
                        code="YRL-SMSP-001",
                        severity="FAIL",
                        spec="3GPP TS 31.102 §4.2.27",
                        path=smsp_path,
                        message=(
                            f"EF.SMSP record is {smsp_bytes} byte(s); "
                            "the minimum is 28 bytes (3GPP TS 31.102 §4.2.27)."
                        ),
                        recommendation="Ensure each SMSP record is at least 28 bytes.",
                        evidence={"hex": smsp_hex[:56], "byte_length": smsp_bytes},
                    )
                    continue

                # Byte 2 (index 2) = SMSC address length in the service centre
                # address field.  0xFF means "SC address not set" -- skip.
                # Maximum valid E.164 SC address is 11 bytes (ToN/NPI + 10 BCD).
                sc_len = int(smsp_hex[2:4], 16)
                if sc_len != 0xFF and sc_len > 11:
                    self._add(
                        code="YRL-SMSP-002",
                        severity="WARN",
                        spec="3GPP TS 31.102 §4.2.27 / ITU-T E.164",
                        path=smsp_path,
                        message=(
                            f"EF.SMSP SC address length byte is 0x{sc_len:02X} ({sc_len}); "
                            "maximum is 11 (10 BCD digits + ToN/NPI byte). "
                            "Some ME implementations reject SMSP records with "
                            "an oversized SC address length."
                        ),
                        recommendation="Correct the SC address length byte to at most 0x0B.",
                        evidence={"sc_len_byte": f"0x{sc_len:02X}"},
                    )

    def _check_profile_header_core_fields(self, sections: dict[str, Any]) -> None:
        header = self._first_section_by_type(sections, "header")
        if isinstance(header, dict) is False:
            return

        for field_name in ("profileType", "eUICC-Mandatory-services"):
            if field_name in header:
                continue
            self._add(
                code="YRL-HDR-001",
                severity="WARN",
                spec="TS.48 / SAIP",
                path=f"header.{field_name}",
                message=f"Header field '{field_name}' is missing.",
                recommendation="Populate mandatory and interoperability-relevant header fields.",
            )

        self._check_mandatory_aids_entries(header)
        self._check_profile_version_coherence(header)
        self._check_profile_header_profile_type(header)
        self._check_mandatory_gfste_list(header)

    def _check_profile_version_coherence(self, header: dict[str, Any]) -> None:
        """YRL-HDR-006: the PE-Header version pair names a published TCA SAIP version.

        The pairs and their documents are ``saip_versions`` (read from each
        version's ASN.1 module). Every version's §8.2 has the eUICC refuse a
        major version it does not support and treat the minor version as
        informative, so an unknown major version fails and a known major with
        a minor no text prescribes is a warning. Elements the declared version
        does not define are ``_check_saip_version_grammar``.
        """
        from Tools.ProfilePackage.saip_versions import published_pairs, resolve_header_version

        major = header.get("major-version")
        minor = header.get("minor-version")
        if isinstance(major, int) is False or isinstance(minor, int) is False:
            return
        declared = resolve_header_version(int(major), int(minor))
        if declared.documents:
            return
        pairs = ", ".join(f"{m}.{n}" for m, n in published_pairs())
        newest = resolve_header_version(*published_pairs()[-1]).grammar
        if declared.withdrawn:
            self._add(
                code="YRL-HDR-006",
                severity="INFO",
                spec="TCA SAIP v3.4.1 §16 (Annex H)",
                path="header.major-version / header.minor-version",
                message=(
                    f"SAIP version {declared.text}: {declared.withdrawn}, so the profile "
                    "is not checked against a version grammar."
                ),
                recommendation=f"Declare one of {pairs} to have the profile checked.",
                evidence={"version": declared.text},
            )
            return
        severity = "WARN" if declared.known_major else "FAIL"
        effect = (
            "an eUICC of that major version accepts it and reads the minor version as "
            "informative"
            if declared.known_major
            else "an eUICC refuses a major version it does not support "
            "(unsupported-profile-version)"
        )
        self._add(
            code="YRL-HDR-006",
            severity=severity,
            spec=newest.cite("profile_header") if newest else "TCA SAIP",
            path="header.major-version / header.minor-version",
            message=(
                f"SAIP version {declared.text} is not prescribed by any published TCA SAIP "
                f"version; {effect}. The profile is not checked against a version grammar."
            ),
            recommendation=f"Set major/minor-version to one of {pairs}.",
            evidence={"version": declared.text, "published": pairs},
        )

    # Finding code per kind of version mismatch (saip_versions.VersionFinding).
    _VERSION_FINDING_CODES: dict[str, tuple[str, str]] = {
        "newer_major": ("YRL-VER-001", "FAIL"),
        "newer_minor": ("YRL-VER-002", "WARN"),
        "newer_text": ("YRL-VER-003", "INFO"),
        "removed": ("YRL-VER-004", "WARN"),
        "undefined": ("YRL-VER-005", "INFO"),
    }

    def _check_saip_version_grammar(self, sections: dict[str, Any]) -> None:
        """YRL-VER-001..005: elements the declared SAIP version does not define.

        Walks every PE against the grammar of the version the PE-Header
        names (``saip_versions.check_sections``) and reports each element,
        template OID or named bit that version lacks, once per element and
        PE, with every version that defines it.
        """
        from Tools.ProfilePackage.saip_versions import check_sections, header_version

        declared = header_version(sections)
        if declared is None or declared.grammar is None:
            return
        grammar = declared.grammar
        groups: dict[tuple[str, str, str], list[Any]] = {}
        for finding in check_sections(sections, declared):
            section = finding.path.split(".", 1)[0].split("[", 1)[0]
            groups.setdefault((finding.kind, finding.element, section), []).append(finding)
        for (kind, element, section), items in groups.items():
            code, severity = self._VERSION_FINDING_CODES[kind]
            first = items[0]
            defined = ", ".join(doc.label for doc in first.defined_in) or "no TCA SAIP version"
            what = "template OID" if first.template else "element"
            where = f"{len(items)} places in {section}" if len(items) > 1 else first.path
            if kind in ("newer_major", "newer_minor"):
                message = (
                    f"The header declares SAIP {declared.text} ({grammar.label}), which does not "
                    f"define the {what} '{element}' ({where}); {first.first.label} introduces it."
                )
                effect = (
                    "A profile that relies on it should declare that version: an eUICC of "
                    f"SAIP {declared.major} reads the profile by the major version it declares."
                    if kind == "newer_major"
                    else "An eUICC that implements only the declared minor version ignores "
                    f"it ({grammar.cite('profile_header')})."
                )
            elif kind == "newer_text":
                newer = ", ".join(doc.label for doc in first.defined_in)
                message = (
                    f"SAIP {declared.text} is prescribed by {grammar.label} and by {newer}; only "
                    f"{newer} defines the {what} '{element}' ({where})."
                )
                effect = f"An eUICC built to {grammar.label} ignores it."
            elif kind == "removed":
                message = (
                    f"{grammar.label} no longer defines the {what} '{element}' ({where}); "
                    f"defined in {defined}."
                )
                effect = "Check whether the profile was built for an earlier version."
            else:
                message = (
                    f"The {what} '{element}' ({where}) is not defined by any TCA SAIP "
                    "version in the library."
                )
                effect = "It comes from the decoder or a vendor extension."
            self._add(
                code=code,
                severity=severity,
                spec=(
                    f"{grammar.cite('profile_header')} / "
                    + (
                        grammar.cite("file_system_templates")
                        if first.template
                        else grammar.cite("asn1_module")
                    )
                ),
                path=first.path,
                message=message,
                recommendation=effect,
                evidence={
                    "declared": declared.text,
                    "checked_against": grammar.label,
                    "defined_in": [doc.document for doc in first.defined_in],
                    "paths": [item.path for item in items],
                },
            )

    def _check_profile_header_profile_type(self, header: dict[str, Any]) -> None:
        """YRL-HDR-008: ``profileType`` UTF-8 length 1..100 (TCA SAIP v3.4.1 §8.2.1)."""
        value = header.get("profileType")
        if value is None:
            return
        if isinstance(value, str) is False:
            return
        # The TCA SAIP grammar caps profileType at 100 UTF-8 characters.
        # Beyond that the field will not round-trip through pySim's ASN.1
        # SIZE constraint and is rejected by most production loaders.
        byte_length = len(value.encode("utf-8"))
        if byte_length == 0:
            self._add(
                code="YRL-HDR-008",
                severity="WARN",
                spec="TCA SAIP v3.4.1 §8.2.1",
                path="header.profileType",
                message="profileType is set but empty; the operator-facing name is blank.",
                recommendation="Set profileType to a 1..100 UTF-8 character description.",
            )
        elif byte_length > 100:
            self._add(
                code="YRL-HDR-008",
                severity="FAIL",
                spec="TCA SAIP v3.4.1 §8.2.1",
                path="header.profileType",
                message=(
                    f"profileType is {byte_length} UTF-8 bytes; SAIP grammar caps "
                    "this field at 100 bytes."
                ),
                recommendation="Shorten profileType to ≤ 100 UTF-8 bytes.",
                evidence={"byte_length": byte_length},
            )

    _OID_COMPONENT_RE = re.compile(r"^(0|[1-9]\d*)$")

    def _check_mandatory_gfste_list(self, header: dict[str, Any]) -> None:
        """YRL-HDR-007: ``eUICC-Mandatory-GFSTEList`` dotted-OID validity.

        TCA SAIP v3.4.1 §8.2.1 declares the field as a SEQUENCE OF OBJECT
        IDENTIFIER. Each entry must be a syntactically valid dotted-OID
        (e.g. ``2.23.143.1.2.3``), with each component being a non-negative
        integer and no leading zeros except for the literal ``0``.
        """
        entries = header.get("eUICC-Mandatory-GFSTEList")
        if isinstance(entries, list) is False or len(entries) == 0:
            return
        seen: set[str] = set()
        for index, entry in enumerate(entries):
            base_path = f"header.eUICC-Mandatory-GFSTEList[{index}]"
            text = "" if entry is None else str(entry).strip()
            if len(text) == 0:
                self._add(
                    code="YRL-HDR-007",
                    severity="FAIL",
                    spec="TCA SAIP v3.4.1 §8.2.1 / ITU-T X.660",
                    path=base_path,
                    message="GFSTE entry is empty.",
                    recommendation="Populate the OID or drop the entry.",
                )
                continue
            parts = text.split(".")
            if len(parts) < 2:
                self._add(
                    code="YRL-HDR-007",
                    severity="FAIL",
                    spec="TCA SAIP v3.4.1 §8.2.1 / ITU-T X.660",
                    path=base_path,
                    message=f"GFSTE entry {text!r} is not a dotted OID.",
                    recommendation="Use a dotted-OID form such as 2.23.143.1.2.3.",
                    evidence={"value": text},
                )
                continue
            invalid_component = False
            for component in parts:
                if self._OID_COMPONENT_RE.match(component) is None:
                    self._add(
                        code="YRL-HDR-007",
                        severity="FAIL",
                        spec="TCA SAIP v3.4.1 §8.2.1 / ITU-T X.660",
                        path=base_path,
                        message=(
                            f"GFSTE entry {text!r} has invalid OID component "
                            f"{component!r}; each component must be a non-negative "
                            "integer without leading zeros."
                        ),
                        recommendation="Re-encode the OID with decimal components.",
                        evidence={"value": text, "component": component},
                    )
                    invalid_component = True
                    break
            if invalid_component:
                continue
            if text in seen:
                self._add(
                    code="YRL-HDR-007",
                    severity="WARN",
                    spec="TCA SAIP v3.4.1 §8.2.1",
                    path=base_path,
                    message=f"GFSTE OID {text} is declared more than once.",
                    recommendation="Keep each mandatory GFSTE OID listed once.",
                )
            seen.add(text)

    def _check_mandatory_aids_entries(self, header: dict[str, Any]) -> None:
        """YRL-HDR-005: ``eUICC-Mandatory-AIDs`` entry shape (TCA SAIP v3.4.1 §8.2.1).

        Each entry must declare both ``aid`` (5..16 bytes per ISO 7816-5
        §8.5) and ``version`` (exactly 2 bytes per TCA SAIP v3.4.1 §8.2.1). An
        entry without an ``aid`` or ``version`` field cannot be encoded
        per the SAIP grammar and will be rejected by a conformant
        profile validator at load time.
        """
        entries = header.get("eUICC-Mandatory-AIDs")
        if isinstance(entries, list) is False or len(entries) == 0:
            return
        seen_aids: set[str] = set()
        for index, entry in enumerate(entries):
            base_path = f"header.eUICC-Mandatory-AIDs[{index}]"
            if isinstance(entry, dict) is False:
                self._add(
                    code="YRL-HDR-005",
                    severity="FAIL",
                    spec="TCA SAIP v3.4.1 §8.2.1",
                    path=base_path,
                    message="eUICC-Mandatory-AIDs entry is not a dict.",
                    recommendation="Encode each entry as {aid: <hex>, version: <2 bytes hex>}.",
                )
                continue
            aid_value = entry.get("aid") if "aid" in entry else entry.get("aid_hex")
            version_value = (
                entry.get("version") if "version" in entry else entry.get("version_hex")
            )
            aid_hex = self._coerce_hex_string(aid_value) if aid_value is not None else None
            version_hex = (
                self._coerce_hex_string(version_value) if version_value is not None else None
            )
            if aid_hex is None or len(aid_hex) == 0:
                self._add(
                    code="YRL-HDR-005",
                    severity="FAIL",
                    spec="TCA SAIP v3.4.1 §8.2.1 / ISO 7816-5 §8.5",
                    path=f"{base_path}.aid",
                    message="eUICC-Mandatory-AIDs entry is missing the AID field.",
                    recommendation="Populate the AID (5..16 byte hex).",
                )
            else:
                aid_len = len(aid_hex) // 2
                if aid_len < 5 or aid_len > 16:
                    self._add(
                        code="YRL-HDR-005",
                        severity="FAIL",
                        spec="ISO 7816-5 §8.5",
                        path=f"{base_path}.aid",
                        message=(
                            f"AID byte length {aid_len} is outside the ISO 7816-5 "
                            "range 5..16."
                        ),
                        recommendation="Encode the AID as 5..16 bytes.",
                        evidence={"aid": aid_hex},
                    )
                else:
                    key = aid_hex.upper()
                    if key in seen_aids:
                        self._add(
                            code="YRL-HDR-005",
                            severity="WARN",
                            spec="TCA SAIP v3.4.1 §8.2.1",
                            path=f"{base_path}.aid",
                            message=(
                                f"Duplicate AID {key} declared in eUICC-Mandatory-AIDs."
                            ),
                            recommendation="Keep each mandatory library AID listed once.",
                        )
                    seen_aids.add(key)
            if version_hex is None or len(version_hex) == 0:
                self._add(
                    code="YRL-HDR-005",
                    severity="FAIL",
                    spec="TCA SAIP v3.4.1 §8.2.1",
                    path=f"{base_path}.version",
                    message="eUICC-Mandatory-AIDs entry is missing the version field.",
                    recommendation="Populate the package version (exactly 2 bytes hex).",
                )
            elif len(version_hex) != 4:
                self._add(
                    code="YRL-HDR-005",
                    severity="FAIL",
                    spec="TCA SAIP v3.4.1 §8.2.1",
                    path=f"{base_path}.version",
                    message=(
                        f"eUICC-Mandatory-AIDs version byte length "
                        f"{len(version_hex) // 2} is not 2."
                    ),
                    recommendation="Encode the package version as exactly 2 bytes hex.",
                    evidence={"version": version_hex},
                )

    def _check_connectivity_parameters(self, sections: dict[str, Any]) -> None:
        """YRL-HDR-002/-003/-004: profile header connectivityParameters checks.

        When present, ``connectivityParameters`` carries BIP / CAT-TP bearer
        configuration (ETSI TS 102 223 §8.52 / GSMA TS.48 §7.2).  Checks:

        - ``YRL-HDR-002`` (WARN): a sub-field value is not valid hex.
        - ``YRL-HDR-003`` (WARN): ``port`` or ``portNumber`` value outside
          the registered IANA port range 1..65535.
        - ``YRL-HDR-004`` (INFO): ``transportProtocol`` byte is not one of
          the TS 102 223 §8.52 registered values (0x02 UDP, 0x03 TCP).
        """
        header = self._first_section_by_type(sections, "header")
        if not isinstance(header, dict):
            return
        conn = header.get("connectivityParameters")
        if not isinstance(conn, dict) or len(conn) == 0:
            return

        for sub_key, sub_val in conn.items():
            sub_hex = self._coerce_hex_string(sub_val)
            if sub_hex is None:
                # Non-hex sub-fields are not always wrong, but flag if the
                # value is a non-empty string that does not parse as hex.
                if isinstance(sub_val, str) and len(sub_val.strip()) > 0:
                    self._add(
                        code="YRL-HDR-002",
                        severity="WARN",
                        spec="ETSI TS 102 223 §8.52",
                        path=f"header.connectivityParameters.{sub_key}",
                        message=(
                            f"connectivityParameters.{sub_key} value is not valid hex: "
                            f"{repr(sub_val[:40])}."
                        ),
                        recommendation="Encode connectivityParameters sub-fields as hex byte strings.",
                        evidence={"sub_key": sub_key, "raw_value": str(sub_val)[:40]},
                    )
                continue

            lk = sub_key.lower().replace("-", "").replace("_", "")

            # Port-number range check -- TS 102 223 §8.52 encodes port as
            # a 2-byte big-endian integer; valid IANA range 1..65535.
            if lk in ("port", "portnumber", "destinationport", "localport"):
                if self._looks_like_hex(sub_hex):
                    port_int = int(sub_hex, 16)
                    if port_int == 0 or port_int > 65535:
                        self._add(
                            code="YRL-HDR-003",
                            severity="WARN",
                            spec="ETSI TS 102 223 §8.52 / IANA",
                            path=f"header.connectivityParameters.{sub_key}",
                            message=(
                                f"connectivityParameters.{sub_key}=0x{sub_hex} "
                                f"({port_int}) is outside the valid port range 1..65535."
                            ),
                            recommendation="Use a valid IANA port number (e.g. 0x0AF0 for OTA port 2800).",
                            evidence={"sub_key": sub_key, "port_value": port_int},
                        )

            # Transport-protocol byte -- TS 102 223 §8.52 table:
            # 0x02 = UDP, 0x03 = TCP (most common for BIP OTA)
            if lk in ("transportprotocol", "protocol", "transportlayerprotocol"):
                if self._looks_like_hex(sub_hex):
                    proto = int(sub_hex, 16)
                    if proto not in (0x02, 0x03):
                        self._add(
                            code="YRL-HDR-004",
                            severity="INFO",
                            spec="ETSI TS 102 223 §8.52",
                            path=f"header.connectivityParameters.{sub_key}",
                            message=(
                                f"connectivityParameters.{sub_key}=0x{sub_hex} ({proto}) "
                                "is not a TS 102 223 §8.52 registered transport protocol "
                                "(0x02=UDP, 0x03=TCP)."
                            ),
                            recommendation="Use 0x02 (UDP) or 0x03 (TCP) unless the eUICC platform "
                                "documents a proprietary extension.",
                            evidence={"sub_key": sub_key, "protocol_byte": proto},
                        )

    # ------------------------------------------------------------------
    # Cross-PE consistency checks (ICCID / IMSI)
    #
    # ETSI TS 102 221 §13.2 stores EF.ICCID as a nibble-swapped BCD
    # bytestring matching the SAIP header's iccid field byte-for-byte.
    # 3GPP TS 31.102 §4.2.2 stores EF.IMSI with a parity-aware
    # length-prefixed encoding: byte 0 = body length (0x08 for a
    # standard 6..15 digit IMSI), byte 1 = ``(first_digit << 4) |
    # parity`` where parity = 0x1 for odd-digit IMSIs and 0x9 for
    # even-digit IMSIs, then 7 nibble-swapped BCD bytes with optional
    # ``F`` filler in the trailing nibble. Both encodings are easy to
    # get wrong by hand-editing template scaffolding, and the failure
    # mode (eUICC rejecting the profile, or worse: MNO rejecting
    # registration) is operationally expensive -- the linter keeps the
    # operator on the rails.
    # ------------------------------------------------------------------

    def _check_iccid_consistency(
        self,
        sections: dict[str, Any],
        section_items: list[tuple[str, Any]],
    ) -> None:
        header = self._first_section_by_type(sections, "header")
        if isinstance(header, dict) is False:
            return
        header_hex = self._coerce_hex_string(header.get("iccid"))
        if header_hex is None:
            return

        # Walk the MF section first; fall back to any section that
        # carries an ef-iccid. Deployed profiles almost always put
        # EF.ICCID under MF (TS 102 221 §13.2) but the linter stays
        # tolerant of loaders that hoist it elsewhere.
        ef_iccid_pairs: list[tuple[str, str]] = []
        for section_key, payload in section_items:
            for path, value in self._walk_with_choice_paths(payload):
                lowered = path.lower()
                if "ef-iccid" not in lowered:
                    continue
                if not lowered.endswith(".fillfilecontent"):
                    continue
                hex_text = self._coerce_hex_string(value)
                if hex_text is None:
                    continue
                ef_iccid_pairs.append((section_key, hex_text))

        if len(ef_iccid_pairs) == 0:
            return

        # The SAIP profile header stores ICCID as printable-order BCD
        # (high nibble = first digit), while EF.ICCID file content is
        # the nibble-swapped on-disk SIM form (TS 102 221 §13.2). To
        # compare semantically we decode both into a digit string and
        # match those, ignoring trailing 0xF filler in either side.
        header_digits = self._iccid_digits_from_printable_hex(header_hex)
        for section_key, ef_hex in ef_iccid_pairs:
            ef_digits = self._iccid_digits_from_swapped_hex(ef_hex)
            if header_digits == ef_digits:
                continue
            self._add(
                code="YRL-ICC-010",
                severity="FAIL",
                spec="ETSI TS 102 221 §13.2",
                path=f"{section_key}.ef-iccid.fillFileContent",
                message=(
                    "ICCID mismatch: header.iccid (printable BCD) and "
                    "EF.ICCID fillFileContent (nibble-swapped BCD) "
                    "decode to different digit strings."
                ),
                recommendation=(
                    "The header carries ICCID in printable BCD; the EF "
                    "carries it nibble-swapped (TS 102 221 §13.2). "
                    "Re-encode one from the other so both decode to "
                    "the same printable ICCID string."
                ),
                evidence={
                    "header_iccid_hex": header_hex.upper(),
                    "ef_iccid_hex": ef_hex.upper(),
                    "header_iccid_digits": header_digits,
                    "ef_iccid_digits": ef_digits,
                },
            )

    def _check_imsi_encoding(
        self,
        section_items: list[tuple[str, Any]],
    ) -> None:
        for section_key, payload in section_items:
            section_lo = self._base_type_from_key(section_key).lower()
            if section_lo not in ("usim", "opt-usim", "isim", "opt-isim", "iot", "opt-iot"):
                continue
            for path, value in self._walk_with_choice_paths(payload):
                lowered = path.lower()
                if "ef-imsi" not in lowered:
                    continue
                if not lowered.endswith(".fillfilecontent"):
                    continue
                hex_text = self._coerce_hex_string(value)
                if hex_text is None:
                    continue
                self._validate_ef_imsi_bytes(section_key, path, hex_text)

    def _validate_ef_imsi_bytes(
        self,
        section_key: str,
        field_path: str,
        hex_text: str,
    ) -> None:
        """YRL-IMS-001..007: EF.IMSI byte checks.

        3GPP TS 31.102 v18.4.0 §4.2.2: byte 1 counts the significant bytes
        that follow it and unused nibbles are 'F'. 3GPP TS 24.008 v19.5.0
        §10.5.1.4 codes byte 2 as digit 1 in the high nibble and, in the low
        nibble, the odd/even indication (bit 4, 1 for an odd number of
        digits) over the identity type 001: 9 for an odd digit count, 1 for
        an even one. A 15-digit IMSI therefore reads ``08 x9 ...``.
        """
        full_path = f"{section_key}.{field_path}"
        if len(hex_text) != 18:
            self._add(
                code="YRL-IMS-001",
                severity="FAIL",
                spec="3GPP TS 31.102 §4.2.2",
                path=full_path,
                message=(
                    f"EF.IMSI is {len(hex_text) // 2} octets; the SIM "
                    f"specification requires exactly 9 octets "
                    f"(1 length byte + 8 body bytes)."
                ),
                recommendation=(
                    "Re-encode EF.IMSI as 9 octets: first octet = number of "
                    "significant bytes (0x08 for 15 digits), then byte = "
                    "(first-digit << 4) | parity, then 7 nibble-swapped BCD "
                    "bytes (filler nibble 0xF allowed in the trailing position)."
                ),
                evidence={"hex": hex_text.upper()},
            )
            return

        body = hex_text.upper()
        length_byte = int(body[0:2], 16)
        parity_byte = int(body[2:4], 16)
        parity_nibble = parity_byte & 0x0F
        first_digit = (parity_byte >> 4) & 0x0F
        if parity_nibble not in (0x1, 0x9):
            self._add(
                code="YRL-IMS-003",
                severity="FAIL",
                spec="3GPP TS 31.102 §4.2.2 / 3GPP TS 24.008 §10.5.1.4",
                path=full_path,
                message=(
                    f"EF.IMSI parity nibble is 0x{parity_nibble:X}; the "
                    f"specification only allows 0x9 (odd digit count) "
                    f"or 0x1 (even digit count). A missing parity "
                    f"nibble is the most common cause of 'authentication "
                    f"failed' on first attach."
                ),
                recommendation=(
                    "Re-encode the parity-aware byte as "
                    "(first_digit << 4) | (9 if odd_imsi_length else 1)."
                ),
                evidence={
                    "hex": body,
                    "parity_byte": f"0x{parity_byte:02X}",
                    "low_nibble": f"0x{parity_nibble:X}",
                },
            )
            return

        if first_digit > 9:
            self._add(
                code="YRL-IMS-004",
                severity="FAIL",
                spec="3GPP TS 31.102 §4.2.2",
                path=full_path,
                message=(
                    f"EF.IMSI first-digit nibble is 0x{first_digit:X}; "
                    f"only decimal digits 0..9 are allowed in BCD."
                ),
                recommendation=(
                    "Encode each IMSI digit as 0x0..0x9; the high "
                    "nibble of byte 1 carries the first digit."
                ),
                evidence={"hex": body, "high_nibble": f"0x{first_digit:X}"},
            )
            return

        # Decode digits; count the significant bytes (the parity byte plus
        # every digit byte before the first 'FF').
        rest_pairs = body[4:]
        digits = [str(first_digit)]
        significant = 1
        filler_seen = False
        for offset in range(0, len(rest_pairs), 2):
            byte_hex = rest_pairs[offset:offset + 2]
            if byte_hex == "FF":
                filler_seen = True
                continue
            if not filler_seen:
                significant += 1
            high = int(byte_hex[0], 16)
            low = int(byte_hex[1], 16)
            for nibble in (low, high):
                if nibble == 0xF:
                    continue
                if nibble > 9:
                    self._add(
                        code="YRL-IMS-004",
                        severity="FAIL",
                        spec="3GPP TS 31.102 §4.2.2",
                        path=full_path,
                        message=(
                            f"EF.IMSI BCD digit nibble 0x{nibble:X} "
                            f"is not a decimal 0..9."
                        ),
                        recommendation="Use BCD digits 0..9 (filler 0xF allowed only in the trailing nibble).",
                        evidence={"hex": body, "bad_nibble": f"0x{nibble:X}"},
                    )
                    return
                digits.append(str(nibble))

        digit_count = len(digits)
        if length_byte != significant:
            self._add(
                code="YRL-IMS-002",
                severity="FAIL",
                spec="3GPP TS 31.102 §4.2.2",
                path=full_path,
                message=(
                    f"EF.IMSI length byte is 0x{length_byte:02X}; the "
                    f"{digit_count}-digit IMSI takes {significant} "
                    f"significant byte(s) (0x{significant:02X})."
                ),
                recommendation=(
                    "Set the first octet of EF.IMSI to the number of "
                    "significant bytes that follow it (0x08 for a 15-digit IMSI)."
                ),
                evidence={
                    "hex": body,
                    "length_byte": f"0x{length_byte:02X}",
                    "significant_bytes": significant,
                    "digit_count": digit_count,
                },
            )
            return

        expected_parity = 0x9 if (digit_count % 2 == 1) else 0x1
        if expected_parity != parity_nibble:
            self._add(
                code="YRL-IMS-005",
                severity="FAIL",
                spec="3GPP TS 31.102 §4.2.2 / 3GPP TS 24.008 §10.5.1.4",
                path=full_path,
                message=(
                    f"EF.IMSI parity nibble 0x{parity_nibble:X} does "
                    f"not match the {digit_count}-digit IMSI "
                    f"(expected 0x{expected_parity:X})."
                ),
                recommendation=(
                    "Set the low nibble of byte 2 to 0x9 for an odd digit "
                    "count (a 15-digit IMSI) or 0x1 for an even one."
                ),
                evidence={
                    "hex": body,
                    "imsi_digits": "".join(digits),
                    "digit_count": digit_count,
                    "parity_nibble": f"0x{parity_nibble:X}",
                    "expected_parity": f"0x{expected_parity:X}",
                },
            )
            return

        if digit_count < 6 or digit_count > 15:
            self._add(
                code="YRL-IMS-006",
                severity="WARN",
                spec="3GPP TS 23.003 §2.2",
                path=full_path,
                message=(
                    f"EF.IMSI carries {digit_count} digits; "
                    f"3GPP TS 23.003 §2.2 mandates 6..15 digits."
                ),
                recommendation="Verify the IMSI digit count is in the 6..15 range.",
                evidence={"imsi": "".join(digits)},
            )
            return

        if digit_count != 15:
            # Common but unusual -- keep as INFO so the operator sees
            # the surface without it raising the gate.
            self._add(
                code="YRL-IMS-007",
                severity="INFO",
                spec="3GPP TS 23.003 §2.2",
                path=full_path,
                message=(
                    f"EF.IMSI is {digit_count} digits long; the "
                    f"common case is 15. Spec allows 6..15."
                ),
                recommendation="Confirm short IMSIs are intentional for this profile.",
                evidence={"imsi": "".join(digits)},
            )

    @staticmethod
    def _coerce_hex_string(value: Any) -> Optional[str]:
        if value is None:
            return None
        if isinstance(value, bytes) or isinstance(value, bytearray):
            return value.hex().upper()
        if isinstance(value, dict):
            inner = value.get("hex")
            if isinstance(inner, str) and len(inner) > 0:
                return inner.replace(" ", "").upper()
            return None
        if isinstance(value, str):
            compact = value.replace(" ", "")
            if len(compact) == 0:
                return None
            if len(compact) % 2 != 0:
                return None
            try:
                int(compact, 16)
            except ValueError:
                return None
            return compact.upper()
        return None

    @staticmethod
    def _iccid_digits_from_swapped_hex(hex_text: str) -> str:
        """Decode an EF.ICCID byte string (nibble-swapped BCD) to its
        printable ICCID digit string.

        TS 102 221 §13.2 stores EF.ICCID with each byte's nibbles
        swapped relative to the printed digit pair. Trailing 0xF filler
        nibbles are dropped. Non-decimal nibbles (other than the
        terminal filler) are preserved upper-cased so an evidence
        panel can flag them.
        """
        if not isinstance(hex_text, str) or len(hex_text) == 0:
            return ""
        compact = hex_text.replace(" ", "").upper()
        if len(compact) % 2 != 0:
            return compact
        out: list[str] = []
        for offset in range(0, len(compact), 2):
            pair = compact[offset:offset + 2]
            out.append(pair[1])
            out.append(pair[0])
        joined = "".join(out)
        return joined.rstrip("F")

    @staticmethod
    def _iccid_digits_from_printable_hex(hex_text: str) -> str:
        """Decode a printable-order BCD ICCID hex string to digits.

        SAIP's header.iccid is stored unswapped: the high nibble of
        each byte is the higher-order digit of the pair. Filler 0xF
        nibbles are stripped from the trailing position so a
        19-digit ICCID compares equal to a 20-nibble FX-padded one.
        """
        if not isinstance(hex_text, str) or len(hex_text) == 0:
            return ""
        return hex_text.replace(" ", "").upper().rstrip("F")

    @staticmethod
    def _luhn_remainder(digits: str) -> int:
        """Luhn mod-10 remainder of a decimal string (0 = valid check digit).

        ITU-T E.118 (09/2025) §6 computes the ICCID parity digit with the
        Luhn formula of ISO/IEC 7812-1 Annex B.
        """
        total = 0
        for position, digit_char in enumerate(reversed(digits)):
            value = int(digit_char)
            if position % 2 == 1:
                value *= 2
                if value > 9:
                    value -= 9
            total += value
        return total % 10

    def _check_identification_uniqueness(self, section_items: list[tuple[str, Any]]) -> None:
        seen: set[int] = set()
        duplicates: set[int] = set()
        for key_text, payload in section_items:
            values = self._find_key_values(payload, "identification")
            for value in values:
                if isinstance(value, int) is False:
                    continue
                if value in seen:
                    duplicates.add(value)
                seen.add(value)
            # ProfileHeader is the top-level ``header`` CHOICE payload and
            # does not carry the PEHeader/identification used by later PEs.
            if len(values) == 0 and self._base_type_from_key(key_text) != "header":
                self._add(
                    code="YRL-PID-001",
                    severity="WARN",
                    spec="TS.48 / SAIP",
                    path=key_text,
                    message=(
                        "No identification field detected in this decoded PE payload; "
                        "decoder export may have dropped PE identification."
                    ),
                    recommendation="Ensure PE header identification fields are retained during decode/export.",
                    evidence={"pe_key": key_text},
                )

        if len(duplicates) > 0:
            self._add(
                code="YRL-PID-002",
                severity="FAIL",
                spec="TS.48 / SAIP",
                path="PE-identification",
                message="Duplicate PE identification values found.",
                recommendation="Use unique PE identification values across sequence.",
                evidence={"duplicates": sorted(duplicates)},
            )

    def _check_security_domain_integrity(self, sections: dict[str, Any]) -> None:
        security_domain_keys = [
            key for key in sections.keys() if self._base_type_from_key(key) == "securityDomain"
        ]
        if len(security_domain_keys) == 0:
            self._add(
                code="YRL-SDM-001",
                severity="WARN",
                spec="GlobalPlatform / TS.48",
                path="securityDomain",
                message="No securityDomain PE found.",
                recommendation="Include securityDomain PE when profile personalization requires SD state or keys.",
            )
            return

        for key_text in security_domain_keys:
            payload = sections.get(key_text, {})
            key_list_values = self._find_key_values(payload, "keyList")
            if len(key_list_values) == 0:
                self._add(
                    code="YRL-SDM-002",
                    severity="WARN",
                    spec="GlobalPlatform",
                    path=key_text,
                    message="securityDomain has no keyList in decoded payload.",
                    recommendation="Review SD key structures and include required key references.",
                )
                continue
            first_key_list = key_list_values[0]
            if isinstance(first_key_list, list) is False:
                self._add(
                    code="YRL-SDM-003",
                    severity="WARN",
                    spec="GlobalPlatform",
                    path=key_text,
                    message="securityDomain keyList exists but is not a list.",
                    recommendation="Encode keyList as a list with valid key entries.",
                )
                continue
            if len(first_key_list) == 0:
                self._add(
                    code="YRL-SDM-004",
                    severity="FAIL",
                    spec="GlobalPlatform",
                    path=key_text,
                    message="securityDomain keyList is empty.",
                    recommendation="Add at least one valid SD key entry.",
                )

    # GP Card Spec v2.4 Annex H.2 (Tables H-1, H-2): Card Recognition Data
    # names each secure channel protocol of the Security Domain in a tag '64'
    # as the OID {globalPlatform 4 scp i}; H.1.1 gives the GlobalPlatform OID
    # as '2A864886FC6B'.
    _SD_RECOGNITION_SCP_OID_PREFIX = "2A864886FC6B04"

    def _sd_install_parameter_protocols(self, payload: Any) -> list[str] | None:
        """Protocol names in the SD's C9 install parameters (tag '81'), or None without the field."""
        from .saip_asn1_decode import _decode_sd_install_scp

        values = self._find_key_values(payload, "applicationSpecificParametersC9")
        raw_hex = self._coerce_hex_string(values[0]) if len(values) > 0 else None
        if raw_hex is None:
            return None
        try:
            data = bytes.fromhex(raw_hex)
        except ValueError:
            return None
        names: list[str] = []
        position = 0
        while position + 2 <= len(data):
            tag = data[position]
            length = data[position + 1]
            value = data[position + 2:position + 2 + length]
            if len(value) != length:
                break
            position += 2 + length
            if tag != 0x81:
                continue
            decoded = _decode_sd_install_scp(value) or {}
            names.append(str(decoded.get("scpName") or decoded.get("scp") or ""))
        return [name for name in names if len(name) > 0]

    def _sd_recognition_data_protocols(self, payload: Any) -> list[str] | None:
        """Protocol names in the SD's Card Recognition Data, or None when it carries none."""
        from .saip_asn1_decode import _scp_name
        from .saip_dgi_decode import decode_dgi_records

        values = self._find_key_values(payload, "sdPersoData")
        if len(values) == 0 or isinstance(values[0], list) is False:
            return None
        blocks = [self._coerce_hex_string(item) for item in values[0]]
        blocks = [item for item in blocks if item is not None]
        if len(blocks) == 0:
            return None
        try:
            records = decode_dgi_records(blocks)
        except Exception:
            # Unreadable personalisation data is another rule's finding.
            return None
        if records is None:
            return None
        oids: list[str] = []

        def collect(node: Any, inside_scp_tag: bool) -> None:
            if isinstance(node, dict):
                tag = str(node.get("tag") or "").upper()
                if inside_scp_tag and tag == "06":
                    oids.append(str(node.get("raw") or "").upper())
                for value in node.values():
                    if isinstance(value, (dict, list)):
                        collect(value, tag == "64")
            elif isinstance(node, list):
                for item in node:
                    collect(item, inside_scp_tag)

        collect(records, False)
        names: list[str] = []
        seen_recognition_data = False
        for oid in oids:
            if oid.startswith(self._SD_RECOGNITION_SCP_OID_PREFIX) is False:
                continue
            seen_recognition_data = True
            rest = oid[len(self._SD_RECOGNITION_SCP_OID_PREFIX):]
            if len(rest) < 2:
                continue
            try:
                scp_value = int(rest[:2], 16)
            except ValueError:
                continue
            names.append(_scp_name(scp_value) or f"0x{scp_value:02X}")
        return names if seen_recognition_data else None

    def _check_security_domain_keys_and_protocols(self, sections: dict[str, Any]) -> None:
        """Key types against GP Table 11-16, and the protocols an SD declares against its keys.

        A key type the table reserves installs on a tolerant card and aborts
        the profile on a strict one (a consumer eUICC answered '9484' at the
        key's components). The protocol lists are compared with each other
        and with the key sets: the reserved key version ranges are the ones
        the decoded view names (``_decode_key_version_number``).
        """
        from .saip_asn1_decode import _decode_key_version_number
        from .saip_security_domain_edit import KEY_TYPE_LABELS

        for key_text in sections.keys():
            if self._base_type_from_key(key_text) != "securityDomain":
                continue
            payload = sections.get(key_text, {})
            key_lists = self._find_key_values(payload, "keyList")
            key_list = key_lists[0] if len(key_lists) > 0 and isinstance(key_lists[0], list) else []
            key_protocols: set[str] = set()
            component_count = 0
            flagged = 0
            for key_index, entry in enumerate(key_list):
                if isinstance(entry, dict) is False:
                    continue
                kvn_hex = self._coerce_hex_string(entry.get("keyVersionNumber")) or ""
                kid_hex = self._coerce_hex_string(entry.get("keyIdentifier")) or ""
                if len(kvn_hex) == 2:
                    # {"hex": ...} values reach here unchecked; a malformed
                    # one is another rule's finding.
                    try:
                        reading = _decode_key_version_number(bytes.fromhex(kvn_hex)) or {}
                    except ValueError:
                        reading = {}
                    reserved_for = str(reading.get("reservedFor") or "")
                    if reserved_for.startswith("SCP"):
                        key_protocols.add(reserved_for)
                components = entry.get("keyComponents")
                if isinstance(components, list) is False:
                    continue
                for component_index, component in enumerate(components):
                    if isinstance(component, dict) is False:
                        continue
                    type_hex = self._coerce_hex_string(component.get("keyType")) or ""
                    if len(type_hex) < 2:
                        continue
                    try:
                        key_type = int(type_hex[:2], 16)
                    except ValueError:
                        continue
                    component_count += 1
                    label = KEY_TYPE_LABELS.get(key_type)
                    path = f"{key_text}.keyList[{key_index}].keyComponents[{component_index}].keyType"
                    which = f"KVN {kvn_hex or '??'} KID {kid_hex or '??'}"
                    if label is not None and label.startswith("Reserved"):
                        flagged += 1
                        self._add(
                            code="YRL-SDM-010",
                            severity="FAIL",
                            spec="GlobalPlatform Card Specification v2.4 Table 11-16",
                            path=path,
                            message=(
                                f"Key {which} has key type '{type_hex[:2]}', which Table 11-16 reserves for "
                                "historical reasons; an eUICC may abort the installation at this key "
                                "(algorithm not supported)."
                            ),
                            recommendation=(
                                "Use a defined key type: '88' (AES), '85' (pre-shared key for TLS), "
                                "'89' (SM4) or '80' (DES, deprecated)."
                            ),
                        )
                    elif label is None and key_type >= 0x80:
                        flagged += 1
                        self._add(
                            code="YRL-SDM-011",
                            severity="WARN",
                            spec="GlobalPlatform Card Specification v2.4 Table 11-16",
                            path=path,
                            message=f"Key {which} has key type '{type_hex[:2]}', which Table 11-16 does not define (RFU).",
                            recommendation="Use a key type the table defines, or confirm the target eUICC accepts this one.",
                        )
            if component_count > 0 and flagged == 0:
                self._add(
                    code="YRL-SDM-OK-KEYTYPES",
                    severity="PASS",
                    spec="GlobalPlatform Card Specification v2.4 Table 11-16",
                    path=f"{key_text}.keyList",
                    message=f"All {component_count} key component(s) use a key type the table defines.",
                    recommendation="",
                )

            install = self._sd_install_parameter_protocols(payload)
            recognition = self._sd_recognition_data_protocols(payload)
            if install is not None and recognition is not None and set(install) != set(recognition):
                only_install = sorted(set(install) - set(recognition))
                only_recognition = sorted(set(recognition) - set(install))
                parts = []
                if only_recognition:
                    parts.append("only in Card Recognition Data: " + ", ".join(only_recognition))
                if only_install:
                    parts.append("only in the install parameters: " + ", ".join(only_install))
                self._add(
                    code="YRL-SDM-012",
                    severity="WARN",
                    spec="GlobalPlatform Card Specification v2.4 Annex H.2",
                    path=key_text,
                    message=(
                        "The secure channel protocols in the install parameters (C9 tag '81') and in Card "
                        "Recognition Data (tag '64') differ: " + "; ".join(parts) + "."
                    ),
                    recommendation="Declare the same protocols in both, or remove the one no longer supported.",
                )
            declared = sorted(set(install or []) | set(recognition or []))
            without_keys = [name for name in declared if name.startswith("SCP") and name not in key_protocols]
            if len(without_keys) > 0 and len(key_list) > 0:
                self._add(
                    code="YRL-SDM-013",
                    severity="INFO",
                    spec="GlobalPlatform Card Specification v2.4 Annex H.2",
                    path=key_text,
                    message=(
                        "Declared without a key set in the protocol's key version range: "
                        + ", ".join(without_keys) + "."
                    ),
                    recommendation="Expected when the keys are loaded later; otherwise remove the declaration or add the keys.",
                )

    def _check_application_integrity(self, sections: dict[str, Any]) -> None:
        application_keys = [
            key for key in sections.keys() if self._base_type_from_key(key) == "application"
        ]
        if len(application_keys) == 0:
            return

        security_domains = [
            sections.get(key, {})
            for key in sections.keys()
            if self._base_type_from_key(key) == "securityDomain"
        ]
        security_domain_aids = self._extract_security_domain_aids(security_domains)

        load_package_aids: set[str] = set()
        instance_aids: set[str] = set()
        for key_text in application_keys:
            payload = sections.get(key_text, {})
            load_block = None
            if isinstance(payload, dict):
                load_block = payload.get("loadBlock")
            load_aid = None
            if isinstance(load_block, dict):
                candidate = load_block.get("loadPackageAID")
                if candidate is not None:
                    # A package decoded from DER carries AIDs as bytes.
                    load_aid = self._normalize_aid_hex(candidate)

            if load_aid is None:
                self._add(
                    code="YRL-JCA-001",
                    severity="WARN",
                    spec="ETSI TS 102 226 / GP",
                    path=f"{key_text}.loadBlock.loadPackageAID",
                    message="Application PE is missing loadPackageAID.",
                    recommendation="Populate load package AID for each application PE.",
                )
            else:
                if self._looks_like_hex(load_aid) is False:
                    self._add(
                        code="YRL-JCA-002",
                        severity="FAIL",
                        spec="ETSI TS 102 226 / GP",
                        path=f"{key_text}.loadBlock.loadPackageAID",
                        message="loadPackageAID is not hex-encoded.",
                        recommendation="Encode AID as hex bytes.",
                        evidence={"loadPackageAID": load_aid},
                    )
                if load_aid in load_package_aids:
                    self._add(
                        code="YRL-JCA-003",
                        severity="FAIL",
                        spec="ETSI TS 102 226 / GP",
                        path=key_text,
                        message=f"Duplicate loadPackageAID detected: {load_aid}.",
                        recommendation="Keep load package AIDs unique across applications.",
                    )
                load_package_aids.add(load_aid)

            security_domain_aid = None
            if isinstance(load_block, dict):
                security_domain_aid_candidate = load_block.get("securityDomainAID")
                if security_domain_aid_candidate is not None:
                    security_domain_aid = self._normalize_aid_hex(security_domain_aid_candidate)
            if security_domain_aid is not None:
                if self._looks_like_hex(security_domain_aid) is False:
                    self._add(
                        code="YRL-JCA-010",
                        severity="FAIL",
                        spec="TS.48 / GlobalPlatform",
                        path=f"{key_text}.loadBlock.securityDomainAID",
                        message="securityDomainAID is not hex-encoded.",
                        recommendation="Encode securityDomainAID as hex bytes.",
                    )
                else:
                    if security_domain_aid not in security_domain_aids:
                        self._add(
                            code="YRL-JCA-010",
                            severity="FAIL",
                            spec="TS.48 / GlobalPlatform",
                            path=f"{key_text}.loadBlock.securityDomainAID",
                            message="securityDomainAID is not defined by any securityDomain PE.",
                            recommendation="Define matching securityDomain PE AID or remove reference.",
                            evidence={"securityDomainAID": security_domain_aid},
                        )

            instance_list = []
            if isinstance(payload, dict):
                candidate_list = payload.get("instanceList", [])
                if isinstance(candidate_list, list):
                    instance_list = candidate_list

            # TCA PP TS APP-004: a PE-Application shall contain either a
            # ``loadBlock`` field, an ``instanceList`` field, or both. An
            # empty Application PE personalises nothing and is rejected by
            # the eUICC loader.
            has_load_block = isinstance(load_block, dict) and len(load_block) > 0
            if has_load_block is False and len(instance_list) == 0:
                self._add(
                    code="YRL-JCA-004",
                    severity="FAIL",
                    spec="TCA PP TS APP-004",
                    path=key_text,
                    message="Application PE has neither loadBlock nor instanceList.",
                    recommendation=(
                        "Populate loadBlock for a CAP-loading Application or "
                        "instanceList for a make-selectable-only Application."
                    ),
                )

            for index, instance in enumerate(instance_list):
                if isinstance(instance, dict) is False:
                    continue
                instance_aid = self._normalize_aid_hex(instance.get("instanceAID"))
                app_load_aid = self._normalize_aid_hex(
                    instance.get("applicationLoadPackageAID")
                )
                if instance_aid == "":
                    self._add(
                        code="YRL-JCI-001",
                        severity="FAIL",
                        spec="ETSI TS 102 226 / GP",
                        path=f"{key_text}.instanceList[{index}]",
                        message="Application instance is missing instanceAID.",
                        recommendation="Set unique instanceAID for each application instance.",
                    )
                else:
                    if self._looks_like_hex(instance_aid) is False:
                        self._add(
                            code="YRL-JCI-002",
                            severity="FAIL",
                            spec="ETSI TS 102 226 / GP",
                            path=f"{key_text}.instanceList[{index}].instanceAID",
                            message="instanceAID is not hex-encoded.",
                            recommendation="Encode instanceAID as hex bytes.",
                        )
                    if instance_aid in instance_aids:
                        self._add(
                            code="YRL-JCI-003",
                            severity="FAIL",
                            spec="ETSI TS 102 226 / GP",
                            path=f"{key_text}.instanceList[{index}].instanceAID",
                            message=f"Duplicate instanceAID detected: {instance_aid}.",
                            recommendation="Use globally unique instanceAIDs.",
                        )
                    instance_aids.add(instance_aid)

                if load_aid is not None and app_load_aid != "":
                    if app_load_aid != load_aid:
                        self._add(
                            code="YRL-JCI-004",
                            severity="FAIL",
                            spec="ETSI TS 102 226 / GP",
                            path=f"{key_text}.instanceList[{index}].applicationLoadPackageAID",
                            message="applicationLoadPackageAID does not match parent loadPackageAID.",
                            recommendation="Keep instance load-package reference aligned with parent Application PE.",
                            evidence={
                                "expected": load_aid,
                                "actual": app_load_aid,
                            },
                        )

                # YRL-JCA-005: applicationLoadPackageAID on an instance
                # must reference either the parent PE-Application
                # loadBlock.loadPackageAID or a load-package declared by
                # a preceding PE-Application. An orphan reference cannot
                # be installed by the eUICC loader.
                if app_load_aid != "" and self._looks_like_hex(app_load_aid):
                    if load_aid is None and app_load_aid not in load_package_aids:
                        self._add(
                            code="YRL-JCA-005",
                            severity="WARN",
                            spec="ETSI TS 102 226 / GP CS §11.5",
                            path=(
                                f"{key_text}.instanceList[{index}]"
                                ".applicationLoadPackageAID"
                            ),
                            message=(
                                "Instance applicationLoadPackageAID does not match any "
                                "PE-Application loadBlock declared earlier in the profile."
                            ),
                            recommendation=(
                                "Declare the load package in a preceding PE-Application "
                                "before instantiating it, or correct the AID."
                            ),
                            evidence={"applicationLoadPackageAID": app_load_aid},
                        )

                # YRL-JCI-005: instance applicationModule entries must
                # reference a 5..16 byte AID per ISO 7816-4 §8.2.1.
                module_entries = instance.get("applicationModule") or instance.get(
                    "applicationModules"
                )
                if isinstance(module_entries, list):
                    for mod_idx, module in enumerate(module_entries):
                        if isinstance(module, dict) is False:
                            continue
                        mod_aid = self._normalize_aid_hex(
                            module.get("applicationModuleAID")
                        )
                        if mod_aid == "":
                            continue
                        if self._looks_like_hex(mod_aid) is False:
                            continue
                        mod_bytes = len(mod_aid) // 2
                        if mod_bytes < 5 or mod_bytes > 16:
                            self._add(
                                code="YRL-JCI-005",
                                severity="WARN",
                                spec="ISO 7816-4 §8.2.1",
                                path=(
                                    f"{key_text}.instanceList[{index}]"
                                    f".applicationModule[{mod_idx}]"
                                    ".applicationModuleAID"
                                ),
                                message=(
                                    f"applicationModuleAID is {mod_bytes} byte(s); "
                                    "valid AID range is 5-16 bytes."
                                ),
                                recommendation=(
                                    "Correct the module AID to a 5-16 byte value."
                                ),
                                evidence={"applicationModuleAID": mod_aid},
                            )

                # TCA PP TS PP-004: if ``extraditeSecurityDomainAID`` is set
                # on an Application instance, it shall match the AID of a
                # PE-SecurityDomain that has already been declared earlier
                # in the profile.
                extradite_aid = self._normalize_aid_hex(
                    instance.get("extraditeSecurityDomainAID")
                )
                if extradite_aid != "":
                    if self._looks_like_hex(extradite_aid) is False:
                        self._add(
                            code="YRL-SDM-005",
                            severity="FAIL",
                            spec="TCA PP TS PP-004",
                            path=f"{key_text}.instanceList[{index}].extraditeSecurityDomainAID",
                            message="extraditeSecurityDomainAID is not hex-encoded.",
                            recommendation="Encode extraditeSecurityDomainAID as 5..16 byte AID hex.",
                            evidence={"extraditeSecurityDomainAID": extradite_aid},
                        )
                    elif extradite_aid not in security_domain_aids:
                        self._add(
                            code="YRL-SDM-005",
                            severity="FAIL",
                            spec="TCA PP TS PP-004",
                            path=f"{key_text}.instanceList[{index}].extraditeSecurityDomainAID",
                            message=(
                                "extraditeSecurityDomainAID does not match the AID of any "
                                "preceding PE-SecurityDomain."
                            ),
                            recommendation=(
                                "Declare the target security domain in a PE-SecurityDomain "
                                "before the extraditing Application PE, or drop the field."
                            ),
                            evidence={"extraditeSecurityDomainAID": extradite_aid},
                        )

    @staticmethod
    def _normalize_aid_hex(value: Any) -> str:
        """Return the uppercase compact hex string for an AID-shaped value.

        SAIP decoded payloads encode AIDs either as a raw hex string
        (``"A000000003000000"``) or as a wrapper dict
        (``{"hex": "A000000003000000"}`` / ``{"__ygg_saip_bytes__": ...}``).
        This helper accepts both and returns ``""`` when no candidate hex
        can be located.
        """
        if value is None:
            return ""
        if isinstance(value, bytes):
            return value.hex().upper()
        if isinstance(value, dict):
            inner = value.get("hex")
            if inner is None:
                inner = value.get("__ygg_saip_bytes__")
            if inner is None:
                return ""
            return str(inner).strip().upper().replace(" ", "")
        return str(value).strip().upper().replace(" ", "")

    def _check_hex_fields(self, section_items: list[tuple[str, Any]]) -> None:
        for key_text, payload in section_items:
            for field_path, value in self._walk_with_path(payload):
                if isinstance(value, str) is False:
                    continue
                compact = value.strip()
                if len(compact) < 8:
                    continue
                if len(compact) % 2 != 0:
                    continue
                if self._looks_like_hex(compact) is False:
                    continue
                if self._looks_random_text(compact):
                    continue
                if len(compact) > 4096:
                    self._add(
                        code="YRL-HEX-001",
                        severity="WARN",
                        spec="General consistency",
                        path=f"{key_text}.{field_path}",
                        message=f"Hex field is very large ({len(compact)} nibbles).",
                        recommendation="Confirm large binary fields are intended and correctly encoded.",
                    )

    def _check_apdu_like_fields(self, section_items: list[tuple[str, Any]]) -> None:
        for key_text, payload in section_items:
            for field_path, value in self._walk_with_path(payload):
                lowered = field_path.lower()
                if "apdu" not in lowered and "processdata" not in lowered:
                    continue
                if isinstance(value, str) is False:
                    self._add(
                        code="YRL-APD-001",
                        severity="WARN",
                        spec="ETSI APDU / GP",
                        path=f"{key_text}.{field_path}",
                        message="APDU-like field is not string encoded.",
                        recommendation="Represent APDU payloads as even-length hex strings.",
                    )
                    continue

                apdu_hex = value.strip().upper()
                if self._looks_like_hex(apdu_hex) is False:
                    self._add(
                        code="YRL-APD-002",
                        severity="FAIL",
                        spec="ETSI APDU / GP",
                        path=f"{key_text}.{field_path}",
                        message="APDU-like field is not valid hex.",
                        recommendation="Encode APDU fields in hex format.",
                    )
                    continue
                if len(apdu_hex) < 8:
                    self._add(
                        code="YRL-APD-003",
                        severity="FAIL",
                        spec="ETSI APDU / GP",
                        path=f"{key_text}.{field_path}",
                        message="APDU-like field is shorter than CLA+INS+P1+P2.",
                        recommendation="Use at least 4 APDU header bytes.",
                    )

    def _check_5gs_dependencies(self, ordered_types: list[str]) -> None:
        has_5gs = "df-5gs" in ordered_types
        if has_5gs is False:
            return
        has_usim = "usim" in ordered_types
        if has_usim:
            self._add(
                code="YRL-N5G-OK",
                severity="PASS",
                spec="TS.48 / 3GPP",
                path="df-5gs",
                message="DF-5GS appears with USIM PE present.",
                recommendation="None.",
            )
            return
        self._add(
            code="YRL-N5G-001",
            severity="FAIL",
            spec="TS.48 / 3GPP",
            path="df-5gs",
            message="DF-5GS is present without USIM PE.",
            recommendation="Add USIM PE or remove DF-5GS.",
        )

    def _check_fs_core_constraints(self, file_definitions: list[FileDefinition]) -> None:
        if len(file_definitions) == 0:
            return

        file_id_by_scope: dict[str, set[str]] = {}
        short_efid_by_scope: dict[str, set[str]] = {}
        for file_def in file_definitions:
            scope = self._derive_scope_from_section(file_def.section_key)
            if scope not in file_id_by_scope:
                file_id_by_scope[scope] = set()
            if scope not in short_efid_by_scope:
                short_efid_by_scope[scope] = set()

            self._validate_file_descriptor(file_def)
            self._validate_file_id(file_def, file_id_by_scope[scope])
            self._validate_short_efid(file_def, short_efid_by_scope[scope])
            self._validate_ef_file_size(file_def)
            self._validate_link_path(file_def)
            self._validate_link_path_target(file_def)
            self._validate_link_path_forbidden_fields(file_def)
            self._validate_security_attributes_reference(file_def)
            self._validate_file_descriptor_kind(file_def)
            self._validate_life_cycle_status(file_def)
            self._validate_security_attributes_mutex(file_def)
            self._validate_df_name_placement(file_def)

    def _check_gfm_sequences(self, sections: dict[str, Any]) -> None:
        """YRL-GFM-*: GFM command-block sequence coherence checks.

        Each ``genericFileManagement`` PE contains a ``fileManagementCMD``
        list; each element is a sequence of CHOICE tuples that describe
        a single TS 102 222 file-admin transaction.  Rules:

        - ``YRL-GFM-001`` (WARN): a ``fillFileContent`` or
          ``fillFileOffset`` op appears without a preceding ``filePath``
          or ``createFCP`` op in the same command block -- the target
          file is unspecified so the UICC cannot apply the write.
        - ``YRL-GFM-002`` (INFO): a ``createFCP`` op is followed by
          another ``createFCP`` in the same block without an intervening
          ``fillFileContent`` -- the second create will typically fail
          because no data was written to the first file.
        - ``YRL-GFM-003`` (INFO): an empty command block (zero ops) is
          present -- it has no effect and can be removed.
        """
        for section_key, payload in sections.items():
            if self._base_type_from_key(section_key) != "genericFileManagement":
                continue
            if not isinstance(payload, dict):
                continue
            file_node = payload.get("file") or payload
            cmd_list = None
            if isinstance(file_node, dict):
                cmd_list = file_node.get("fileManagementCMD")
            if not isinstance(cmd_list, list):
                cmd_list = payload.get("fileManagementCMD")
            if not isinstance(cmd_list, list):
                continue
            for blk_idx, block in enumerate(cmd_list):
                ops = block if isinstance(block, list) else [block]
                self._lint_gfm_block(section_key, blk_idx, ops)

    def _gfm_op_name(self, op: Any) -> str:
        """Extract the CHOICE tuple name from a GFM op entry."""
        if isinstance(op, dict):
            tpl = op.get("@") or op.get("__ygg_saip_tuple__")
            if isinstance(tpl, list) and len(tpl) >= 1:
                return str(tpl[0]).lower()
        if isinstance(op, list) and len(op) >= 1:
            return str(op[0]).lower()
        return ""

    def _lint_gfm_block(
        self,
        section_key: str,
        blk_idx: int,
        ops: list[Any],
    ) -> None:
        _CREATE_OPS = frozenset(["createfcp", "createfile"])
        _PATH_OPS   = frozenset(["filepath", "createfcp", "createfile"])
        _WRITE_OPS  = frozenset(["fillfilecontent", "fillfileoffset"])

        path_base = f"{section_key}.fileManagementCMD[{blk_idx}]"

        real_ops = [o for o in ops if o is not None]
        if len(real_ops) == 0:
            self._add(
                code="YRL-GFM-003",
                severity="INFO",
                spec="TS 102 222",
                path=path_base,
                message=f"GFM block [{blk_idx}] is empty (zero ops) -- has no effect.",
                recommendation="Remove empty command blocks to keep the GFM PE compact.",
            )
            return

        has_path_op = False
        for op_idx, op in enumerate(real_ops):
            name = self._gfm_op_name(op)
            if not name:
                continue

            if name in _PATH_OPS:
                has_path_op = True

            elif name in _WRITE_OPS:
                if not has_path_op:
                    self._add(
                        code="YRL-GFM-001",
                        severity="WARN",
                        spec="TS 102 222 §5",
                        path=f"{path_base}[{op_idx}].{name}",
                        message=(
                            f"GFM block [{blk_idx}] op [{op_idx}] '{name}' "
                            "has no preceding filePath or createFCP in the same block -- "
                            "the UICC has no target file for this write."
                        ),
                        recommendation=(
                            "Precede each fillFileContent / fillFileOffset with a "
                            "filePath selecting the target EF, or merge into the "
                            "createFCP block that created the file."
                        ),
                        evidence={"block": blk_idx, "op_index": op_idx, "op": name},
                    )
        # YRL-GFM-002: last op is createFCP/createFile with no write after.
        # Only emit when the block ends on a create without a subsequent fill.
        final_op_name = self._gfm_op_name(real_ops[-1]) if real_ops else ""
        if final_op_name in _CREATE_OPS:
            self._add(
                code="YRL-GFM-002",
                severity="INFO",
                spec="TS 102 222 §5",
                path=f"{path_base}[{len(real_ops) - 1}].{final_op_name}",
                message=(
                    f"GFM block [{blk_idx}] ends with '{final_op_name}' "
                    "but has no subsequent fillFileContent -- the created file will be empty."
                ),
                recommendation=(
                    "Add a fillFileContent op after the createFCP to initialise "
                    "the file content, or confirm an empty file is intentional."
                ),
                evidence={"block": blk_idx, "final_op": final_op_name},
            )

    def _check_rfm_tar_coherence(self, sections: dict[str, Any]) -> None:
        """YRL-RFM-*: TAR uniqueness and key-reference sanity for RFM PEs.

        - ``YRL-RFM-001`` (FAIL): two or more RFM PEs share the same TAR value.
          Duplicate TARs cause ambiguous dispatch on the card -- only the first
          matching RFM handler will be invoked (ETSI TS 102 226 §8.2).
        - ``YRL-RFM-002`` (WARN): a ``tarList`` entry is not exactly 3 bytes
          (6 hex nibbles).  SCP80 / BIP channel setup requires a 3-byte TAR
          (ETSI TS 102 226 §8.1).
        - ``YRL-RFM-003`` (WARN): ``keyReference`` is 0x00, which is not
          assigned in the GP CPS key-reference registry and will be rejected
          by most OTA stacks.
        """
        # section_key → list[str]  (normalised 6-char uppercase TAR hex strings)
        tar_registry: dict[str, str] = {}  # normalised_tar → first section_key

        for section_key, payload in sections.items():
            if self._base_type_from_key(section_key) != "rfm":
                continue
            if not isinstance(payload, dict):
                continue

            raw_tar_list = self._find_key_values(payload, "tarList")
            if not raw_tar_list or not isinstance(raw_tar_list[0], list):
                continue
            tar_entries: list[Any] = raw_tar_list[0]

            for entry_idx, tar_raw in enumerate(tar_entries):
                tar_hex = self._normalise_hex_field(tar_raw)
                if tar_hex is None:
                    continue
                tar_path = f"{section_key}.tarList[{entry_idx}]"

                if len(tar_hex) != 6:
                    self._add(
                        code="YRL-RFM-002",
                        severity="WARN",
                        spec="ETSI TS 102 226 §8.1",
                        path=tar_path,
                        message=(
                            f"TAR value '{tar_hex}' is {len(tar_hex) // 2} byte(s); "
                            "expected exactly 3 bytes (6 hex nibbles)."
                        ),
                        recommendation="Encode each tarList entry as a 3-byte (6-nibble) hex value.",
                        evidence={"tar": tar_hex, "byte_length": len(tar_hex) // 2},
                    )
                    continue

                if tar_hex in tar_registry:
                    self._add(
                        code="YRL-RFM-001",
                        severity="FAIL",
                        spec="ETSI TS 102 226 §8.2",
                        path=tar_path,
                        message=(
                            f"TAR 0x{tar_hex} is also claimed by "
                            f"'{tar_registry[tar_hex]}'. "
                            "Duplicate TARs cause ambiguous OTA dispatch."
                        ),
                        recommendation=(
                            "Assign a unique 3-byte TAR to each RFM PE. "
                            "Consult ETSI TS 102 226 §8.2 for the allocation rules."
                        ),
                        evidence={
                            "tar": tar_hex,
                            "first_owner": tar_registry[tar_hex],
                            "duplicate_owner": section_key,
                        },
                    )
                else:
                    tar_registry[tar_hex] = section_key

            # keyReference value 0x00 check
            raw_key_refs = self._find_key_values(payload, "keyReference")
            for kref_raw in raw_key_refs:
                kref_hex = self._normalise_hex_field(kref_raw)
                if kref_hex and len(kref_hex) in (2, 4) and int(kref_hex[-2:], 16) == 0:
                    self._add(
                        code="YRL-RFM-003",
                        severity="WARN",
                        spec="GP CPS v2.3 §11.1.8",
                        path=f"{section_key}.keyReference",
                        message=(
                            f"keyReference is 0x{kref_hex} (value 0x00 is not "
                            "assigned in the GP CPS registry and will be rejected "
                            "by most OTA stacks)."
                        ),
                        recommendation="Set keyReference to a valid non-zero key reference.",
                        evidence={"keyReference": kref_hex},
                    )

            # YRL-RFM-004: minimumSecurityLevel must be a single byte and
            # the cryptographic-checksum / cipher bits must not both be
            # unset on remote-management traffic (ETSI TS 102 225 §5.1.1).
            self._check_minimum_security_level(
                section_key=section_key,
                payload=payload,
                code="YRL-RFM-004",
            )

    def _check_minimum_security_level(
        self,
        *,
        section_key: str,
        payload: dict[str, Any],
        code: str,
    ) -> None:
        """Validate a ``minimumSecurityLevel`` (MSL) field per TS 102 225 §5.1.1.

        MSL is a single byte; the upper nibble selects the encryption
        algorithm (DES / AES) and the lower nibble selects the integrity
        algorithm. A zero byte means "no security required" -- almost
        always a personalisation error on a remote-management PE.
        """
        msl_candidates = self._find_key_values(payload, "minimumSecurityLevel")
        for msl_raw in msl_candidates:
            msl_hex = self._normalise_hex_field(msl_raw)
            if msl_hex is None or self._looks_like_hex(msl_hex) is False:
                continue
            byte_length = len(msl_hex) // 2
            if byte_length != 1:
                self._add(
                    code=code,
                    severity="WARN",
                    spec="ETSI TS 102 225 §5.1.1",
                    path=f"{section_key}.minimumSecurityLevel",
                    message=(
                        f"minimumSecurityLevel is {byte_length} byte(s); the SPI "
                        "MSL is a single byte."
                    ),
                    recommendation="Encode minimumSecurityLevel as exactly 1 byte.",
                    evidence={"minimumSecurityLevel": msl_hex},
                )
                continue
            byte = int(msl_hex, 16)
            if byte == 0:
                self._add(
                    code=code,
                    severity="WARN",
                    spec="ETSI TS 102 225 §5.1.1",
                    path=f"{section_key}.minimumSecurityLevel",
                    message=(
                        "minimumSecurityLevel = 0x00 disables both integrity and "
                        "ciphering on remote management; almost always unintended."
                    ),
                    recommendation=(
                        "Set the MSL to require at least a cryptographic checksum "
                        "(e.g. 0x12 for DES-CC, 0x16 for AES-CMAC + AES-CBC)."
                    ),
                    evidence={"minimumSecurityLevel": msl_hex},
                )

    def _normalise_hex_field(self, raw: Any) -> str | None:
        """Coerce a raw decoded field to a plain uppercase hex string, or None."""
        if raw is None:
            return None
        if isinstance(raw, bytes):
            return raw.hex().upper()
        if isinstance(raw, dict):
            candidate = raw.get("hex") or raw.get("__ygg_saip_bytes__") or raw.get("tar") or ""
            candidate = str(candidate).upper().replace(" ", "")
            return candidate if candidate else None
        if isinstance(raw, str):
            candidate = raw.upper().replace(" ", "")
            return candidate if self._looks_like_hex(candidate) else None
        return None

    def _check_ram_sd_integrity(self, sections: dict[str, Any]) -> None:
        """YRL-RAM-*: Remote Application Management PE sanity checks.

        - ``YRL-RAM-001`` (FAIL): ``securityDomainAID`` is absent -- no target
          SD, so the RAM handler cannot be dispatched (GP CPS §11.1.4).
        - ``YRL-RAM-002`` (WARN): ``securityDomainAID`` present but not a
          valid AID length (5-16 bytes, ISO 7816-4 §8.2.1).
        - ``YRL-RAM-003`` (WARN): ``applicationLoadPackageAID`` present but
          not a valid AID length (5-16 bytes, ISO 7816-4 §8.2.1).
        """
        for section_key, payload in sections.items():
            if self._base_type_from_key(section_key) != "ram":
                continue
            if not isinstance(payload, dict):
                continue

            sd_raw = payload.get("securityDomainAID")
            if sd_raw is None:
                self._add(
                    code="YRL-RAM-001",
                    severity="FAIL",
                    spec="GP CPS v2.3 §11.1.4",
                    path=f"{section_key}.securityDomainAID",
                    message=(
                        "RAM PE has no securityDomainAID -- the OTA stack "
                        "cannot identify the target SD for remote installs."
                    ),
                    recommendation="Set securityDomainAID to the AID of the target Security Domain.",
                )
            else:
                sd_hex = self._normalise_hex_field(sd_raw)
                if sd_hex is not None:
                    sd_bytes = len(sd_hex) // 2
                    if sd_bytes < 5 or sd_bytes > 16:
                        self._add(
                            code="YRL-RAM-002",
                            severity="WARN",
                            spec="ISO 7816-4 §8.2.1 / GP CPS §11.1.4",
                            path=f"{section_key}.securityDomainAID",
                            message=(
                                f"securityDomainAID is {sd_bytes} byte(s); "
                                "valid AID range is 5-16 bytes (ISO 7816-4 §8.2.1)."
                            ),
                            recommendation="Correct the AID to a 5- to 16-byte value.",
                            evidence={"aid": sd_hex, "byte_length": sd_bytes},
                        )

            lpa_raw = payload.get("applicationLoadPackageAID")
            if lpa_raw is not None:
                lpa_hex = self._normalise_hex_field(lpa_raw)
                if lpa_hex is not None:
                    lpa_bytes = len(lpa_hex) // 2
                    if lpa_bytes < 5 or lpa_bytes > 16:
                        self._add(
                            code="YRL-RAM-003",
                            severity="WARN",
                            spec="ISO 7816-4 §8.2.1",
                            path=f"{section_key}.applicationLoadPackageAID",
                            message=(
                                f"applicationLoadPackageAID is {lpa_bytes} byte(s); "
                                "valid AID range is 5-16 bytes (ISO 7816-4 §8.2.1)."
                            ),
                            recommendation="Correct the load-package AID to a 5- to 16-byte value.",
                            evidence={"aid": lpa_hex, "byte_length": lpa_bytes},
                        )

            # YRL-RAM-004: minimumSecurityLevel sanity (TS 102 225 §5.1.1).
            self._check_minimum_security_level(
                section_key=section_key,
                payload=payload,
                code="YRL-RAM-004",
            )

    def _check_ber_tlv_constraints(
        self,
        section_items: list[tuple[str, Any]],
        file_definitions: list[FileDefinition],
    ) -> None:
        if len(file_definitions) == 0:
            return

        fill_offsets = self._collect_field_values(section_items, "fillFileOffset")
        fill_contents = self._collect_field_values(section_items, "fillFileContent")
        has_fill_offsets = len(fill_offsets) > 0
        has_fill_contents = len(fill_contents) > 0

        for file_def in file_definitions:
            max_size = file_def.maximum_file_size
            file_details = file_def.file_details
            if max_size is None and file_details is None:
                continue
            if max_size is not None:
                if self._looks_like_hex(max_size) is False:
                    self._add(
                        code="YRL-FIL-031",
                        severity="FAIL",
                        spec="ETSI TS 102 221",
                        path=f"{file_def.section_key}.{file_def.field_path}.maximumFileSize",
                        message="maximumFileSize is not valid hex.",
                        recommendation="Encode maximumFileSize as hex bytes.",
                    )
                if self._has_leading_zero_hex(max_size):
                    self._add(
                        code="YRL-FIL-032",
                        severity="WARN",
                        spec="TS.48 / ETSI TS 102 221",
                        path=f"{file_def.section_key}.{file_def.field_path}.maximumFileSize",
                        message="maximumFileSize has leading zero octet.",
                        recommendation="Use minimum number of octets for maximumFileSize.",
                    )
            if file_details is not None:
                if self._looks_like_hex(file_details) is False:
                    self._add(
                        code="YRL-FIL-035",
                        severity="WARN",
                        spec="ETSI TS 102 221",
                        path=f"{file_def.section_key}.{file_def.field_path}.fileDetails",
                        message="fileDetails is not valid hex.",
                        recommendation="Encode fileDetails as one-byte hex.",
                    )
                else:
                    if len(file_details) != 2:
                        self._add(
                            code="YRL-FIL-035",
                            severity="WARN",
                            spec="ETSI TS 102 221",
                            path=f"{file_def.section_key}.{file_def.field_path}.fileDetails",
                            message="fileDetails is expected to be one octet.",
                            recommendation="Set fileDetails using one-byte coding.",
                        )
            if has_fill_offsets:
                self._add(
                    code="YRL-FIL-029",
                    severity="WARN",
                    spec="TS.48 / ETSI TS 102 221",
                    path=f"{file_def.section_key}.{file_def.field_path}",
                    message="fillFileOffset is present while BER-TLV-related fields are used.",
                    recommendation="Avoid fillFileOffset for BER-TLV structured files.",
                )
            if has_fill_contents is False:
                self._add(
                    code="YRL-FIL-028",
                    severity="WARN",
                    spec="ETSI TS 102 221",
                    path=f"{file_def.section_key}.{file_def.field_path}",
                    message="No fillFileContent found for BER-TLV-related file definition.",
                    recommendation="Provide valid BER-TLV encoded fillFileContent values.",
                )

    def _check_usim_core_expectations(self, sections: dict[str, Any]) -> None:
        usim_payload = self._first_section_by_type(sections, "usim")
        if isinstance(usim_payload, dict) is False:
            # An IoT Minimal Profile carries the USIM files in PE-IoT.
            usim_payload = self._first_section_by_type(sections, "iot")
        if isinstance(usim_payload, dict) is False:
            return
        expected_markers = ("ef-imsi", "ef-ust")
        flattened_keys = {key.lower() for key in self._collect_keys(usim_payload)}
        for marker in expected_markers:
            if marker in flattened_keys:
                continue
            self._add(
                code="YRL-UCR-001",
                severity="WARN",
                spec="ETSI USIM files / 3GPP",
                path=f"usim.{marker}",
                message=f"USIM marker '{marker}' was not found in decoded payload.",
                recommendation="Confirm required USIM files are present in profile package model.",
            )

    def _check_service_to_file_mappings(self, section_items: list[tuple[str, Any]]) -> None:
        service_bits = self._extract_service_bits_from_payload(section_items, service_name="ust")
        if service_bits is None:
            return

        available_files = self._collect_file_name_markers(section_items)
        # Service/file coherence depends on the value of EF.UST itself.  The
        # template loader uses length-correct sentinel bytes while a typed UST
        # token is unresolved; evaluating those sentinels as real service bits
        # would manufacture false missing-file failures.  Route the finding
        # through the actual placeholder path so ``_add`` records the check as
        # template-excluded until the UST token is materialized.
        ust_placeholder_paths = sorted(
            (
                path
                for path in self._placeholder_paths
                if path.lower().endswith(".ef-ust.fillfilecontent")
            ),
            key=lambda item: (len(item), item),
        )
        ust_finding_root = ust_placeholder_paths[0] if ust_placeholder_paths else "EF(UST)"

        # 3GPP TS 31.102 V18.4.0 §4.2.8 assigns the UST service
        # numbers.  The per-file clauses cited below make the stronger,
        # machine-checkable statement that the file *shall* be present when
        # that service is available.  Keep this table deliberately
        # conservative: service labels alone (for example service 22
        # "Image") are not enough to infer a mandatory EF.
        #
        # Marker spelling follows the decoded SAIP ProfileElement members,
        # which occasionally differs from the printed EF name.  In
        # particular, EF.ACMmax is decoded as ``ef-acmax``.
        required_by_service = {
            # Core USIM files: TS 31.102 §§4.2.5, 4.2.7, 4.2.9-4.2.14,
            # 4.2.22, 4.2.24-4.2.40, and 4.2.44-4.2.54.
            2: ("ef-fdn", "ef-est"),
            3: ("ef-ext2",),
            4: ("ef-sdn",),
            5: ("ef-ext3",),
            6: ("ef-bdn", "ef-cmi", "ef-est"),
            7: ("ef-ext4",),
            8: ("ef-oci", "ef-oct"),
            9: ("ef-ici", "ef-ict"),
            10: ("ef-sms", "ef-smss"),
            11: ("ef-smsr",),
            12: ("ef-smsp",),
            13: ("ef-acmax", "ef-acm", "ef-puct"),
            14: ("ef-ccp2",),
            15: ("ef-cbmi",),
            16: ("ef-cbmir",),
            17: ("ef-gid1",),
            18: ("ef-gid2",),
            19: ("ef-spn",),
            20: ("ef-plmnwact",),
            21: ("ef-msisdn",),
            24: ("ef-emlpp",),
            25: ("ef-aaem",),
            # GSM-access files: §§4.4.3.1 and 4.4.3.2.
            27: ("ef-kc", "ef-kcgprs"),
            34: ("ef-est",),
            35: ("ef-est", "ef-acl"),
            36: ("ef-dck",),
            37: ("ef-cnl",),
            # GSM-access files: §§4.4.3.4 and 4.4.3.5.
            39: ("ef-cpbcch",),
            40: ("ef-invscan",),
            42: ("ef-oplmnwact",),
            43: ("ef-hplmnwact",),
            44: ("ef-ext5",),
            45: ("ef-pnn",),
            46: ("ef-opl",),
            47: ("ef-mbdn", "ef-mbi"),
            48: ("ef-mwis",),
            49: ("ef-cfis",),
            51: ("ef-spdi",),
            52: ("ef-mmsn", "ef-mmsicp", "ef-mmsup"),
            53: ("ef-ext8",),
            56: ("ef-nia",),
            # EPS/IMS/NAS files: §§4.2.91, 4.2.92, and 4.2.94-4.2.96.
            85: ("ef-epsloci", "ef-epsnsc"),
            95: ("ef-uicciari",),
            96: ("ef-nasconfig",),
            97: ("ef-pws",),
            # 5GS mobility data is service 122, not service 95:
            # §§4.4.11.2-4.4.11.5.
            122: (
                "ef-5gs3gpploci",
                "ef-5gsn3gpploci",
                "ef-5gs3gppnsc",
                "ef-5gsn3gppnsc",
            ),
        }

        # Reverse-direction hints use the same standards-correct service
        # numbers but intentionally omit shared EF.EST: its presence cannot
        # identify which of services 2, 6, 34, or 35 should be available.
        # YRL-UST-002 remains a warning because the normative clauses above
        # establish service -> file, not the logical converse.
        suggested_by_presence = {
            2: ("ef-fdn",),
            3: ("ef-ext2",),
            4: ("ef-sdn",),
            5: ("ef-ext3",),
            6: ("ef-bdn", "ef-cmi"),
            7: ("ef-ext4",),
            8: ("ef-oci", "ef-oct"),
            9: ("ef-ici", "ef-ict"),
            10: ("ef-sms", "ef-smss"),
            11: ("ef-smsr",),
            12: ("ef-smsp",),
            13: ("ef-acmax", "ef-acm", "ef-puct"),
            14: ("ef-ccp2",),
            15: ("ef-cbmi",),
            16: ("ef-cbmir",),
            17: ("ef-gid1",),
            18: ("ef-gid2",),
            19: ("ef-spn",),
            20: ("ef-plmnwact",),
            21: ("ef-msisdn",),
            24: ("ef-emlpp",),
            25: ("ef-aaem",),
            27: ("ef-kc", "ef-kcgprs"),
            35: ("ef-acl",),
            36: ("ef-dck",),
            37: ("ef-cnl",),
            39: ("ef-cpbcch",),
            40: ("ef-invscan",),
            42: ("ef-oplmnwact",),
            43: ("ef-hplmnwact",),
            44: ("ef-ext5",),
            45: ("ef-pnn",),
            46: ("ef-opl",),
            47: ("ef-mbdn", "ef-mbi"),
            48: ("ef-mwis",),
            49: ("ef-cfis",),
            51: ("ef-spdi",),
            52: ("ef-mmsn", "ef-mmsicp", "ef-mmsup"),
            53: ("ef-ext8",),
            56: ("ef-nia",),
            85: ("ef-epsloci", "ef-epsnsc"),
            95: ("ef-uicciari",),
            96: ("ef-nasconfig",),
            97: ("ef-pws",),
            122: (
                "ef-5gs3gpploci",
                "ef-5gsn3gpploci",
                "ef-5gs3gppnsc",
                "ef-5gsn3gppnsc",
            ),
        }

        for service_number, required_markers in required_by_service.items():
            service_enabled = self._service_bit_is_set(service_bits, service_number)
            if service_enabled is False:
                continue
            missing_markers = []
            for marker in required_markers:
                if marker in available_files:
                    continue
                missing_markers.append(marker)
            if len(missing_markers) == 0:
                continue
            self._add(
                code="YRL-UST-001",
                severity="FAIL",
                spec="3GPP TS 31.102",
                path=f"{ust_finding_root}.service.{service_number}",
                message=f"Service {service_number} is enabled but related files are missing: {', '.join(missing_markers)}.",
                recommendation="Include required files for enabled UST services or clear service bits.",
            )

        for service_number, related_markers in suggested_by_presence.items():
            service_enabled = self._service_bit_is_set(service_bits, service_number)
            if service_enabled:
                continue
            present_related_markers: list[str] = []
            for marker in related_markers:
                if marker in available_files:
                    present_related_markers.append(marker)
            if len(present_related_markers) == 0:
                continue
            ust_hex = "".join(f"{item:02X}" for item in service_bits)
            self._add(
                code="YRL-UST-002",
                severity="WARN",
                spec="3GPP TS 31.102",
                path=f"{ust_finding_root}.service.{service_number}",
                message=(
                    f"Service {service_number} is not enabled in EF(UST) "
                    f"(UST={ust_hex}) but related files are present: "
                    f"{', '.join(present_related_markers)}."
                ),
                recommendation="Set corresponding UST service bit or remove non-required files.",
                evidence={
                    "service": service_number,
                    "ust_hex": ust_hex,
                    "related_files_present": present_related_markers,
                },
            )

    def _check_metadata_alignment(
        self,
        sections: dict[str, Any],
        metadata: Optional[dict[str, Any]],
    ) -> None:
        if isinstance(metadata, dict) is False:
            return
        header = self._first_section_by_type(sections, "header")
        if isinstance(header, dict):
            header_iccid = header.get("iccid")
            metadata_iccid = self._lookup_nested(metadata, ("profile", "iccid"))
            if header_iccid is not None and metadata_iccid is not None:
                if str(header_iccid).strip().upper() != str(metadata_iccid).strip().upper():
                    self._add(
                        code="YRL-MET-001",
                        severity="WARN",
                        spec="SGP.22 / SGP.32",
                        path="metadata.profile.iccid",
                        message="Metadata ICCID differs from profile header ICCID.",
                        recommendation="Keep metadata ICCID aligned with profile package header.",
                        evidence={
                            "header_iccid": str(header_iccid),
                            "metadata_iccid": str(metadata_iccid),
                        },
                    )

        mcc_value = self._lookup_nested(metadata, ("operator", "mcc"))
        mnc_value = self._lookup_nested(metadata, ("operator", "mnc"))
        if mcc_value is not None:
            mcc_text = str(mcc_value).strip()
            if len(mcc_text) != 3 or mcc_text.isdigit() is False:
                self._add(
                    code="YRL-MET-010",
                    severity="FAIL",
                    spec="3GPP / SGP metadata",
                    path="metadata.operator.mcc",
                    message="Operator MCC must be exactly 3 digits.",
                    recommendation="Use 3-digit decimal MCC in metadata.",
                    evidence={"mcc": mcc_text},
                )
        if mnc_value is not None:
            mnc_text = str(mnc_value).strip()
            if len(mnc_text) not in (2, 3) or mnc_text.isdigit() is False:
                self._add(
                    code="YRL-MET-011",
                    severity="FAIL",
                    spec="3GPP / SGP metadata",
                    path="metadata.operator.mnc",
                    message="Operator MNC must be 2 or 3 digits.",
                    recommendation="Use 2-digit or 3-digit decimal MNC in metadata.",
                    evidence={"mnc": mnc_text},
                )

    def _check_saip_tool_check_result(
        self,
        check_return_code: Optional[int],
        check_stderr: str,
        *,
        emit_missing_check_finding: bool = True,
    ) -> None:
        if check_return_code is None:
            if emit_missing_check_finding is False:
                return
            self._add(
                code="YRL-CHK-001",
                severity="WARN",
                spec="TS.48 / SAIP",
                path="saip-tool.check",
                message="saip-tool check result was not provided.",
                recommendation="Run saip-tool check as part of lint pipeline.",
            )
            return

        if check_return_code == 0:
            self._add(
                code="YRL-CHK-OK",
                severity="PASS",
                spec="TS.48 / SAIP",
                path="saip-tool.check",
                message="saip-tool check passed (exit code 0).",
                recommendation="None.",
                evidence={"exit_code": 0},
            )
            return

        detail = check_stderr.strip()
        if detail == "":
            detail = "saip-tool check returned non-zero status."
        self._add(
            code="YRL-CHK-002",
            severity="FAIL",
            spec="TS.48 / SAIP",
            path="saip-tool.check",
            message=detail,
            recommendation="Fix structural issues reported by saip-tool check.",
        )

    def _apply_strict_policy(self) -> None:
        if self.strict is False:
            return
        escalated_codes = {
            "YRL-SVC-001",
            "YRL-HDR-001",
            "YRL-SDM-001",
            "YRL-SDM-002",
            "YRL-UCR-001",
            "YRL-MET-001",
            # Key material -- wrong K/OPc length makes the USIM non-functional.
            "YRL-AKA-001",
            "YRL-AKA-002",
            # PIN / PUK wrong value length -- card will reject personalisation.
            "YRL-PIN-002",
            "YRL-PIN-003",
            # SD key version 0 is spec-reserved; personalisation will fail.
            "YRL-SDK-001",
        }
        for finding in self.findings:
            if finding.severity != "WARN":
                continue
            if finding.code in escalated_codes:
                finding.severity = "FAIL"
                finding.message = f"{finding.message} (strict mode escalation)"

    def _build_summary(self) -> dict[str, int]:
        summary = {"pass": 0, "warn": 0, "fail": 0, "info": 0}
        for finding in self.findings:
            if finding.severity == "PASS":
                summary["pass"] += 1
                continue
            if finding.severity == "WARN":
                summary["warn"] += 1
                continue
            if finding.severity == "FAIL":
                summary["fail"] += 1
                continue
            if finding.severity == "INFO":
                summary["info"] += 1
                continue
        return summary

    @staticmethod
    def _compute_score(summary: dict[str, int]) -> int:
        fail_count = int(summary.get("fail", 0))
        warn_count = int(summary.get("warn", 0))
        info_count = int(summary.get("info", 0))
        score = 100
        score -= fail_count * 12
        score -= warn_count * 3
        score -= info_count * 1
        if score < 0:
            return 0
        if score > 100:
            return 100
        return score

    def _extract_file_definitions(
        self,
        section_items: list[tuple[str, Any]],
    ) -> list[FileDefinition]:
        file_definitions: list[FileDefinition] = []
        for section_key, payload in section_items:
            for field_path, value in self._walk_with_path(payload):
                if isinstance(value, dict) is False:
                    continue
                if self._looks_like_file_definition(value) is False:
                    continue
                normalized = self._normalize_file_definition_value
                file_definitions.append(
                    FileDefinition(
                        section_key=str(section_key),
                        field_path=str(field_path),
                        payload=value,
                        file_id=normalized(value.get("fileID")),
                        file_descriptor=normalized(value.get("fileDescriptor")),
                        ef_file_size=normalized(value.get("efFileSize")),
                        short_efid=normalized(value.get("shortEFID")),
                        link_path=normalized(value.get("linkPath")),
                        maximum_file_size=normalized(value.get("maximumFileSize")),
                        file_details=normalized(value.get("fileDetails")),
                        security_attributes_referenced=normalized(value.get("securityAttributesReferenced")),
                        pin_status_template_do=normalized(value.get("pinStatusTemplateDO")),
                    )
                )
        return file_definitions

    @staticmethod
    def _looks_like_file_definition(payload: dict[str, Any]) -> bool:
        keys = set(str(key) for key in payload.keys())
        marker_keys = {
            "fileID",
            "fileDescriptor",
            "efFileSize",
            "shortEFID",
            "linkPath",
            "securityAttributesReferenced",
            "pinStatusTemplateDO",
            "maximumFileSize",
            "fileDetails",
        }
        intersection = keys.intersection(marker_keys)
        return len(intersection) > 0

    def _normalize_file_definition_value(self, value: Any) -> Optional[str]:
        if value is None:
            return None
        if isinstance(value, bytes):
            return value.hex().upper()
        # pySim / saip_json_codec wraps raw bytes as {'hex': '...'} or
        # {'__ygg_saip_bytes__': '...'}. Unwrap to the raw hex string.
        if isinstance(value, dict):
            inner = value.get("hex", value.get("__ygg_saip_bytes__"))
            if inner is not None:
                return self._normalize_file_definition_value(inner)
            return None
        text = str(value).strip()
        if text == "":
            return ""
        if self._looks_like_hex(text):
            return text.upper()
        return text

    def _validate_file_descriptor(self, file_def: FileDefinition) -> None:
        file_descriptor = file_def.file_descriptor
        path = f"{file_def.section_key}.{file_def.field_path}.fileDescriptor"
        if file_descriptor is None:
            self._add(
                code="YRL-FIL-003",
                severity="WARN",
                spec="TS.48 / ETSI TS 102 222",
                path=path,
                message="fileDescriptor is missing in file definition.",
                recommendation="Provide fileDescriptor where template and operation require it.",
            )
            return
        if self._looks_like_hex(file_descriptor) is False:
            self._add(
                code="YRL-FIL-002",
                severity="FAIL",
                spec="ETSI TS 102 222",
                path=path,
                message="fileDescriptor is not valid hex.",
                recommendation="Encode fileDescriptor as 2-4 octets.",
            )
            return
        octet_length = len(file_descriptor) // 2
        if octet_length < 2 or octet_length > 4:
            self._add(
                code="YRL-FIL-002",
                severity="FAIL",
                spec="ETSI TS 102 222",
                path=path,
                message=f"fileDescriptor length is {octet_length} octets; expected 2..4.",
                recommendation="Encode fileDescriptor using 2 to 4 octets.",
            )

    def _validate_file_id(self, file_def: FileDefinition, seen_file_ids: set[str]) -> None:
        file_id = file_def.file_id
        path = f"{file_def.section_key}.{file_def.field_path}.fileID"
        if file_id is None:
            self._add(
                code="YRL-FIL-005",
                severity="WARN",
                spec="TS.48 / ETSI TS 102 222",
                path=path,
                message="fileID is missing in file definition.",
                recommendation="Provide fileID where required by the selected file creation mode.",
            )
            return
        if self._looks_like_hex(file_id) is False:
            self._add(
                code="YRL-FIL-006",
                severity="FAIL",
                spec="ETSI TS 102 221",
                path=path,
                message="fileID is not valid hex.",
                recommendation="Encode fileID as two octets.",
            )
            return
        if len(file_id) != 4:
            self._add(
                code="YRL-FIL-006",
                severity="FAIL",
                spec="ETSI TS 102 221",
                path=path,
                message=f"fileID length is {len(file_id) // 2} octets; expected 2.",
                recommendation="Use 2-octet fileID values.",
            )
            return
        if file_id in seen_file_ids:
            self._add(
                code="YRL-FIL-006",
                severity="FAIL",
                spec="ETSI TS 102 221",
                path=path,
                message=f"fileID {file_id} is duplicated in the same scope.",
                recommendation="Use fileID unique within DF/ADF scope.",
            )
            return
        seen_file_ids.add(file_id)

    def _validate_short_efid(self, file_def: FileDefinition, seen_short_efids: set[str]) -> None:
        short_efid = file_def.short_efid
        path = f"{file_def.section_key}.{file_def.field_path}.shortEFID"
        if short_efid is None:
            return
        if short_efid == "":
            return
        if self._looks_like_hex(short_efid) is False:
            self._add(
                code="YRL-FIL-019",
                severity="FAIL",
                spec="ETSI TS 102 222",
                path=path,
                message="shortEFID is not valid hex.",
                recommendation="Encode shortEFID as empty or one-octet value.",
            )
            return
        if len(short_efid) != 2:
            self._add(
                code="YRL-FIL-019",
                severity="FAIL",
                spec="ETSI TS 102 222",
                path=path,
                message="shortEFID must be zero or one octet.",
                recommendation="Set shortEFID to empty or one-byte value.",
            )
            return
        numeric = int(short_efid, 16)
        if (numeric & self._SHORT_EFID_RESERVED_LOW_BITS_MASK) != 0:
            self._add(
                code="YRL-FIL-019",
                severity="FAIL",
                spec="ETSI TS 102 222",
                path=path,
                message="shortEFID low 3 bits are not zero.",
                recommendation="Use shortEFID coding with b3..b1 set to zero.",
            )
        if short_efid in seen_short_efids:
            self._add(
                code="YRL-FIL-027",
                severity="FAIL",
                spec="ETSI TS 102 221",
                path=path,
                message=f"shortEFID {short_efid} is duplicated in same scope.",
                recommendation="Use unique shortEFID values within DF/ADF scope.",
            )
            return
        seen_short_efids.add(short_efid)

    # ETSI TS 102 221 V18.4.0 §11.1.1.4.3 Table 11.5: b3-b1 '010' linear
    # fixed, '110' cyclic.
    _RECORD_STRUCTURE_BITS = frozenset({0x02, 0x06})
    _FCP_CHOICE_ARMS = frozenset({"fileDescriptor", "createFCP"})
    _TRAILING_INDEX_RE = re.compile(r"\[\d+\]$")

    def _record_length_from_descriptor(self, file_descriptor: Optional[str]) -> Optional[int]:
        """Record length of a linear fixed or cyclic descriptor (hex), else ``None``."""
        if file_descriptor is None or self._looks_like_hex(file_descriptor) is False:
            return None
        if len(file_descriptor) < 8 or len(file_descriptor) % 2 != 0:
            return None
        if (int(file_descriptor[0:2], 16) & 0x07) not in self._RECORD_STRUCTURE_BITS:
            return None
        record_length = int(file_descriptor[4:8], 16)
        return record_length if record_length > 0 else None

    def _iter_choice_fcps(self, payload: Any, base_path: str = "") -> list[tuple[str, dict[str, Any]]]:
        """``(path, Fcp)`` for every ``(fileDescriptor | createFCP, {...})`` tuple.

        The path names the tuple's list position: ``ef-pbc[0]`` in a
        template PE, ``fileManagementCMD[3][1]`` in a GFM transaction.
        """
        rows: list[tuple[str, dict[str, Any]]] = []
        if isinstance(payload, dict):
            for key, value in payload.items():
                key_part = str(key)
                rows.extend(
                    self._iter_choice_fcps(value, key_part if base_path == "" else f"{base_path}.{key_part}")
                )
            return rows
        if isinstance(payload, list):
            for index, value in enumerate(payload):
                path = f"{base_path}[{index}]"
                if (
                    isinstance(value, tuple)
                    and len(value) == 2
                    and str(value[0]) in self._FCP_CHOICE_ARMS
                    and isinstance(value[1], dict)
                ):
                    rows.append((path, value[1]))
                    continue
                rows.extend(self._iter_choice_fcps(value, path))
        return rows

    def _check_fcp_record_geometry(self, section_items: list[tuple[str, Any]]) -> None:
        """Descriptor length and record geometry of the Fcps pySim decodes as tuples.

        :meth:`_extract_file_definitions` walks dicts and lists only, so the
        ``(choice, payload)`` tuples of a template PE or a GFM transaction
        never reach the file rules. A card checks two things on creation
        that this pass reads from them: TCA SAIP V3.4.1 §8.3.2 codes
        ``Fcp.fileDescriptor`` as ``SIZE(2..4)`` per ETSI TS 102 222
        V17.1.0 §6.3.2.2.2 Table 4 (2 bytes, 4 with the record length of a
        linear fixed or cyclic EF, never a record count), and tag '80' is
        record length x records, at most 254 records (TS 102 221 V18.4.0
        §8.2.2.2 / §8.2.2.3). An Fcp without efFileSize keeps the
        template's size, which this pass does not see.
        """
        for section_key, payload in section_items:
            gfm = self._base_type_from_key(str(section_key)) == "genericFileManagement"
            for fcp_path, fcp in self._iter_choice_fcps(payload):
                file_key = fcp_path if gfm else self._TRAILING_INDEX_RE.sub("", fcp_path)
                path = f"{section_key}::{file_key}"
                descriptor = self._normalize_file_definition_value(fcp.get("fileDescriptor"))
                if not descriptor or self._looks_like_hex(descriptor) is False or len(descriptor) % 2 != 0:
                    continue
                raw = bytes.fromhex(descriptor)
                record = (raw[0] & 0x07) in self._RECORD_STRUCTURE_BITS
                size_hex = self._normalize_file_definition_value(fcp.get("efFileSize"))
                size = int(size_hex, 16) if size_hex and self._looks_like_hex(size_hex) else None
                record_length = self._record_length_from_descriptor(descriptor)
                expected = 4 if record else 2
                if len(raw) != expected:
                    evidence: dict[str, Any] = {"fileDescriptor": descriptor, "octets": len(raw)}
                    message = (
                        f"fileDescriptor is {len(raw)} octets; this file's createFCP "
                        f"descriptor takes {expected}."
                    )
                    if record and len(raw) == 5:
                        evidence["fifthOctetRecordCount"] = raw[4]
                        if size is not None and record_length:
                            evidence["efFileSizeRecords"] = size // record_length
                        message = (
                            f"fileDescriptor carries a record count ({raw[4]}) as a fifth "
                            "octet; a createFCP descriptor is 2 or 4 octets and the card "
                            "rejects the profile (invalid-request-format)."
                        )
                    self._add(
                        code="YRL-FIL-002",
                        severity="FAIL",
                        spec="TCA SAIP V3.4.1 §8.3.2 / ETSI TS 102 222 §6.3.2.2.2",
                        path=path,
                        message=message,
                        recommendation=(
                            "Keep the descriptor byte, data coding byte and record length; "
                            "give the record count as efFileSize = record length x records."
                        ),
                        evidence=evidence,
                    )
                if record_length is None or size is None:
                    continue
                if size % record_length != 0:
                    self._add(
                        code="YRL-FIL-067",
                        severity="FAIL",
                        spec="ETSI TS 102 222",
                        path=path,
                        message="efFileSize is not a multiple of record length for record-oriented EF.",
                        recommendation="Set efFileSize as N * recordLength.",
                        evidence={"efFileSize": size, "recordLength": record_length},
                    )
                elif size // record_length > 254:
                    self._add(
                        code="YRL-FIL-038",
                        severity="FAIL",
                        spec="ETSI TS 102 221",
                        path=path,
                        message=f"Record count is {size // record_length}; maximum allowed is 254.",
                        recommendation="Reduce file size or record length to keep <=254 records.",
                    )

    def _validate_ef_file_size(self, file_def: FileDefinition) -> None:
        ef_file_size = file_def.ef_file_size
        if ef_file_size is None:
            return
        path = f"{file_def.section_key}.{file_def.field_path}.efFileSize"
        if self._looks_like_hex(ef_file_size) is False:
            self._add(
                code="YRL-FIL-016",
                severity="FAIL",
                spec="TS.48 / ETSI TS 102 222",
                path=path,
                message="efFileSize is not valid hex.",
                recommendation="Encode efFileSize as hex bytes.",
            )
            return
        if self._has_leading_zero_hex(ef_file_size):
            self._add(
                code="YRL-FIL-014",
                severity="FAIL",
                spec="TS.48 / ETSI TS 102 222",
                path=path,
                message="efFileSize has leading zero octet.",
                recommendation="Encode efFileSize on minimum number of octets.",
            )
        size_value = int(ef_file_size, 16)
        if size_value > 65535:
            self._add(
                code="YRL-FIL-013",
                severity="WARN",
                spec="ETSI TS 102 222",
                path=path,
                message=f"efFileSize value {size_value} exceeds 65535.",
                recommendation="Keep efFileSize within 65535 bytes when possible.",
            )

        # Cross-check efFileSize against the actual byte length of
        # fillFileContent when both are present in the same payload.
        # A mismatch means the card will reject the create/update at
        # runtime (ETSI TS 102 222 §6.4 requires the content to fit).
        self._validate_ef_fill_content_length(file_def, size_value, path)

        record_length = self._record_length_from_descriptor(file_def.file_descriptor)
        if record_length is None:
            return
        if (size_value % record_length) != 0:
            self._add(
                code="YRL-FIL-067",
                severity="FAIL",
                spec="ETSI TS 102 222",
                path=path,
                message="efFileSize is not a multiple of record length for record-oriented EF.",
                recommendation="Set efFileSize as N * recordLength.",
                evidence={
                    "efFileSize": size_value,
                    "recordLength": record_length,
                },
            )
            return
        record_count = size_value // record_length
        if record_count > 254:
            self._add(
                code="YRL-FIL-038",
                severity="FAIL",
                spec="ETSI TS 102 221",
                path=path,
                message=f"Record count is {record_count}; maximum allowed is 254.",
                recommendation="Reduce file size or record length to keep <=254 records.",
            )

    def _validate_ef_fill_content_length(
        self,
        file_def: FileDefinition,
        declared_size: int,
        path: str,
    ) -> None:
        fill_raw = file_def.payload.get("fillFileContent")
        if fill_raw is None:
            return
        fill_hex = self._normalize_file_definition_value(fill_raw)
        if fill_hex is None or not self._looks_like_hex(fill_hex):
            return
        # Each two hex chars = one byte.
        actual_bytes = len(fill_hex) // 2
        if actual_bytes == declared_size:
            return
        self._add(
            code="YRL-FS-001",
            severity="FAIL",
            spec="ETSI TS 102 222 §6.4",
            path=path,
            message=(
                f"efFileSize declares {declared_size} B but fillFileContent "
                f"is {actual_bytes} B."
            ),
            recommendation=(
                "Align efFileSize with the byte length of fillFileContent, "
                "or pad / trim the content to match the declared size."
            ),
            evidence={
                "declared_bytes": declared_size,
                "actual_bytes": actual_bytes,
            },
        )

    def _validate_link_path(self, file_def: FileDefinition) -> None:
        link_path = file_def.link_path
        if link_path is None:
            return
        path = f"{file_def.section_key}.{file_def.field_path}.linkPath"
        if link_path == "":
            return
        if self._looks_like_hex(link_path) is False:
            self._add(
                code="YRL-FIL-023",
                severity="FAIL",
                spec="ETSI TS 102 221",
                path=path,
                message="linkPath is not valid hex.",
                recommendation="Encode linkPath as MF-relative path in hex.",
            )
            return
        if (len(link_path) // 2) > 8:
            self._add(
                code="YRL-FIL-037",
                severity="WARN",
                spec="TS.48 / ETSI TS 102 221",
                path=path,
                message="linkPath is longer than 8 bytes.",
                recommendation="Limit linkPath length to 8 bytes.",
            )

    def _validate_link_path_target(self, file_def: FileDefinition) -> None:
        """YRL-FIL-024: linkPath shall not be set on an ADF (TCA FS-024).

        ``linkPath`` is the symlink-target field of an EF entry; it has no
        defined meaning on an ADF and is rejected by the TCA SAIP grammar
        (TCA PP TS, FS-024).
        """
        link_path = file_def.link_path
        if link_path is None or link_path == "":
            return
        field_path_lower = file_def.field_path.lower()
        section_lower = file_def.section_key.lower()
        is_adf = False
        if "adf" in field_path_lower:
            is_adf = True
        if section_lower.startswith(("usim", "isim", "csim", "ssim", "iot")):
            if "adf" in field_path_lower or field_path_lower.endswith("adf"):
                is_adf = True
        if is_adf is False:
            return
        self._add(
            code="YRL-FIL-024",
            severity="FAIL",
            spec="TCA PP TS FS-024",
            path=f"{file_def.section_key}.{file_def.field_path}.linkPath",
            message="linkPath is set on an ADF; only EFs and DFs may declare linkPath.",
            recommendation="Drop linkPath from the ADF FCP and place it on the linked EF instead.",
        )

    def _validate_link_path_forbidden_fields(self, file_def: FileDefinition) -> None:
        """YRL-FIL-015: a linked file shall not also carry size / pattern fields.

        Per TCA PP TS FS-015 and the underlying file-management semantics
        in ETSI TS 102 222, a linked entry inherits its size and
        proprietary information from the link target. ``efFileSize``,
        ``maximumFileSize``, ``fillFileContent``, ``fillFilePattern``,
        and ``proprietaryEFInfo`` must therefore stay unset on the
        linking entry -- declaring them is either ignored by the loader
        or rejected as a duplicate / conflicting field.
        """
        link_path = file_def.link_path
        if link_path is None or link_path == "":
            return
        forbidden = (
            ("efFileSize", file_def.ef_file_size),
            ("maximumFileSize", file_def.maximum_file_size),
        )
        for field_name, value in forbidden:
            if value is None or value == "":
                continue
            self._add(
                code="YRL-FIL-015",
                severity="FAIL",
                spec="TCA PP TS FS-015",
                path=f"{file_def.section_key}.{file_def.field_path}.{field_name}",
                message=(
                    f"Linked file declares {field_name}; the link target owns "
                    "size information."
                ),
                recommendation=(
                    f"Drop {field_name} from the linking entry, or remove "
                    "linkPath to declare a non-linked file."
                ),
                evidence={"linkPath": link_path, field_name: value},
            )
        payload = file_def.payload if isinstance(file_def.payload, dict) else {}
        for field_name in ("fillFileContent", "fillFileOffset", "fillFilePattern"):
            if field_name not in payload:
                continue
            value = payload.get(field_name)
            if value in (None, "", {}, []):
                continue
            self._add(
                code="YRL-FIL-015",
                severity="FAIL",
                spec="TCA PP TS FS-015",
                path=f"{file_def.section_key}.{file_def.field_path}.{field_name}",
                message=(
                    f"Linked file declares {field_name}; the link target owns "
                    "the file content."
                ),
                recommendation=(
                    f"Drop {field_name} from the linking entry, or remove "
                    "linkPath to declare a non-linked file."
                ),
                evidence={"linkPath": link_path},
            )

    def _validate_security_attributes_reference(self, file_def: FileDefinition) -> None:
        security_attributes_referenced = file_def.security_attributes_referenced
        if security_attributes_referenced is None:
            return
        path = f"{file_def.section_key}.{file_def.field_path}.securityAttributesReferenced"
        if self._looks_like_hex(security_attributes_referenced) is False:
            self._add(
                code="YRL-FIL-012",
                severity="FAIL",
                spec="TS.48 / ETSI TS 102 222",
                path=path,
                message="securityAttributesReferenced is not valid hex.",
                recommendation="Encode securityAttributesReferenced as 1..3 bytes.",
            )
            return
        byte_length = len(security_attributes_referenced) // 2
        if byte_length < 1 or byte_length > 3:
            self._add(
                code="YRL-FIL-012",
                severity="FAIL",
                spec="TS.48 / ETSI TS 102 222",
                path=path,
                message="securityAttributesReferenced must be 1..3 bytes.",
                recommendation="Use EF(ARR) reference coding with proper length.",
            )

    @staticmethod
    def _file_kind_from_field_path(field_path: str) -> str:
        """Classify a file-definition node as ADF / DF / EF / MF / unknown.

        The pySim / saip-tool decoded shape uses lower-cased path tokens --
        ``adf`` for an ADF FCP, ``df`` for a DF FCP, ``ef`` for an EF
        FCP, ``mf`` for the master file. Walks the right-most non-index
        token of the path so nested ``ef[3]`` style entries are still
        classified by the parent collection name.
        """
        tokens = [
            part for part in field_path.lower().replace("[", ".").replace("]", "").split(".")
            if part and not part.isdigit()
        ]
        for token in reversed(tokens):
            if token in ("adf", "df", "ef", "mf"):
                return token
            if token.startswith("ef-"):
                return "ef"
        return "unknown"

    # ETSI TS 102 222 §6.2 / ISO 7816-4 §5.4.2 Table 12 file-descriptor
    # byte 0 encodes the broad file class in bits b5..b3:
    #   0b111 (7) = DF / ADF (shareable variant 0x38 is the canonical value).
    #   0b000 (0) = working EF (transparent/linear/cyclic/BER-TLV -- bits
    #              b2..b1 pick the structure).
    #   0b001 (1) = internal EF.
    # Bit b7 carries the shareable flag and is orthogonal to file class.
    @staticmethod
    def _file_descriptor_kind_bits(file_descriptor_hex: str) -> int:
        return (int(file_descriptor_hex[:2], 16) >> 3) & 0x07

    def _validate_file_descriptor_kind(self, file_def: FileDefinition) -> None:
        """YRL-FIL-040: fileDescriptor byte 0 must match the file kind.

        DF / ADF / MF nodes carry byte 0 with bits b5..b3 = ``111`` (the
        canonical shareable encoding is ``0x38``). EF nodes use bits
        b5..b3 of ``000`` (working EF) or ``001`` (internal EF). A
        mismatch flips ISO 7816-4 file-class decoding on the card and is
        rejected by SELECT.
        """
        descriptor = file_def.file_descriptor
        if descriptor is None or self._looks_like_hex(descriptor) is False:
            return
        if len(descriptor) < 2:
            return
        kind = self._file_kind_from_field_path(file_def.field_path)
        if kind not in ("adf", "df", "ef", "mf"):
            return
        class_bits = self._file_descriptor_kind_bits(descriptor)
        path = f"{file_def.section_key}.{file_def.field_path}.fileDescriptor"
        if kind in ("adf", "df", "mf") and class_bits != 0b111:
            self._add(
                code="YRL-FIL-040",
                severity="FAIL",
                spec="ETSI TS 102 222 §6.2 / ISO 7816-4 §5.4.2",
                path=path,
                message=(
                    f"{kind.upper()} fileDescriptor byte 0 = 0x{descriptor[:2]} "
                    f"(class bits 0b{class_bits:03b}); DF / ADF requires "
                    "class bits 0b111 (canonical value 0x38)."
                ),
                recommendation="Set fileDescriptor byte 0 to 0x38 for DF / ADF.",
                evidence={"fileDescriptor": descriptor, "kind": kind},
            )
        elif kind == "ef" and class_bits == 0b111:
            self._add(
                code="YRL-FIL-040",
                severity="FAIL",
                spec="ETSI TS 102 222 §6.2 / ISO 7816-4 §5.4.2",
                path=path,
                message=(
                    f"EF fileDescriptor byte 0 = 0x{descriptor[:2]} encodes a DF; "
                    "EFs must use class bits 0b000 (working EF) or 0b001 "
                    "(internal EF)."
                ),
                recommendation=(
                    "Use 0x41 (transparent), 0x42 (linear), 0x46 (cyclic), or "
                    "0x49 (BER-TLV) for a working EF."
                ),
                evidence={"fileDescriptor": descriptor, "kind": kind},
            )

    # ETSI TS 102 221 §11.1.1.1 / TS 102 222 §6.10: life cycle status byte
    # 0x00 = no information, 0x01 = creation, 0x03 = initialisation,
    # 0x04 / 0x05 = operational (deactivated / activated),
    # 0x0C..0x0F = termination state. All other values are RFU.
    _LCS_VALID_BYTES: frozenset[int] = frozenset(
        [0x00, 0x01, 0x03, 0x04, 0x05, 0x0C, 0x0D, 0x0E, 0x0F]
    )

    def _validate_life_cycle_status(self, file_def: FileDefinition) -> None:
        """YRL-FIL-041: lifeCycleStatus byte must be in the ETSI registry.

        Most personalised files ship in life-cycle state 0x05 (operational
        activated). Values outside the registered set leave the file in
        an undefined state that some loaders refuse to accept.
        """
        payload = file_def.payload if isinstance(file_def.payload, dict) else {}
        if "lifeCycleStatus" not in payload:
            return
        value_hex = self._normalize_file_definition_value(payload.get("lifeCycleStatus"))
        if value_hex is None or self._looks_like_hex(value_hex) is False:
            return
        if len(value_hex) < 2:
            return
        byte = int(value_hex[:2], 16)
        path = f"{file_def.section_key}.{file_def.field_path}.lifeCycleStatus"
        if byte not in self._LCS_VALID_BYTES:
            self._add(
                code="YRL-FIL-041",
                severity="WARN",
                spec="ETSI TS 102 221 §11.1.1.1 / TS 102 222 §6.10",
                path=path,
                message=(
                    f"lifeCycleStatus byte = 0x{byte:02X} is not in the ETSI "
                    "registered set (0x00 / 0x01 / 0x03 / 0x04 / 0x05 / 0x0C..0x0F)."
                ),
                recommendation=(
                    "Use 0x05 for operational-activated personalisation; reserve "
                    "0x0C..0x0F for terminated files."
                ),
                evidence={"lifeCycleStatus": value_hex},
            )

    def _validate_security_attributes_mutex(self, file_def: FileDefinition) -> None:
        """YRL-FIL-042: securityAttributesReferenced and -Compact are mutually
        exclusive on a single FCP.

        ETSI TS 102 221 §11.1.1.4 (Table 11.5) defines the FCP as
        carrying *one* of the two forms -- referenced via EF(ARR) or
        compact inline. Declaring both leaves the access-rule resolver
        with two conflicting sources of truth.
        """
        payload = file_def.payload if isinstance(file_def.payload, dict) else {}
        has_referenced = file_def.security_attributes_referenced is not None
        compact_value = self._normalize_file_definition_value(
            payload.get("securityAttributesCompact")
        )
        has_compact = compact_value is not None and compact_value != ""
        if has_referenced and has_compact:
            self._add(
                code="YRL-FIL-042",
                severity="FAIL",
                spec="ETSI TS 102 221 §11.1.1.4",
                path=f"{file_def.section_key}.{file_def.field_path}",
                message=(
                    "FCP declares both securityAttributesReferenced and "
                    "securityAttributesCompact; the two forms are mutually exclusive."
                ),
                recommendation=(
                    "Keep either the EF(ARR) reference or the compact inline form, "
                    "not both."
                ),
            )

    def _validate_df_name_placement(self, file_def: FileDefinition) -> None:
        """YRL-FIL-043: dfName (AID) is restricted to ADF nodes.

        ETSI TS 102 222 §6.4 reserves the FCP ``dfName`` element for ADF
        creation -- it is the AID returned by SELECT BY NAME. EFs and MFs
        do not carry a `dfName`; some DFs may (TS 102 222 §6.5) but the
        common shape is ADF-only and the lint reflects that.
        """
        payload = file_def.payload if isinstance(file_def.payload, dict) else {}
        df_name = payload.get("dfName")
        df_name_hex = self._normalize_file_definition_value(df_name)
        if df_name_hex is None or df_name_hex == "":
            return
        kind = self._file_kind_from_field_path(file_def.field_path)
        if kind == "ef":
            self._add(
                code="YRL-FIL-043",
                severity="FAIL",
                spec="ETSI TS 102 222 §6.4 / TS 102 221 §11.1.1.2",
                path=f"{file_def.section_key}.{file_def.field_path}.dfName",
                message="EF FCP declares dfName; dfName is an ADF-only AID.",
                recommendation=(
                    "Move dfName onto the parent ADF FCP, or drop it from this EF."
                ),
            )
            return
        if kind == "mf":
            self._add(
                code="YRL-FIL-043",
                severity="WARN",
                spec="ETSI TS 102 222 §6.4",
                path=f"{file_def.section_key}.{file_def.field_path}.dfName",
                message="MF FCP declares dfName; the MF AID is fixed and is not personalised.",
                recommendation="Drop dfName from the MF FCP.",
            )
            return
        if kind == "adf":
            byte_length = len(df_name_hex) // 2
            if byte_length < 5 or byte_length > 16:
                self._add(
                    code="YRL-FIL-043",
                    severity="WARN",
                    spec="ISO 7816-4 §8.2.1",
                    path=f"{file_def.section_key}.{file_def.field_path}.dfName",
                    message=(
                        f"ADF dfName is {byte_length} byte(s); valid AID range is "
                        "5-16 bytes."
                    ),
                    recommendation="Encode the ADF AID as a 5-16 byte value.",
                    evidence={"dfName": df_name_hex, "byte_length": byte_length},
                )

    # GP Card Specification v2.3.1 §11.1.8 key-component type codes.
    # Keep the historical compatibility values accepted by this linter while
    # explicitly covering the standard types used by SAIP SD key sets:
    # DES (0x80), TLS-PSK (0x85), and AES (0x88).
    _GP_VALID_KEY_TYPES: frozenset[int] = frozenset([
        0x01, 0x02, 0x03,
        0x80, 0x81, 0x82,
        0x85,
        0x88, 0x89, 0x8A, 0x8B,
        0x8C, 0x8D, 0x8E,
        0xA1, 0xA2, 0xB0,
    ])

    def _check_sd_key_list(self, sections: dict[str, Any]) -> None:
        """YRL-SDK-*: SD key-list entry-level validation.

        For every ``securityDomain`` PE whose ``keyList`` passes
        ``YRL-SDM-*`` shape checks, validate each entry:

        - ``YRL-SDK-001``: ``keyVersionNumber`` must be non-zero
          (GP CPS §11.1.8 -- version 0 is reserved / not issued).
        - ``YRL-SDK-002``: every ``keyComponent`` ``keyType`` must be
          from the GP CPS §11.1.8 registered set.
        - ``YRL-SDK-003`` (WARN): ``keyUsageQualifier`` is absent or
          zero -- operator may have omitted the field.
        """
        for section_key, payload in sections.items():
            if self._base_type_from_key(section_key) != "securityDomain":
                continue
            if not isinstance(payload, dict):
                continue
            key_list_values = self._find_key_values(payload, "keyList")
            if not key_list_values or not isinstance(key_list_values[0], list):
                continue
            entries: list[Any] = key_list_values[0]
            for idx, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    continue
                path_base = f"{section_key}.keyList[{idx}]"
                self._lint_sd_key_entry(path_base, entry)

    def _lint_sd_key_entry(self, path_base: str, entry: dict[str, Any]) -> None:
        # keyVersionNumber -- non-zero check
        kver_raw = entry.get("keyVersionNumber")
        if kver_raw is not None:
            kver_hex = None
            if isinstance(kver_raw, dict):
                kver_hex = str(kver_raw.get("hex", kver_raw.get("__ygg_saip_bytes__", "")) or "").upper().replace(" ", "")
            elif isinstance(kver_raw, (str, bytes)):
                kver_hex = kver_raw.hex().upper() if isinstance(kver_raw, bytes) else str(kver_raw).upper().replace(" ", "")
            if kver_hex and self._looks_like_hex(kver_hex):
                kver_int = int(kver_hex, 16)
                if kver_int == 0:
                    self._add(
                        code="YRL-SDK-001",
                        severity="WARN",
                        spec="GP CPS v2.3 §11.1.8",
                        path=f"{path_base}.keyVersionNumber",
                        message=(
                            f"keyVersionNumber is 0x{kver_hex} (version 0 is reserved; "
                            "GP CPS §11.1.8 states version 0 is not issued)."
                        ),
                        recommendation="Set keyVersionNumber to at least 0x01.",
                        evidence={"keyVersionNumber": kver_hex},
                    )

        # keyUsageQualifier -- absent or zero
        kuq_raw = entry.get("keyUsageQualifier")
        if kuq_raw is None:
            self._add(
                code="YRL-SDK-003",
                severity="WARN",
                spec="GP CPS v2.3 §11.1.8",
                path=f"{path_base}.keyUsageQualifier",
                message="keyUsageQualifier is absent; key's authorised use is unspecified.",
                recommendation="Set keyUsageQualifier to the intended bit-mask (e.g. 0x3C for SCP03 S-keys).",
            )
        else:
            kuq_hex = None
            if isinstance(kuq_raw, dict):
                kuq_hex = str(kuq_raw.get("hex", kuq_raw.get("__ygg_saip_bytes__", "")) or "").upper().replace(" ", "")
            elif isinstance(kuq_raw, (str, bytes)):
                kuq_hex = kuq_raw.hex().upper() if isinstance(kuq_raw, bytes) else str(kuq_raw).upper().replace(" ", "")
            if kuq_hex and self._looks_like_hex(kuq_hex) and int(kuq_hex, 16) == 0:
                self._add(
                    code="YRL-SDK-003",
                    severity="WARN",
                    spec="GP CPS v2.3 §11.1.8",
                    path=f"{path_base}.keyUsageQualifier",
                    message="keyUsageQualifier is 0x00 -- no usage bits set; key's authorised use is unspecified.",
                    recommendation="Set keyUsageQualifier to the intended bit-mask.",
                    evidence={"keyUsageQualifier": kuq_hex},
                )

        # keyComponents -- keyType validity
        comps = entry.get("keyComponents")
        if not isinstance(comps, list):
            return
        for cidx, comp in enumerate(comps):
            if not isinstance(comp, dict):
                continue
            kt_raw = comp.get("keyType")
            if kt_raw is None:
                continue
            kt_hex = None
            if isinstance(kt_raw, dict):
                kt_hex = str(kt_raw.get("hex", kt_raw.get("__ygg_saip_bytes__", "")) or "").upper().replace(" ", "")
            elif isinstance(kt_raw, (str, bytes)):
                kt_hex = kt_raw.hex().upper() if isinstance(kt_raw, bytes) else str(kt_raw).upper().replace(" ", "")
            if kt_hex and self._looks_like_hex(kt_hex):
                kt_int = int(kt_hex, 16)
                if kt_int not in self._GP_VALID_KEY_TYPES:
                    self._add(
                        code="YRL-SDK-002",
                        severity="WARN",
                        spec="GP CPS v2.3 §11.1.8",
                        path=f"{path_base}.keyComponents[{cidx}].keyType",
                        message=(
                            f"keyType 0x{kt_hex} is not in the GP CPS §11.1.8 "
                            "registered key-component type registry."
                        ),
                        recommendation=(
                            "Use a GP-registered keyType (e.g. 0x80 for DES, "
                            "0x85 for TLS-PSK, or 0x88 for AES)."
                        ),
                        evidence={"keyType": kt_hex},
                    )

    # Algorithm-ID → (allowed_key_bytes, op_field, op_bytes, name)
    # MILENAGE: 3GPP TS 35.206; TUAK: 3GPP TS 35.231.
    #
    # TS 35.231 v19 §5.1 defines TUAK K as 128 or 256 bits, so the linter
    # accepts both 16-byte and 32-byte K material. TOPc tracks K width
    # (128-bit TUAK -> 16-byte TOPc, 256-bit TUAK -> 32-byte TOPc).
    _AKA_ALGO_SPECS: dict[int, tuple[tuple[int, ...], str, tuple[int, ...], str]] = {
        1: ((16,), "opc",  (16,), "MILENAGE"),
        2: ((16, 32), "topc", (16, 32), "TUAK"),
        3: ((16,), "opc",  (16,), "USIM-TEST-XOR"),
    }

    # Fixed-length AlgoParameter fields (TCA SAIP v3.4.1 §8.4.2) common to all algorithms.
    _AKA_FIXED_FIELD_BYTES: dict[str, int] = {
        "algorithmOptions": 1,
        "authCounterMax":   3,
        "sqnDelta":         6,
        "sqnAgeLimit":      6,
        # MILENAGE-specific
        "rotationConstants": 5,
    }

    def _check_aka_parameter_encoding(self, sections: dict[str, Any]) -> None:
        """YRL-AKA-*: AKA parameter field-length checks.

        Validates ``PE-AKAParameter`` / ``PE-AKAParameter2`` key material:

        - ``YRL-AKA-001``: K field (``key``) must be 16 B for MILENAGE /
          XOR-test, 16 or 32 B for TUAK (3GPP TS 35.206 v19 §2.4, TS 35.231 v19 §5.1).
        - ``YRL-AKA-002``: OP(c) / TOP(c) byte length must match algorithm
          (3GPP TS 35.206 v19 §2.3, TS 35.231 v19 §5.3).
        - ``YRL-AKA-003``: Fixed-length AlgoParameter fields (TCA SAIP v3.4.1 §8.4.2) out of spec
          (``algorithmOptions`` 1 B, ``authCounterMax`` 3 B, ``sqnDelta``
          6 B, ``sqnAgeLimit`` 6 B, ``rotationConstants`` 5 B).
        - ``YRL-AKA-004`` (WARN): unknown ``algorithmID`` -- cannot validate
          key lengths against a known spec.
        """
        for section_key, payload in sections.items():
            base = self._base_type_from_key(section_key)
            if base not in ("akaParameter", "akaParameter2"):
                continue
            if not isinstance(payload, dict):
                continue
            self._lint_aka_section(section_key, payload)

    def _aka_extract_hex(self, value: Any) -> str | None:
        """Unwrap tagged-bytes / plain hex / bytes into an uppercase hex string."""
        if value is None:
            return None
        if isinstance(value, bytes):
            return value.hex().upper()
        if isinstance(value, dict):
            inner = value.get("hex", value.get("__ygg_saip_bytes__"))
            if inner is not None:
                return str(inner).upper().replace(" ", "")
        if isinstance(value, str):
            return value.upper().replace(" ", "") or None
        return None

    def _lint_aka_section(self, section_key: str, payload: dict[str, Any]) -> None:
        # algoConfiguration is a tagged-tuple: {'@': ['algoParameter', {...}]}
        algo_cfg = payload.get("algoConfiguration")
        algo_params: dict[str, Any] = {}
        algo_id: int | None = None

        if isinstance(algo_cfg, dict):
            tpl = algo_cfg.get("@", algo_cfg.get("__ygg_saip_tuple__"))
            if isinstance(tpl, list) and len(tpl) >= 2 and isinstance(tpl[1], dict):
                algo_params = tpl[1]
        elif isinstance(algo_cfg, list) and len(algo_cfg) >= 2 and isinstance(algo_cfg[1], dict):
            algo_params = algo_cfg[1]

        raw_id = algo_params.get("algorithmID")
        if isinstance(raw_id, int):
            algo_id = raw_id

        if algo_id is None:
            return

        spec = self._AKA_ALGO_SPECS.get(algo_id)
        if spec is None:
            self._add(
                code="YRL-AKA-004",
                severity="WARN",
                spec="TCA SAIP v3.4.1 §8.4.2",
                path=f"{section_key}.algoConfiguration.algorithmID",
                message=(
                    f"AKA algorithmID={algo_id} is not a recognised value "
                    "(1=MILENAGE, 2=TUAK, 3=USIM-TEST-XOR); cannot validate key lengths."
                ),
                recommendation="Use a 3GPP-registered algorithmID.",
                evidence={"algorithmID": algo_id},
            )
            return

        key_bytes_allowed, op_field, op_bytes_allowed, algo_name = spec

        # K field
        key_hex = self._aka_extract_hex(algo_params.get("key"))
        actual_key_bytes: int | None = None
        if key_hex and self._looks_like_hex(key_hex):
            actual_key_bytes = len(key_hex) // 2
            if actual_key_bytes not in key_bytes_allowed:
                allowed_key_bytes = sorted(set(key_bytes_allowed))
                evidence = {
                    "algorithm": algo_name,
                    "actual_bytes": actual_key_bytes,
                    "allowed_bytes": allowed_key_bytes,
                }
                if len(allowed_key_bytes) == 1:
                    evidence["expected_bytes"] = allowed_key_bytes[0]
                self._add(
                    code="YRL-AKA-001",
                    severity="FAIL",
                    spec="3GPP TS 35.206 v19 §2.4" if algo_id == 1 else "3GPP TS 35.231 v19 §5.1",
                    path=f"{section_key}.algoConfiguration.key",
                    message=(
                        f"{algo_name} K field is {actual_key_bytes} B; allowed "
                        f"sizes: {allowed_key_bytes} B."
                    ),
                    recommendation=(
                        f"Re-encode K as one of {allowed_key_bytes} bytes."
                    ),
                    evidence=evidence,
                )

        # OP(c) / TOP(c). When TUAK K and TOPc widths must match, prefer the
        # width that aligns with the key actually shipped.
        op_val = algo_params.get(op_field) or algo_params.get(op_field.replace("c", ""))
        op_hex = self._aka_extract_hex(op_val)
        if op_hex and self._looks_like_hex(op_hex):
            actual_op_bytes = len(op_hex) // 2
            if actual_op_bytes not in op_bytes_allowed:
                self._add(
                    code="YRL-AKA-002",
                    severity="FAIL",
                    spec="3GPP TS 35.206 v19 §2.3" if algo_id == 1 else "3GPP TS 35.231 v19 §5.3",
                    path=f"{section_key}.algoConfiguration.{op_field}",
                    message=(
                        f"{algo_name} {op_field} field is {actual_op_bytes} B; "
                        f"allowed sizes: {sorted(set(op_bytes_allowed))} B."
                    ),
                    recommendation=(
                        f"Re-encode {op_field} as one of "
                        f"{sorted(set(op_bytes_allowed))} bytes."
                    ),
                    evidence={
                        "algorithm": algo_name,
                        "actual_bytes": actual_op_bytes,
                        "allowed_bytes": sorted(set(op_bytes_allowed)),
                    },
                )
            elif algo_id == 2 and actual_key_bytes is not None:
                if actual_op_bytes != actual_key_bytes:
                    self._add(
                        code="YRL-AKA-002",
                        severity="WARN",
                        spec="3GPP TS 35.231 v19 §5.3",
                        path=f"{section_key}.algoConfiguration.{op_field}",
                        message=(
                            f"TUAK TOPc is {actual_op_bytes} B but K is "
                            f"{actual_key_bytes} B; TS 35.231 expects TOPc and K "
                            "to share the same width (both 16 or both 32)."
                        ),
                        recommendation=(
                            "Encode TOPc and K with the same byte width "
                            "(16-byte K → 16-byte TOPc; 32-byte K → 32-byte TOPc)."
                        ),
                        evidence={
                            "k_bytes": actual_key_bytes,
                            "topc_bytes": actual_op_bytes,
                        },
                    )

        # Fixed-length fields (common + MILENAGE-specific)
        for field_name, expected_bytes in self._AKA_FIXED_FIELD_BYTES.items():
            # rotationConstants is MILENAGE-only
            if field_name == "rotationConstants" and algo_id != 1:
                continue
            raw = algo_params.get(field_name) or payload.get(field_name)
            fhex = self._aka_extract_hex(raw)
            if fhex and self._looks_like_hex(fhex):
                actual = len(fhex) // 2
                if actual != expected_bytes:
                    self._add(
                        code="YRL-AKA-003",
                        severity="WARN",
                        spec="TCA SAIP v3.4.1 §8.4.2",
                        path=f"{section_key}.{field_name}",
                        message=(
                            f"{algo_name} {field_name} is {actual} B; "
                            f"expected {expected_bytes} B (TCA SAIP v3.4.1 §8.4.2)."
                        ),
                        recommendation=f"Re-encode {field_name} as exactly {expected_bytes} bytes.",
                        evidence={
                            "field": field_name,
                            "actual_bytes": actual,
                            "expected_bytes": expected_bytes,
                        },
                    )

        # YRL-AKA-005: when this AKA PE inherits parameters from another
        # NAA (mappingSource is set), the referenced AID must match the
        # instance AID of a USIM / ISIM / CSIM / SSIM declared earlier in
        # the profile. Per TCA PP TS PE-AKAParameter, mappingSource is the
        # AID of the source application supplying the shared K / OPc.
        mapping_src = payload.get("mappingSource")
        mapping_src_hex = self._aka_extract_hex(mapping_src)
        if mapping_src_hex and self._looks_like_hex(mapping_src_hex):
            normalized = mapping_src_hex.upper()
            known_aids = self._collect_naa_instance_aids()
            if normalized not in known_aids:
                self._add(
                    code="YRL-AKA-005",
                    severity="WARN",
                    spec="TCA PP TS PE-AKAParameter / ISO 7816-5 §8.5",
                    path=f"{section_key}.mappingSource",
                    message=(
                        f"AKA mappingSource AID {normalized} does not match the "
                        "instance AID of any USIM / ISIM / CSIM / SSIM declared "
                        "earlier in the profile."
                    ),
                    recommendation=(
                        "Set mappingSource to the AID of the NAA whose AKA "
                        "parameters this PE is mapped onto, or drop the field "
                        "to declare standalone AKA parameters."
                    ),
                    evidence={
                        "mappingSource": normalized,
                        "known_naa_aids": sorted(known_aids),
                    },
                )

    def _collect_naa_instance_aids(self) -> set[str]:
        """Gather every NAA instance AID present in the current document.

        Walks the decoded ``sections`` map for USIM / ISIM / CSIM / SSIM
        PEs and pulls the AID out of their ADF FCP (``dfName``) or the
        ``aid`` field on the PE root, whichever the profile carries.
        """
        sections = self._sections_cache if isinstance(self._sections_cache, dict) else {}
        out: set[str] = set()
        for section_key, payload in sections.items():
            base = self._base_type_from_key(section_key)
            if base not in ("usim", "isim", "csim", "ssim", "iot"):
                continue
            if not isinstance(payload, dict):
                continue
            for candidate_field in ("dfName", "aid"):
                hex_value = self._aka_extract_hex(payload.get(candidate_field))
                if hex_value and self._looks_like_hex(hex_value):
                    out.add(hex_value.upper())
            adf = payload.get("adf")
            if isinstance(adf, dict):
                for candidate_field in ("dfName", "aid"):
                    hex_value = self._aka_extract_hex(adf.get(candidate_field))
                    if hex_value and self._looks_like_hex(hex_value):
                        out.add(hex_value.upper())
        return out

    # 3GPP2 C.S0023 CDMA authentication material widths used as a sanity
    # heuristic. A-Key is 64-bit (8 B); SSD is 128-bit (16 B, packed
    # SSD_A || SSD_B). The remaining HRPD / Simple-IP / Mobile-IP
    # credentials are vendor-shaped and only get a non-empty check.
    _CDMA_FIXED_BYTE_LENGTHS: dict[str, int] = {
        "authenticationKey": 8,
        "ssd": 16,
    }

    def _check_cdma_parameter_encoding(self, sections: dict[str, Any]) -> None:
        """YRL-CDMA-001/-002: PE-CDMAParameter material sanity checks.

        - ``YRL-CDMA-001`` (FAIL): ``authenticationKey`` (CAVE A-Key) must
          be 8 bytes per 3GPP2 C.S0023 §3.4. ``ssd`` (SSD_A||SSD_B) must
          be 16 bytes.
        - ``YRL-CDMA-002`` (WARN): the HRPD / Simple-IP / Mobile-IP
          authentication-data fields must be present and non-empty when
          the CDMA capability is declared.
        """
        for section_key, payload in sections.items():
            if self._base_type_from_key(section_key) != "cdmaParameter":
                continue
            if isinstance(payload, dict) is False:
                continue
            for field_name, expected_bytes in self._CDMA_FIXED_BYTE_LENGTHS.items():
                hex_value = self._aka_extract_hex(payload.get(field_name))
                if hex_value is None or self._looks_like_hex(hex_value) is False:
                    continue
                actual = len(hex_value) // 2
                if actual == expected_bytes:
                    continue
                self._add(
                    code="YRL-CDMA-001",
                    severity="FAIL",
                    spec="3GPP2 C.S0023 §3.4",
                    path=f"{section_key}.{field_name}",
                    message=(
                        f"CDMA {field_name} is {actual} B; CAVE specifies "
                        f"{expected_bytes} B."
                    ),
                    recommendation=(
                        f"Re-encode {field_name} as exactly {expected_bytes} bytes."
                    ),
                    evidence={"field": field_name, "actual_bytes": actual, "expected_bytes": expected_bytes},
                )
            for field_name in (
                "hrpdAccessAuthenticationData",
                "simpleIPAuthenticationData",
                "mobileIPAuthenticationData",
            ):
                if field_name not in payload:
                    continue
                hex_value = self._aka_extract_hex(payload.get(field_name))
                if hex_value is None or len(hex_value) == 0:
                    self._add(
                        code="YRL-CDMA-002",
                        severity="WARN",
                        spec="3GPP2 C.S0023 / TCA SAIP v3.4.1 §8.4.3",
                        path=f"{section_key}.{field_name}",
                        message=(
                            f"CDMA {field_name} is declared but empty; "
                            "the field will not personalise the CSIM."
                        ),
                        recommendation=(
                            f"Drop {field_name} from the PE or populate it with "
                            "the operator-supplied credentials."
                        ),
                    )

    # PE-SSIM-EAPTLSParameters required cert / key fields. The TCA PP TS
    # NAA chapter (covering SSIM EAP-TLS personalisation per RFC 9190 /
    # RFC 9048) declares the SSIM certificate, the TLS server root CA,
    # and the SSIM private key as mandatory. The optional intermediate
    # chain is not validated for presence here.
    _SSIM_EAPTLS_REQUIRED_FIELDS: tuple[str, ...] = (
        "ssimTLSCert",
        "ssimTLSPrivateKey",
        "serverRootCACert",
    )

    def _check_ssim_eaptls_parameters(self, sections: dict[str, Any]) -> None:
        """YRL-SSIM-001/-002: PE-SSIM-EAPTLSParameters cert / key presence.

        - ``YRL-SSIM-001`` (FAIL): required cert / key field missing.
        - ``YRL-SSIM-002`` (FAIL): required cert / key field empty.
        """
        for section_key, payload in sections.items():
            if self._base_type_from_key(section_key) != "ssim-EAPTLSParameters":
                continue
            if isinstance(payload, dict) is False:
                continue
            for field_name in self._SSIM_EAPTLS_REQUIRED_FIELDS:
                if field_name not in payload:
                    self._add(
                        code="YRL-SSIM-001",
                        severity="FAIL",
                        spec="TCA PP TS PE-SSIM-EAPTLSParameters / RFC 9190",
                        path=f"{section_key}.{field_name}",
                        message=(
                            f"SSIM-EAPTLSParameters is missing required field {field_name}."
                        ),
                        recommendation=(
                            f"Populate {field_name} with the operator-supplied "
                            "PEM / DER material."
                        ),
                    )
                    continue
                hex_value = self._aka_extract_hex(payload.get(field_name))
                if hex_value is None or len(hex_value) == 0:
                    self._add(
                        code="YRL-SSIM-002",
                        severity="FAIL",
                        spec="TCA PP TS PE-SSIM-EAPTLSParameters / RFC 9190",
                        path=f"{section_key}.{field_name}",
                        message=(
                            f"SSIM-EAPTLSParameters {field_name} is declared but empty."
                        ),
                        recommendation=(
                            f"Populate {field_name} with the corresponding cert / key bytes."
                        ),
                    )

    def _check_pin_puk_encoding(self, sections: dict[str, Any]) -> None:
        """YRL-PIN-*: PIN/PUK byte-level encoding rules.

        Checks every ``pinCodes`` / ``pukCodes`` entry for:

        - ``YRL-PIN-001``: packed retry byte (maxNumOfAttemps-retryNumLeft)
          must have max-attempts nibble in 1..15 and remaining-attempts nibble
          in 0..max (TCA SAIP v3.4.1 §8.5.1 / §8.5.2, ETSI TS 102 222 §6.1).
        - ``YRL-PIN-002``: pinValue must be exactly 8 bytes (TCA SAIP v3.4.1 §8.5.1).
        - ``YRL-PIN-003``: pukValue must be exactly 8 bytes (TCA SAIP v3.4.1 §8.5.2).
        - ``YRL-PIN-004`` (WARN): retry byte's remaining count exceeds max
          count -- card will typically initialise remaining to max but a
          profile that ships remaining > max will cause runtime confusion.
        """
        for section_key, payload in sections.items():
            base_type = self._base_type_from_key(section_key)
            if base_type not in ("pinCodes", "pukCodes"):
                continue
            self._lint_pin_puk_section(section_key, payload, base_type)

    def _lint_pin_puk_section(
        self,
        section_key: str,
        payload: Any,
        kind: str,
    ) -> None:
        is_puk = kind == "pukCodes"
        # pinCodes: wrapped in a tagged-tuple ('pinconfig', [list])
        # pukCodes: plain list
        entries: list[Any] = []
        if is_puk:
            raw = payload.get("pukCodes") if isinstance(payload, dict) else None
            if isinstance(raw, list):
                entries = raw
        else:
            raw = payload.get("pinCodes") if isinstance(payload, dict) else None
            if isinstance(raw, dict):
                # Tagged-tuple: {'@': ['pinconfig', [...]]} or legacy form
                inner = raw.get("@", raw.get("__ygg_saip_tuple__"))
                if isinstance(inner, list) and len(inner) >= 2:
                    entries = inner[1] if isinstance(inner[1], list) else []
            elif isinstance(raw, list):
                entries = raw

        value_field = "pukValue" if is_puk else "pinValue"
        label = "PUK" if is_puk else "PIN"
        # PUKConfiguration and PINConfiguration share the value size and the
        # retry-byte packing.
        spec_ref = "TCA SAIP v3.4.1 §8.5.2" if is_puk else "TCA SAIP v3.4.1 §8.5.1"

        for idx, entry in enumerate(entries):
            rec = entry
            if isinstance(entry, dict) and "@" in entry:
                tpl = entry["@"]
                if isinstance(tpl, list) and len(tpl) >= 2:
                    rec = tpl[1]
            if not isinstance(rec, dict):
                continue

            path_base = f"{section_key}.{label.lower()}Codes[{idx}]"

            # YRL-PIN-007: keyReference must lie in ETSI TS 102 221 §9.5
            # Table 9.3. PIN/PUK references use the global 0x01..0x08 and
            # application-local 0x81..0x88 windows. PIN entries additionally
            # allow ADM1..ADM5 at 0x0A..0x0E and ADM6..ADM10 at 0x8A..0x8E.
            # The unblocking key for a local PIN sits at the matching 0x80-bit
            # position (e.g. 0x81 unblocked by PUK reference 0x81).
            key_ref = rec.get("keyReference")
            if isinstance(key_ref, int):
                in_global_pin_puk_range = 0x01 <= key_ref <= 0x08
                in_local_pin_puk_range = 0x81 <= key_ref <= 0x88
                in_global_adm_range = not is_puk and 0x0A <= key_ref <= 0x0E
                in_local_adm_range = not is_puk and 0x8A <= key_ref <= 0x8E
                if not (
                    in_global_pin_puk_range
                    or in_local_pin_puk_range
                    or in_global_adm_range
                    or in_local_adm_range
                ):
                    valid_ranges = "global 0x01..0x08, local 0x81..0x88"
                    if not is_puk:
                        valid_ranges += ", global ADM 0x0A..0x0E, local ADM 0x8A..0x8E"
                    self._add(
                        code="YRL-PIN-007",
                        severity="FAIL",
                        spec="ETSI TS 102 221 §9.5 Table 9.3",
                        path=f"{path_base}.keyReference",
                        message=(
                            f"{label} slot {idx}: keyReference=0x{key_ref:02X} "
                            f"is outside the valid {label} key-reference ranges "
                            f"({valid_ranges})."
                        ),
                        recommendation=(
                            "Use a PIN/PUK reference in 0x01..0x08 or 0x81..0x88; "
                            "PIN entries may also use ADM1..ADM5 references 0x0A..0x0E "
                            "or ADM6..ADM10 references 0x8A..0x8E."
                            if not is_puk
                            else "Use a PUK reference in 0x01..0x08 or 0x81..0x88."
                        ),
                        evidence={"keyReference": f"0x{key_ref:02X}"},
                    )

            # Packed retry byte
            retry_raw = rec.get("maxNumOfAttemps-retryNumLeft")
            if retry_raw is None:
                retry_raw = rec.get("maxNumOfAttempts-retryNumLeft")
            if retry_raw is not None:
                n = retry_raw if isinstance(retry_raw, int) else -1
                if 0 <= n <= 255:
                    max_att = (n >> 4) & 0x0F
                    remaining = n & 0x0F
                    if max_att == 0:
                        self._add(
                            code="YRL-PIN-001",
                            severity="FAIL",
                            spec=spec_ref,
                            path=f"{path_base}.maxNumOfAttemps-retryNumLeft",
                            message=(
                                f"{label} slot {idx}: max-attempts nibble is 0 "
                                f"(packed byte 0x{n:02X}); must be 1..15."
                            ),
                            recommendation="Set max-attempts nibble to 3 (0x3y) for typical "
                                "3-attempt PIN or 10 (0xAy) for PUK.",
                            evidence={"packed_byte": hex(n), "max_att": max_att, "remaining": remaining},
                        )
                    elif remaining > max_att:
                        self._add(
                            code="YRL-PIN-004",
                            severity="WARN",
                            spec=spec_ref,
                            path=f"{path_base}.maxNumOfAttemps-retryNumLeft",
                            message=(
                                f"{label} slot {idx}: remaining-attempts nibble ({remaining}) "
                                f"exceeds max-attempts nibble ({max_att}) "
                                f"(packed byte 0x{n:02X})."
                            ),
                            recommendation="Set remaining ≤ max; card typically initialises "
                                "remaining = max at personalisation.",
                            evidence={"packed_byte": hex(n), "max_att": max_att, "remaining": remaining},
                        )
                    elif remaining == 0:
                        # TCA PIN-006: remaining attempts of 0 ships the PIN /
                        # PUK in a locked state -- the card returns 6983 on the
                        # very first attempt, which is almost never the
                        # operator's intent.
                        self._add(
                            code="YRL-PIN-006",
                            severity="WARN",
                            spec="TCA PP TS PIN-006",
                            path=f"{path_base}.maxNumOfAttemps-retryNumLeft",
                            message=(
                                f"{label} slot {idx}: remaining-attempts nibble is 0 "
                                f"(packed byte 0x{n:02X}); profile ships the {label} "
                                "blocked at personalisation."
                            ),
                            recommendation=(
                                "Set the remaining-attempts nibble equal to the "
                                f"max-attempts nibble (e.g. 0x{max_att:X}{max_att:X})."
                            ),
                            evidence={"packed_byte": hex(n), "max_att": max_att, "remaining": remaining},
                        )

            # PIN / PUK value length -- must be exactly 8 bytes (TCA SAIP v3.4.1 §8.5.1 / §8.5.2)
            val_raw = rec.get(value_field)
            if val_raw is not None:
                val_hex = None
                if isinstance(val_raw, bytes):
                    val_hex = val_raw.hex().upper()
                elif isinstance(val_raw, dict):
                    inner = val_raw.get("hex", val_raw.get("__ygg_saip_bytes__"))
                    if inner is not None:
                        val_hex = str(inner).upper().replace(" ", "")
                elif isinstance(val_raw, str):
                    val_hex = val_raw.upper().replace(" ", "")
                if val_hex is not None and self._looks_like_hex(val_hex):
                    byte_len = len(val_hex) // 2
                    code = "YRL-PIN-002" if not is_puk else "YRL-PIN-003"
                    if byte_len != 8:
                        self._add(
                            code=code,
                            severity="FAIL",
                            spec=spec_ref,
                            path=f"{path_base}.{value_field}",
                            message=(
                                f"{label} slot {idx}: {value_field} is {byte_len} B; "
                                "must be exactly 8 bytes (padded with 0xFF)."
                            ),
                            recommendation=(
                                f"Encode {label} as 8 bytes; pad unused positions with 0xFF "
                                f"(e.g. 4-digit PIN '1234' → 31323334FFFFFFFF)."
                            ),
                            evidence={"byte_length": byte_len},
                        )

    def _check_pin_puk_cross_references(self, sections: dict[str, Any]) -> None:
        """YRL-PIN-005: PIN unblockingPINReference must resolve to a PUK keyReference.

        TCA PP TS PIN-007 mandates that every ``unblockingPINReference``
        present in any PE-PINCodes entry name a PIN slot that is itself
        defined in a PE-PUKCodes block. A dangling reference produces a
        card that cannot be unblocked once the PIN attempts counter hits
        zero -- operationally indistinguishable from a hard-locked card.
        """
        puk_key_refs: set[int] = set()
        pin_unblock_refs: list[tuple[str, int]] = []

        for section_key, payload in sections.items():
            base_type = self._base_type_from_key(section_key)
            if base_type == "pukCodes":
                if not isinstance(payload, dict):
                    continue
                raw = payload.get("pukCodes")
                entries = raw if isinstance(raw, list) else []
                for entry in entries:
                    rec = entry
                    if isinstance(entry, dict) and "@" in entry:
                        tpl = entry["@"]
                        if isinstance(tpl, list) and len(tpl) >= 2:
                            rec = tpl[1]
                    if isinstance(rec, dict) is False:
                        continue
                    key_ref = rec.get("keyReference")
                    if isinstance(key_ref, int):
                        puk_key_refs.add(key_ref)
            elif base_type == "pinCodes":
                if not isinstance(payload, dict):
                    continue
                raw = payload.get("pinCodes")
                entries: list[Any] = []
                if isinstance(raw, dict):
                    inner = raw.get("@", raw.get("__ygg_saip_tuple__"))
                    if isinstance(inner, list) and len(inner) >= 2:
                        entries = inner[1] if isinstance(inner[1], list) else []
                elif isinstance(raw, list):
                    entries = raw
                for idx, entry in enumerate(entries):
                    rec = entry
                    if isinstance(entry, dict) and "@" in entry:
                        tpl = entry["@"]
                        if isinstance(tpl, list) and len(tpl) >= 2:
                            rec = tpl[1]
                    if isinstance(rec, dict) is False:
                        continue
                    unblock = rec.get("unblockingPINReference")
                    if isinstance(unblock, int):
                        pin_unblock_refs.append(
                            (f"{section_key}.pinCodes[{idx}]", unblock)
                        )

        for path_base, ref in pin_unblock_refs:
            if ref in puk_key_refs:
                continue
            self._add(
                code="YRL-PIN-005",
                severity="FAIL",
                spec="TCA PP TS PIN-007",
                path=f"{path_base}.unblockingPINReference",
                message=(
                    f"unblockingPINReference={ref} has no matching PUK keyReference."
                ),
                recommendation=(
                    "Define a PE-PUKCodes entry with keyReference={ref}, or remove "
                    "the unblockingPINReference field from this PIN slot."
                ).format(ref=ref),
                evidence={
                    "unblockingPINReference": ref,
                    "puk_keyReferences": sorted(puk_key_refs),
                },
            )

    def _check_naa_presence(self, sections: dict[str, Any]) -> None:
        """YRL-PID-003: profile must declare at least one NAA.

        A profile package with no USIM / CSIM / ISIM / SSIM PE personalises
        nothing that an MNO can use as a subscription. The Trusted
        Connectivity Alliance Profile Package Technical Specification
        (TCA PP TS §4.4) defines PE-USIM / PE-CSIM / PE-ISIM / PE-SSIM
        and GSMA TS.48 §6 requires the resulting profile to carry the
        relevant NAA application. Profiles that only contain MF +
        TELECOM are usually templates and should be flagged as not
        shippable.
        """
        naa_types = ("usim", "csim", "isim", "ssim", "iot")
        has_naa = False
        for key_text in sections.keys():
            if self._base_type_from_key(key_text) in naa_types:
                has_naa = True
                break
        if has_naa:
            return
        self._add(
            code="YRL-PID-003",
            severity="WARN",
            spec="TCA PP TS §4.4 / GSMA TS.48 §6",
            path="profile",
            message="Profile package declares no NAA (USIM / CSIM / ISIM / SSIM).",
            recommendation=(
                "Add at least one NAA PE; an NAA-free profile is normally a template "
                "fragment and not deployable as-is."
            ),
        )

    def _check_naa_has_aka_parameter(self, sections: dict[str, Any]) -> None:
        """YRL-NAA-005: every NAA needs a set of AKA parameters.

        TCA PP TS §4.4.1 (PE-AKAParameter) binds the AKA algorithm
        configuration -- required by 3GPP TS 33.102 §6.3 for USIM /
        ISIM access -- to its parent NAA PE. SSIM may instead carry
        ``SSIM-EAPTLSParameters`` per the TCA PP TS NAA rules covering
        EAP-TLS authentication (RFC 9190 / RFC 9048).
        """
        aka_count = 0
        ssim_eaptls_count = 0
        naa_keys: list[tuple[str, str]] = []
        for key_text, _ in sections.items():
            base_type = self._base_type_from_key(key_text)
            if base_type in ("usim", "csim", "isim", "ssim", "iot"):
                naa_keys.append((key_text, base_type))
            elif base_type == "akaParameter":
                aka_count += 1
            elif base_type == "ssim-EAPTLSParameters":
                ssim_eaptls_count += 1

        if len(naa_keys) == 0:
            return
        # Aggregate availability: count both akaParameter and EAP-TLS for SSIM.
        for key_text, base_type in naa_keys:
            if base_type == "ssim":
                if aka_count == 0 and ssim_eaptls_count == 0:
                    self._add(
                        code="YRL-NAA-005",
                        severity="WARN",
                        spec="TCA PP TS §4.4.1 / 3GPP TS 33.102 §6.3",
                        path=key_text,
                        message=(
                            "SSIM PE declared without an akaParameter or "
                            "SSIM-EAPTLSParameters PE."
                        ),
                        recommendation=(
                            "Add an akaParameter PE or SSIM-EAPTLSParameters PE for the SSIM."
                        ),
                    )
                continue
            if aka_count == 0:
                self._add(
                    code="YRL-NAA-005",
                    severity="WARN",
                    spec="TCA PP TS §4.4.1 / 3GPP TS 33.102 §6.3",
                    path=key_text,
                    message=(
                        f"NAA '{base_type}' declared without any akaParameter PE."
                    ),
                    recommendation=(
                        "Add an akaParameter PE (or a shared-mapping akaParameter) "
                        "for this NAA."
                    ),
                )

    def _check_arr_references(self, file_definitions: list[FileDefinition]) -> None:
        """YRL-ARR-001/002: securityAttributesReferenced rule-index vs EF.ARR record count.

        Tag 8B encodes an EF(ARR) file reference plus a 1-byte rule record
        index (ETSI TS 102 221 §11.1.1 Table 11.1):
          - 1 byte: use MF's EF.ARR, record index = byte[0]
          - 2 bytes: byte[0] = SFI of EF.ARR, byte[1] = record index
          - 3 bytes: byte[0..1] = File ID, byte[2] = record index

        When the referenced EF.ARR is defined in the same scope with a
        ``fillFileContent`` and a record-oriented ``fileDescriptor``, the
        maximum record index is ``len(content) // record_length - 1``.
        A rule_index beyond that range will cause a runtime error on card.
        """
        if len(file_definitions) == 0:
            return

        # Build two maps keyed by (section_key, file_id_upper):
        #   arr_by_fid  → (fill_hex, record_length) for EF.ARR-like files
        #   arr_by_sfid → (fill_hex, record_length) for the SFI reference form
        #
        # We match section_key so MF/USIM/ISIM scopes don't cross-contaminate.
        arr_by_fid: dict[tuple[str, str], tuple[str, int]] = {}
        arr_by_sfid: dict[tuple[str, str], tuple[str, int]] = {}
        for fd in file_definitions:
            fid = fd.file_id
            desc = fd.file_descriptor
            fill_raw = fd.payload.get("fillFileContent")
            if fid is None or desc is None or fill_raw is None:
                continue
            fill_hex = self._normalize_file_definition_value(fill_raw)
            desc_hex = self._normalize_file_definition_value(desc)
            if not fill_hex or not desc_hex:
                continue
            if not self._looks_like_hex(fill_hex) or not self._looks_like_hex(desc_hex):
                continue
            # Record-oriented EFs: descriptor byte starts with 0x42 (LF) or 0x46 (CF).
            if not (desc_hex.upper().startswith("42") or desc_hex.upper().startswith("46")):
                continue
            if len(desc_hex) < 8:
                continue
            record_length = int(desc_hex[-2:], 16)
            if record_length == 0:
                continue
            scope = fd.section_key
            arr_by_fid[(scope, fid.upper())] = (fill_hex, record_length)
            sfid = fd.short_efid
            if sfid:
                sfid_norm = self._normalize_file_definition_value(sfid)
                if sfid_norm and self._looks_like_hex(sfid_norm):
                    arr_by_sfid[(scope, sfid_norm.upper())] = (fill_hex, record_length)

        # Walk all file definitions and check each 8B reference.
        for fd in file_definitions:
            sar = fd.security_attributes_referenced
            if sar is None:
                continue
            sar_norm = self._normalize_file_definition_value(sar)
            if not sar_norm or not self._looks_like_hex(sar_norm):
                continue
            sar_bytes = bytes.fromhex(sar_norm)
            n = len(sar_bytes)
            # Decode rule_index and optional EF.ARR reference per TS 102 221 §11.1.1
            if n == 1:
                # Single byte: record index in MF's EF.ARR (SFI not specified).
                rule_index = sar_bytes[0]
                arr_key = None
            elif n == 2:
                # SFI (byte 0) + rule record index (byte 1).
                sfid_hex = format(sar_bytes[0], "02X")
                rule_index = sar_bytes[1]
                arr_key = arr_by_sfid.get((fd.section_key, sfid_hex))
            elif n == 3:
                # File ID (bytes 0-1) + rule record index (byte 2).
                fid_hex = format(sar_bytes[0], "02X") + format(sar_bytes[1], "02X")
                rule_index = sar_bytes[2]
                arr_key = arr_by_fid.get((fd.section_key, fid_hex.upper()))
            else:
                continue

            if n == 1:
                # Cannot resolve MF's EF.ARR without a 2+ byte reference.
                continue

            if arr_key is None:
                # EF.ARR not found in this scope -- emit an informational finding.
                self._add(
                    code="YRL-ARR-002",
                    severity="INFO",
                    spec="ETSI TS 102 221 §11.1.1",
                    path=(
                        f"{fd.section_key}.{fd.field_path}"
                        ".securityAttributesReferenced"
                    ),
                    message=(
                        "Referenced EF.ARR not found in this section's file "
                        "definitions; rule-index range cannot be verified."
                    ),
                    recommendation=(
                        "Define EF.ARR with fillFileContent in the same PE section "
                        "so the linter can verify the rule-index range."
                    ),
                )
                continue

            fill_hex, record_length = arr_key
            actual_bytes = len(fill_hex) // 2
            record_count = actual_bytes // record_length
            if rule_index >= record_count:
                self._add(
                    code="YRL-ARR-001",
                    severity="WARN",
                    spec="ETSI TS 102 221 §11.1.1",
                    path=(
                        f"{fd.section_key}.{fd.field_path}"
                        ".securityAttributesReferenced"
                    ),
                    message=(
                        f"Rule record index {rule_index} is out of range for "
                        f"EF.ARR (only {record_count} record(s) available)."
                    ),
                    recommendation=(
                        f"Use a rule_index between 0 and {max(0, record_count - 1)},"
                        " or add more records to EF.ARR."
                    ),
                    evidence={
                        "rule_index": rule_index,
                        "arr_record_count": record_count,
                        "arr_fill_bytes": actual_bytes,
                        "arr_record_length": record_length,
                    },
                )

    def _extract_security_domain_aids(self, security_domains: list[Any]) -> set[str]:
        aids: set[str] = set()
        for security_domain in security_domains:
            load_blocks = self._find_key_values(security_domain, "instance")
            if len(load_blocks) == 0:
                load_blocks = self._find_key_values(security_domain, "sdAID")
                for aid_value in load_blocks:
                    aid_text = self._normalize_aid_hex(aid_value)
                    if self._looks_like_hex(aid_text):
                        aids.add(aid_text)
                continue
            for instance in load_blocks:
                if isinstance(instance, dict) is False:
                    continue
                for field_name in ("applicationLoadPackageAID", "securityDomainAID", "instanceAID"):
                    candidate = instance.get(field_name)
                    if candidate is None:
                        continue
                    candidate_text = self._normalize_aid_hex(candidate)
                    if self._looks_like_hex(candidate_text):
                        aids.add(candidate_text)
        return aids

    def _collect_field_values(
        self,
        section_items: list[tuple[str, Any]],
        key_name: str,
    ) -> list[Any]:
        values: list[Any] = []
        for _, payload in section_items:
            candidates = self._find_key_values(payload, key_name)
            if len(candidates) == 0:
                continue
            values.extend(candidates)
        return values

    def _extract_service_bits_from_payload(
        self,
        section_items: list[tuple[str, Any]],
        service_name: str,
    ) -> Optional[list[int]]:
        marker = f"ef-{service_name.lower()}"
        candidate_hex_values: list[str] = []
        for section_key, payload in section_items:
            if self._base_type_from_key(section_key) not in ("usim", "opt-usim", "isim", "opt-isim", "iot", "opt-iot"):
                continue
            for field_path, value in self._walk_with_path(payload):
                field_path_l = field_path.lower()
                if marker not in field_path_l:
                    continue
                for candidate in self._extract_hex_candidates(value):
                    candidate_hex_values.append(candidate)

        if len(candidate_hex_values) == 0:
            return None
        candidate_hex_values.sort(key=lambda item: len(item), reverse=True)
        best = candidate_hex_values[0]
        if self._looks_like_hex(best) is False:
            return None
        return list(bytes.fromhex(best))

    def _extract_hex_candidates(self, value: Any) -> list[str]:
        candidates: list[str] = []
        if isinstance(value, str):
            compact = value.strip().upper()
            if self._looks_like_hex(compact):
                candidates.append(compact)
            return candidates
        if isinstance(value, bytes):
            candidates.append(value.hex().upper())
            return candidates
        if isinstance(value, tuple):
            for item in value:
                nested = self._extract_hex_candidates(item)
                if len(nested) > 0:
                    candidates.extend(nested)
            return candidates
        if isinstance(value, list):
            for item in value:
                nested = self._extract_hex_candidates(item)
                if len(nested) > 0:
                    candidates.extend(nested)
            return candidates
        if isinstance(value, dict):
            for nested_value in value.values():
                nested = self._extract_hex_candidates(nested_value)
                if len(nested) > 0:
                    candidates.extend(nested)
            return candidates
        return candidates

    def _collect_file_name_markers(self, section_items: list[tuple[str, Any]]) -> set[str]:
        markers: set[str] = set()
        for section_key, payload in section_items:
            section_marker = self._base_type_from_key(section_key).lower()
            if section_marker != "":
                markers.add(section_marker)
            for field_path, _ in self._walk_with_path(payload):
                lowered = field_path.lower()
                for segment in lowered.split("."):
                    clean = segment.split("[", 1)[0]
                    if clean.startswith("ef-") is False:
                        continue
                    markers.add(clean)
        return markers

    @staticmethod
    def _derive_scope_from_section(section_key: str) -> str:
        lowered = str(section_key).lower()
        if lowered.startswith("usim"):
            return "usim"
        if lowered.startswith("opt-usim"):
            return "usim"
        if lowered.startswith("isim"):
            return "isim"
        if lowered.startswith("opt-isim"):
            return "isim"
        if lowered.startswith("csim"):
            return "csim"
        if lowered.startswith("mf"):
            return "mf"
        return lowered

    @staticmethod
    def _has_leading_zero_hex(hex_text: str) -> bool:
        normalized = str(hex_text).strip()
        if len(normalized) <= 2:
            return False
        return normalized.startswith("00")

    @staticmethod
    def _service_bit_is_set(service_bits: list[int], service_number: int) -> bool:
        if service_number <= 0:
            return False
        byte_index = (service_number - 1) // 8
        bit_index = (service_number - 1) % 8
        if byte_index >= len(service_bits):
            return False
        mask = 1 << bit_index
        return (service_bits[byte_index] & mask) != 0

    def _first_section_by_type(self, sections: dict[str, Any], item_type: str) -> Any:
        for key_text, payload in sections.items():
            if self._base_type_from_key(key_text) != item_type:
                continue
            return payload
        return None

    def _find_key_values(self, payload: Any, key_name: str) -> list[Any]:
        results: list[Any] = []
        if isinstance(payload, dict):
            for current_key, current_value in payload.items():
                if str(current_key) == key_name:
                    results.append(current_value)
                nested_values = self._find_key_values(current_value, key_name)
                if len(nested_values) > 0:
                    results.extend(nested_values)
            return results
        if isinstance(payload, list):
            for item in payload:
                nested_values = self._find_key_values(item, key_name)
                if len(nested_values) > 0:
                    results.extend(nested_values)
            return results
        return results

    def _walk_with_path(self, payload: Any, base_path: str = "") -> list[tuple[str, Any]]:
        rows: list[tuple[str, Any]] = []
        if isinstance(payload, dict):
            for key_text, value in payload.items():
                key_part = str(key_text)
                if base_path == "":
                    full_path = key_part
                else:
                    full_path = f"{base_path}.{key_part}"
                rows.append((full_path, value))
                nested = self._walk_with_path(value, full_path)
                if len(nested) > 0:
                    rows.extend(nested)
            return rows
        if isinstance(payload, list):
            index = 0
            for value in payload:
                full_path = f"{base_path}[{index}]"
                rows.append((full_path, value))
                nested = self._walk_with_path(value, full_path)
                if len(nested) > 0:
                    rows.extend(nested)
                index += 1
            return rows
        return rows

    def _walk_with_choice_paths(
        self,
        payload: Any,
        base_path: str = "",
    ) -> list[tuple[str, Any]]:
        """Like ``_walk_with_path`` but treats ``(name, value)`` tuples as
        ASN.1 CHOICE entries (the form pySim emits for SAIP file
        definitions: ``[("fillFileContent", b"..."), ...]``).

        Yields ``(<base>.fillFileContent, value)`` so the IMSI / ICCID
        checks can address content fields by suffix without first
        having to JSON-roundtrip through ``jsonify_decoded`` / the
        ``{"@": [name, payload]}`` editor projection.
        """
        rows: list[tuple[str, Any]] = []
        if isinstance(payload, dict):
            for key_text, value in payload.items():
                key_part = str(key_text)
                full_path = key_part if base_path == "" else f"{base_path}.{key_part}"
                rows.append((full_path, value))
                nested = self._walk_with_choice_paths(value, full_path)
                if len(nested) > 0:
                    rows.extend(nested)
            return rows
        if isinstance(payload, (list, tuple)):
            # Tagged-tuple form: ``(name, value)`` with a string tag.
            if (
                isinstance(payload, tuple)
                and len(payload) == 2
                and isinstance(payload[0], str)
            ):
                name = str(payload[0])
                value = payload[1]
                full_path = name if base_path == "" else f"{base_path}.{name}"
                rows.append((full_path, value))
                nested = self._walk_with_choice_paths(value, full_path)
                if len(nested) > 0:
                    rows.extend(nested)
                return rows
            for index, value in enumerate(payload):
                full_path = f"{base_path}[{index}]"
                rows.append((full_path, value))
                nested = self._walk_with_choice_paths(value, full_path)
                if len(nested) > 0:
                    rows.extend(nested)
            return rows
        return rows

    def _collect_keys(self, payload: Any) -> list[str]:
        keys: list[str] = []
        if isinstance(payload, dict):
            for key_text, value in payload.items():
                keys.append(str(key_text))
                nested_keys = self._collect_keys(value)
                if len(nested_keys) > 0:
                    keys.extend(nested_keys)
            return keys
        if isinstance(payload, list):
            for item in payload:
                nested_keys = self._collect_keys(item)
                if len(nested_keys) > 0:
                    keys.extend(nested_keys)
            return keys
        return keys

    @staticmethod
    def _lookup_nested(payload: Any, path: tuple[str, ...]) -> Any:
        current = payload
        for part in path:
            if isinstance(current, dict) is False:
                return None
            if part not in current:
                return None
            current = current.get(part)
        return current

    def _looks_like_hex(self, value: str) -> bool:
        if len(value) == 0:
            return False
        if len(value) % 2 != 0:
            return False
        return self._HEX_RE.match(value) is not None

    @staticmethod
    def _looks_random_text(value: str) -> bool:
        alpha_count = 0
        for character in value:
            if character.lower() in "ghijklmnopqrstuvwxyz":
                alpha_count += 1
            if alpha_count > 2:
                return True
        return False
