# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""SGP.22 / SGP.32 BPP consumer: ES8+ APDU-sequence delivery, IccidMismatch / DuplicateIccid guard, and profile-install lifecycle."""
from __future__ import annotations

import datetime
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from cryptography import x509 as crypto_x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils as asym_utils
from cryptography.x509.oid import ExtensionOID, NameOID

from SIMCARD.bsp import BspCryptoError, BspInstance
from SIMCARD.euicc_store import sync_euicc_store
from SIMCARD.etsi_fs import esim_ports_in_use, next_generated_profile_aid, rebuild_runtime_filesystem
from SIMCARD.profile_store import sync_profiles_to_store
from SIMCARD.saip_profile import check_profile_package_framing, decode_profile_image
from SIMCARD.sgp32_packages import (
    unwrap_eim_key_material,
    EuiccPackageDecodeError,
    command_readable,
    as_euicc_package_result,
    encode_eim_key_choice,
    decode_euicc_package_request,
    encode_der_integer,
    encode_euicc_package_error_signed,
    encode_euicc_package_error_unsigned,
    encode_euicc_package_result_signed,
    verify_eim_signature,
)
from SIMCARD.state import (
    SimCardState,
    SimEimEntry,
    SimEuiccPackageResultEntry,
    SimNotificationEntry,
    SimProfileEntry,
    SimSgpSession,
    append_bounded,
)
from SIMCARD.utils import (
    decode_bcd_digits,
    encode_iccid_ef,
    encode_length,
    encode_oid_value,
    find_first_tlv,
    read_tlv,
    read_tlv_header,
    tlv,
)
from yggdrasim_common.card_backend import get_sim_eim_identity_path
from yggdrasim_common.inventory_crypto import read_secret_file_bytes
from yggdrasim_common.runtime_paths import ensure_seeded_workspace_file, runtime_root


DEFAULT_SIM_EIM_IDENTITY: dict[str, str] = {
    "eim_id": "2.25.311782205282738360923618091971140414400",
    "eim_id_type": "oid",
    "eim_fqdn": "eim.example.test",
    "eim_endpoint": "https://eim.example.test/gsma/rsp2/asn1",
    "euicc_ci_pk_id": "F54172BDF98A95D65CBEB88A38A1C11D800A85C3",
    "eim_public_key_cert_path": "",
    "trusted_tls_cert_path": "",
}

# SGP.22 v3.1 §5.7.15: GetProfilesInfo without a tag list returns the data
# objects marked (*); SGP.32 v1.3 §5.9.14 keeps the function for ES10b.
PROFILE_INFO_DEFAULT_TAGS: tuple[bytes, ...] = tuple(
    bytes.fromhex(tag) for tag in ("5A", "4F", "9F70", "90", "91", "92", "93", "94", "95")
)
# SGP.32 v1.3 §2.11.1.1.3: the default list of the listProfileInfo PSMO.
PSMO_PROFILE_INFO_DEFAULT_TAGS: tuple[bytes, ...] = tuple(
    bytes.fromhex(tag) for tag in ("5A", "4F", "9F70", "91", "92", "95", "9F7B", "9F26", "9F67")
)
# ProfileInfoListError ::= INTEGER {incorrectInputValues(1), profileChangeOngoing(11), ...}
PROFILE_INFO_LIST_INCORRECT_INPUT = 1
PROFILE_INFO_LIST_CHANGE_ONGOING = 11


def split_tag_list(value: bytes) -> tuple[bytes, ...]:
    """The tags concatenated, without delimitation, in a tagList '5C' (SGP.22 v3.1 §5.7.15)."""
    tags: list[bytes] = []
    offset = 0
    while offset < len(value):
        start = offset
        offset += 1
        if value[start] & 0x1F == 0x1F:
            while True:
                if offset >= len(value):
                    raise ValueError("Truncated multi-byte tag in the tag list.")
                current = value[offset]
                offset += 1
                if current & 0x80 == 0:
                    break
        tags.append(bytes(value[start:offset]))
    return tuple(tags)


def parse_profile_info_list_request(
    request: bytes,
) -> tuple[tuple[bytes, bytes] | None, tuple[bytes, ...] | None]:
    """Search criterion and tag list of a ProfileInfoListRequest (SGP.22 v3.1 §5.7.15).

    The criterion is ``(tag, value)`` of the one searchCriteria alternative --
    isdpAid '4F', iccid '5A' or profileClass '95' -- or None for all Profiles;
    the tag list is None when the request names none. Raises ValueError on
    anything else, which the eUICC answers with incorrectInputValues.
    """
    root_tag, root_value, _raw, end = read_tlv(request, 0)
    if root_tag != bytes.fromhex("BF2D") or end != len(request):
        raise ValueError("Expected exactly one BF2D ProfileInfoListRequest.")
    criterion: tuple[bytes, bytes] | None = None
    tag_list: tuple[bytes, ...] | None = None
    offset = 0
    while offset < len(root_value):
        field_tag, field_value, _raw, offset = read_tlv(root_value, offset)
        if field_tag == b"\xA0" and criterion is None and tag_list is None:
            choice_tag, choice_value, _raw, choice_end = read_tlv(field_value, 0)
            if choice_end != len(field_value):
                raise ValueError("searchCriteria carries exactly one alternative.")
            # OctetTo16, Iccid (SIZE(10)) and an INTEGER content octet count.
            sizes = {b"\x4F": (1, 16), b"\x5A": (10, 10), b"\x95": (1, 4)}
            if choice_tag not in sizes:
                raise ValueError(f"Unknown searchCriteria alternative {choice_tag.hex().upper()}.")
            low, high = sizes[choice_tag]
            if not low <= len(choice_value) <= high:
                raise ValueError(f"searchCriteria {choice_tag.hex().upper()} has a bad length.")
            criterion = (bytes(choice_tag), bytes(choice_value))
        elif field_tag == b"\x5C" and tag_list is None:
            tag_list = split_tag_list(field_value)
        else:
            raise ValueError(f"Unexpected {field_tag.hex().upper()} in ProfileInfoListRequest.")
    return criterion, tag_list


class BppDuplicateIccidError(ValueError):
    pass


class BppIccidMismatchError(ValueError):
    pass


class BppProfileInterpretationError(ValueError):
    pass


@dataclass(frozen=True)
class _ImmediateEnableContext:
    """What ES10b.ImmediateEnable may act on, left by the ES10b.LoadBoundProfilePackage that ended
    an installation (SGP.32 v1.2 §5.9.15): the installed Profile (None after a failed one) and
    whether AuthenticateServer granted its immediate enabling."""

    profile: SimProfileEntry | None
    granted: bool


@dataclass(frozen=True)
class _MemoryResetOutcome:
    """What one eUICCMemoryReset removed: the source of resetResult, resetEimResult and the ES10c answer."""

    profile_data_deleted: bool
    profile_data_reset: bool
    eim_data_removed: bool
    immediate_enable_cleared: bool


class SgpLogic:
    NOTIF_INSTALL = 0x01
    NOTIF_ENABLE = 0x02
    NOTIF_DISABLE = 0x03
    NOTIF_DELETE = 0x04

    # SGP.22 v3.1 §2.4a.1.0 role OIDs carried in certificatePolicies (Table 13): Variant O
    # certificates use the -v2 arcs under id-rspRole 2.23.146.1.2.1, Variants A-C the SubCA arcs.
    ROLE_OIDS_DP_AUTH = ("2.23.146.1.2.1.4", "2.23.146.1.2.1.0.0.1.1")
    ROLE_OIDS_DP_PB = ("2.23.146.1.2.1.5", "2.23.146.1.2.1.0.0.1.2")
    ROLE_OIDS_DS_AUTH = ("2.23.146.1.2.1.7", "2.23.146.1.2.1.0.0.2.1")

    # Largest eIM counterValue the simulated eUICC supports; SGP.33-1 v1.2 A.1 uses
    # #EIM_COUNTER_OUT_OF_RANGE 8388608 (0x800000) as the first value past it.
    EIM_COUNTER_MAX = 0x7FFFFF

    # SGP.22 v3.1 NotificationEvent: notificationInstall(0), notificationLocalEnable(1),
    # notificationLocalDisable(2), notificationLocalDelete(3).
    NOTIFICATION_EVENT_BITS = {
        NOTIF_INSTALL: 0,
        NOTIF_ENABLE: 1,
        NOTIF_DISABLE: 2,
        NOTIF_DELETE: 3,
    }

    # SGP.22 v3.1 §2.5.6 BppCommandId: initialiseSecureChannel(0), configureISDP(1),
    # storeMetadata(2), replaceSessionKeys(4), loadProfileElements(5).
    BPP_COMMAND_IDS = {
        "bf23": 0,
        "a0": 1,
        "a1": 2,
        "a2": 4,
        "a3": 5,
    }

    # SGP.22 v3.1 §2.5.6 SuccessResult.ppiResponse carries the Profile Package Interpreter's
    # EUICCResponse; SAIP V3.4.1 is an AUTOMATIC TAGS module, so one PEStatus {status ok}
    # encodes as 30 { A0 { 30 { 80 01 00 } } }.
    PPI_RESPONSE_OK = bytes.fromhex("3007A0053003800100")

    # SGP.22 v3.1 §2.5.6.1 (p.53): an error in a ProfileElement puts the interpreter's
    # EUICCResponse in ErrorResult.ppiResponse. SAIP V3.4.1 §8.11 (p.66) reports PEs in the
    # wrong order or badly formatted as invalid-request-format(5); with
    # profileInstallationAborted that is 30 { A0 { 30 { 80 01 05 } } 81 00 }.
    PPI_RESPONSE_INVALID_REQUEST_FORMAT = bytes.fromhex("3009A00530038001058100")

    def __init__(self, state: SimCardState, sim_eim_identity_path: str = "") -> None:
        self.state = state
        self._store_data_extensions: list[Any] = []
        self._immediate_enable_context: _ImmediateEnableContext | None = None
        self._sim_eim_identity_path_override = str(sim_eim_identity_path or "").strip()
        self._ci_certificate_der = b""
        self._ci_private_key = None
        self._eum_private_key = self._load_builtin_ec_private_key(
            self._interop_asset_path(
                "SCP11",
                "SGP.26_test_Certs",
                "Valid Test Cases",
                "Variant O",
                "EUM",
                "SK_EUM_SIG_NIST.pem",
            )
        )
        # The SGP.26 Variant O eUICC key when it can be read; otherwise the
        # generated key the eUICC store keeps (the _euicc_private_key property).
        self._builtin_euicc_private_key = self._load_builtin_ec_private_key(
            self._interop_asset_path(
                "SCP11",
                "SGP.26_test_Certs",
                "Valid Test Cases",
                "Variant O",
                "eUICC",
                "SK_EUICC_SIG_NIST.pem",
            )
        )
        self._euicc_key_cache: tuple[bytes, ec.EllipticCurvePrivateKey] | None = None
        self._load_builtin_interop_material()
        self._ensure_metadata_defaults()

    def reset(self) -> None:
        self.state.sgp_session = SimSgpSession()
        self._immediate_enable_context = None

    @property
    def _euicc_private_key(self) -> ec.EllipticCurvePrivateKey:
        """SK.EUICC.ECDSA: the SGP.26 key, else the generated key the eUICC store keeps.

        A key generated afresh in every process, while euicc_certificate_der
        came back from the store, signed every result with a key the eUICC's
        own certificate (GetCerts) does not carry.
        """
        if self._builtin_euicc_private_key is not None:
            return self._builtin_euicc_private_key
        pem = bytes(self.state.euicc_private_key_pem or b"")
        cached = self._euicc_key_cache
        if cached is not None and len(pem) > 0 and cached[0] == pem:
            return cached[1]
        key: ec.EllipticCurvePrivateKey | None = None
        if len(pem) > 0:
            try:
                loaded = serialization.load_pem_private_key(pem, password=None)
            except (ValueError, TypeError):
                loaded = None
            if isinstance(loaded, ec.EllipticCurvePrivateKey):
                key = loaded
        if key is None:
            key = ec.generate_private_key(ec.SECP256R1())
            pem = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            self.state.euicc_private_key_pem = pem
            self._sync_euicc_store()
        self._euicc_key_cache = (pem, key)
        return key

    @_euicc_private_key.setter
    def _euicc_private_key(self, key: ec.EllipticCurvePrivateKey) -> None:
        self._builtin_euicc_private_key = key

    @staticmethod
    def _euicc_certificate_is_generated(certificate_der: bytes) -> bool:
        """True for the eUICC certificates the simulator builds itself.

        _build_default_euicc_certificate names "Test eUICC" of "RSP Test EUM", as
        SGP.26 does, and the self-signed fallback "Simulated eUICC". A
        certificate an operator configured (quirks, isdr_config) is served as
        given even when the simulator cannot sign with its key.
        """
        try:
            subject = crypto_x509.load_der_x509_certificate(bytes(certificate_der)).subject
        except ValueError:
            return False
        names = [attribute.value for attribute in subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
        return any(name in ("Test eUICC", "Simulated eUICC") for name in names)

    def _euicc_certificate_needs_rebuild(self, certificate_der: bytes) -> bool:
        raw = bytes(certificate_der or b"")
        if len(raw) == 0:
            return True
        return self._euicc_certificate_is_generated(raw) and not self._euicc_certificate_matches_key(raw)

    def _euicc_certificate_matches_key(self, certificate_der: bytes) -> bool:
        try:
            public_key = crypto_x509.load_der_x509_certificate(bytes(certificate_der)).public_key()
        except ValueError:
            return False
        own = self._euicc_private_key.public_key()
        point = serialization.PublicFormat.UncompressedPoint
        try:
            return public_key.public_bytes(serialization.Encoding.X962, point) == own.public_bytes(
                serialization.Encoding.X962, point
            )
        except (AttributeError, ValueError):
            return False

    def _declares_rsp_v3(self) -> bool:
        """True when EUICCInfo2 svn declares SGP.22 v3 or later, which decides the error codes
        marked #SupportedFromV3.0.0#."""
        return bytes(self.state.euicc_info.svn or b"\x02")[:1] >= b"\x03"

    def register_extension(self, extension: Any) -> None:
        """Attach an extension to the reassembled STORE DATA commands of this card.

        ``before_store_data(payload)`` may answer a command instead of the card, and
        ``after_store_data(payload, result)`` may replace the answer; either returns None to
        leave it alone. Nothing is attached unless a caller registers it on its own card.
        """
        if extension not in self._store_data_extensions:
            self._store_data_extensions.append(extension)

    def unregister_extension(self, extension: Any) -> None:
        if extension in self._store_data_extensions:
            self._store_data_extensions.remove(extension)

    # ES10b.ListNotification 'BF28' and ES10b.RetrieveNotificationsList 'BF2B', the Notification
    # retrieval commands, and ImmediateEnable 'BF5A' itself, which takes the context.
    _KEEPS_IMMEDIATE_ENABLE_CONTEXT = frozenset({b"\xBF\x28", b"\xBF\x2B", b"\xBF\x5A"})

    def handle_store_data(self, payload: bytes) -> tuple[bytes, int, int]:
        """Handle STORE DATA (SGP.22 §3.1.1 / GP Card Spec v2.3 §11.11): accumulate and decode payloads."""
        normalized = bytes(payload or b"")
        if normalized[:2] not in self._KEEPS_IMMEDIATE_ENABLE_CONTEXT:
            # SGP.32 v1.2 §5.9.15: except for Notification retrieval commands, the ES10 function
            # before ImmediateEnable has to be the LoadBoundProfilePackage that ended the
            # installation; the final one sets the context again in _deliver_installation_result.
            self._immediate_enable_context = None
        extensions = list(self._store_data_extensions)
        for extension in extensions:
            before = getattr(extension, "before_store_data", None)
            if callable(before):
                answered = before(normalized)
                if answered is not None:
                    return answered
        result = self._dispatch_store_data(normalized)
        for extension in extensions:
            after = getattr(extension, "after_store_data", None)
            if callable(after):
                replaced = after(normalized, result)
                if replaced is not None:
                    result = replaced
        return result

    def _dispatch_store_data(self, normalized: bytes) -> tuple[bytes, int, int]:
        if normalized == bytes.fromhex("BF2000"):
            return self._build_euicc_info1_response(), 0x90, 0x00
        if normalized == bytes.fromhex("BF2200"):
            return self._build_euicc_info2_response(), 0x90, 0x00
        if normalized.startswith(bytes.fromhex("BF2D")):
            return self._handle_get_profiles_info(normalized, PROFILE_INFO_DEFAULT_TAGS), 0x90, 0x00
        if normalized == bytes.fromhex("BF2E00"):
            challenge = self._issue_card_challenge()
            return tlv("BF2E", tlv("80", challenge)), 0x90, 0x00
        if normalized.startswith(bytes.fromhex("BF28")):
            return self._build_notification_list_response(normalized), 0x90, 0x00
        if normalized.startswith(bytes.fromhex("BF2B")):
            return self._build_retrieve_notifications_list_response(normalized), 0x90, 0x00
        if normalized == bytes.fromhex("BF3C00"):
            return self._build_configured_data_response(), 0x90, 0x00
        if normalized == bytes.fromhex("BF4300"):
            return self._build_rat_response(), 0x90, 0x00
        if normalized.startswith(bytes.fromhex("BF55")):
            return self._build_eim_configuration_response(normalized), 0x90, 0x00
        if normalized == bytes.fromhex("BF5600"):
            return self._build_certs_response(), 0x90, 0x00
        if normalized in (bytes.fromhex("BF3E00"), bytes.fromhex("BF3E035C015A")):
            return tlv("BF3E", tlv("5A", bytes.fromhex(self.state.eid))), 0x90, 0x00
        if normalized.startswith(bytes.fromhex("BF31")):
            return self._handle_profile_state_change(normalized, "enabled", self.NOTIF_ENABLE, "BF31")
        if normalized.startswith(bytes.fromhex("BF32")):
            return self._handle_profile_state_change(normalized, "disabled", self.NOTIF_DISABLE, "BF32")
        if normalized.startswith(bytes.fromhex("BF33")):
            return self._handle_profile_delete(normalized)
        if normalized.startswith(bytes.fromhex("BF57")):
            return self._handle_add_initial_eim(normalized)
        if normalized.startswith(bytes.fromhex("BF58")):
            # BF58 is ProfileRollbackRequest (SGP.32 v1.3 §5.9.16), whose one component
            # refreshFlag BOOLEAN gets the automatic tag [0]: ``80 01 NN`` (X.680 (02/2021)
            # §25.3). The legacy UpdateEim path of this simulator carries a constructed
            # ``A0 30 ...`` body, so a primitive first component is the rollback request.
            if self._is_profile_rollback_request(normalized):
                return self._handle_profile_rollback(normalized)
            return self._handle_add_eim(normalized, "BF58")
        if normalized.startswith(bytes.fromhex("BF59")):
            # SGP.32 v1.2 §5.9.17 ConfigureImmediateProfileEnabling shares
            # the BF59 tag with the legacy "delete eIM" surface used by
            # the simulator's eim_local fixtures. Both carry context [0]
            # tags but differ structurally: ConfigureImmediateProfileEnabling
            # uses NULL/[1] OID/[2] UTF8String, the legacy path always
            # uses a non-empty UTF-8 eIM identifier in [0]. Sniff the
            # body to pick the correct lane.
            if self._is_configure_immediate_enable_request(normalized):
                return self._handle_configure_immediate_profile_enabling(normalized)
            return self._handle_delete_eim(normalized)
        if normalized.startswith(bytes.fromhex("BF5A")):
            return self._handle_immediate_enable(normalized)
        if normalized.startswith(bytes.fromhex("BF5B")):
            return self._handle_enable_emergency_profile(normalized)
        if normalized.startswith(bytes.fromhex("BF5C")):
            return self._handle_disable_emergency_profile(normalized)
        if normalized.startswith(bytes.fromhex("BF5D")):
            return self._handle_execute_fallback_mechanism(normalized)
        if normalized.startswith(bytes.fromhex("BF5E")):
            return self._handle_return_from_fallback(normalized)
        if normalized.startswith(bytes.fromhex("BF5F")):
            return self._handle_get_connectivity_parameters(normalized)
        if normalized.startswith(bytes.fromhex("BF65")):
            return self._handle_set_default_dp_address_es10b(normalized)
        if normalized.startswith(bytes.fromhex("BF34")):
            return self._handle_es10c_memory_reset(normalized)
        if normalized.startswith(bytes.fromhex("BF64")):
            return self._handle_euicc_memory_reset(normalized)
        if normalized.startswith(bytes.fromhex("BF30")):
            return self._remove_notification_from_list(normalized)
        if normalized.startswith(bytes.fromhex("BF35")):
            return self._handle_load_crl(normalized)
        if normalized.startswith(bytes.fromhex("BF51")):
            return self._handle_load_euicc_package(normalized)
        if normalized.startswith(bytes.fromhex("BF41")):
            return self._handle_cancel_session(normalized)
        if normalized.startswith(bytes.fromhex("BF38")):
            return self._handle_authenticate_server(normalized)
        if normalized.startswith(bytes.fromhex("BF21")):
            return self._handle_prepare_download(normalized)
        if normalized.startswith(bytes.fromhex("BF36")):
            return self._handle_bpp_bootstrap(normalized)
        if normalized.startswith(bytes.fromhex("BF25")):
            return self._handle_standalone_store_metadata(normalized)
        if normalized.startswith(bytes.fromhex("BF2A")):
            return self._handle_standalone_update_metadata(normalized)
        if normalized.startswith(bytes.fromhex("BF29")):
            return self._handle_set_nickname(normalized)
        if normalized.startswith(bytes.fromhex("BF3F")):
            return self._handle_set_default_dp_address(normalized)
        if len(normalized) > 0 and normalized[0] in (0x86, 0x87, 0x88, 0xA0, 0xA1, 0xA2, 0xA3):
            return self._handle_bpp_segment(normalized)
        return b"", 0x6A, 0x80

    def _handle_profile_state_change(
        self,
        payload: bytes,
        new_state: str,
        operation: int,
        response_tag: str,
    ) -> tuple[bytes, int, int]:
        profile = self._resolve_profile_reference(payload)
        if profile is None:
            return tlv(response_tag, tlv("80", b"\x01")), 0x90, 0x00
        current_state = str(profile.state).strip().lower()
        if new_state == "enabled" and current_state != "disabled":
            # SGP.22 v3.1 §5.7.16: profileNotInDisabledState(2). Outside conformance_strict an
            # already Enabled Profile answers ok(0) and changes nothing, as the PSMO form does.
            if current_state != "enabled" or self.state.conformance_strict:
                return tlv(response_tag, tlv("80", b"\x02")), 0x90, 0x00
            return tlv(response_tag, tlv("80", b"\x00")), 0x90, 0x00
        if new_state != "enabled" and current_state != "enabled":
            # SGP.22 v3.1 §5.7.17: profileNotInEnabledState(2).
            return tlv(response_tag, tlv("80", b"\x02")), 0x90, 0x00
        implicitly_disabled: list[SimProfileEntry] = []
        if new_state == "enabled":
            for current in self.state.profiles:
                if current is profile:
                    current.state = "enabled"
                elif current.state == "enabled":
                    current.state = "disabled"
                    implicitly_disabled.append(current)
            self.state.active_profile_aid = profile.aid
        else:
            profile.state = new_state
            if self.state.active_profile_aid.upper() == profile.aid.upper():
                self.state.active_profile_aid = ""
        rebuild_runtime_filesystem(self.state)
        self._sync_profile_store()
        # SGP.22 v3.1 §5.7.16: a previously Enabled Profile that was disabled raises its
        # configured Notifications as well as the Target Profile.
        for disabled_profile in implicitly_disabled:
            self._enqueue_notification(operation=self.NOTIF_DISABLE, profile=disabled_profile)
        self._enqueue_notification(operation=operation, profile=profile)
        return tlv(response_tag, tlv("80", b"\x00")), 0x90, 0x00

    def _handle_profile_delete(self, payload: bytes) -> tuple[bytes, int, int]:
        profile = self._resolve_profile_reference(payload)
        if profile is None:
            return tlv("BF33", tlv("80", b"\x01")), 0x90, 0x00
        if str(profile.state).strip().lower() == "enabled":
            # SGP.22 v3.1 §5.7.18: an Enabled target answers profileNotInDisabledState(2).
            return tlv("BF33", tlv("80", b"\x02")), 0x90, 0x00
        self._enqueue_notification(operation=self.NOTIF_DELETE, profile=profile)
        if self.state.active_profile_aid.upper() == profile.aid.upper():
            self.state.active_profile_aid = ""
        self.state.profiles = [
            current for current in self.state.profiles if current.aid.upper() != profile.aid.upper()
        ]
        rebuild_runtime_filesystem(self.state)
        self._sync_profile_store()
        return tlv("BF33", tlv("80", b"\x00")), 0x90, 0x00

    def _handle_add_eim(self, payload: bytes, response_tag: str) -> tuple[bytes, int, int]:
        entries = self._parse_add_eim_entries(payload)
        if len(entries) == 0:
            return tlv(response_tag, tlv("80", b"\x01")), 0x90, 0x00
        for entry in entries:
            if entry.association_token < 0:
                entry.association_token = self._allocate_association_token()
        self._upsert_eim_entries(entries)
        self._ensure_metadata_defaults()
        self._sync_euicc_store()
        return tlv(response_tag, b""), 0x90, 0x00

    @staticmethod
    def _add_initial_eim_error(code: int) -> tuple[bytes, int, int]:
        # AddInitialEimResponse addInitialEimError: the second CHOICE alternative, tag '81'.
        return tlv("BF57", tlv("81", encode_der_integer(code))), 0x90, 0x00

    def _handle_add_initial_eim(self, payload: bytes) -> tuple[bytes, int, int]:
        """ES10b.AddInitialEim (SGP.32 v1.2 §5.9.4), all or nothing.

        Error codes: insufficientMemory(1), associatedEimAlreadyExists(2), ciPKUnknown(3),
        invalidAssociationToken(5), counterValueOutOfRange(6), commandError(7). The answer is
        addInitialEimOk 'A0' with, per entry, the allocated associationToken '84' or addOk NULL.
        Without conformance_strict the simulator keeps its convenience of updating an eIM that
        is already associated and storing a token value it was given.
        """
        strict = bool(self.state.conformance_strict)
        try:
            _, root_value, _, _ = read_tlv(payload, 0)
            list_tag, list_value, _, _ = read_tlv(root_value, 0)
        except ValueError:
            return self._add_initial_eim_error(7)
        if list_tag != b"\xA0":
            if strict:
                return self._add_initial_eim_error(7)
            return self._handle_add_eim(payload, "BF57")
        if strict and len(self.state.eim_entries) > 0:
            return self._add_initial_eim_error(2)
        signing_ci_pkids = [bytes(pkid) for pkid in self._configured_ci_pkids()]
        token_counter = int(self.state.association_token_counter or 0)
        entries: list[SimEimEntry] = []
        results: list[bytes] = []
        for raw_row in self._split_tlv_sequence(list_value):
            try:
                row_tag, row_value, _, _ = read_tlv(raw_row, 0)
                tags = self._eim_row_tags(row_value)
            except ValueError:
                return self._add_initial_eim_error(7)
            entry = self._parse_eim_configuration_row(row_value) if row_tag == b"\x30" else None
            if entry is None or len(entry.eim_id) > 128:
                return self._add_initial_eim_error(7)
            if b"\x83" not in tags or b"\xA5" not in tags:
                return self._add_initial_eim_error(7)
            if int(entry.counter_value) > self.EIM_COUNTER_MAX:
                return self._add_initial_eim_error(6)
            if b"\x88" in tags and bytes(entry.euicc_ci_pkid) not in signing_ci_pkids:
                return self._add_initial_eim_error(3)
            if b"\x84" in tags and entry.association_token == -1:
                token_counter += 1
                entry.association_token = token_counter
                results.append(tlv("84", encode_der_integer(token_counter)))
            elif b"\x84" in tags and strict:
                return self._add_initial_eim_error(5)
            else:
                results.append(tlv("05", b""))
            entries.append(entry)
        if len(entries) == 0:
            return self._add_initial_eim_error(7)
        self.state.association_token_counter = token_counter
        if strict:
            self.state.eim_entries = entries
        else:
            self._upsert_eim_entries(entries)
        self._ensure_metadata_defaults()
        self._sync_euicc_store()
        return tlv("BF57", tlv("A0", b"".join(results))), 0x90, 0x00

    def _handle_delete_eim(self, payload: bytes) -> tuple[bytes, int, int]:
        eim_id_raw = find_first_tlv(payload, "80")
        if len(eim_id_raw) == 0:
            return tlv("BF59", tlv("80", b"\x01")), 0x90, 0x00
        _, eim_id_value, _, _ = read_tlv(eim_id_raw, 0)
        target = self._decode_text_field(eim_id_value)
        if len(target) == 0:
            return tlv("BF59", tlv("80", b"\x01")), 0x90, 0x00
        normalized_target = self._normalize_eim_identifier(target)
        retained = [
            entry
            for entry in self.state.eim_entries
            if self._normalize_eim_identifier(entry.eim_id) != normalized_target
        ]
        if len(retained) == len(self.state.eim_entries):
            return tlv("BF59", tlv("80", b"\x01")), 0x90, 0x00
        self.state.eim_entries = retained
        self._sync_euicc_store()
        return tlv("BF59", b""), 0x90, 0x00

    @staticmethod
    def _is_configure_immediate_enable_request(payload: bytes) -> bool:
        # SGP.32 v1.2 §5.9.17 ConfigureImmediateProfileEnablingRequest body:
        #   [0] NULL OPTIONAL, [1] OBJECT IDENTIFIER OPTIONAL,
        #   [2] UTF8String OPTIONAL.
        # The legacy delete-eIM path always carries a non-empty UTF-8
        # eIM identifier under [0]. Positive ID rule: any of an empty
        # [0] (NULL), or a [1]/[2] field present, or empty body, is the
        # spec request.
        try:
            _outer_tag, outer_value, _raw, _next = read_tlv(bytes(payload or b""), 0)
        except ValueError:
            return False
        if len(outer_value) == 0:
            return True
        offset = 0
        while offset < len(outer_value):
            try:
                tag_bytes, value, _raw_inner, next_offset = read_tlv(outer_value, offset)
            except ValueError:
                return False
            if tag_bytes == b"\x80" and len(value) == 0:
                return True
            if tag_bytes in (b"\x81", b"\x82"):
                return True
            offset = next_offset
        return False

    def _handle_configure_immediate_profile_enabling(
        self, payload: bytes
    ) -> tuple[bytes, int, int]:
        # SGP.32 v1.2 §5.9.17 ConfigureImmediateProfileEnablingResponse ::=
        # [89] SEQUENCE { configImmediateEnableResult [0] INTEGER {
        #   ok(0), insufficientMemory(1), associatedEimAlreadyExists(2),
        #   undefinedError(127) } } -- Tag 'BF59'
        if len(self.state.eim_entries) > 0:
            return (
                tlv("BF59", tlv(b"\x80", encode_der_integer(2))),
                0x90,
                0x00,
            )
        try:
            _outer_tag, outer_value, _raw, _next = read_tlv(bytes(payload or b""), 0)
        except ValueError:
            return (
                tlv("BF59", tlv(b"\x80", encode_der_integer(127))),
                0x90,
                0x00,
            )
        flag_present = False
        new_oid: str | None = None
        new_address: str | None = None
        offset = 0
        while offset < len(outer_value):
            try:
                tag_bytes, value, _raw_inner, next_offset = read_tlv(outer_value, offset)
            except ValueError:
                return (
                    tlv("BF59", tlv(b"\x80", encode_der_integer(127))),
                    0x90,
                    0x00,
                )
            if tag_bytes == b"\x80":
                flag_present = True
            elif tag_bytes == b"\x81":
                try:
                    new_oid = self._format_oid(value)
                except ValueError:
                    return (
                        tlv("BF59", tlv(b"\x80", encode_der_integer(127))),
                        0x90,
                        0x00,
                    )
            elif tag_bytes == b"\x82":
                try:
                    new_address = bytes(value).decode("utf-8", "strict").strip()
                except UnicodeDecodeError:
                    return (
                        tlv("BF59", tlv(b"\x80", encode_der_integer(127))),
                        0x90,
                        0x00,
                    )
            offset = next_offset
        self.state.immediate_enable_flag = bool(flag_present)
        if new_oid is not None:
            self.state.immediate_enable_smdp_oid = new_oid
        if new_address is not None:
            self.state.immediate_enable_smdp_address = new_address
            # SGP.32 v1.2 §3.4.5 step 4 NOTE: also the default SM-DP+ address of
            # GetEuiccConfiguredAddresses.
            self.state.default_dp_address = new_address
        self._sync_euicc_store()
        return (
            tlv("BF59", tlv(b"\x80", encode_der_integer(0))),
            0x90,
            0x00,
        )

    def _handle_immediate_enable(self, payload: bytes) -> tuple[bytes, int, int]:
        """ES10b.ImmediateEnable (SGP.32 v1.2 §5.9.15) in the order the clause lists its checks.

        noSessionContext(4) unless the ES10 function before it, Notification retrieval aside, was
        the LoadBoundProfilePackage that ended an installation; immediateEnableNotAvailable(1)
        unless AuthenticateServer granted it for the Profile that installation added (§5.9.6), and
        for an Emergency Profile with ecallIndication TRUE. Then the Profile enabled until now is
        disabled, the downloaded one enabled, any Profile Rollback authorisation reset and the
        Notifications generated as configured. catBusy(5), a MAY, is not answered. The switch is
        made at once for either refreshFlag, as ProfileRollback makes it here: the REFRESH a set
        flag asks for is the one the engine queues after every STORE DATA that changes the
        Profiles, and the switch is not held until its TERMINAL RESPONSE.
        """
        context = self._immediate_enable_context
        self._immediate_enable_context = None
        # ImmediateEnableRequest { refreshFlag } has the shape of ProfileRollbackRequest.
        if self._profile_rollback_refresh_flag(payload) is None:
            return b"", 0x6A, 0x80
        if context is None:
            return self._immediate_enable_response(4)
        target = context.profile
        if context.granted is False or target is None:
            return self._immediate_enable_response(1)
        if not any(entry is target for entry in self.state.profiles):
            return self._immediate_enable_response(1)
        if target.ecall_indication is True:
            return self._immediate_enable_response(1)
        previous_enabled = next(
            (entry for entry in self.state.profiles if entry.state == "enabled" and entry is not target),
            None,
        )
        if previous_enabled is not None:
            previous_enabled.state = "disabled"
            self._enqueue_notification(operation=self.NOTIF_DISABLE, profile=previous_enabled)
        target.state = "enabled"
        for entry in self.state.profiles:
            entry.rollback_armed = False
        self.state.active_profile_aid = str(target.aid or "")
        self.state.previous_enabled_aid = ""
        rebuild_runtime_filesystem(self.state)
        self._sync_profile_store()
        self._enqueue_notification(operation=self.NOTIF_ENABLE, profile=target)
        self._sync_euicc_store()
        return self._immediate_enable_response(0)

    @staticmethod
    def _immediate_enable_response(result: int) -> tuple[bytes, int, int]:
        # ImmediateEnableResponse 'BF5A' { immediateEnableResult [0] } (SGP.32 v1.2 §5.9.15).
        return tlv("BF5A", tlv(b"\x80", encode_der_integer(result))), 0x90, 0x00

    @staticmethod
    def _is_profile_rollback_request(payload: bytes) -> bool:
        # The legacy UpdateEim body is constructed; an empty body or a primitive first component
        # belongs to ProfileRollbackRequest, whose handler checks the refreshFlag itself.
        try:
            _outer_tag, outer_value, _raw, _next = read_tlv(bytes(payload or b""), 0)
        except ValueError:
            return False
        if len(outer_value) == 0:
            return True
        return (outer_value[0] & 0x20) == 0

    def _profile_rollback_refresh_flag(self, payload: bytes) -> bool | None:
        """The refreshFlag of a ProfileRollbackRequest or an ImmediateEnableRequest, None when the
        request is malformed (SGP.32 v1.2 §5.9.15 and §5.9.16 give both the one member).

        The component is ``80 01 NN`` (automatic tag [0]). Without conformance_strict the
        universal BOOLEAN ``01 01 NN`` that earlier tools sent is taken as well.
        """
        try:
            _outer_tag, outer_value, _raw, _next = read_tlv(bytes(payload or b""), 0)
            inner_tag, value, _raw_inner, next_inner = read_tlv(outer_value, 0)
        except ValueError:
            return None
        accepted = (b"\x80",) if self.state.conformance_strict else (b"\x80", b"\x01")
        if inner_tag not in accepted or len(value) != 1 or next_inner != len(outer_value):
            return None
        return value != b"\x00"

    def _handle_profile_rollback(self, payload: bytes) -> tuple[bytes, int, int]:
        # SGP.32 v1.3 §5.9.16 ProfileRollbackResponse ::= [88] SEQUENCE { -- BF58
        #     cmdResult INTEGER {ok(0), rollbackNotAllowed(1), catBusy(5),
        #                        commandError(7), undefinedError(127)},
        #     eUICCPackageResult [81] EuiccPackageResult OPTIONAL  -- BF51
        # }
        # eUICCPackageResult is textually tagged, so automatic tagging does not apply to the list
        # (X.680 (02/2021) §25.3) and cmdResult stays a universal INTEGER, '02'.
        if self._profile_rollback_refresh_flag(payload) is None:
            return b"", 0x6A, 0x80
        candidate = next(
            (entry for entry in self.state.profiles if entry.rollback_armed is True),
            None,
        )
        previous_aid = str(self.state.previous_enabled_aid or "").strip()
        previous_profile = self._lookup_profile_by_aid(previous_aid)
        if candidate is None or previous_profile is None:
            return (
                tlv("BF58", tlv(b"\x02", encode_der_integer(1))),  # rollbackNotAllowed
                0x90,
                0x00,
            )
        candidate.state = "disabled"
        candidate.rollback_armed = False
        previous_profile.state = "enabled"
        self.state.active_profile_aid = str(previous_profile.aid or "")
        self.state.previous_enabled_aid = ""
        rebuild_runtime_filesystem(self.state)
        self._sync_profile_store()
        self._enqueue_notification(operation=self.NOTIF_DISABLE, profile=candidate)
        self._enqueue_notification(operation=self.NOTIF_ENABLE, profile=previous_profile)
        package_result = self._rollback_package_result()
        self._sync_euicc_store()
        return (
            tlv("BF58", tlv(b"\x02", encode_der_integer(0)) + package_result),
            0x90,
            0x00,
        )

    def _rollback_package_result(self) -> bytes:
        """The eUICC Package Result a successful ProfileRollback returns (SGP.32 v1.3 §5.9.16).

        It carries the eimId, counterValue and eimTransactionId of the last eUICC Package, a new
        seqNumber and that package's results followed by rollbackResult [12] ok(0), and it
        replaces the previous result in the stored list. Empty when no package result is known.
        """
        last = self.state.last_euicc_package_result
        if last is None:
            return b""
        items: list[bytes] = []
        try:
            _tag, signed_body, _raw, _next = read_tlv(bytes(last.payload), 0)
            _tag, data_value, _raw, _next = read_tlv(signed_body, 0)
            results_value = b""
            offset = 0
            while offset < len(data_value):
                tag_bytes, value, _raw, offset = read_tlv(data_value, offset)
                if tag_bytes == b"\x30":
                    results_value = value
            offset = 0
            while offset < len(results_value):
                _tag, _value, raw, offset = read_tlv(results_value, offset)
                items.append(raw)
        except ValueError:
            # a damaged stored result leaves nothing to repeat
            return b""
        items.append(tlv(b"\x8C", encode_der_integer(0)))  # rollbackResult [12] ok(0)
        eim_entry = self._find_eim_entry(last.eim_id)
        association_token = max(0, int(eim_entry.association_token or 0)) if eim_entry is not None else 0
        seq_number = self._allocate_package_result_seq_number()
        outer_tlv, payload_tlv = encode_euicc_package_result_signed(
            eim_id=last.eim_id,
            counter_value=last.counter_value,
            seq_number=seq_number,
            euicc_results=items,
            eim_transaction_id=last.eim_transaction_id,
            private_key=self._euicc_private_key,
            association_token=association_token,
        )
        entry = SimEuiccPackageResultEntry(
            seq_number=seq_number,
            eim_id=last.eim_id,
            counter_value=int(last.counter_value),
            eim_transaction_id=bytes(last.eim_transaction_id),
            payload=bytes(payload_tlv),
        )
        self.state.euicc_package_results = [
            stored for stored in self.state.euicc_package_results if stored.seq_number != last.seq_number
        ]
        append_bounded(self.state.euicc_package_results, entry)
        self.state.last_euicc_package_result = entry
        return outer_tlv

    def _handle_execute_fallback_mechanism(self, payload: bytes) -> tuple[bytes, int, int]:
        # SGP.32 §5.9.20 ExecuteFallbackMechanismResponse ::= [93] SEQUENCE { -- BF5D
        #     executeFallbackMechanismResult [0] INTEGER { ok(0),
        #         profileNotInDisabledState(2), catBusy(5),
        #         fallbackNotAvailable(6), commandError(7),
        #         ecallActive(104), undefinedError(127) }
        # }
        if bool(self.state.euicc_info.iot_specific_info.fallback_supported) is False:
            return (
                tlv("BF5D", tlv(b"\x80", encode_der_integer(7))),
                0x90,
                0x00,
            )
        fallback_profile = next(
            (entry for entry in self.state.profiles if entry.fallback_attribute is True),
            None,
        )
        currently_enabled = next(
            (entry for entry in self.state.profiles if entry.state == "enabled"),
            None,
        )
        if currently_enabled is None:
            return (
                tlv("BF5D", tlv(b"\x80", encode_der_integer(7))),
                0x90,
                0x00,
            )
        if fallback_profile is None:
            return (
                tlv("BF5D", tlv(b"\x80", encode_der_integer(6))),  # fallbackNotAvailable
                0x90,
                0x00,
            )
        if fallback_profile.state != "disabled":
            return (
                tlv("BF5D", tlv(b"\x80", encode_der_integer(2))),  # profileNotInDisabledState
                0x90,
                0x00,
            )
        currently_enabled.state = "disabled"
        fallback_profile.state = "enabled"
        self.state.active_profile_aid = str(fallback_profile.aid or "")
        # Per §5.9.20: any granted rollback authorisation is reset.
        for entry in self.state.profiles:
            entry.rollback_armed = False
        self.state.previous_enabled_aid = str(currently_enabled.aid or "")
        rebuild_runtime_filesystem(self.state)
        self._sync_profile_store()
        self._enqueue_notification(operation=self.NOTIF_DISABLE, profile=currently_enabled)
        self._enqueue_notification(operation=self.NOTIF_ENABLE, profile=fallback_profile)
        return (
            tlv("BF5D", tlv(b"\x80", encode_der_integer(0))),
            0x90,
            0x00,
        )

    def _handle_return_from_fallback(self, payload: bytes) -> tuple[bytes, int, int]:
        # SGP.32 §5.9.21 ReturnFromFallbackResponse ::= [94] SEQUENCE { -- BF5E
        #     returnFromFallbackResult [0] INTEGER { ok(0),
        #         fallbackNotAvailable(6), commandError(7),
        #         ecallActive(104), undefinedError(127) }
        # }
        currently_enabled = next(
            (entry for entry in self.state.profiles if entry.state == "enabled"),
            None,
        )
        if currently_enabled is None or currently_enabled.fallback_attribute is False:
            return (
                tlv("BF5E", tlv(b"\x80", encode_der_integer(6))),  # fallbackNotAvailable
                0x90,
                0x00,
            )
        previous_aid = str(self.state.previous_enabled_aid or "").strip()
        previous_profile = self._lookup_profile_by_aid(previous_aid)
        if previous_profile is None:
            return (
                tlv("BF5E", tlv(b"\x80", encode_der_integer(7))),  # commandError
                0x90,
                0x00,
            )
        currently_enabled.state = "disabled"
        previous_profile.state = "enabled"
        self.state.active_profile_aid = str(previous_profile.aid or "")
        self.state.previous_enabled_aid = ""
        rebuild_runtime_filesystem(self.state)
        self._sync_profile_store()
        self._enqueue_notification(operation=self.NOTIF_DISABLE, profile=currently_enabled)
        self._enqueue_notification(operation=self.NOTIF_ENABLE, profile=previous_profile)
        return (
            tlv("BF5E", tlv(b"\x80", encode_der_integer(0))),
            0x90,
            0x00,
        )

    def _lookup_profile_by_aid(self, aid: str):
        target = str(aid or "").strip().upper()
        if len(target) == 0:
            return None
        for entry in self.state.profiles:
            if str(entry.aid or "").upper() == target:
                return entry
        return None

    @staticmethod
    def _decode_refresh_flag(payload: bytes) -> bool | None:
        # SGP.32 v1.2 §5.9.22 / §5.9.23 Request body is the single
        # primitive ASN.1 BOOLEAN ``refreshFlag`` (tag ``01``). Returns
        # None for malformed payloads so the caller can map to
        # ``undefinedError(127)``.
        try:
            _outer_tag, outer_value, _raw, _next = read_tlv(bytes(payload or b""), 0)
        except ValueError:
            return None
        if len(outer_value) == 0:
            return False
        try:
            inner_tag, inner_value, _raw_inner, _next_inner = read_tlv(outer_value, 0)
        except ValueError:
            return None
        if inner_tag != b"\x01" or len(inner_value) != 1:
            return None
        return inner_value[0] != 0x00

    def _handle_enable_emergency_profile(self, payload: bytes) -> tuple[bytes, int, int]:
        # SGP.32 v1.2 §5.9.22 EnableEmergencyProfile -- Tag 'BF5B'.
        # Response: [91] SEQUENCE { enableEmergencyProfileResult [0] INTEGER {
        #   ok(0), profileNotInDisabledState(2), catBusy(5),
        #   ecallNotAvailable(8), undefinedError(127) } }
        if bool(self.state.euicc_info.iot_specific_info.ecall_supported) is False:
            return tlv("BF5B", tlv(b"\x80", encode_der_integer(8))), 0x90, 0x00
        emergency_profile = next(
            (entry for entry in self.state.profiles if entry.ecall_indication is True),
            None,
        )
        if emergency_profile is None:
            return tlv("BF5B", tlv(b"\x80", encode_der_integer(8))), 0x90, 0x00
        if self._decode_refresh_flag(payload) is None:
            return tlv("BF5B", tlv(b"\x80", encode_der_integer(127))), 0x90, 0x00
        if emergency_profile.state != "disabled":
            return tlv("BF5B", tlv(b"\x80", encode_der_integer(2))), 0x90, 0x00
        currently_enabled = next(
            (entry for entry in self.state.profiles if entry.state == "enabled"),
            None,
        )
        if currently_enabled is not None:
            currently_enabled.state = "disabled"
            currently_enabled.rollback_armed = False
        emergency_profile.state = "enabled"
        emergency_profile.rollback_armed = False
        self.state.emergency_profile_active = True
        self.state.emergency_pre_aid = (
            str(currently_enabled.aid or "").upper() if currently_enabled is not None else ""
        )
        self.state.active_profile_aid = str(emergency_profile.aid or "")
        self.state.previous_enabled_aid = ""
        rebuild_runtime_filesystem(self.state)
        self._sync_profile_store()
        self._sync_euicc_store()
        # Per §5.9.22: Upon enabling the Emergency Profile, the eUICC
        # SHALL NOT generate any Notifications. We therefore skip
        # ``_enqueue_notification`` here.
        return tlv("BF5B", tlv(b"\x80", encode_der_integer(0))), 0x90, 0x00

    def _handle_disable_emergency_profile(self, payload: bytes) -> tuple[bytes, int, int]:
        # SGP.32 v1.2 §5.9.23 DisableEmergencyProfile -- Tag 'BF5C'.
        # Response: [92] SEQUENCE { disableEmergencyProfileResult [0] INTEGER {
        #   ok(0), profileNotInEnabledState(2), catBusy(5),
        #   undefinedError(127) } }
        # The spec uses ``ecallNotAvailable(8)`` only for
        # EnableEmergencyProfile; for the disable side, §5.9.23 lists
        # ok / profileNotInEnabledState / catBusy / undefinedError.
        if bool(self.state.euicc_info.iot_specific_info.ecall_supported) is False:
            return tlv("BF5C", tlv(b"\x80", encode_der_integer(2))), 0x90, 0x00
        emergency_profile = next(
            (entry for entry in self.state.profiles if entry.ecall_indication is True),
            None,
        )
        if emergency_profile is None or emergency_profile.state != "enabled":
            return tlv("BF5C", tlv(b"\x80", encode_der_integer(2))), 0x90, 0x00
        if self._decode_refresh_flag(payload) is None:
            return tlv("BF5C", tlv(b"\x80", encode_der_integer(127))), 0x90, 0x00
        emergency_profile.state = "disabled"
        emergency_profile.rollback_armed = False
        previous_aid = str(self.state.emergency_pre_aid or "").strip().upper()
        previous_profile = self._lookup_profile_by_aid(previous_aid)
        if previous_profile is not None:
            previous_profile.state = "enabled"
            self.state.active_profile_aid = str(previous_profile.aid or "")
        else:
            self.state.active_profile_aid = ""
        self.state.emergency_profile_active = False
        self.state.emergency_pre_aid = ""
        self.state.previous_enabled_aid = ""
        rebuild_runtime_filesystem(self.state)
        self._sync_profile_store()
        self._sync_euicc_store()
        # Per §5.9.23: the eUICC MAY generate notifications according
        # to the disabled / enabled Profile metadata. Existing fixtures
        # exercise the default ``notificationConfigurationInfo`` path.
        self._enqueue_notification(operation=self.NOTIF_DISABLE, profile=emergency_profile)
        if previous_profile is not None:
            self._enqueue_notification(operation=self.NOTIF_ENABLE, profile=previous_profile)
        return tlv("BF5C", tlv(b"\x80", encode_der_integer(0))), 0x90, 0x00

    def _handle_get_connectivity_parameters(self, payload: bytes) -> tuple[bytes, int, int]:
        # SGP.32 v1.2 §5.9.24 GetConnectivityParameters -- Tag 'BF5F'.
        # Request: [95] SEQUENCE { } (empty body, ``BF5F00``).
        # Response: [95] CHOICE {
        #     connectivityParameters ConnectivityParameters,
        #     connectivityParametersError ConnectivityParametersError
        # } where ConnectivityParameters ::= SEQUENCE {
        #     httpParams [1] OCTET STRING OPTIONAL  -- also used for CoAP
        # } and ConnectivityParametersError ::= INTEGER {
        #     parametersNotAvailable(1), undefinedError(127) }.
        # No alternative is textually tagged, so AUTOMATIC TAGS numbers them (X.680 (02/2021)
        # §29.2): connectivityParameters [0] 'A0' (the SEQUENCE, carrying httpParams [1] '81'),
        # connectivityParametersError [1] '81'.
        _ = payload  # request carries no useful operands
        active = self._lookup_profile_by_aid(self.state.active_profile_aid)
        params_http = bytes(active.connectivity_params_http or b"") if active is not None else b""
        if len(params_http) == 0:
            return (
                tlv("BF5F", tlv(b"\x81", encode_der_integer(1))),  # parametersNotAvailable
                0x90,
                0x00,
            )
        return (
            tlv("BF5F", tlv(b"\xA0", tlv(b"\x81", params_http))),
            0x90,
            0x00,
        )

    def _handle_set_default_dp_address_es10b(self, payload: bytes) -> tuple[bytes, int, int]:
        # SGP.32 v1.2 §5.9.25 SetDefaultDpAddress (ES10b) -- Tag 'BF65'.
        # Mirrors SGP.22 v3 §5.7.4 ES10a.SetDefaultDpAddress (BF3F) with
        # the same UTF8String operand under primitive context tag 80;
        # the eUICC MUST honour either tag and update the same persisted
        # default SM-DP+ address. Response shape [101] SEQUENCE {
        #     setDefaultDpAddressResult [0] INTEGER {
        #         ok(0), undefinedError(127) } }.
        try:
            _root_tag, root_value, _, _ = read_tlv(payload, 0)
        except Exception:
            return tlv("BF65", tlv(b"\x80", encode_der_integer(127))), 0x90, 0x00
        address_raw = find_first_tlv(root_value, "80")
        normalized_address = ""
        if len(address_raw) > 0:
            try:
                _, address_value, _, _ = read_tlv(address_raw, 0)
                normalized_address = address_value.decode("utf-8", "ignore").strip()
            except Exception:
                return tlv("BF65", tlv(b"\x80", encode_der_integer(127))), 0x90, 0x00
        if len(normalized_address) > 128:
            return tlv("BF65", tlv(b"\x80", encode_der_integer(127))), 0x90, 0x00
        if self._set_default_dp_address_refused():
            return tlv("BF65", tlv(b"\x80", encode_der_integer(127))), 0x90, 0x00
        self.state.default_dp_address = normalized_address
        self._sync_euicc_store()
        return tlv("BF65", tlv(b"\x80", encode_der_integer(0))), 0x90, 0x00

    def _set_default_dp_address_refused(self) -> bool:
        """SGP.32 v1.2 §5.9.25: SetDefaultDpAddress is used only while immediate enable is not
        configured, and refused with undefinedError while it is; the eIM's setDefaultDpAddress is
        processed the same way (§2.11.1.1, eUICC Package Request Containing PSMOs). Read here as
        immediate Profile enabling being activated (§3.4.4 step 1): the stored default SM-DP+ data
        alone, which stays after a deactivation, does not refuse it. §5.9.5 counts that data in "the
        configuration of the immediate Profile enabling" as well, so a card may refuse the function
        after a deactivation too, until an eUICCMemoryReset with resetImmediateEnableConfig."""
        return bool(self.state.immediate_enable_flag)

    def _handle_standalone_store_metadata(self, payload: bytes) -> tuple[bytes, int, int]:
        try:
            metadata = self._parse_store_metadata_request(payload)
        except Exception:
            return tlv("BF25", tlv("80", b"\x01")), 0x90, 0x00
        session = self.state.sgp_session
        session.bpp_store_metadata = dict(metadata)
        target_iccid = str(metadata.get("iccid", "")).strip()
        if len(target_iccid) > 0:
            self._apply_metadata_to_profile(metadata, match_iccid=target_iccid)
            self._sync_profile_store()
        return tlv("BF25", tlv("80", b"\x00")), 0x90, 0x00

    def _handle_standalone_update_metadata(self, payload: bytes) -> tuple[bytes, int, int]:
        try:
            _root_tag, root_value, _, _ = read_tlv(payload, 0)
        except Exception:
            return tlv("BF2A", tlv("80", b"\x01")), 0x90, 0x00
        rewrapped = tlv("BF25", root_value)
        try:
            metadata = self._parse_store_metadata_request(rewrapped)
        except Exception:
            metadata = {}
        target_iccid = str(metadata.get("iccid", "")).strip()
        if len(target_iccid) > 0:
            self._apply_metadata_to_profile(metadata, match_iccid=target_iccid)
            self._sync_profile_store()
        return tlv("BF2A", tlv("80", b"\x00")), 0x90, 0x00

    def _handle_set_nickname(self, payload: bytes) -> tuple[bytes, int, int]:
        # SGP.22 §5.7.19 ES10c.SetNickname. BF29 root carries 5A ICCID and
        # 90 profileNickname. Result BF29 / 80 / (00 ok, 01 iccidNotFound,
        # 7F malformed).
        try:
            _root_tag, root_value, _, _ = read_tlv(payload, 0)
            iccid_raw = find_first_tlv(root_value, "5A")
            nickname_raw = find_first_tlv(root_value, "90")
        except Exception:
            return tlv("BF29", tlv("80", b"\x7F")), 0x90, 0x00

        if len(iccid_raw) == 0:
            return tlv("BF29", tlv("80", b"\x7F")), 0x90, 0x00
        try:
            _, iccid_value, _, _ = read_tlv(iccid_raw, 0)
            nickname_value = b""
            if len(nickname_raw) > 0:
                _, nickname_value, _, _ = read_tlv(nickname_raw, 0)
        except Exception:
            return tlv("BF29", tlv("80", b"\x7F")), 0x90, 0x00
        target_iccid = decode_bcd_digits(iccid_value)

        matched_profile = None
        for profile in self.state.profiles:
            if str(profile.iccid or "").strip() == target_iccid:
                matched_profile = profile
                break
        if matched_profile is None:
            return tlv("BF29", tlv("80", b"\x01")), 0x90, 0x00

        try:
            matched_profile.nickname = nickname_value.decode("utf-8", "ignore").strip()
        except Exception:
            matched_profile.nickname = ""
        self._sync_profile_store()
        return tlv("BF29", tlv("80", b"\x00")), 0x90, 0x00

    def _handle_set_default_dp_address(self, payload: bytes) -> tuple[bytes, int, int]:
        # SGP.22 §5.7.21 ES10b.SetDefaultDpAddress. BF3F carries a
        # defaultDpAddress (80 utf8string). Result BF3F / 80 / (00 ok,
        # 01 invalid SM-DP+ address). An empty UTF8String resets the
        # default per the spec.
        try:
            _root_tag, root_value, _, _ = read_tlv(payload, 0)
        except Exception:
            return tlv("BF3F", tlv("80", b"\x01")), 0x90, 0x00

        address_raw = find_first_tlv(root_value, "80")
        if len(address_raw) == 0:
            return tlv("BF3F", tlv("80", b"\x01")), 0x90, 0x00
        _, address_value, _, _ = read_tlv(address_raw, 0)
        try:
            normalized_address = address_value.decode("utf-8", "ignore").strip()
        except Exception:
            return tlv("BF3F", tlv("80", b"\x01")), 0x90, 0x00
        if len(normalized_address) > 128:
            return tlv("BF3F", tlv("80", b"\x01")), 0x90, 0x00
        self.state.default_dp_address = normalized_address
        self._sync_euicc_store()
        return tlv("BF3F", tlv("80", b"\x00")), 0x90, 0x00

    def _apply_metadata_to_profile(self, metadata: dict, *, match_iccid: str) -> None:
        normalized_target = str(match_iccid or "").strip()
        if len(normalized_target) == 0:
            return
        for profile in self.state.profiles:
            if str(profile.iccid or "").strip() != normalized_target:
                continue
            service_provider = str(metadata.get("service_provider", "")).strip()
            profile_name = str(metadata.get("profile_name", "")).strip()
            profile_class = str(metadata.get("profile_class", "")).strip().lower()
            notification_address = str(metadata.get("notification_address", "")).strip()
            if len(service_provider) > 0:
                profile.service_provider = service_provider
            if len(profile_name) > 0:
                profile.profile_name = profile_name
            if len(profile_class) > 0:
                profile.profile_class = profile_class
            if len(notification_address) > 0:
                profile.notification_address = notification_address
            if "notification_configuration" in metadata:
                profile.notification_configuration = list(metadata["notification_configuration"])
            if "fallback_allowed" in metadata:
                profile.fallback_allowed = bool(metadata["fallback_allowed"])
            break

    def _handle_euicc_memory_reset(self, payload: bytes) -> tuple[bytes, int, int]:
        # SGP.32 v1.3 §5.9.5 (p.130-132) EuiccMemoryResetRequest ::= [100] SEQUENCE
        #   resetOptions [2] BIT STRING { deleteOperationalProfiles(0),
        #     deleteFieldLoadedTestProfiles(1), resetDefaultSmdpAddress(2),
        #     deletePreLoadedTestProfiles(3), deleteProvisioningProfiles(4),
        #     resetEimConfigData(5), resetImmediateEnableConfig(6) }
        # EuiccMemoryResetResponse ::= [100] SEQUENCE { resetResult INTEGER,
        #   resetEimResult INTEGER OPTIONAL, resetImmediateEnableConfigResult
        #   INTEGER OPTIONAL }: AUTOMATIC TAGS give '80', '81', '82'. The two
        # optional members answer for their bit only, and only after a resetResult
        # of ok or nothingToDelete.
        bits = self._decode_reset_options(payload)
        if len(bits) == 0:
            return tlv("BF64", tlv(b"\x80", encode_der_integer(127))), 0x90, 0x00
        outcome = self._reset_memory(bits)
        profile_bits = bits & {0, 1, 2, 3, 4}
        # With no profile or address option asked there was nothing for resetResult to
        # fail on; a card answers ok(0) there (live card, eIM-only reset).
        reset_result = 0 if (len(profile_bits) == 0 or outcome.profile_data_reset) else 1
        body = tlv(b"\x80", encode_der_integer(reset_result))
        if 5 in bits:
            body += tlv(b"\x81", encode_der_integer(0 if outcome.eim_data_removed else 1))
        if 6 in bits:
            body += tlv(b"\x82", encode_der_integer(0))
        return tlv("BF64", body), 0x90, 0x00

    def _handle_load_crl(self, payload: bytes) -> tuple[bytes, int, int]:
        """SGP.22 v3 §5.7.13 ES10b.LoadCRL handler.

        Request: ``BF35`` SEQUENCE { ``A0`` CertificateList ... }.
        Response: ``BF35`` SEQUENCE { ``80`` LoadCRLResponseOk |
        ``81`` LoadCRLResponseError }.

        The context-specific ``A0`` tag is the implicit replacement for
        the X.509 ``CertificateList`` SEQUENCE tag. The simulator restores
        canonical DER, validates time bounds and verifies the signature
        against a configured issuer certificate before persisting it.
        """

        try:
            outer_tag, outer_value, _outer_raw, outer_next = read_tlv(payload, 0)
            if outer_tag != bytes.fromhex("BF35") or outer_next != len(payload):
                raise ValueError("Malformed LoadCRL envelope.")
            crl_tag, crl_value, _crl_raw, crl_next = read_tlv(outer_value, 0)
            if crl_tag != b"\xA0" or crl_next != len(outer_value):
                raise ValueError("LoadCRL must contain exactly one A0 CertificateList.")
            # Older encoders have emitted [0] as an explicit wrapper around
            # the imported CertificateList, while AUTOMATIC/IMPLICIT schemas
            # replace its SEQUENCE tag. Accept both unambiguous forms and
            # normalize state to one canonical DER representation.
            crl_der = b""
            try:
                nested_tag, _nested_value, nested_raw, nested_next = read_tlv(crl_value, 0)
            except ValueError:
                pass
            else:
                if nested_tag == b"\x30" and nested_next == len(crl_value):
                    crl_der = bytes(nested_raw)
            if len(crl_der) == 0:
                crl_der = b"\x30" + encode_length(len(crl_value)) + bytes(crl_value)
            crl = crypto_x509.load_der_x509_crl(crl_der)
        except (ValueError, TypeError):
            return self._load_crl_error_response(), 0x90, 0x00

        now = datetime.datetime.now(datetime.timezone.utc)
        last_update = getattr(crl, "last_update_utc", None)
        next_update = getattr(crl, "next_update_utc", None)
        if last_update is None:
            last_update = crl.last_update.replace(tzinfo=datetime.timezone.utc)
        if next_update is None and crl.next_update is not None:
            next_update = crl.next_update.replace(tzinfo=datetime.timezone.utc)
        if last_update > now or (next_update is not None and next_update < now):
            return self._load_crl_error_response(), 0x90, 0x00

        issuer_verified = False
        for certificate in self._trusted_crl_issuer_certificates():
            if certificate.subject != crl.issuer:
                continue
            if self._certificate_can_sign_crl(certificate, now=now) is False:
                continue
            try:
                if crl.is_signature_valid(certificate.public_key()):
                    issuer_verified = True
                    break
            except Exception:
                continue
        if issuer_verified is False:
            return self._load_crl_error_response(), 0x90, 0x00

        if crl_der not in self.state.loaded_crls:
            self.state.loaded_crls.append(crl_der)
        ok_response = tlv("BF35", tlv(b"\x80", encode_der_integer(0)))
        return ok_response, 0x90, 0x00

    @staticmethod
    def _load_crl_error_response() -> bytes:
        return tlv("BF35", tlv(b"\x81", encode_der_integer(2)))

    def _trusted_crl_issuer_certificates(self) -> list[crypto_x509.Certificate]:
        """Return parseable configured certificates that may sign an RSP CRL."""

        certificate_blobs: list[bytes] = [
            bytes(self._ci_certificate_der or b""),
            bytes(self.state.eum_certificate_der or b""),
        ]
        for entry in self.state.eim_entries:
            certificate_blobs.append(unwrap_eim_key_material(bytes(entry.eim_public_key_data or b"")))

        certificates: list[crypto_x509.Certificate] = []
        seen_der: set[bytes] = set()
        for candidate in certificate_blobs:
            if len(candidate) == 0 or candidate in seen_der:
                continue
            try:
                certificate = crypto_x509.load_der_x509_certificate(candidate)
            except ValueError:
                continue
            seen_der.add(candidate)
            certificates.append(certificate)
        return certificates

    @staticmethod
    def _certificate_can_sign_crl(
        certificate: crypto_x509.Certificate,
        *,
        now: datetime.datetime,
    ) -> bool:
        not_before = getattr(certificate, "not_valid_before_utc", None)
        not_after = getattr(certificate, "not_valid_after_utc", None)
        if not_before is None:
            not_before = certificate.not_valid_before.replace(tzinfo=datetime.timezone.utc)
        if not_after is None:
            not_after = certificate.not_valid_after.replace(tzinfo=datetime.timezone.utc)
        if now < not_before or now > not_after:
            return False
        try:
            basic_constraints = certificate.extensions.get_extension_for_oid(
                ExtensionOID.BASIC_CONSTRAINTS
            ).value
        except crypto_x509.ExtensionNotFound:
            return False
        if basic_constraints.ca is False:
            return False
        try:
            key_usage = certificate.extensions.get_extension_for_oid(
                ExtensionOID.KEY_USAGE
            ).value
        except crypto_x509.ExtensionNotFound:
            return True
        return bool(key_usage.crl_sign)

    def _certificate_is_revoked(self, certificate: crypto_x509.Certificate) -> bool:
        """Return whether an accepted, current CRL revokes *certificate*."""

        now = datetime.datetime.now(datetime.timezone.utc)
        for crl_der in self.state.loaded_crls:
            try:
                crl = crypto_x509.load_der_x509_crl(bytes(crl_der))
            except ValueError:
                continue
            if crl.issuer != certificate.issuer:
                continue
            next_update = getattr(crl, "next_update_utc", None)
            if next_update is None and crl.next_update is not None:
                next_update = crl.next_update.replace(tzinfo=datetime.timezone.utc)
            if next_update is not None and next_update < now:
                continue
            if crl.get_revoked_certificate_by_serial_number(certificate.serial_number) is not None:
                return True
        return False

    def _handle_es10c_memory_reset(self, payload: bytes) -> tuple[bytes, int, int]:
        # SGP.22 v3 §5.7.19 ES10c.eUICCMemoryReset ::= [52] SEQUENCE { -- BF34
        #   resetOptions [2] BIT STRING { deleteOperationalProfiles(0),
        #     deleteFieldLoadedTestProfiles(1), resetDefaultSmdpAddress(2),
        #     deletePreLoadedTestProfiles(3), deleteProvisioningProfiles(4) }
        # }
        # Response: [52] SEQUENCE { resetResult [0] INTEGER { ok(0),
        #   nothingToDelete(1), catBusy(5), undefinedError(127) } }
        # AUTOMATIC TAGS encodes the single field as primitive [0]
        # context tag, hence ``80 01 RR``.
        bits = self._decode_reset_options(payload)
        if len(bits) == 0:
            return tlv("BF34", tlv(b"\x80", encode_der_integer(127))), 0x90, 0x00
        deleted_any = self._apply_memory_reset_bits(bits)
        result = 0 if deleted_any is True else 1
        return tlv("BF34", tlv(b"\x80", encode_der_integer(result))), 0x90, 0x00

    def _decode_reset_options(self, payload: bytes) -> set[int]:
        options_raw = find_first_tlv(payload, "82")
        if len(options_raw) == 0:
            return set()
        try:
            _tag, options_value, _raw, _next = read_tlv(options_raw, 0)
        except ValueError:
            return set()
        return set(self._decode_named_bit_string(options_value))

    def _apply_memory_reset_bits(self, bits: set[int]) -> bool:
        """Apply the reset options; True when anything was deleted (the ES10c resetResult)."""
        outcome = self._reset_memory(bits)
        return outcome.profile_data_deleted or outcome.eim_data_removed or outcome.immediate_enable_cleared

    def _reset_memory(self, bits: set[int]) -> "_MemoryResetOutcome":
        deleted_any = False
        state_changed = False
        address_reset = False
        if 0 in bits or 1 in bits or 3 in bits or 4 in bits:
            classes_to_drop: set[str] = set()
            if 0 in bits:
                classes_to_drop.add("operational")
            if 1 in bits or 3 in bits:
                classes_to_drop.add("test")
            if 4 in bits:
                classes_to_drop.add("provisioning")
            retained: list[SimProfileEntry] = []
            removed: list[SimProfileEntry] = []
            for profile in self.state.profiles:
                profile_class = str(profile.profile_class or "").strip().lower()
                if profile_class in classes_to_drop:
                    removed.append(profile)
                    continue
                retained.append(profile)
            if len(removed) > 0:
                deleted_any = True
                state_changed = True
                self.state.profiles = retained
                surviving_aids = {entry.aid for entry in retained}
                if self.state.active_profile_aid not in surviving_aids:
                    self.state.active_profile_aid = ""
                if self.state.previous_enabled_aid not in surviving_aids:
                    self.state.previous_enabled_aid = ""
                for profile in removed:
                    self._enqueue_notification(
                        operation=self.NOTIF_DELETE,
                        profile=profile,
                    )
                rebuild_runtime_filesystem(self.state)
                self._sync_profile_store()
        profile_deleted = deleted_any
        if 2 in bits:
            address_reset = len(str(self.state.default_dp_address or "").strip()) > 0
            self.state.default_dp_address = ""
            state_changed = True
        eim_removed = False
        if 5 in bits:
            # SGP.32 v1.3 §5.9.5 (p.131): remove all eIM Configuration Data of all
            # Associated eIMs; the simulator's default eIM is one of them.
            eim_removed = len(self.state.eim_entries) > 0
            self.state.eim_entries = []
            self._ensure_metadata_defaults()
            state_changed = True
            if eim_removed is True:
                deleted_any = True
        immediate_cleared = False
        if 6 in bits:
            immediate_cleared = (
                self.state.immediate_enable_flag is True
                or len(self.state.immediate_enable_smdp_oid) > 0
                or len(self.state.immediate_enable_smdp_address) > 0
            )
            self.state.immediate_enable_flag = False
            self.state.immediate_enable_smdp_oid = ""
            self.state.immediate_enable_smdp_address = ""
            if immediate_cleared is True:
                state_changed = True
        if state_changed is True:
            self._sync_euicc_store()
        return _MemoryResetOutcome(
            profile_data_deleted=profile_deleted,
            profile_data_reset=profile_deleted or address_reset,
            eim_data_removed=eim_removed,
            immediate_enable_cleared=immediate_cleared,
        )

    def _parse_add_eim_entries(self, payload: bytes) -> list[SimEimEntry]:
        try:
            _, root_value, _, _ = read_tlv(payload, 0)
        except Exception:
            return []
        rows: list[SimEimEntry] = []
        offset = 0
        while offset < len(root_value):
            try:
                tag_bytes, field_value, _, next_offset = read_tlv(root_value, offset)
            except Exception:
                return rows
            if tag_bytes == b"\xA0":
                row_offset = 0
                while row_offset < len(field_value):
                    try:
                        row_tag, row_value, _, next_row_offset = read_tlv(field_value, row_offset)
                    except Exception:
                        break
                    if row_tag == b"\x30":
                        entry = self._parse_eim_configuration_row(row_value)
                        if entry is not None:
                            rows.append(entry)
                    row_offset = next_row_offset
            offset = next_offset
        if len(rows) > 0:
            return rows
        legacy_entry = self._parse_legacy_add_eim_entry(root_value)
        if legacy_entry is None:
            return []
        return [legacy_entry]

    def _parse_eim_configuration_row(self, row_value: bytes) -> SimEimEntry | None:
        """One EimConfigurationData (SGP.32 v1.2 §2.11.1.2) with the §5.9.4 defaults.

        Absent fields take the values the eUICC assigns before storing: eimIdType
        eimIdTypeProprietary(3), eimSupportedProtocol with only eimProprietary(4) set, and the
        first CI of euiccCiPKIdListForSigning. associationToken is a signed INTEGER; 0 here means
        none configured, -1 is a request for the eUICC to allocate one.
        """
        entry = SimEimEntry(
            eim_id="",
            eim_id_type=3,
            association_token=0,
            supported_protocol_bits=[],
            indirect_profile_download=False,
        )
        seen_supported_protocol = False
        offset = 0
        while offset < len(row_value):
            try:
                tag_bytes, field_value, _, next_offset = read_tlv(row_value, offset)
            except Exception:
                return None
            if tag_bytes == b"\x80":
                entry.eim_id = self._decode_text_field(field_value)
            elif tag_bytes == b"\x81":
                entry.eim_fqdn = self._decode_text_field(field_value)
            elif tag_bytes == b"\x82":
                entry.eim_id_type = self._decode_uint(field_value, default=3)
            elif tag_bytes == b"\x83":
                entry.counter_value = self._decode_uint(field_value, default=1)
            elif tag_bytes == b"\x84":
                entry.association_token = int.from_bytes(field_value, "big", signed=True) if field_value else 0
            elif tag_bytes == b"\x87":
                entry.supported_protocol_bits = self._decode_named_bit_string(field_value)
                seen_supported_protocol = True
            elif tag_bytes == b"\x88":
                entry.euicc_ci_pkid = bytes(field_value)
            elif tag_bytes == b"\x89":
                entry.indirect_profile_download = True
            elif tag_bytes == b"\xA5":
                entry.eim_public_key_data = bytes(field_value)
            elif tag_bytes == b"\xA6":
                entry.trusted_tls_public_key_data = bytes(field_value)
            offset = next_offset
        if len(entry.eim_id) == 0:
            return None
        if seen_supported_protocol is False:
            entry.supported_protocol_bits = [4]
        if len(entry.euicc_ci_pkid) == 0:
            signing_ci_pkids = self._configured_ci_pkids()
            entry.euicc_ci_pkid = bytes(signing_ci_pkids[0]) if signing_ci_pkids else bytes(self.state.root_ci_pkid)
        return entry

    @staticmethod
    def _eim_row_tags(row_value: bytes) -> set[bytes]:
        """Top-level tags present in one EimConfigurationData, for the mandatory-field checks."""
        tags: set[bytes] = set()
        offset = 0
        while offset < len(row_value):
            tag_bytes, _, _, offset = read_tlv(row_value, offset)
            tags.add(tag_bytes)
        return tags

    def _parse_legacy_add_eim_entry(self, root_value: bytes) -> SimEimEntry | None:
        cert_bytes = b""
        endpoint = ""
        offset = 0
        while offset < len(root_value):
            try:
                tag_bytes, field_value, _, next_offset = read_tlv(root_value, offset)
            except Exception:
                return None
            if tag_bytes == b"\x80":
                cert_bytes = bytes(field_value)
            elif tag_bytes == b"\x81":
                endpoint = self._decode_text_field(field_value)
            offset = next_offset
        if len(cert_bytes) == 0 and len(endpoint) == 0:
            return None
        if len(cert_bytes) > 0 and cert_bytes[:1] != b"\x30":
            # a certificate is a DER SEQUENCE; anything else (a ProfileRollbackRequest's
            # refreshFlag '80 01 00' arrived here before 2026-11-06) stores no eIM
            return None
        host = self._extract_endpoint_host(endpoint)
        eim_id = host
        eim_id_type = 2
        if len(eim_id) == 0:
            # Compatibility identifier only; SHA-1 is not used for trust,
            # authentication, or signature validation on this path.
            digest = hashlib.sha1(cert_bytes, usedforsecurity=False).hexdigest()
            eim_id = f"legacy-eim-{digest[:16]}"
            eim_id_type = 3
        wrapped_certificate = encode_eim_key_choice(cert_bytes) if len(cert_bytes) > 0 else b""
        return SimEimEntry(
            eim_id=eim_id,
            eim_fqdn=host,
            eim_id_type=eim_id_type,
            counter_value=1,
            association_token=16,
            supported_protocol_bits=[0, 2],
            euicc_ci_pkid=bytes(self.state.root_ci_pkid),
            indirect_profile_download=True,
            eim_public_key_data=wrapped_certificate,
            trusted_tls_public_key_data=wrapped_certificate,
        )

    def _upsert_eim_entries(self, new_entries: list[SimEimEntry]) -> None:
        index_by_id = {
            self._normalize_eim_identifier(entry.eim_id): index
            for index, entry in enumerate(self.state.eim_entries)
            if len(self._normalize_eim_identifier(entry.eim_id)) > 0
        }
        for entry in new_entries:
            normalized_id = self._normalize_eim_identifier(entry.eim_id)
            if len(normalized_id) == 0:
                continue
            current_index = index_by_id.get(normalized_id)
            if current_index is None:
                index_by_id[normalized_id] = len(self.state.eim_entries)
                self.state.eim_entries.append(entry)
                continue
            self.state.eim_entries[current_index] = entry

    def _sync_euicc_store(self) -> None:
        try:
            sync_euicc_store(self.state)
        except Exception:
            return

    def _default_eim_entries(self) -> list[SimEimEntry]:
        identity = self._load_sim_eim_identity()
        eim_id = str(identity.get("eim_id", "")).strip() or DEFAULT_SIM_EIM_IDENTITY["eim_id"]
        eim_fqdn = str(identity.get("eim_fqdn", "")).strip()
        if len(eim_fqdn) == 0:
            eim_fqdn = self._extract_endpoint_host(str(identity.get("eim_endpoint", "")).strip())
        if len(eim_fqdn) == 0:
            eim_fqdn = DEFAULT_SIM_EIM_IDENTITY["eim_fqdn"]
        euicc_ci_pkid = bytes(self.state.root_ci_pkid)
        normalized_ci_pkid = str(identity.get("euicc_ci_pk_id", "")).strip().replace(" ", "").replace(":", "")
        if len(normalized_ci_pkid) > 0 and len(normalized_ci_pkid) % 2 == 0:
            try:
                euicc_ci_pkid = bytes.fromhex(normalized_ci_pkid)
            except ValueError:
                euicc_ci_pkid = bytes(self.state.root_ci_pkid)
        return [
            SimEimEntry(
                eim_id=eim_id,
                eim_fqdn=eim_fqdn,
                eim_id_type=self._resolve_default_eim_id_type(identity.get("eim_id_type", "")),
                counter_value=1,
                association_token=16,
                supported_protocol_bits=[0, 2],
                euicc_ci_pkid=euicc_ci_pkid,
                indirect_profile_download=True,
                eim_public_key_data=self._load_sim_eim_certificate_der(
                    identity,
                    "eim_public_key_cert_path",
                ),
                trusted_tls_public_key_data=self._load_sim_eim_certificate_der(
                    identity,
                    "trusted_tls_cert_path",
                ),
            )
        ]

    def _load_sim_eim_identity(self) -> dict[str, str]:
        identity = dict(DEFAULT_SIM_EIM_IDENTITY)
        identity_path = self._sim_eim_identity_path()
        if identity_path.is_file() is False:
            return identity
        try:
            payload = json.loads(identity_path.read_text(encoding="utf-8"))
        except Exception:
            return identity
        if isinstance(payload, dict) is False:
            return identity
        for key in identity.keys():
            value = payload.get(key)
            if isinstance(value, str):
                cleaned = value.strip()
                if len(cleaned) > 0:
                    identity[key] = cleaned
        return identity

    @staticmethod
    def _resolve_default_eim_id_type(value: Any) -> int:
        normalized = str(value or "").strip().casefold()
        if normalized in ("", "1", "oid", "eimidtypeoid"):
            return 1
        if normalized in ("2", "fqdn", "dns", "domain", "eimidtypefqdn"):
            return 2
        if normalized in ("3", "proprietary", "eimidtypeproprietary"):
            return 3
        return 1

    def _load_sim_eim_certificate_der(self, identity: dict[str, str], field_name: str) -> bytes:
        candidate = str(identity.get(field_name, "")).strip()
        if len(candidate) == 0:
            return b""
        identity_path = self._sim_eim_identity_path()
        candidate_path = Path(candidate)
        candidate_paths: list[Path] = []
        if candidate_path.is_absolute():
            candidate_paths.append(candidate_path)
        else:
            runtime_dir = Path(runtime_root())
            candidate_paths.extend(
                [
                    runtime_dir / candidate,
                    identity_path.parent / candidate,
                    identity_path.parent / "certs" / "eim" / candidate,
                ]
            )
        seen: set[str] = set()
        for resolved in candidate_paths:
            resolved_key = str(resolved)
            if resolved_key in seen:
                continue
            seen.add(resolved_key)
            try:
                certificate_bytes = read_secret_file_bytes(
                    resolved,
                    protect_plaintext_on_read=True,
                )
            except Exception:
                continue
            normalized = self._normalize_certificate_der(certificate_bytes)
            if len(normalized) > 0:
                return normalized
        return b""

    @staticmethod
    def _normalize_certificate_der(value: bytes) -> bytes:
        raw = bytes(value or b"")
        if len(raw) == 0:
            return b""
        try:
            certificate = crypto_x509.load_der_x509_certificate(raw)
            return certificate.public_bytes(serialization.Encoding.DER)
        except Exception:
            pass
        try:
            certificate = crypto_x509.load_pem_x509_certificate(raw)
            return certificate.public_bytes(serialization.Encoding.DER)
        except Exception:
            return b""

    def _sim_eim_identity_path(self) -> Path:
        configured_path = str(self._sim_eim_identity_path_override or "").strip()
        if len(configured_path) == 0:
            try:
                configured_path = get_sim_eim_identity_path()
            except Exception:
                configured_path = ""
        if len(configured_path) == 0:
            try:
                seeded = ensure_seeded_workspace_file(
                    ("SIMCARD", "eim_identity_template.json"),
                    "SIMCARD",
                    "eim_identity.json",
                )
            except Exception:
                return Path(runtime_root()) / "Workspace" / "SIMCARD" / "eim_identity.json"
            return Path(seeded)
        return Path(configured_path)

    def _is_builtin_default_eim_entry(self, entry: SimEimEntry) -> bool:
        normalized_protocols = sorted({int(bit) for bit in list(entry.supported_protocol_bits or [])})
        return (
            self._normalize_eim_identifier(entry.eim_id)
            == self._normalize_eim_identifier(DEFAULT_SIM_EIM_IDENTITY["eim_id"])
            and str(entry.eim_fqdn or "").strip().casefold()
            == str(DEFAULT_SIM_EIM_IDENTITY["eim_fqdn"]).strip().casefold()
            and int(entry.eim_id_type or 0) == 1
            and int(entry.counter_value or 0) == 1
            and int(entry.association_token or 0) == 16
            and normalized_protocols == [0, 2]
            and bool(entry.indirect_profile_download)
            and bytes(entry.euicc_ci_pkid or b"") == bytes(self.state.root_ci_pkid)
        )

    @staticmethod
    def _normalize_eim_identifier(value: str) -> str:
        return str(value or "").strip().casefold()

    @staticmethod
    def _decode_text_field(value: bytes) -> str:
        raw = bytes(value or b"")
        if len(raw) == 0:
            return ""
        try:
            return raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            return raw.hex().upper()

    @staticmethod
    def _decode_uint(value: bytes, default: int = 0) -> int:
        raw = bytes(value or b"")
        if len(raw) == 0:
            return int(default)
        return int.from_bytes(raw, "big", signed=False)

    @staticmethod
    def _decode_named_bit_string(value: bytes) -> list[int]:
        raw = bytes(value or b"")
        if len(raw) <= 1:
            return []
        unused_bits = min(7, max(0, int(raw[0])))
        payload = raw[1:]
        total_bits = max(0, (len(payload) * 8) - unused_bits)
        enabled_bits: list[int] = []
        for bit_index in range(total_bits):
            byte_index = bit_index // 8
            bit_offset = bit_index % 8
            if payload[byte_index] & (1 << (7 - bit_offset)):
                enabled_bits.append(bit_index)
        return enabled_bits

    @staticmethod
    def _extract_endpoint_host(endpoint: str) -> str:
        text = str(endpoint or "").strip()
        if len(text) == 0:
            return ""
        candidate = text if "://" in text else f"https://{text}"
        try:
            parsed = urlparse(candidate)
        except Exception:
            return text.split("/", 1)[0].split(":", 1)[0].strip().lower()
        host = str(parsed.hostname or "").strip().lower()
        if len(host) > 0:
            return host
        return text.split("/", 1)[0].split(":", 1)[0].strip().lower()

    def _resolve_profile_reference(self, payload: bytes) -> SimProfileEntry | None:
        aid_raw = find_first_tlv(payload, "4F")
        if len(aid_raw) > 0:
            _, aid_value, _, _ = read_tlv(aid_raw, 0)
            aid_hex = aid_value.hex().upper()
            for profile in self.state.profiles:
                if profile.aid.upper() == aid_hex:
                    return profile
        iccid_raw = find_first_tlv(payload, "5A")
        if len(iccid_raw) > 0:
            _, iccid_value, _, _ = read_tlv(iccid_raw, 0)
            iccid_digits = decode_bcd_digits(iccid_value)
            for profile in self.state.profiles:
                if profile.iccid == iccid_digits:
                    return profile
        return None

    def _handle_get_profiles_info(self, request: bytes, default_tags: tuple[bytes, ...]) -> bytes:
        try:
            criterion, tag_list = parse_profile_info_list_request(request)
        except ValueError:
            return self._profile_info_list_error(PROFILE_INFO_LIST_INCORRECT_INPUT)
        tags = default_tags if tag_list is None else tag_list
        matching = [
            profile for profile in self.state.profiles
            if self._profile_matches_criterion(profile, criterion)
        ]
        return self._build_profiles_info_response(matching, tags)

    @staticmethod
    def _profile_info_list_error(code: int) -> bytes:
        # ProfileInfoListResponse ::= [45] CHOICE in an AUTOMATIC TAGS module:
        # profileInfoListError is the second alternative, [1] IMPLICIT INTEGER.
        return tlv(bytes.fromhex("BF2D"), tlv(b"\x81", encode_der_integer(code)))

    def _profile_matches_criterion(
        self,
        profile: SimProfileEntry,
        criterion: tuple[bytes, bytes] | None,
    ) -> bool:
        if criterion is None:
            return True
        tag, value = criterion
        if tag == b"\x4F":
            return str(profile.aid or "").strip().upper() == value.hex().upper()
        if tag == b"\x5A":
            return str(profile.iccid or "").strip() == decode_bcd_digits(value)
        return self._profile_class_value(profile) == int.from_bytes(value, "big", signed=True)

    def _build_profiles_info_response(
        self,
        profiles: list[SimProfileEntry] | None = None,
        tags: tuple[bytes, ...] = PROFILE_INFO_DEFAULT_TAGS,
    ) -> bytes:
        # SGP.22 v3.1 ProfileInfoListResponse: profileInfoListOk is the SEQUENCE
        # OF ProfileInfo under automatic tag [0], so A0 holds the E3 entries
        # directly; the implicit tag replaces the SEQUENCE OF's own 30.
        targets = self.state.profiles if profiles is None else profiles
        entries = b"".join(self._encode_profile_entry(profile, tags) for profile in targets)
        return tlv("BF2D", tlv("A0", entries))

    @staticmethod
    def _profile_class_value(profile: SimProfileEntry) -> int:
        # ProfileClass ::= INTEGER {test(0), provisioning(1), operational(2)}
        profile_class = str(profile.profile_class).strip().lower()
        if profile_class in ("provisioning", "prov"):
            return 1
        if profile_class == "test":
            return 0
        return 2

    def _encode_profile_entry(
        self,
        profile: SimProfileEntry,
        tags: tuple[bytes, ...] = PROFILE_INFO_DEFAULT_TAGS,
    ) -> bytes:
        """One ProfileInfo with the requested data objects the Profile holds.

        DER keeps the SEQUENCE order of SGP.32 v1.3 §4.4 whatever order the tag
        list uses; a requested object the Profile lacks is omitted (SGP.22
        v3.1 §5.7.15), and so is a tag the simulator keeps no data for.
        """
        wanted = set(tags)
        nickname = str(profile.nickname or "").strip() or f"ICCID-{profile.iccid[-4:]}"
        provider = str(profile.service_provider or "").strip() or "YggdraSIM"
        profile_name = str(profile.profile_name or "").strip() or nickname
        fields: list[tuple[str, bytes]] = [
            ("5A", encode_iccid_ef(profile.iccid)),
            ("4F", bytes.fromhex(profile.aid)),
            ("9F70", b"\x01" if self._reported_profile_state(profile) == "enabled" else b"\x00"),
            ("90", nickname.encode("utf-8")),
            ("91", provider.encode("utf-8")),
            ("92", profile_name.encode("utf-8")),
            ("95", bytes([self._profile_class_value(profile)])),
        ]
        notification_info = self._encode_notification_configuration_info(profile)
        if notification_info is not None:
            fields.append(("B6", notification_info))
        # ecallIndication is OPTIONAL and read as FALSE when absent;
        # fallbackAttribute is DEFAULT FALSE, which DER never encodes.
        port = self._enabled_on_esim_port(profile)
        if port is not None:
            fields.append(("9F24", encode_der_integer(port)))
        if bool(profile.ecall_indication):
            fields.append(("9F7B", b"\xFF"))
        if bool(profile.fallback_attribute):
            fields.append(("9F26", b"\xFF"))
        if profile.fallback_allowed is not None:
            fields.append(("9F67", b"\xFF" if profile.fallback_allowed else b"\x00"))
        body = b"".join(
            tlv(tag, value) for tag, value in fields if bytes.fromhex(tag) in wanted
        )
        return tlv("E3", body)

    def _enabled_on_esim_port(self, profile: SimProfileEntry) -> int | None:
        """enabledOnEsimPort: the eSIM Port of an Enabled Profile under MEP, else absent (SGP.22 v3.1 §5.7.15).

        It is not one of the default ProfileInfo objects (those marked (*)), so it is
        returned when a tag list asks for '9F24'.
        """
        if esim_ports_in_use(self.state) is False or str(profile.state).strip().lower() != "enabled":
            return None
        return profile.esim_port

    def _reported_profile_state(self, profile: SimProfileEntry) -> str:
        """profileState; under MEP-B a Profile enabled on another port than the Command Port reports
        ``SimMepConfig.multi_profile_state``, the value SGP.22 v3.1 §5.7.15 leaves EUM specific."""
        state = str(profile.state).strip().lower()
        if (
            esim_ports_in_use(self.state)
            and self.state.lse_session.mode == 0x03
            and state == "enabled"
            and profile.esim_port != self.state.esim_port
        ):
            return str(self.state.mep.multi_profile_state)
        return state

    def _encode_notification_configuration_info(self, profile: SimProfileEntry) -> bytes | None:
        """notificationConfigurationInfo 'B6' content: one entry per address.

        SGP.22 v3.1 §5.5.3; each entry is 30 { 80 NotificationEvent, 81 UTF8String },
        the inverse of ``_parse_notification_configuration_info``.
        """
        configuration = profile.notification_configuration
        if not configuration:
            return None
        bits_by_address: dict[str, list[int]] = {}
        for bit, address in configuration:
            bits_by_address.setdefault(str(address), []).append(int(bit))
        return b"".join(
            tlv(
                "30",
                tlv("80", self._encode_named_bit_string(bits)) + tlv("81", address.encode("utf-8")),
            )
            for address, bits in bits_by_address.items()
        )

    def _issue_card_challenge(self) -> bytes:
        # SGP.22 v3.1 §5.7.7 (p.330): every RSP Session gets a new random euiccChallenge.
        challenge = os.urandom(16)
        self.state.sgp_session.card_challenge = challenge
        return challenge

    def _build_euicc_info1_response(self) -> bytes:
        self._ensure_metadata_defaults()
        pkids = self._configured_ci_pkids()
        value = tlv("82", bytes(self.state.euicc_info.info1_svn))
        if len(pkids) > 0:
            value += tlv("A9", b"".join(tlv("04", pkid) for pkid in pkids))
            value += tlv("AA", b"".join(tlv("04", pkid) for pkid in pkids))
        return tlv("BF20", value)

    def _build_euicc_info2_response(self) -> bytes:
        self._ensure_metadata_defaults()
        info = self.state.euicc_info
        pkids = self._configured_ci_pkids()
        ext_card_resources = tlv("81", self._encode_uint(self._dynamic_installed_apps_count()))
        ext_card_resources += tlv("82", self._encode_uint(self._dynamic_free_nvm()))
        ext_card_resources += tlv("83", self._encode_uint(self._dynamic_free_ram()))

        iot_specific_info = b"".join(
            tlv("04", bytes(version))
            for version in info.iot_specific_info.iot_versions
            if len(bytes(version)) > 0
        )
        if len(iot_specific_info) > 0:
            iot_specific_info = tlv("A0", iot_specific_info)
        if info.iot_specific_info.ecall_supported:
            iot_specific_info += tlv("81", b"")
        if info.iot_specific_info.fallback_supported:
            iot_specific_info += tlv("82", b"")

        value = tlv("81", bytes(info.profile_version))
        value += tlv("82", bytes(info.svn))
        value += tlv("83", bytes(info.firmware_version))
        value += tlv("84", ext_card_resources)
        value += tlv("85", self._encode_named_bit_string(info.uicc_capability_bits))
        value += tlv("86", bytes(info.ts102241_version))
        value += tlv("87", bytes(info.globalplatform_version))
        value += tlv("88", self._encode_named_bit_string(info.rsp_capability_bits))
        value += tlv("A9", b"".join(tlv("04", pkid) for pkid in pkids))
        value += tlv("AA", b"".join(tlv("04", pkid) for pkid in pkids))
        value += tlv("8B", bytes([int(info.euicc_category) & 0xFF]))
        value += tlv("99", self._encode_named_bit_string(info.forbidden_profile_policy_bits))
        value += tlv("04", bytes(info.pp_version))
        value += tlv("0C", str(info.sas_accreditation_number).encode("utf-8"))
        if len(info.additional_pp_versions) > 0:
            value += tlv("AF", b"".join(tlv("04", bytes(version)) for version in info.additional_pp_versions))
        value += tlv("90", bytes([int(info.ipa_mode) & 0xFF]))
        value += tlv("B4", iot_specific_info)
        return tlv("BF22", value)

    def _build_configured_data_response(self) -> bytes:
        self._ensure_metadata_defaults()
        configured = self.state.configured_data
        body = [tlv("80", self.state.default_dp_address.encode("utf-8"))]
        root_smds_address = str(configured.root_smds_address or "").strip()
        if len(root_smds_address) > 0:
            body.append(tlv("81", root_smds_address.encode("utf-8")))
        additional_root_smds = [
            str(address).strip()
            for address in configured.additional_root_smds_addresses
            if len(str(address).strip()) > 0
        ]
        # SGP.22 v3.1 §5.7.3 EuiccConfiguredDataResponse, AUTOMATIC TAGS:
        # additionalRootDsAddresses [2] is a SEQUENCE OF UTF8String, whose
        # elements keep the universal tag '0C'; ciList [4] is a SEQUENCE OF
        # SEQUENCE { ciPKId [0], ciName [1] }.
        if len(additional_root_smds) > 0:
            body.append(
                tlv(
                    "A2",
                    b"".join(tlv("0C", address.encode("utf-8")) for address in additional_root_smds),
                )
            )
        for pkid in self._configured_ci_pkids():
            body.append(tlv("83", pkid))
        ci_list = self._dedupe_byte_values(getattr(configured, "ci_list", []))
        if len(ci_list) > 0:
            names = self._ci_names_by_skid()
            body.append(
                tlv(
                    "A4",
                    b"".join(
                        tlv(
                            "30",
                            tlv("80", item) + tlv("81", names.get(item, item.hex().upper()).encode("utf-8")),
                        )
                        for item in ci_list
                    ),
                )
            )
        return tlv("BF3C", b"".join(body))

    def _ci_names_by_skid(self) -> dict[bytes, str]:
        """Readable names of the eSIM CA RootCAs the eUICC holds, keyed by subjectKeyIdentifier.

        The subject commonName, or the whole subject when it has none; a ciList
        entry without a held certificate is named by its identifier in hex.
        """
        names: dict[bytes, str] = {}
        for certificate_der in [*self.state.ci_certificates, self._ci_certificate_der]:
            if len(bytes(certificate_der or b"")) == 0:
                continue
            try:
                certificate = crypto_x509.load_der_x509_certificate(bytes(certificate_der))
            except ValueError:
                continue
            key_identifier = self._certificate_subject_key_identifier(certificate)
            if len(key_identifier) == 0:
                continue
            common_names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            names[key_identifier] = (
                str(common_names[0].value) if common_names else certificate.subject.rfc4514_string()
            )
        return names

    def _build_rat_response(self) -> bytes:
        # SGP.22 §5.7.16 ES10c.GetRAT returns a RulesAuthorisationTable
        # (SEQUENCE OF ProfilePolicyAuthorisationRule). An eUICC with no
        # configured PPR rules MUST still emit a well-formed empty SEQUENCE.
        # The simulated card currently ships with no PPRs, so the response
        # is a BF43 container holding one empty SEQUENCE (30 00).
        return tlv("BF43", bytes.fromhex("3000"))

    def _build_certs_response(self) -> bytes:
        # SGP.32 v1.3 GetCertsResponse: certs [0] SEQUENCE { eumCertificate [5]
        # Certificate, euiccCertificate [6] Certificate }; the implicit tags
        # replace the certificates' own SEQUENCE tags.
        self._ensure_metadata_defaults()
        body = b""
        eum_certificate_der = bytes(self.state.eum_certificate_der or b"")
        if len(eum_certificate_der) > 0:
            body += tlv("A5", read_tlv(eum_certificate_der, 0)[1])
        euicc_certificate_der = self._current_euicc_certificate_der()
        if len(euicc_certificate_der) > 0:
            body += tlv("A6", read_tlv(euicc_certificate_der, 0)[1])
        return tlv("BF56", tlv("A0", body))

    def _build_eim_configuration_response(self, request: bytes = b"") -> bytes:
        # SGP.32 v1.2 §5.9.18 GetEimConfigurationDataRequest body carries
        # an optional ``searchCriteria CHOICE { eimId [0] UTF8String }``.
        # When provided, only the matching entry is returned.
        self._ensure_metadata_defaults()
        target_eim_id = ""
        if len(request) > 0:
            try:
                _outer_tag, outer_value, _raw, _next = read_tlv(bytes(request), 0)
            except ValueError:
                outer_value = b""
            if len(outer_value) > 0:
                try:
                    inner_tag, inner_value, _raw_inner, _next_inner = read_tlv(outer_value, 0)
                except ValueError:
                    inner_tag = b""
                    inner_value = b""
                if inner_tag == b"\x80" and len(inner_value) > 0:
                    target_eim_id = self._normalize_eim_identifier(
                        self._decode_text_field(inner_value)
                    )
        entries = b""
        for entry in self.state.eim_entries:
            if len(target_eim_id) > 0:
                if self._normalize_eim_identifier(entry.eim_id) != target_eim_id:
                    continue
            body = tlv("80", str(entry.eim_id).encode("utf-8"))
            if len(str(entry.eim_fqdn or "").strip()) > 0:
                body += tlv("81", str(entry.eim_fqdn).encode("utf-8"))
            body += tlv("82", self._encode_uint(entry.eim_id_type))
            body += tlv("83", self._encode_uint(entry.counter_value))
            body += tlv("84", self._encode_uint(entry.association_token))
            body += tlv("87", self._encode_named_bit_string(entry.supported_protocol_bits))
            body += tlv("88", bytes(entry.euicc_ci_pkid))
            if entry.indirect_profile_download:
                body += tlv("89", b"")
            # SGP.32 v1.3 §2.11.1.1.2: each a CHOICE of SubjectPublicKeyInfo ('A0') or
            # Certificate ('A1'), however the entry holds it.
            if len(bytes(entry.eim_public_key_data or b"")) > 0:
                body += tlv("A5", encode_eim_key_choice(bytes(entry.eim_public_key_data)))
            if len(bytes(entry.trusted_tls_public_key_data or b"")) > 0:
                body += tlv("A6", encode_eim_key_choice(bytes(entry.trusted_tls_public_key_data)))
            entries += tlv("30", body)
        if len(entries) == 0:
            return tlv("BF55", b"")
        # SGP.32 v1.3 §5.9.18: GetEimConfigurationDataResponse ::= [85]
        # SEQUENCE { eimConfigurationDataList [0] SEQUENCE OF
        # EimConfigurationData } -- one 'A0' holding every entry, not
        # one 'A0' per entry.
        return tlv("BF55", tlv("A0", entries))

    def _ensure_metadata_defaults(self) -> None:
        configured = self.state.configured_data
        configured.allowed_ci_pkids = self._dedupe_byte_values(
            [bytes(self.state.root_ci_pkid)] + list(getattr(configured, "allowed_ci_pkids", []))
        )
        if len(configured.ci_list) == 0:
            configured.ci_list = [bytes(pkid) for pkid in configured.allowed_ci_pkids]
        else:
            configured.ci_list = self._dedupe_byte_values(getattr(configured, "ci_list", []))

        managed_default_entries = self._default_eim_entries()
        if len(self.state.eim_entries) == 1 and len(managed_default_entries) == 1:
            if self._is_builtin_default_eim_entry(self.state.eim_entries[0]):
                # Key material the identity file does not name stays as stored, so a card
                # rebuilt from its store answers GetEimConfigurationData unchanged instead
                # of minting a new certificate at every start.
                stored_entry = self.state.eim_entries[0]
                managed_entry = managed_default_entries[0]
                if len(bytes(managed_entry.eim_public_key_data or b"")) == 0:
                    managed_entry.eim_public_key_data = bytes(stored_entry.eim_public_key_data or b"")
                if len(bytes(managed_entry.trusted_tls_public_key_data or b"")) == 0:
                    managed_entry.trusted_tls_public_key_data = bytes(
                        stored_entry.trusted_tls_public_key_data or b""
                    )
                self.state.eim_entries = managed_default_entries

        self._ensure_default_certificate_chain()

        seeded_ids = {self._normalize_eim_identifier(seeded.eim_id) for seeded in managed_default_entries}
        for index, entry in enumerate(self.state.eim_entries, start=1):
            entry.euicc_ci_pkid = bytes(entry.euicc_ci_pkid or b"") or bytes(self.state.root_ci_pkid)
            if len(bytes(entry.eim_public_key_data or b"")) == 0:
                entry.eim_public_key_data = self._build_named_certificate(
                    f"Simulated eIM Signer {index}"
                )
            # trustedPublicKeyDataTls is OPTIONAL in EimConfigurationData (SGP.32 v1.3
            # §2.11.1.1.2, p.33): an eIM added without one keeps it absent. Only the eIM
            # the simulator seeds itself (built in or from its eIM identity) is given one.
            seeded = self._normalize_eim_identifier(entry.eim_id) in seeded_ids
            if len(bytes(entry.trusted_tls_public_key_data or b"")) == 0 and (
                seeded or self._is_builtin_default_eim_entry(entry)
            ):
                entry.trusted_tls_public_key_data = self._build_named_certificate(
                    f"Simulated eIM TLS {index}"
                )

    def _configured_ci_pkids(self) -> list[bytes]:
        configured = self.state.configured_data
        values = [bytes(self.state.root_ci_pkid)] + list(getattr(configured, "allowed_ci_pkids", []))
        return self._dedupe_byte_values(values)

    @staticmethod
    def _dedupe_byte_values(values: list[bytes]) -> list[bytes]:
        unique: list[bytes] = []
        seen: set[str] = set()
        for value in values:
            raw = bytes(value or b"")
            if len(raw) == 0:
                continue
            fingerprint = raw.hex().upper()
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            unique.append(raw)
        return unique

    @staticmethod
    def _encode_uint(value: int) -> bytes:
        normalized = max(0, int(value))
        length = max(1, (normalized.bit_length() + 7) // 8)
        return normalized.to_bytes(length, "big", signed=False)

    @staticmethod
    def _encode_named_bit_string(bits: list[int]) -> bytes:
        normalized = sorted({int(bit) for bit in bits if int(bit) >= 0})
        if len(normalized) == 0:
            return b"\x00"
        highest = normalized[-1]
        payload = bytearray((highest // 8) + 1)
        for bit in normalized:
            byte_index = bit // 8
            bit_offset = bit % 8
            payload[byte_index] |= 1 << (7 - bit_offset)
        total_bits = len(payload) * 8
        unused_bits = total_bits - (highest + 1)
        return bytes([unused_bits]) + bytes(payload)

    def _active_profile(self) -> SimProfileEntry | None:
        active_aid = str(self.state.active_profile_aid or "").strip().upper()
        if len(active_aid) > 0:
            for profile in self.state.profiles:
                if profile.aid.upper() == active_aid:
                    return profile
        for profile in self.state.profiles:
            if str(profile.state).strip().lower() == "enabled":
                return profile
        return None

    def _dynamic_installed_apps_count(self) -> int:
        base_count = max(0, int(self.state.euicc_info.ext_card_resources.system_apps_count))
        total = base_count + len(self.state.profiles)
        active_profile = self._active_profile()
        if active_profile is None or active_profile.profile_image is None:
            return total
        paths = {tuple(node.path) for node in active_profile.profile_image.nodes}
        if ("MF", "ADF.USIM") in paths:
            total += 1
        if ("MF", "ADF.ISIM") in paths:
            total += 1
        return total

    def _dynamic_profile_storage_bytes(self) -> int:
        total = 0
        for profile in self.state.profiles:
            if len(bytes(profile.upp_bytes or b"")) > 0:
                total += len(bytes(profile.upp_bytes))
                continue
            image = profile.profile_image
            if image is None:
                continue
            for node in image.nodes:
                total += len(bytes(node.data or b""))
                total += sum(len(bytes(record or b"")) for record in node.records)
        return total

    def _dynamic_free_nvm(self) -> int:
        baseline = max(0, int(self.state.euicc_info.ext_card_resources.free_nvm))
        used = self._dynamic_profile_storage_bytes() + (len(self.state.profiles) * 256)
        return max(0, baseline - used)

    def _dynamic_free_ram(self) -> int:
        baseline = max(0, int(self.state.euicc_info.ext_card_resources.free_ram))
        used = (len(self.state.notifications) * 96) + (len(self.state.profiles) * 32)
        if self.state.sgp_session.session_open:
            used += 128
        return max(0, baseline - used)

    def _build_named_certificate(self, common_name: str) -> bytes:
        return self._build_self_signed_certificate(common_name=common_name)

    def _interop_asset_path(self, *parts: str) -> Path:
        if len(parts) > 0 and parts[0] == "SCP11":
            target_path = ensure_seeded_workspace_file(tuple(parts), "SCP11", *parts[1:])
            return Path(target_path)
        return Path(__file__).resolve().parents[1].joinpath(*parts)

    def _load_builtin_interop_material(self) -> None:
        certificate_der = self._load_builtin_pem_certificate_der(
            self._interop_asset_path("SCP11", "ES9_TEST_CI_CA.pem")
        )
        private_key = self._load_builtin_ec_private_key(
            self._interop_asset_path(
                "SCP11",
                "SGP.26_test_Certs",
                "Valid Test Cases",
                "Variant O",
                "CI",
                "SK_CI_SIG_NIST.pem",
            )
        )
        if len(certificate_der) == 0 or private_key is None:
            return
        try:
            certificate = crypto_x509.load_der_x509_certificate(certificate_der)
        except Exception:
            return
        configured_root_ci = bytes(self.state.root_ci_pkid or b"")
        certificate_ski = self._certificate_subject_key_identifier(certificate)
        if len(configured_root_ci) > 0 and certificate_ski != configured_root_ci:
            return
        self._ci_certificate_der = certificate_der
        self._ci_private_key = private_key

    def _load_builtin_pem_certificate_der(self, path: Path) -> bytes:
        try:
            certificate = crypto_x509.load_pem_x509_certificate(
                read_secret_file_bytes(path, protect_plaintext_on_read=False)
            )
        except Exception:
            return b""
        return certificate.public_bytes(serialization.Encoding.DER)

    def _load_builtin_ec_private_key(self, path: Path) -> ec.EllipticCurvePrivateKey | None:
        try:
            loaded = serialization.load_pem_private_key(
                read_secret_file_bytes(path, protect_plaintext_on_read=False),
                password=None,
            )
        except Exception:
            return None
        if isinstance(loaded, ec.EllipticCurvePrivateKey) is False:
            return None
        return loaded

    @staticmethod
    def _certificate_subject_key_identifier(certificate: crypto_x509.Certificate) -> bytes:
        try:
            extension = certificate.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER)
        except Exception:
            return b""
        key_identifier = getattr(extension.value, "digest", None)
        if isinstance(key_identifier, bytes):
            return bytes(key_identifier)
        return b""

    @staticmethod
    def _authority_key_identifier_from_certificate(
        certificate: crypto_x509.Certificate,
    ) -> crypto_x509.AuthorityKeyIdentifier:
        try:
            ski = certificate.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER).value
            return crypto_x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski)
        except Exception:
            return crypto_x509.AuthorityKeyIdentifier.from_issuer_public_key(certificate.public_key())

    @staticmethod
    def _default_certificate_validity_window() -> tuple[datetime.datetime, datetime.datetime]:
        return (
            datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc),
            datetime.datetime(2039, 12, 31, 23, 59, 59, tzinfo=datetime.timezone.utc),
        )

    def _ensure_default_certificate_chain(self) -> None:
        if len(bytes(self.state.eum_certificate_der or b"")) == 0:
            generated_eum = self._build_default_eum_certificate()
            if len(generated_eum) > 0:
                self.state.eum_certificate_der = generated_eum
            else:
                self.state.eum_certificate_der = self._build_named_certificate("Simulated EUM")
        if self._euicc_certificate_needs_rebuild(bytes(self.state.euicc_certificate_der or b"")):
            generated_euicc = self._build_default_euicc_certificate()
            if len(generated_euicc) > 0:
                self.state.euicc_certificate_der = generated_euicc
            else:
                self.state.euicc_certificate_der = self._build_self_signed_certificate(
                    common_name="Simulated eUICC",
                    private_key=self._euicc_private_key,
                )

    def _build_default_eum_certificate(self) -> bytes:
        if self._ci_private_key is None or self._eum_private_key is None:
            return b""
        if len(self._ci_certificate_der) == 0:
            return b""
        try:
            root_certificate = crypto_x509.load_der_x509_certificate(self._ci_certificate_der)
        except Exception:
            return b""
        eid_prefix = str(self.state.eid or "").strip().upper()[:8]
        if len(eid_prefix) != 8:
            return b""
        not_before, not_after = self._default_certificate_validity_window()
        subject = crypto_x509.Name(
            [
                crypto_x509.NameAttribute(NameOID.COUNTRY_NAME, "ES"),
                crypto_x509.NameAttribute(NameOID.ORGANIZATION_NAME, "RSP Test EUM"),
                crypto_x509.NameAttribute(NameOID.COMMON_NAME, "EUM Test"),
            ]
        )
        builder = (
            crypto_x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(root_certificate.subject)
            .public_key(self._eum_private_key.public_key())
            .serial_number(crypto_x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                self._authority_key_identifier_from_certificate(root_certificate),
                critical=False,
            )
            .add_extension(
                crypto_x509.SubjectKeyIdentifier.from_public_key(self._eum_private_key.public_key()),
                critical=False,
            )
            .add_extension(
                crypto_x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(crypto_x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                crypto_x509.CertificatePolicies(
                    [
                        crypto_x509.PolicyInformation(
                            crypto_x509.ObjectIdentifier("2.23.146.1.2.1.2"),
                            None,
                        )
                    ]
                ),
                critical=True,
            )
            .add_extension(
                crypto_x509.NameConstraints(
                    permitted_subtrees=[
                        crypto_x509.DirectoryName(
                            crypto_x509.Name(
                                [
                                    crypto_x509.NameAttribute(NameOID.ORGANIZATION_NAME, "RSP Test EUM"),
                                    crypto_x509.NameAttribute(NameOID.SERIAL_NUMBER, eid_prefix),
                                ]
                            )
                        )
                    ],
                    excluded_subtrees=None,
                ),
                critical=True,
            )
            .add_extension(
                crypto_x509.SubjectAlternativeName(
                    [crypto_x509.RegisteredID(crypto_x509.ObjectIdentifier("2.999.5"))]
                ),
                critical=False,
            )
        )
        certificate = builder.sign(self._ci_private_key, hashes.SHA256())
        return certificate.public_bytes(serialization.Encoding.DER)

    def _build_default_euicc_certificate(self) -> bytes:
        if self._eum_private_key is None:
            return b""
        eum_certificate_der = bytes(self.state.eum_certificate_der or b"")
        if len(eum_certificate_der) == 0:
            eum_certificate_der = self._build_default_eum_certificate()
            if len(eum_certificate_der) == 0:
                return b""
            self.state.eum_certificate_der = eum_certificate_der
        try:
            eum_certificate = crypto_x509.load_der_x509_certificate(eum_certificate_der)
        except Exception:
            return b""
        eid_text = str(self.state.eid or "").strip().upper()
        if len(eid_text) == 0:
            return b""
        not_before, not_after = self._default_certificate_validity_window()
        subject = crypto_x509.Name(
            [
                crypto_x509.NameAttribute(NameOID.COUNTRY_NAME, "XX"),
                crypto_x509.NameAttribute(NameOID.ORGANIZATION_NAME, "RSP Test EUM"),
                crypto_x509.NameAttribute(NameOID.COMMON_NAME, "Test eUICC"),
                crypto_x509.NameAttribute(NameOID.SERIAL_NUMBER, eid_text),
            ]
        )
        builder = (
            crypto_x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(eum_certificate.subject)
            .public_key(self._euicc_private_key.public_key())
            .serial_number(crypto_x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                self._authority_key_identifier_from_certificate(eum_certificate),
                critical=False,
            )
            .add_extension(
                crypto_x509.SubjectKeyIdentifier.from_public_key(self._euicc_private_key.public_key()),
                critical=False,
            )
            .add_extension(
                crypto_x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(crypto_x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                crypto_x509.CertificatePolicies(
                    [
                        crypto_x509.PolicyInformation(
                            crypto_x509.ObjectIdentifier("2.23.146.1.2.1.1"),
                            None,
                        )
                    ]
                ),
                critical=True,
            )
        )
        certificate = builder.sign(self._eum_private_key, hashes.SHA256())
        return certificate.public_bytes(serialization.Encoding.DER)

    def _sync_profile_store(self) -> None:
        store_path = str(self.state.profile_store_path or "").strip()
        if len(store_path) == 0:
            return
        try:
            sync_profiles_to_store(store_path, self.state.profiles)
        except Exception:
            return

    def _current_eum_certificate_der(self) -> bytes:
        raw = bytes(self.state.eum_certificate_der or b"")
        if len(raw) > 0:
            return raw
        generated = self._build_default_eum_certificate()
        if len(generated) == 0:
            generated = self._build_named_certificate("Simulated EUM")
        self.state.eum_certificate_der = generated
        return generated

    def _current_euicc_certificate_der(self) -> bytes:
        raw = bytes(self.state.euicc_certificate_der or b"")
        if not self._euicc_certificate_needs_rebuild(raw):
            return raw
        generated = self._build_default_euicc_certificate()
        if len(generated) == 0:
            generated = self._build_self_signed_certificate(
                common_name="Simulated eUICC",
                private_key=self._euicc_private_key,
            )
        self.state.euicc_certificate_der = generated
        self._sync_euicc_store()
        return generated

    def _handle_authenticate_server(self, payload: bytes) -> tuple[bytes, int, int]:
        """ES10b.AuthenticateServer (SGP.22 v3.1 §5.7.13) in the order the clause lists its checks:
        noSession(4), certificate chain and role, serverSignature1, euiccChallengeMismatch(6),
        euiccCiPKIdToBeUsed ciPKUnknown(7). Any failure ends the RSP Session (p.336)."""
        parsed = self._parse_authenticate_server_request(payload)
        if parsed is None:
            return self._authenticate_error(127, b""), 0x90, 0x00
        transaction_id = bytes(parsed["transaction_id"])
        # TransactionId ::= OCTET STRING (SIZE(1..16)). A missing or damaged one is
        # transactionIdError(8) with an empty transactionId (p.339); SGP.22 v2 has no such code.
        if len(transaction_id) == 0 or len(transaction_id) > 16:
            return self._authenticate_error(8 if self._declares_rsp_v3() else 127, b""), 0x90, 0x00
        card_challenge = bytes(self.state.sgp_session.card_challenge)
        if len(card_challenge) == 0:
            return self._authenticate_error(4, transaction_id), 0x90, 0x00
        validation_error = self._validate_authenticate_server_request(parsed)
        if validation_error is not None:
            return self._authenticate_error(validation_error, transaction_id), 0x90, 0x00
        if bytes(parsed["euicc_challenge"]) != card_challenge:
            return self._authenticate_error(6, transaction_id), 0x90, 0x00
        # euiccCiPKIdToBeUsed names a Variant O chain, sessionContext.euiccCiPKIdToBeUsedV3 any
        # other; both empty or omitted is ciPKUnknown too (p.334-335).
        ci_pkid = bytes(parsed.get("root_ci_id", b"")) or bytes(parsed.get("root_ci_id_v3", b""))
        if len(ci_pkid) == 0 or ci_pkid not in self._configured_ci_pkids():
            return self._authenticate_error(7, transaction_id), 0x90, 0x00

        self.state.sgp_session = SimSgpSession(
            card_challenge=card_challenge,
            transaction_id=parsed["transaction_id"],
            server_address=parsed["server_address"],
            server_challenge=parsed["server_challenge"],
            authenticate_server_request=bytes(payload),
            smdp_certificate=bytes(parsed["server_certificate_der"]),
            smdp_other_certificates=list(parsed.get("other_certificates", [])),
            session_open=True,
            immediate_enable_granted=self._immediate_enable_granted(parsed),
        )
        euicc_signed1 = self._build_euicc_signed1(
            parsed["transaction_id"],
            parsed["server_address"],
            parsed["server_challenge"],
            parsed["ctx_params_raw"],
        )
        euicc_signature1 = self._raw_ecdsa_signature(self._euicc_private_key, euicc_signed1)
        self.state.sgp_session.euicc_signed1 = euicc_signed1
        self.state.sgp_session.euicc_signature1 = euicc_signature1

        response_ok = (
            euicc_signed1
            + tlv("5F37", euicc_signature1)
            + self._current_euicc_certificate_der()
            + self._current_eum_certificate_der()
        )
        response = tlv("BF38", tlv("A0", response_ok))
        self.state.sgp_session.authenticate_server_response = response
        return response, 0x90, 0x00

    def _immediate_enable_granted(self, parsed: dict[str, Any]) -> bool:
        """SGP.32 v1.2 §5.9.6: whether AuthenticateServer grants immediate enabling of the Profile.

        Only with immediate Profile enabling activated, the MatchingID missing in CtxParams1, and
        the OID of the RSP Server Certificate and the FQDN in serverSigned1 equal to the default
        SM-DP+ data stored for it (§3.4.4, §3.4.5). The FQDN is compared without case, as a DNS
        name is. Whatever the answer, AuthenticateServer goes on to euiccSigned1.
        """
        if self.state.immediate_enable_flag is not True:
            return False
        stored_oid = str(self.state.immediate_enable_smdp_oid or "").strip()
        stored_address = str(self.state.immediate_enable_smdp_address or "").strip()
        if len(stored_oid) == 0 or len(stored_address) == 0:
            return False
        if self._ctx_params1_carries_matching_id(bytes(parsed.get("ctx_params_raw", b"") or b"")):
            return False
        try:
            certificate = crypto_x509.load_der_x509_certificate(bytes(parsed["server_certificate_der"]))
        except (ValueError, KeyError):
            return False
        registered_ids = self._certificate_registered_ids(certificate)
        if len(registered_ids) == 0 or registered_ids[0] != stored_oid:
            return False
        return str(parsed.get("server_address", "") or "").strip().casefold() == stored_address.casefold()

    @staticmethod
    def _ctx_params1_carries_matching_id(ctx_params_raw: bytes) -> bool:
        """Whether ctxParamsForCommonAuthentication 'A0' holds matchingId '80' (SGP.22 v2.7 §5.7.13).

        A CtxParams1 that does not read counts as carrying one, so no grant follows from it.
        """
        try:
            tag_bytes, value, _raw, _next = read_tlv(ctx_params_raw, 0)
            if tag_bytes != b"\xA0":
                return True
            offset = 0
            while offset < len(value):
                member_tag, _member_value, _member_raw, offset = read_tlv(value, offset)
                if member_tag == b"\x80":
                    return True
        except ValueError:
            return True
        return False

    def _handle_prepare_download(self, payload: bytes) -> tuple[bytes, int, int]:
        """ES10b.PrepareDownload (SGP.22 v3.1 §5.7.5) in the order the clause lists its checks:
        noSession(4), CERT.DPpb.SIG, smdpSignature2, invalidTransactionId(5). Any failure ends
        the RSP Session (p.327)."""
        parsed = self._parse_prepare_download_request(payload)
        session = self.state.sgp_session
        # The error body carries the Transaction ID of the AuthenticateServerRequest (p.328).
        session_transaction_id = bytes(session.transaction_id) if session.session_open else b""
        if parsed is None:
            return self._prepare_download_error(127, session_transaction_id), 0x90, 0x00
        if session.session_open is False:
            return self._prepare_download_error(4, bytes(parsed["transaction_id"])), 0x90, 0x00
        validation_error = self._validate_prepare_download_request(parsed, session)
        if validation_error is not None:
            return self._prepare_download_error(validation_error, session_transaction_id), 0x90, 0x00
        if parsed["transaction_id"] != session.transaction_id:
            return self._prepare_download_error(5, session_transaction_id), 0x90, 0x00

        euicc_ot_private_key = ec.generate_private_key(ec.SECP256R1())
        euicc_otpk = euicc_ot_private_key.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        euicc_signed2_inner = tlv("80", session.transaction_id) + tlv("5F49", euicc_otpk)
        euicc_signed2 = tlv("30", euicc_signed2_inner)
        euicc_signature2 = self._raw_ecdsa_signature(
            self._euicc_private_key,
            euicc_signed2 + tlv("5F37", bytes(parsed["smdp_signature"])),
        )
        response = tlv("BF21", tlv("A0", euicc_signed2 + tlv("5F37", euicc_signature2)))

        session.prepare_download_request = bytes(payload)
        session.prepare_download_response = response
        session.prepare_download_done = True
        session.euicc_signed2 = euicc_signed2
        session.euicc_signature2 = euicc_signature2
        session.euicc_otpk = euicc_otpk
        session.euicc_ot_private_key = euicc_ot_private_key
        session.smdp_certificate = bytes(parsed["smdp_certificate_der"])
        return response, 0x90, 0x00

    def _handle_bpp_bootstrap(self, payload: bytes) -> tuple[bytes, int, int]:
        session = self.state.sgp_session
        session.install_command_id = self.BPP_COMMAND_IDS["bf23"]
        # SGP.22 v3.1 §5.7.6: without an RSP Session, or on a TLV the BPP structure does not
        # expect, the answer is status word '6A 88' and no Profile Installation Result.
        if session.prepare_download_done is False:
            return b"", 0x6A, 0x88

        bf23_raw = self._extract_bf23_bootstrap(payload)
        if len(bf23_raw) == 0:
            return b"", 0x6A, 0x88
        bf23_info = self._parse_bf23(bf23_raw)
        if bf23_info is None:
            return self._install_failure("bf23", 7), 0x90, 0x00
        # SGP.22 v3.1 §2.5.6 ErrorReason: invalidTransactionId(3), unsupportedCrtValues(4),
        # unsupportedRemoteOperationType(5), invalidSignature(2).
        if bf23_info["transaction_id"] != session.transaction_id:
            return self._install_failure("bf23", 3), 0x90, 0x00
        if bf23_info["remote_op_id"] != 1:
            return self._install_failure("bf23", 5), 0x90, 0x00
        key_type = bytes(bf23_info["control_ref_template"].get("keyType", b""))
        key_len = bytes(bf23_info["control_ref_template"].get("keyLen", b""))
        host_id = bytes(bf23_info["control_ref_template"].get("hostId", b""))
        smdp_otpk = bytes(bf23_info["smdp_otpk"])
        smdp_sign = bytes(bf23_info["smdp_sign"])
        if key_type != b"\x88" or key_len != b"\x10":
            return self._install_failure("bf23", 4), 0x90, 0x00
        if len(host_id) == 0 or len(host_id) > 16:
            return self._install_failure("bf23", 4), 0x90, 0x00
        if len(smdp_otpk) == 0 or len(smdp_sign) != 64:
            return self._install_failure("bf23", 7), 0x90, 0x00
        if self._verify_bf23_signature(bf23_info, session) is False:
            return self._install_failure("bf23", 2), 0x90, 0x00

        try:
            smdp_public_key = ec.EllipticCurvePublicKey.from_encoded_point(
                session.euicc_ot_private_key.curve,
                smdp_otpk,
            )
            shared_secret = session.euicc_ot_private_key.exchange(ec.ECDH(), smdp_public_key)
            session.bpp_bsp = BspInstance.from_kdf(
                shared_secret=shared_secret,
                key_type=key_type[0],
                key_length=key_len[0],
                host_id=host_id,
                eid=bytes.fromhex(self.state.eid),
            )
        except Exception:
            return self._install_failure("bf23", 8), 0x90, 0x00

        session.pending_bpp_segments = [bytes(payload)]
        session.bpp_section = ""
        session.bpp_section_remaining = -1
        session.bpp_configure_isdp_request = b""
        session.bpp_store_metadata_request = b""
        session.bpp_store_metadata = {}
        session.bpp_replace_session_keys_request = b""
        session.bpp_unprotected_profile = b""
        return b"", 0x90, 0x00

    def _extract_bf23_bootstrap(self, payload: bytes) -> bytes:
        raw = bytes(payload or b"")
        if len(raw) == 0:
            return b""
        try:
            nested = find_first_tlv(raw, "BF23")
            if len(nested) > 0:
                return nested
        except Exception:
            pass
        try:
            tag, _, header_length, _ = read_tlv_header(raw, 0)
        except Exception:
            return b""
        if tag != bytes.fromhex("BF36"):
            return b""
        truncated_value = raw[header_length:]
        try:
            child_tag, _, child_raw, _ = read_tlv(truncated_value, 0)
        except Exception:
            return b""
        if child_tag != bytes.fromhex("BF23"):
            return b""
        return child_raw

    def _handle_bpp_segment(self, payload: bytes) -> tuple[bytes, int, int]:
        session = self.state.sgp_session
        if session.prepare_download_done is False or session.bpp_bsp is None:
            return b"", 0x6A, 0x88
        append_bounded(session.pending_bpp_segments, bytes(payload))

        kind, section, members, declared_length = self._classify_bpp_segment(payload)
        if kind == "header":
            session.bpp_section = section
            session.bpp_section_remaining = declared_length
            session.install_command_id = self.BPP_COMMAND_IDS.get(section, session.install_command_id)
            return b"", 0x90, 0x00
        if kind == "container":
            session.bpp_section = section
            session.bpp_section_remaining = declared_length
            return self._process_bpp_members(section, members)
        if kind == "member":
            return self._process_bpp_members(section, members)
        return b"", 0x6A, 0x88

    def _classify_bpp_segment(self, payload: bytes) -> tuple[str, str, list[bytes], int]:
        raw = bytes(payload)
        try:
            tag, value, _, end = read_tlv(raw, 0)
            if end == len(raw):
                if tag in (b"\xA0", b"\xA1", b"\xA2", b"\xA3"):
                    return "container", self._section_from_container_tag(tag), self._split_tlv_sequence(value), len(value)
                if tag in (b"\x86", b"\x87", b"\x88"):
                    return "member", self._section_from_member_tag(tag), [raw], len(raw)
        except Exception:
            pass

        try:
            tag, length, header_length, _ = read_tlv_header(raw, 0)
            if tag in (b"\xA1", b"\xA2", b"\xA3") and header_length == len(raw):
                return "header", self._section_from_container_tag(tag), [], int(length)
        except Exception:
            pass
        return "", "", [], 0

    def _process_bpp_members(self, section: str, members: list[bytes]) -> tuple[bytes, int, int]:
        session = self.state.sgp_session
        command_id = self.BPP_COMMAND_IDS.get(section, session.install_command_id)
        session.install_command_id = command_id
        if len(members) == 0:
            return b"", 0x90, 0x00

        try:
            if section == "a0":
                plaintext = session.bpp_bsp.demac_and_decrypt(members)
                self._validate_configure_isdp_request(plaintext)
                session.bpp_configure_isdp_request = plaintext
                self._consume_bpp_section_bytes(members)
                return b"", 0x90, 0x00
            if section == "a1":
                plaintext = session.bpp_bsp.demac_only(members)
                session.bpp_store_metadata_request = plaintext
                session.bpp_store_metadata = self._parse_store_metadata_request(plaintext)
                self._consume_bpp_section_bytes(members)
                return b"", 0x90, 0x00
            if section == "a2":
                plaintext = session.bpp_bsp.demac_and_decrypt(members)
                session.bpp_replace_session_keys_request = plaintext
                replacement = self._parse_replace_session_keys_request(plaintext)
                session.bpp_bsp = BspInstance(
                    replacement["ppkEnc"],
                    replacement["ppkCmac"],
                    replacement["initialMacChainingValue"],
                )
                self._consume_bpp_section_bytes(members)
                return b"", 0x90, 0x00
            if section == "a3":
                plaintext = session.bpp_bsp.demac_and_decrypt(members)
                session.bpp_unprotected_profile += plaintext
                self._consume_bpp_section_bytes(members)
                if self._is_final_a3_chunk(plaintext):
                    profile = self._create_installed_profile_from_bpp()
                    return self._deliver_installation_result(success=True, profile=profile), 0x90, 0x00
                return b"", 0x90, 0x00
        except BppProfileInterpretationError:
            # SGP.22 v3.1 §2.5.6.1 Table 4b (p.54): invalid-request-format(5) is
            # installFailedDueToPEProcessingError(12).
            return self._install_failure(
                section,
                12,
                ppi_response=self.PPI_RESPONSE_INVALID_REQUEST_FORMAT,
            ), 0x90, 0x00
        except BppDuplicateIccidError:
            return self._install_failure(section, 9), 0x90, 0x00
        except BppIccidMismatchError:
            return self._install_failure(section, 13), 0x90, 0x00
        except BspCryptoError:
            return self._install_failure(section, 8), 0x90, 0x00
        except ValueError:
            return self._install_failure(section, 7), 0x90, 0x00
        except Exception:
            return self._install_failure(section, 8), 0x90, 0x00
        return self._install_failure(section, 7), 0x90, 0x00

    def _consume_bpp_section_bytes(self, members: list[bytes]) -> None:
        session = self.state.sgp_session
        if session.bpp_section_remaining < 0:
            return
        session.bpp_section_remaining -= sum(len(member) for member in members)
        if session.bpp_section_remaining < 0:
            # SGP.22 v3.1 §2.5.5 (p.50): a section's members follow its tag and length, so a
            # member that runs past the declared length is outside the BPP structure.
            raise ValueError("BPP members run past the declared section length.")

    def _is_final_a3_chunk(self, plaintext: bytes) -> bool:
        session = self.state.sgp_session
        if session.bpp_section == "a3" and session.bpp_section_remaining == 0:
            return True
        if session.bpp_section == "a3" and session.bpp_section_remaining > 0:
            return False
        # Without a declared section length a short segment ends the profile. A full segment
        # carries 1007 bytes (SGP.22 v3.1 §2.5.3 Protected Profile Package, NOTE); a sender
        # that fills 1008 is still read.
        full_segment = int(getattr(session.bpp_bsp, "max_encrypted_payload_size", 0) or 0)
        if session.bpp_section_remaining < 0 and full_segment > 0 and len(plaintext) < full_segment:
            return True
        return False

    def _build_notification_list_response(self, payload: bytes = b"") -> bytes:
        try:
            selected_operations = self._extract_notification_filter(payload)
        except ValueError:
            return tlv("BF28", tlv("81", encode_der_integer(127)))
        selected: list[bytes] = []
        for notification in self.state.notifications:
            operation = int(notification.operation or 0)
            if (
                selected_operations is not None
                and operation not in selected_operations
            ):
                continue
            selected.append(
                self._notification_metadata_tlv(
                    seq_number=notification.seq_number,
                    operation=operation,
                    iccid=notification.iccid,
                    notification_address=notification.address,
                )
            )
        if len(selected) == 0:
            return tlv("BF28", tlv("A0", b""))
        return tlv("BF28", tlv("A0", b"".join(selected)))

    @staticmethod
    def _extract_notification_filter(payload: bytes) -> frozenset[int] | None:
        """Decode the optional BF28/81 NotificationEvent filter.

        ``NotificationEvent`` is an implicitly tagged ASN.1 BIT STRING,
        so its first value octet is the unused-bit count rather than an
        operation enum.  ``None`` means the optional filter was absent;
        an empty set means the caller supplied a valid filter with no
        event bits selected.
        """

        body = bytes(payload or b"")
        # Preserve the helper's no-argument behavior for internal callers;
        # a real APDU request still arrives as the complete ``BF2800`` TLV.
        if len(body) == 0:
            return None
        try:
            root_tag, inner, _, root_end = read_tlv(body, 0)
        except ValueError as exc:
            raise ValueError("Malformed ListNotificationRequest.") from exc
        if root_tag != bytes.fromhex("BF28") or root_end != len(body):
            raise ValueError("Expected exactly one BF28 ListNotificationRequest.")
        if len(inner) == 0:
            return None
        try:
            filter_tag, filter_value, _, filter_end = read_tlv(inner, 0)
        except ValueError as exc:
            raise ValueError("Malformed NotificationEvent filter.") from exc
        if filter_tag != b"\x81" or filter_end != len(inner):
            raise ValueError(
                "ListNotificationRequest accepts only one optional 81 filter."
            )
        return SgpLogic._decode_notification_event_filter(filter_value)

    @staticmethod
    def _decode_notification_event_filter(value: bytes) -> frozenset[int]:
        raw = bytes(value or b"")
        if len(raw) == 0:
            raise ValueError("NotificationEvent BIT STRING has no unused-bit octet.")
        unused_bits = raw[0]
        event_bytes = raw[1:]
        if unused_bits > 7:
            raise ValueError("NotificationEvent unused-bit count must be 0..7.")
        if len(event_bytes) == 0:
            if unused_bits != 0:
                raise ValueError(
                    "Empty NotificationEvent BIT STRING must have zero unused bits."
                )
            return frozenset()
        if unused_bits and event_bytes[-1] & ((1 << unused_bits) - 1):
            raise ValueError("NotificationEvent contains non-zero padding bits.")

        operation_for_bit = {
            0: SgpLogic.NOTIF_INSTALL,
            1: SgpLogic.NOTIF_ENABLE,
            2: SgpLogic.NOTIF_DISABLE,
            3: SgpLogic.NOTIF_DELETE,
        }
        selected: set[int] = set()
        significant_bit_count = (len(event_bytes) * 8) - unused_bits
        for bit_index in range(significant_bit_count):
            byte_value = event_bytes[bit_index // 8]
            if byte_value & (0x80 >> (bit_index % 8)):
                operation = operation_for_bit.get(bit_index)
                if operation is not None:
                    selected.add(operation)
        return frozenset(selected)

    @staticmethod
    def _encode_notification_event(operation: int) -> bytes:
        """Encode one internal lifecycle enum as NotificationEvent content."""

        try:
            bit_index = SgpLogic.NOTIFICATION_EVENT_BITS[int(operation)]
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(
                f"Unsupported notification operation: {operation!r}"
            ) from exc
        return bytes((7 - bit_index, 0x80 >> bit_index))

    @staticmethod
    def _empty_notification_list() -> bytes:
        # SGP.32 v1.2 §5.9.11 / SGP.22 v3.1 §5.7.10: an empty result is the notificationList
        # alternative ('A0') with no element, never a bare BF2B.
        return tlv("BF2B", tlv("A0", b""))

    @staticmethod
    def _retrieve_notifications_error() -> bytes:
        return tlv("BF2B", tlv("81", encode_der_integer(127)))

    def _build_retrieve_notifications_list_response(self, payload: bytes) -> bytes:
        """Route one ES10b.RetrieveNotificationsList request (SGP.32 §5.9.11).

        ``searchCriteria`` is an untagged CHOICE in an AUTOMATIC TAGS module,
        so the alternative the eIM chose sits inside the explicit 'A0'
        wrapper. The unwrapped form is accepted as well, since IPAs in the
        field emit the bare alternative.
        """
        try:
            _, root_value, _, _ = read_tlv(payload, 0)
        except ValueError:
            return self._retrieve_notifications_error()
        if len(root_value) == 0:
            return self._build_notification_retrieve_all_response()
        criteria_tag, criteria_value = self._notification_search_criteria(root_value)
        if criteria_tag == b"\x82":
            return self._build_euicc_package_result_list_response()
        if criteria_tag == b"\x81":
            return self._build_notification_retrieve_by_event_response(criteria_value)
        return self._build_notification_retrieve_response(payload)

    @staticmethod
    def _notification_search_criteria(root_value: bytes) -> tuple[bytes, bytes]:
        """Return the chosen searchCriteria alternative as ``(tag, value)``."""
        try:
            first_tag, first_value, _, _ = read_tlv(root_value, 0)
        except ValueError:
            return b"", b""
        if first_tag != b"\xA0":
            return first_tag, first_value
        try:
            inner_tag, inner_value, _, _ = read_tlv(first_value, 0)
        except ValueError:
            return b"", b""
        return inner_tag, inner_value

    @staticmethod
    def _decode_notification_event_operations(value: bytes) -> set[int]:
        """Decode a NotificationEvent BIT STRING into lifecycle operations."""
        if len(value) < 2:
            return set()
        content = value[1:]
        significant_bits = (len(content) * 8) - int(value[0])
        operation_for_bit = {
            0: SgpLogic.NOTIF_INSTALL,
            1: SgpLogic.NOTIF_ENABLE,
            2: SgpLogic.NOTIF_DISABLE,
            3: SgpLogic.NOTIF_DELETE,
        }
        selected = set()
        for bit_index, operation in operation_for_bit.items():
            if bit_index >= significant_bits:
                continue
            if content[bit_index // 8] & (0x80 >> (bit_index % 8)):
                selected.add(operation)
        return selected

    def _build_notification_retrieve_by_event_response(self, event_value: bytes) -> bytes:
        """Return every stored Notification of the requested types.

        SGP.32 §2.11.1.2: a bit set in ``profileManagementOperation`` asks the
        eUICC for all Notifications corresponding to that type.
        """
        selected = self._decode_notification_event_operations(event_value)
        if len(selected) == 0:
            return self._empty_notification_list()
        payloads = [
            notification.payload
            for notification in self.state.notifications
            if int(notification.operation) in selected
        ]
        if len(payloads) == 0:
            return self._empty_notification_list()
        return tlv("BF2B", tlv("A0", b"".join(payloads)))

    def _build_notification_retrieve_all_response(self) -> bytes:
        if len(self.state.notifications) == 0:
            return self._empty_notification_list()
        return tlv(
            "BF2B",
            tlv("A0", b"".join(notification.payload for notification in self.state.notifications)),
        )

    def _build_notification_retrieve_response(self, payload: bytes) -> bytes:
        seq_number = self._extract_notification_seq(payload)
        if seq_number is None:
            return self._retrieve_notifications_error()
        for notification in self.state.notifications:
            if notification.seq_number == seq_number:
                return tlv("BF2B", tlv("A0", notification.payload))
        # SGP.32 §5.9.11: searchCriteria.seqNumber may also resolve a
        # stored eUICC Package Result. Fall through to the result list
        # so the IPA receives the matching ``A2`` body if it exists.
        for entry in self.state.euicc_package_results:
            if entry.seq_number == seq_number:
                return tlv("BF2B", tlv("A2", as_euicc_package_result(entry.payload)))
        return self._empty_notification_list()

    def _build_euicc_package_result_list_response(self) -> bytes:
        if len(self.state.euicc_package_results) == 0:
            return tlv("BF2B", tlv("A2", b""))
        # SGP.32 v1.3 p.43, p.134: euiccPackageResultList 'A2' is a SEQUENCE OF
        # EuiccPackageResult, the [81] CHOICE ('BF51', p.40). A result is stored as
        # its alternative ('A0' euiccPackageResultSigned), so each is wrapped here,
        # as LoadEuiccPackage answered it.
        body = b"".join(as_euicc_package_result(entry.payload) for entry in self.state.euicc_package_results)
        return tlv("BF2B", tlv("A2", body))

    # ------------------------------------------------------------------
    # SGP.32 §5.9.1 ES10b.LoadEuiccPackage / §2.11.1.1 EuiccPackageRequest
    # ------------------------------------------------------------------

    def _handle_load_euicc_package(self, payload: bytes) -> tuple[bytes, int, int]:
        """Verify and execute an ``EuiccPackageRequest`` (BF51).

        Verification ladder per SGP.32 v1.2 §5.9.1:

        1. Look up the targeted eIM by ``eimId``. Unknown eIM →
           ``euiccPackageErrorUnsigned``.
        2. Verify the ``5F37`` ECDSA r||s over
           ``euiccPackageSigned || associationToken``. Bad signature →
           ``euiccPackageErrorUnsigned``.
        3. Verify ``eidValue`` matches the eUICC's own EID. Mismatch →
           ``euiccPackageErrorSigned`` with ``invalidEid(3)``.
        4. Verify ``counterValue`` is strictly greater than the stored
           per-eIM counter and not above ``0x7FFFFF``. Replay or overflow
           → ``euiccPackageErrorSigned`` with ``replayError(4)`` or
           ``counterValueOutOfRange(6)``.
        5. Execute the inner ``psmoList`` / ``ecoList`` sequentially,
           emitting one ``EuiccResultData`` per element. Errors abort the
           remainder with ``processingTerminated``.
        6. Sign the result, persist into ``state.euicc_package_results``,
           and advance the per-eIM counter and the global notification /
           result sequence number.
        """

        try:
            envelope = decode_euicc_package_request(payload)
        except (EuiccPackageDecodeError, ValueError):
            # Malformed packages cannot identify the eIM. The IPA gets a
            # plain unsigned error result with no eimId so it can drop
            # the package without retrying.
            return (
                encode_euicc_package_error_unsigned(eim_id=""),
                0x90,
                0x00,
            )

        eim_entry = self._find_eim_entry(envelope.eim_id)
        if eim_entry is None or len(eim_entry.eim_public_key_data or b"") == 0:
            return (
                encode_euicc_package_error_unsigned(
                    eim_id=envelope.eim_id,
                    eim_transaction_id=envelope.eim_transaction_id,
                ),
                0x90,
                0x00,
            )

        association_token = max(0, int(eim_entry.association_token or 0))
        token_for_signature = association_token if association_token > 0 else 0
        signature_ok = verify_eim_signature(
            public_key_payload=bytes(eim_entry.eim_public_key_data),
            signed_blob=envelope.signed_blob,
            signature_rs=envelope.eim_signature,
            association_token=token_for_signature,
        )
        if signature_ok is False:
            include_token = association_token if association_token > 0 else None
            return (
                encode_euicc_package_error_unsigned(
                    eim_id=envelope.eim_id,
                    eim_transaction_id=envelope.eim_transaction_id,
                    association_token=include_token,
                ),
                0x90,
                0x00,
            )

        own_eid_bytes = self._eid_bytes()
        if len(envelope.eid_value) != 16 or envelope.eid_value != own_eid_bytes:
            return (
                self._sign_package_error(
                    envelope=envelope,
                    error_code=3,
                    association_token=token_for_signature,
                ),
                0x90,
                0x00,
            )

        if envelope.counter_value > self.EIM_COUNTER_MAX:
            return (
                self._sign_package_error(
                    envelope=envelope,
                    error_code=6,
                    association_token=token_for_signature,
                ),
                0x90,
                0x00,
            )
        if envelope.counter_value <= int(eim_entry.counter_value or 0):
            return (
                self._sign_package_error(
                    envelope=envelope,
                    error_code=4,
                    association_token=token_for_signature,
                ),
                0x90,
                0x00,
            )

        result_items = self._execute_euicc_package(envelope)
        seq_number = self._allocate_package_result_seq_number()
        outer_tlv, payload_tlv = encode_euicc_package_result_signed(
            eim_id=envelope.eim_id,
            counter_value=envelope.counter_value,
            seq_number=seq_number,
            euicc_results=result_items,
            eim_transaction_id=envelope.eim_transaction_id,
            private_key=self._euicc_private_key,
            association_token=token_for_signature,
        )

        eim_entry.counter_value = int(envelope.counter_value)
        result_entry = SimEuiccPackageResultEntry(
            seq_number=seq_number,
            eim_id=envelope.eim_id,
            counter_value=int(envelope.counter_value),
            eim_transaction_id=bytes(envelope.eim_transaction_id),
            payload=bytes(payload_tlv),
        )
        # Kept until ES10b.RemoveNotificationFromList ('BF30') acknowledges them; bounded because
        # an IPA that never acknowledges would otherwise grow the process-wide card state.
        append_bounded(self.state.euicc_package_results, result_entry)
        self.state.last_euicc_package_result = result_entry
        self._sync_euicc_store()
        return outer_tlv, 0x90, 0x00

    def _sign_package_error(
        self,
        *,
        envelope,
        error_code: int,
        association_token: int,
    ) -> bytes:
        return encode_euicc_package_error_signed(
            eim_id=envelope.eim_id,
            counter_value=envelope.counter_value,
            error_code=error_code,
            eim_transaction_id=envelope.eim_transaction_id,
            private_key=self._euicc_private_key,
            association_token=association_token,
        )

    def _allocate_package_result_seq_number(self) -> int:
        seq_number = int(self.state.next_notification_seq or 1)
        if seq_number < 1:
            seq_number = 1
        self.state.next_notification_seq = seq_number + 1
        return seq_number

    def _eid_bytes(self) -> bytes:
        eid_text = str(self.state.eid or "").strip().upper()
        try:
            raw = bytes.fromhex(eid_text)
        except ValueError:
            raw = b""
        return raw

    def _find_eim_entry(self, eim_id: str) -> SimEimEntry | None:
        normalized = self._normalize_eim_identifier(eim_id)
        if len(normalized) == 0:
            return None
        for entry in self.state.eim_entries:
            if self._normalize_eim_identifier(entry.eim_id) == normalized:
                return entry
        return None

    def _execute_euicc_package(self, envelope) -> list[bytes]:
        """Run ``Psmo`` / ``Eco`` items sequentially per §5.9.1.

        On the first per-element failure the eUICC stops processing and
        appends a final ``processingTerminated`` ``EuiccResultData`` so
        the eIM can correlate. Each element-level helper returns the
        already-encoded ``EuiccResultData`` TLV (e.g. ``83 01 00`` for
        an ``ok`` enable).

        The package-level constraints from §2.11.1.1 are enforced before
        execution begins:

        - ``At most one enable command SHALL occur in an eUICC Package.``
        - ``At most one disable command SHALL occur in an eUICC Package.``
        - ``A listProfileInfo command SHALL NOT occur after an enable,
          disable or delete command.`` Violation -> the matching
          ``listProfileInfoResult`` element is emitted with
          ``profileChangeOngoing(11)`` and the package is aborted with
          ``processingTerminated``.
        """

        results: list[bytes] = []
        items: list[tuple[str, bytes]] = []
        if envelope.has_psmo_list:
            for raw in envelope.psmo_items:
                items.append(("psmo", raw))
        else:
            for raw in envelope.eco_items:
                items.append(("eco", raw))

        if envelope.has_psmo_list:
            constraint_result = self._psmo_package_constraint_violation(items)
            if constraint_result is not None:
                violation_tlv, abort = constraint_result
                if violation_tlv is not None:
                    results.append(violation_tlv)
                if abort is True:
                    results.append(self._processing_terminated(2))
                    return results

        enable_or_disable_or_delete_seen = False
        for kind, raw in items:
            if command_readable(kind, raw) is False:
                # SGP.32 v1.3 §5.9.1 (p.124): "If a PSMO or an eCO in the eUICC
                # Package is unknown or unsupported, or the command data cannot
                # be interpreted, the error code SHALL be unknownOrDamagedCommand."
                results.append(self._processing_terminated(2))
                return results
            if kind == "psmo":
                tag_bytes = self._peek_psmo_tag(raw)
                if (
                    tag_bytes == bytes.fromhex("BF2D")
                    and enable_or_disable_or_delete_seen is True
                ):
                    # listProfileInfoResult [45] BF2D with
                    # ProfileInfoListError ::= INTEGER {profileChangeOngoing(11)}.
                    results.append(
                        self._profile_info_list_error(PROFILE_INFO_LIST_CHANGE_ONGOING)
                    )
                    results.append(self._processing_terminated(2))
                    return results
                if tag_bytes in (b"\xA3", b"\xA4", b"\xA5"):
                    enable_or_disable_or_delete_seen = True
            try:
                if kind == "psmo":
                    result_tlv = self._execute_psmo(raw)
                else:
                    result_tlv = self._execute_eco(raw)
            except Exception:
                # SGP.32 §5.9.1: when execution of a PSMO/eCO fails the
                # eUICC SHALL terminate processing of the remainder and
                # emit a final ``processingTerminated`` element. The
                # 2 ``unknownOrDamagedCommand`` value matches the spec
                # description for malformed inner data.
                results.append(self._processing_terminated(2))
                return results
            results.append(result_tlv)
            # SGP.32 v1.3 §5.9.1: after a processingTerminated result the
            # remaining command sequence is not executed. No other
            # EuiccResultData alternative is a universal INTEGER ('02').
            if result_tlv[:1] == b"\x02":
                return results
        if envelope.list_damaged:
            # The list broke off in an item whose length runs past it; the
            # items before it ran, and the damaged one ends the sequence.
            results.append(self._processing_terminated(2))
        return results

    @staticmethod
    def _peek_psmo_tag(raw: bytes) -> bytes:
        try:
            tag_bytes, _value, _raw_tlv, _next = read_tlv(bytes(raw or b""), 0)
        except ValueError:
            return b""
        return tag_bytes

    def _psmo_package_constraint_violation(
        self,
        items: list[tuple[str, bytes]],
    ) -> tuple[bytes | None, bool] | None:
        """Return ``(violation_tlv, abort)`` if the PSMO list breaks the
        ``at most one enable`` / ``at most one disable`` rule. ``abort``
        signals that processing must terminate without running the rest
        of the package.
        """

        enable_count = 0
        disable_count = 0
        for kind, raw in items:
            if kind != "psmo":
                continue
            tag_bytes = self._peek_psmo_tag(raw)
            if tag_bytes == b"\xA3":
                enable_count += 1
            elif tag_bytes == b"\xA4":
                disable_count += 1
        if enable_count > 1:
            # commandError(7) is the closest defined value for an
            # over-count enable in EnableProfileResult.
            return (tlv(b"\x83", encode_der_integer(127)), True)
        if disable_count > 1:
            return (tlv(b"\x84", encode_der_integer(127)), True)
        return None

    @staticmethod
    def _processing_terminated(code: int) -> bytes:
        # processingTerminated INTEGER (CHOICE alternative without an
        # explicit context tag). Per §2.11.2.1 the documented values are
        # 1 resultSizeOverflow, 2 unknownOrDamagedCommand, 3 interruption,
        # 127 undefinedError. Encoded as a primitive INTEGER (tag 02).
        return tlv(b"\x02", encode_der_integer(int(code) & 0xFF))

    # -- PSMO ----------------------------------------------------------

    def _execute_psmo(self, raw: bytes) -> bytes:
        try:
            tag_bytes, body, _raw_tlv, _next = read_tlv(raw, 0)
        except ValueError:
            return self._processing_terminated(2)

        if tag_bytes == b"\xA3":
            return self._psmo_enable(body)
        if tag_bytes == b"\xA4":
            return self._psmo_disable(body)
        if tag_bytes == b"\xA5":
            return self._psmo_delete(body)
        if tag_bytes == bytes.fromhex("BF2D"):
            return self._psmo_list_profile_info(_raw_tlv)
        if tag_bytes == b"\xA6":
            return tlv(b"\xA6", b"")
        if tag_bytes == b"\xA7":
            return self._psmo_configure_immediate_enable(body)
        if tag_bytes == b"\xA8":
            return self._psmo_set_fallback_attribute(body)
        if tag_bytes == b"\xA9":
            return self._psmo_unset_fallback_attribute()
        if tag_bytes == bytes.fromhex("BF65"):
            return self._psmo_set_default_dp_address(body)
        return self._processing_terminated(2)

    def _psmo_enable(self, body: bytes) -> bytes:
        profile = self._resolve_profile_reference(body)
        if profile is None:
            return tlv(b"\x83", encode_der_integer(1))  # iccidOrAidNotFound
        # SGP.32 §2.11.1.1: enable SEQUENCE { iccid [APPLICATION 26] Iccid,
        # rollbackFlag NULL OPTIONAL }. The tag on iccid suppresses automatic
        # tagging for the list (X.680 §12.3), so rollbackFlag is a universal
        # NULL '05'. An eIM that emitted the auto-tagged '81' is still honoured.
        rollback_requested = self._enable_rollback_requested(body)
        if str(profile.state).strip().lower() != "disabled":
            # SGP.32 v1.2 EnableProfileResult profileNotInDisabledState(2) (p.39). Outside
            # conformance_strict an already Enabled Profile answers ok(0), as cards seen in
            # the field do.
            if str(profile.state).strip().lower() != "enabled" or self.state.conformance_strict:
                return tlv(b"\x83", encode_der_integer(2))
            return tlv(b"\x83", encode_der_integer(0))
        previous_enabled_aid = ""
        implicitly_disabled: list[SimProfileEntry] = []
        for current in self.state.profiles:
            if current is profile:
                current.state = "enabled"
            elif current.state == "enabled":
                if len(previous_enabled_aid) == 0:
                    previous_enabled_aid = str(current.aid or "")
                current.state = "disabled"
                implicitly_disabled.append(current)
            current.rollback_armed = False
        if rollback_requested is True:
            profile.rollback_armed = True
            self.state.previous_enabled_aid = previous_enabled_aid
        else:
            self.state.previous_enabled_aid = ""
        self.state.active_profile_aid = profile.aid
        rebuild_runtime_filesystem(self.state)
        self._sync_profile_store()
        # SGP.22 v3.1 §5.7.16, applied to the SGP.32 enable PSMO: the formerly Enabled Profile
        # raises its configured Notifications too (SGP.33-3 §5.2.1 #03 / #04 expect both).
        for disabled_profile in implicitly_disabled:
            self._enqueue_notification(operation=self.NOTIF_DISABLE, profile=disabled_profile)
        self._enqueue_notification(operation=self.NOTIF_ENABLE, profile=profile)
        return tlv(b"\x83", encode_der_integer(0))

    @staticmethod
    def _enable_rollback_requested(body: bytes) -> bool:
        offset = 0
        while offset < len(body):
            try:
                tag_bytes, _value, _raw, next_offset = read_tlv(bytes(body), offset)
            except ValueError:
                return False
            if tag_bytes in (b"\x05", b"\x81"):
                return True
            offset = next_offset
        return False

    def _psmo_disable(self, body: bytes) -> bytes:
        profile = self._resolve_profile_reference(body)
        if profile is None:
            return tlv(b"\x84", encode_der_integer(1))
        if str(profile.state).strip().lower() != "enabled":
            return tlv(b"\x84", encode_der_integer(2))
        profile.state = "disabled"
        if self.state.active_profile_aid.upper() == profile.aid.upper():
            self.state.active_profile_aid = ""
        rebuild_runtime_filesystem(self.state)
        self._sync_profile_store()
        self._enqueue_notification(operation=self.NOTIF_DISABLE, profile=profile)
        return tlv(b"\x84", encode_der_integer(0))

    def _psmo_delete(self, body: bytes) -> bytes:
        profile = self._resolve_profile_reference(body)
        if profile is None:
            return tlv(b"\x85", encode_der_integer(1))
        if str(profile.state).strip().lower() not in ("disabled", "deleted"):
            return tlv(b"\x85", encode_der_integer(2))
        self._enqueue_notification(operation=self.NOTIF_DELETE, profile=profile)
        if self.state.active_profile_aid.upper() == profile.aid.upper():
            self.state.active_profile_aid = ""
        self.state.profiles = [
            current for current in self.state.profiles if current.aid.upper() != profile.aid.upper()
        ]
        rebuild_runtime_filesystem(self.state)
        self._sync_profile_store()
        return tlv(b"\x85", encode_der_integer(0))

    def _psmo_list_profile_info(self, request: bytes) -> bytes:
        # listProfileInfo [45] ProfileInfoListRequest is processed as ES10b
        # GetProfilesInfo (SGP.32 v1.3 §2.11.1.1.3, §5.9.14) with its own
        # default list; listProfileInfoResult [45] carries the same response.
        return self._handle_get_profiles_info(request, PSMO_PROFILE_INFO_DEFAULT_TAGS)

    def _psmo_configure_immediate_enable(self, body: bytes) -> bytes:
        # SGP.32 §2.11.1.1 configureImmediateEnable [7] SEQUENCE {
        #     immediateEnableFlag [0] NULL OPTIONAL,
        #     defaultSmdpOid [1] OBJECT IDENTIFIER OPTIONAL,
        #     defaultSmdpAddress [2] UTF8String OPTIONAL
        # }
        # ConfigureImmediateEnableResult is INTEGER tagged [7] -> primitive 0x87.
        new_flag: bool | None = None
        new_oid: str | None = None
        new_address: str | None = None
        offset = 0
        while offset < len(body):
            try:
                tag_bytes, value, _raw, next_offset = read_tlv(bytes(body), offset)
            except ValueError:
                return tlv(b"\x87", encode_der_integer(7))  # commandError
            if tag_bytes == b"\x80":
                new_flag = True
            elif tag_bytes == b"\x81":
                try:
                    new_oid = self._format_oid(value)
                except ValueError:
                    return tlv(b"\x87", encode_der_integer(7))  # commandError
            elif tag_bytes == b"\x82":
                try:
                    new_address = bytes(value).decode("utf-8", "strict").strip()
                except UnicodeDecodeError:
                    return tlv(b"\x87", encode_der_integer(7))
            offset = next_offset
        if new_flag is True:
            self.state.immediate_enable_flag = True
        else:
            self.state.immediate_enable_flag = False
        if new_oid is not None:
            self.state.immediate_enable_smdp_oid = new_oid
        if new_address is not None:
            self.state.immediate_enable_smdp_address = new_address
            # SGP.32 v1.2 §3.4.4 step 2 NOTE: also the default SM-DP+ address of
            # GetEuiccConfiguredAddresses.
            self.state.default_dp_address = new_address
        self._sync_euicc_store()
        return tlv(b"\x87", encode_der_integer(0))

    @staticmethod
    def _format_oid(payload: bytes) -> str:
        """Dotted form of OBJECT IDENTIFIER contents, '' for none; ValueError for contents that do not decode.

        ITU-T X.690 (02/2021) §8.19.4 packs the first two components into one subidentifier,
        (X*40)+Y, which spans several octets for X = 2: the SGP.26 test SM-DP+ OID 2.999.10 is
        '88 37 0A'. The shared decoder reads it whole.
        """
        from SCP11.shared.ber_tlv import decode_object_identifier

        raw = bytes(payload or b"")
        if len(raw) == 0:
            return ""
        return decode_object_identifier(raw)

    def _psmo_set_fallback_attribute(self, body: bytes) -> bytes:
        # SGP.32 v1.3 §3.4.6, in the order of its steps. Result codes:
        # SetFallbackAttributeResult ::= INTEGER {
        #     ok(0), iccidOrAidNotFound(1), fallbackNotAllowed(2),
        #     fallbackProfileEnabled(3), undefinedError(127) }
        # Step 1: an eUICC without the Fallback Mechanism answers
        # processingTerminated with unknownOrDamagedCommand.
        if bool(self.state.euicc_info.iot_specific_info.fallback_supported) is False:
            return self._processing_terminated(2)
        # Step 2.
        profile = self._resolve_profile_reference(body)
        if profile is None:
            return tlv(b"\x8D", encode_der_integer(1))
        # Step 3: already the Fallback Profile, before any other check.
        if profile.fallback_attribute is True:
            return tlv(b"\x8D", encode_der_integer(0))
        # Step 4 (and §4.4): only a Profile whose fallbackAllowed is TRUE.
        if profile.fallback_allowed is not True:
            return tlv(b"\x8D", encode_der_integer(2))  # fallbackNotAllowed
        # Step 5: never the Emergency Profile.
        if profile.ecall_indication is True:
            return tlv(b"\x8D", encode_der_integer(127))  # undefinedError
        # Step 6: an enabled Fallback Profile blocks the move; a disabled
        # one hands the attribute over.
        if any(
            entry.fallback_attribute is True and entry.state == "enabled"
            for entry in self.state.profiles
        ):
            return tlv(b"\x8D", encode_der_integer(3))  # fallbackProfileEnabled
        for entry in self.state.profiles:
            entry.fallback_attribute = False
        # Step 7.
        profile.fallback_attribute = True
        self._sync_profile_store()
        return tlv(b"\x8D", encode_der_integer(0))

    def _psmo_unset_fallback_attribute(self) -> bytes:
        # UnsetFallbackAttributeResult ::= INTEGER {
        #     ok(0), noFallbackAttribute(2), fallbackProfileEnabled(3),
        #     commandError(7), undefinedError(127) }
        marked = [entry for entry in self.state.profiles if entry.fallback_attribute is True]
        if len(marked) == 0:
            return tlv(b"\x8E", encode_der_integer(2))  # noFallbackAttribute
        if any(entry.state == "enabled" for entry in marked):
            return tlv(b"\x8E", encode_der_integer(3))  # fallbackProfileEnabled
        for entry in marked:
            entry.fallback_attribute = False
        self._sync_profile_store()
        return tlv(b"\x8E", encode_der_integer(0))

    def _psmo_set_default_dp_address(self, body: bytes) -> bytes:
        # setDefaultDpAddressResult INTEGER { ok (0), undefinedError (127) } (SGP.32 v1.2 §5.9.25).
        refused = tlv(bytes.fromhex("BF65"), tlv("80", encode_der_integer(127)))
        address_raw = find_first_tlv(body, "80")
        if len(address_raw) == 0:
            return refused
        try:
            _tag, address_value, _raw, _next = read_tlv(address_raw, 0)
        except ValueError:
            return refused
        try:
            address_text = bytes(address_value).decode("utf-8", "strict").strip()
        except UnicodeDecodeError:
            return refused
        if len(address_text) > 128 or self._set_default_dp_address_refused():
            return refused
        self.state.default_dp_address = address_text
        self._sync_euicc_store()
        return tlv(bytes.fromhex("BF65"), tlv("80", encode_der_integer(0)))

    # -- eCO -----------------------------------------------------------

    def _execute_eco(self, raw: bytes) -> bytes:
        try:
            tag_bytes, body, _raw_tlv, _next = read_tlv(raw, 0)
        except ValueError:
            return self._processing_terminated(2)

        if tag_bytes == b"\xA8":
            return self._eco_add_eim(body)
        if tag_bytes == b"\xA9":
            return self._eco_delete_eim(body)
        if tag_bytes == b"\xAA":
            return self._eco_update_eim(body)
        if tag_bytes == b"\xAB":
            return self._eco_list_eim()
        return self._processing_terminated(2)

    def _eco_add_eim(self, body: bytes) -> bytes:
        wrapped = tlv("BF57", tlv("A0", tlv("30", body)))
        entries = self._parse_add_eim_entries(wrapped)
        if len(entries) == 0:
            return tlv(b"\xA8", tlv(b"\x02", encode_der_integer(7)))
        new_entry = entries[0]
        association_request = self._extract_association_token_request(body)
        if association_request is not None and association_request < 0:
            allocated = self._allocate_association_token()
            new_entry.association_token = allocated
        existing = self._find_eim_entry(new_entry.eim_id)
        if existing is not None:
            return tlv(b"\xA8", tlv(b"\x02", encode_der_integer(2)))  # associatedEimAlreadyExists
        self._upsert_eim_entries([new_entry])
        self._ensure_metadata_defaults()
        self._sync_euicc_store()
        if new_entry.association_token > 0:
            return tlv(
                b"\xA8",
                tlv(b"\x84", encode_der_integer(int(new_entry.association_token))),
            )
        return tlv(b"\xA8", tlv(b"\x02", encode_der_integer(0)))

    def _eco_delete_eim(self, body: bytes) -> bytes:
        # SGP.32 §2.11.2.1 EuiccResultData ::= CHOICE {
        #     ..., deleteEimResult [9] DeleteEimResult, ... }
        # DeleteEimResult ::= INTEGER {...}. AUTOMATIC TAGS keeps the
        # natural primitive form for INTEGER, so the alternative is
        # encoded as the *primitive* context-specific tag 0x89, NOT the
        # constructed 0xA9 used by the eCO command-side tag of the
        # same number.
        eim_id_raw = find_first_tlv(body, "80")
        if len(eim_id_raw) == 0:
            return tlv(b"\x89", encode_der_integer(7))
        try:
            _tag, eim_id_value, _raw, _next = read_tlv(eim_id_raw, 0)
        except ValueError:
            return tlv(b"\x89", encode_der_integer(7))
        target = self._decode_text_field(eim_id_value)
        if len(target) == 0:
            return tlv(b"\x89", encode_der_integer(7))
        normalized_target = self._normalize_eim_identifier(target)
        retained = [
            entry
            for entry in self.state.eim_entries
            if self._normalize_eim_identifier(entry.eim_id) != normalized_target
        ]
        if len(retained) == len(self.state.eim_entries):
            return tlv(b"\x89", encode_der_integer(1))  # eimNotFound
        self.state.eim_entries = retained
        self._sync_euicc_store()
        if len(self.state.eim_entries) == 0:
            return tlv(b"\x89", encode_der_integer(2))  # lastEimDeleted
        return tlv(b"\x89", encode_der_integer(0))

    def _eco_update_eim(self, body: bytes) -> bytes:
        # SGP.32 §2.11.2.1 EuiccResultData updateEimResult [10] UpdateEimResult.
        # UpdateEimResult ::= INTEGER, so AUTOMATIC TAGS yields the
        # primitive context tag 0x8A. The constructed 0xAA seen on the
        # eCO command side is unrelated.
        wrapped = tlv("BF58", tlv("A0", tlv("30", body)))
        entries = self._parse_add_eim_entries(wrapped)
        if len(entries) == 0:
            return tlv(b"\x8A", encode_der_integer(7))
        update = entries[0]
        existing = self._find_eim_entry(update.eim_id)
        if existing is None:
            return tlv(b"\x8A", encode_der_integer(1))  # eimNotFound
        # SGP.32 v1.3 §2.11.1.1.2: an updateEim carries eimId and the members to change; the eUICC keeps the
        # rest (the associationToken is never in an update), and a lower counterValue needs a new key with it.
        present = self._eim_row_tags(body)
        if (b"\x83" in present and int(update.counter_value or 0) < int(existing.counter_value or 0)
                and b"\xA5" not in present):
            return tlv(b"\x8A", encode_der_integer(6))  # counterValueOutOfRange
        if b"\x81" in present:
            existing.eim_fqdn = update.eim_fqdn
        if b"\x82" in present:
            existing.eim_id_type = update.eim_id_type
        if b"\x83" in present:
            existing.counter_value = update.counter_value
        if b"\x87" in present:
            existing.supported_protocol_bits = list(update.supported_protocol_bits)
        if b"\x88" in present:
            existing.euicc_ci_pkid = bytes(update.euicc_ci_pkid)
        if b"\x89" in present:
            existing.indirect_profile_download = True
        if b"\xA5" in present:
            existing.eim_public_key_data = bytes(update.eim_public_key_data)
        if b"\xA6" in present:
            existing.trusted_tls_public_key_data = bytes(update.trusted_tls_public_key_data)
        self._sync_euicc_store()
        return tlv(b"\x8A", encode_der_integer(0))

    def _eco_list_eim(self) -> bytes:
        # SGP.32 v1.3 §2.11.2.1: ListEimResult ::= CHOICE { eimIdList SEQUENCE OF EimIdInfo, listEimError INTEGER }
        # under AUTOMATIC TAGS, so the list is 'A0' and each EimIdInfo keeps its SEQUENCE tag '30' with
        # eimId [0] '80' and eimIdType [2] '82'.
        eim_id_list = b""
        for entry in self.state.eim_entries:
            row = tlv(b"\x80", str(entry.eim_id or "").encode("utf-8"))
            if int(entry.eim_id_type or 0) > 0:
                row += tlv(b"\x82", encode_der_integer(int(entry.eim_id_type)))
            eim_id_list += tlv(b"\x30", row)
        return tlv(b"\xAB", tlv(b"\xA0", eim_id_list))

    def _extract_association_token_request(self, body: bytes) -> int | None:
        token_raw = find_first_tlv(body, "84")
        if len(token_raw) == 0:
            return None
        try:
            _tag, value, _raw, _next = read_tlv(token_raw, 0)
        except ValueError:
            return None
        if len(value) == 0:
            return 0
        return int.from_bytes(value, "big", signed=True)

    def _allocate_association_token(self) -> int:
        next_token = int(self.state.association_token_counter or 0) + 1
        self.state.association_token_counter = next_token
        return next_token



    def _remove_notification_from_list(self, payload: bytes) -> tuple[bytes, int, int]:
        # SGP.22 v3.1 §5.7.11, which SGP.32 v1.3 §5.9.12 extends to eUICC Package Results:
        # NotificationSentResponse ::= [48] SEQUENCE { deleteNotificationStatus INTEGER
        # {ok(0), nothingToDelete(1), undefinedError(127)} }, automatic tag [0] '80'. A request
        # without its mandatory seqNumber is malformed: '6A 80' (SGP.22 v3.1 §5.7.2).
        seq_number = self._extract_notification_seq(payload)
        if seq_number is None:
            return b"", 0x6A, 0x80
        before_notifications = len(self.state.notifications)
        self.state.notifications = [
            notification for notification in self.state.notifications if notification.seq_number != seq_number
        ]
        before_results = len(self.state.euicc_package_results)
        self.state.euicc_package_results = [
            entry for entry in self.state.euicc_package_results if entry.seq_number != seq_number
        ]
        deleted = (
            len(self.state.notifications) != before_notifications
            or len(self.state.euicc_package_results) != before_results
        )
        if deleted:
            self._sync_euicc_store()
        status = 0 if deleted else 1
        return tlv("BF30", tlv(b"\x80", encode_der_integer(status))), 0x90, 0x00

    def _extract_notification_seq(self, payload: bytes) -> int | None:
        seq_raw = find_first_tlv(payload, "80")
        if len(seq_raw) == 0:
            return None
        _, seq_value, _, _ = read_tlv(seq_raw, 0)
        if len(seq_value) == 0:
            return None
        return int.from_bytes(seq_value, "big", signed=False)

    def _default_notification_address(self) -> str:
        session_address = str(self.state.sgp_session.server_address or "").strip()
        if len(session_address) > 0:
            return session_address
        return str(self.state.default_dp_address or "").strip()

    def _notification_metadata_tlv(
        self,
        *,
        seq_number: int,
        operation: int,
        iccid: str = "",
        notification_address: str = "",
        include_iccid: bool = True,
    ) -> bytes:
        """NotificationMetadata (SGP.22 v3.1 §5.7.9, tag BF2F); seqNumber is a DER INTEGER."""
        profile_iccid = iccid or self.state.iccid
        profile_notification_address = (
            str(notification_address or "").strip() or self._default_notification_address()
        )
        return tlv(
            "BF2F",
            tlv("80", encode_der_integer(int(seq_number)))
            + tlv("81", self._encode_notification_event(operation))
            + tlv("0C", profile_notification_address.encode("utf-8"))
            + (tlv("5A", encode_iccid_ef(profile_iccid)) if include_iccid else b""),
        )

    def _next_notification_seq(self) -> int:
        seq_number = int(self.state.next_notification_seq or 1)
        self.state.next_notification_seq = seq_number + 1
        return seq_number

    def _other_signed_notification(self, metadata_tlv: bytes) -> bytes:
        """OtherSignedNotification (SGP.22 v3.1 §5.7.10).

        euiccNotificationSignature is made with SK.EUICC.SIG over tbsOtherNotification (the
        BF2F object); CERT.EUICC.SIG and the certificate certifying it follow.
        """
        signature = self._raw_ecdsa_signature(self._euicc_private_key, metadata_tlv)
        return tlv(
            "30",
            metadata_tlv
            + tlv("5F37", signature)
            + self._current_euicc_certificate_der()
            + self._current_eum_certificate_der(),
        )

    def _notification_addresses_for(self, profile: SimProfileEntry, operation: int) -> list[str]:
        """Recipients of one event on one Profile.

        SGP.22 v3.1 §5.5.5 / §5.7.16-§5.7.18: the eUICC generates as many Notifications as the
        Profile's notificationConfigurationInfo configures for the event. A Profile that came
        without Profile Metadata keeps one Notification to its notification_address.
        """
        configuration = profile.notification_configuration
        if configuration is None:
            return [str(profile.notification_address or "").strip() or self._default_notification_address()]
        event_bit = self.NOTIFICATION_EVENT_BITS[int(operation)]
        return [address for bit, address in configuration if bit == event_bit]

    def _enqueue_notification(self, operation: int, profile: SimProfileEntry) -> list[SimNotificationEntry]:
        """Store one OtherSignedNotification per configured recipient of *operation*."""
        entries: list[SimNotificationEntry] = []
        for address in self._notification_addresses_for(profile, operation):
            seq_number = self._next_notification_seq()
            metadata = self._notification_metadata_tlv(
                seq_number=seq_number,
                operation=operation,
                iccid=profile.iccid,
                notification_address=address,
            )
            entry = SimNotificationEntry(
                seq_number=seq_number,
                operation=operation,
                address=address,
                iccid=profile.iccid,
                aid=profile.aid,
                payload=self._other_signed_notification(metadata),
            )
            append_bounded(self.state.notifications, entry)
            entries.append(entry)
        return entries

    def _smdp_oid_value(self) -> bytes:
        """Content octets of the session's SM-DP+ OID (SGP.22 v3.1 §2.5.6 and §5.7.14).

        The session holds CERT.DPauth.SIG after AuthenticateServer and CERT.DPpb.SIG after
        PrepareDownload; both carry the same SM-DP+ OID as the subjectAltName registeredID.
        """
        certificate_der = bytes(self.state.sgp_session.smdp_certificate or b"")
        if len(certificate_der) == 0:
            raise ValueError("The RSP session holds no SM-DP+ certificate.")
        certificate = crypto_x509.load_der_x509_certificate(certificate_der)
        registered_ids = self._certificate_registered_ids(certificate)
        if len(registered_ids) == 0:
            raise ValueError("The SM-DP+ certificate carries no registeredID.")
        return encode_oid_value(registered_ids[0])

    @staticmethod
    def _certificate_registered_ids(certificate: crypto_x509.Certificate) -> list[str]:
        """Dotted registeredID values of the subjectAltName (the SM-DP+ OID of CERT.DPxx.SIG)."""
        try:
            alternative_names = certificate.extensions.get_extension_for_class(
                crypto_x509.SubjectAlternativeName
            ).value
        except crypto_x509.ExtensionNotFound:
            return []
        return [oid.dotted_string for oid in alternative_names.get_values_for_type(crypto_x509.RegisteredID)]

    def _profile_installation_result(
        self,
        *,
        seq_number: int,
        success: bool,
        aid: bytes = b"",
        iccid: str = "",
        bpp_command_id: int = 0,
        error_reason: int = 0,
        ppi_response: bytes = b"",
    ) -> bytes:
        """ProfileInstallationResult (SGP.22 v3.1 §2.5.6).

        euiccSignPIR is made with SK.EUICC.SIG over the whole BF27 object and sits beside it in
        BF37. The notificationAddress is the AuthenticateServer serverAddress; the ICCID is left
        out when the error came before the eUICC knew it. ErrorResult carries ppi_response as
        its optional ppiResponse [2] when the error came from a ProfileElement.
        """
        session = self.state.sgp_session
        metadata = self._notification_metadata_tlv(
            seq_number=seq_number,
            operation=self.NOTIF_INSTALL,
            iccid=iccid,
            notification_address=self._default_notification_address(),
            include_iccid=len(iccid) > 0,
        )
        if success:
            final_result = tlv("A0", tlv("4F", aid) + tlv("04", self.PPI_RESPONSE_OK))
        else:
            final_result = tlv(
                "A1",
                tlv("80", encode_der_integer(int(bpp_command_id)))
                + tlv("81", encode_der_integer(int(error_reason)))
                + (tlv("82", bytes(ppi_response)) if len(ppi_response) > 0 else b""),
            )
        result_data = tlv(
            "BF27",
            tlv("80", bytes(session.transaction_id))
            + metadata
            + tlv("06", self._smdp_oid_value())
            + tlv("A2", final_result),
        )
        signature = self._raw_ecdsa_signature(self._euicc_private_key, result_data)
        return tlv("BF37", result_data + tlv("5F37", signature))

    def _deliver_installation_result(
        self,
        *,
        success: bool,
        profile: SimProfileEntry | None = None,
        bpp_command_id: int = 0,
        error_reason: int = 0,
        ppi_response: bytes = b"",
    ) -> bytes:
        """Store the PIR as a pending Notification, add the configured install Notifications on
        success, then end the RSP session (SGP.22 v3.1 §2.5.6, §5.7.6)."""
        session = self.state.sgp_session
        iccid = profile.iccid if profile is not None else str(session.bpp_store_metadata.get("iccid", ""))
        aid_hex = profile.aid if profile is not None else ""
        address = self._default_notification_address()
        seq_number = self._next_notification_seq()
        payload = self._profile_installation_result(
            seq_number=seq_number,
            success=success,
            aid=bytes.fromhex(aid_hex),
            iccid=iccid,
            bpp_command_id=bpp_command_id,
            error_reason=error_reason,
            ppi_response=ppi_response,
        )
        append_bounded(
            self.state.notifications,
            SimNotificationEntry(
                seq_number=seq_number,
                operation=self.NOTIF_INSTALL,
                address=address,
                iccid=iccid,
                aid=aid_hex,
                payload=payload,
            ),
        )
        if success and profile is not None:
            self._enqueue_notification(operation=self.NOTIF_INSTALL, profile=profile)
        granted = bool(session.immediate_enable_granted)
        self.reset()
        installed = profile if success else None
        self._immediate_enable_context = _ImmediateEnableContext(
            profile=installed,
            granted=granted and installed is not None,
        )
        return payload

    def _authenticate_error(self, error_code: int, transaction_id: bytes) -> bytes:
        # authenticateResponseError 'A1' = SEQUENCE { transactionId [0], authenticateErrorCode }
        # (SGP.22 v3.1 §5.7.13 p.338-339); the RSP Session ends on any error.
        self.reset()
        return tlv(
            "BF38",
            tlv("A1", tlv("80", bytes(transaction_id)) + tlv("02", encode_der_integer(int(error_code)))),
        )

    def _prepare_download_error(self, error_code: int, transaction_id: bytes) -> bytes:
        # downloadResponseError 'A1' = SEQUENCE { transactionId [0], downloadErrorCode }
        # (SGP.22 v3.1 §5.7.5 p.328); the RSP Session ends on any error.
        self.reset()
        return tlv(
            "BF21",
            tlv("A1", tlv("80", bytes(transaction_id)) + tlv("02", encode_der_integer(int(error_code)))),
        )

    def _install_failure(self, command: str, error_reason: int, *, ppi_response: bytes = b"") -> bytes:
        bpp_command_id = self.BPP_COMMAND_IDS.get(str(command), self.state.sgp_session.install_command_id)
        return self._deliver_installation_result(
            success=False,
            bpp_command_id=bpp_command_id,
            error_reason=error_reason,
            ppi_response=ppi_response,
        )

    @staticmethod
    def _cancel_session_response_error(error_code: int) -> bytes:
        # cancelSessionResponseError, the second CHOICE alternative: invalidTransactionId(5),
        # undefinedError(127).
        return tlv("BF41", tlv("81", encode_der_integer(error_code)))

    def _handle_cancel_session(self, payload: bytes) -> tuple[bytes, int, int]:
        """ES10b.CancelSession (SGP.22 v3.1 §5.7.14).

        The request is { transactionId '80', reason '81' }. With a matching Transaction ID the
        eUICC signs euiccCancelSessionSigned { transactionId '80', smdpOid '81', reason '82' }
        with SK.EUICC.SIG, discards the RSP Session and answers cancelSessionResponseOk 'A0'.
        """
        session = self.state.sgp_session
        try:
            _, root_value, _, _ = read_tlv(payload, 0)
            tid_tag, tid_value, _, offset = read_tlv(root_value, 0)
            reason_tag, reason_value, _, _ = read_tlv(root_value, offset)
        except ValueError:
            return self._cancel_session_response_error(127), 0x90, 0x00
        if tid_tag != b"\x80" or reason_tag != b"\x81" or len(reason_value) == 0:
            return self._cancel_session_response_error(127), 0x90, 0x00
        reason = int.from_bytes(reason_value, "big", signed=True)
        known_tid = bytes(session.transaction_id or b"")
        if len(known_tid) == 0:
            # A session that only reached GetEUICCChallenge has no Transaction ID yet: discard it.
            self.reset()
            return self._cancel_session_response_error(5), 0x90, 0x00
        if bytes(tid_value) != known_tid:
            return self._cancel_session_response_error(5), 0x90, 0x00
        if reason < 0:
            return self._cancel_session_response_error(127), 0x90, 0x00
        try:
            smdp_oid = self._smdp_oid_value()
        except ValueError:
            return self._cancel_session_response_error(127), 0x90, 0x00
        signed = tlv(
            "30",
            tlv("80", known_tid) + tlv("81", smdp_oid) + tlv("82", encode_der_integer(reason)),
        )
        signature = self._raw_ecdsa_signature(self._euicc_private_key, signed)
        self.reset()
        return tlv("BF41", tlv("A0", signed + tlv("5F37", signature))), 0x90, 0x00

    def _parse_authenticate_server_request(self, payload: bytes) -> dict[str, bytes | str] | None:
        try:
            root_tag, root_value, _, _ = read_tlv(payload, 0)
            if root_tag != bytes.fromhex("BF38"):
                return None
            first_tag, first_value, first_raw, offset = read_tlv(root_value, 0)
            if first_tag != b"\x30":
                return None
            transaction_id = b""
            euicc_challenge = b""
            server_address = ""
            server_challenge = b""
            root_ci_id_v3 = b""
            inner_offset = 0
            while inner_offset < len(first_value):
                field_tag, field_value, _, next_offset = read_tlv(first_value, inner_offset)
                if field_tag == b"\x80":
                    transaction_id = field_value
                elif field_tag == b"\x81":
                    euicc_challenge = field_value
                elif field_tag == b"\x83":
                    server_address = field_value.decode("utf-8", "ignore")
                elif field_tag == b"\x84":
                    server_challenge = field_value
                elif field_tag == b"\xA5":
                    # sessionContext [5] { serverSvn [0], crlStaplingV3Used [1],
                    # euiccCiPKIdToBeUsedV3 [2] OPTIONAL, ... } (SGP.22 v3.1 §5.7.13 p.337).
                    context_offset = 0
                    while context_offset < len(field_value):
                        context_tag, context_value, _, context_next = read_tlv(field_value, context_offset)
                        if context_tag == b"\x82":
                            root_ci_id_v3 = context_value
                        context_offset = context_next
                inner_offset = next_offset
            # SGP.22 v3.1 §5.7.13 AuthenticateServerRequest is ordered: serverSignature1 '5F37',
            # euiccCiPKIdToBeUsed '04', serverCertificate '30', ctxParams1 (a CHOICE, 'A0'-'A3'),
            # then otherCertsInChain [1] and crlList [2]. Position tells ctxParams1 'A1' / 'A2'
            # apart from the two v3 members that share those tags.
            ctx_params_raw = b""
            server_signature = b""
            root_ci_id = b""
            server_certificate_der = b""
            other_certificates: list[bytes] = []
            crl_list_raw = b""
            while offset < len(root_value):
                field_tag, field_value, field_raw, next_offset = read_tlv(root_value, offset)
                if field_tag == bytes.fromhex("5F37"):
                    server_signature = field_value
                elif field_tag == b"\x04" and len(server_certificate_der) == 0:
                    root_ci_id = field_value
                elif field_tag == b"\x30" and len(server_certificate_der) == 0:
                    server_certificate_der = field_raw
                elif len(server_certificate_der) > 0 and len(ctx_params_raw) == 0:
                    ctx_params_raw = field_raw
                elif len(ctx_params_raw) > 0 and field_tag == b"\xA1":
                    other_certificates = self._split_tlv_sequence(field_value)
                elif len(ctx_params_raw) > 0 and field_tag == b"\xA2":
                    crl_list_raw = field_raw
                offset = next_offset
            return {
                "transaction_id": transaction_id,
                "euicc_challenge": euicc_challenge,
                "server_address": server_address,
                "server_challenge": server_challenge,
                "ctx_params_raw": ctx_params_raw,
                "server_signed1_raw": first_raw,
                "server_signature": server_signature,
                "root_ci_id": root_ci_id,
                "root_ci_id_v3": root_ci_id_v3,
                "server_certificate_der": server_certificate_der,
                "other_certificates": other_certificates,
                "crl_list_raw": crl_list_raw,
            }
        except Exception:
            return None

    def _validate_authenticate_server_request(self, parsed: dict[str, Any]) -> int | None:
        """Certificate and signature checks of SGP.22 v3.1 §5.7.13, as AuthenticateErrorCode (p.339).

        invalidCertificate(1), invalidSignature(2), invalidOid(5), ciPKUnknown(7). In both
        modes the chain is verified up to an eSIM CA RootCA the eUICC holds; conformance_strict
        adds the keyUsage and role OID checks.
        """
        certificate_der = bytes(parsed.get("server_certificate_der", b""))
        if len(certificate_der) == 0:
            return 1
        try:
            certificate = crypto_x509.load_der_x509_certificate(certificate_der)
        except ValueError:
            return 1
        if self._certificate_is_revoked(certificate):
            return 1
        other_certificates = list(parsed.get("other_certificates", []))
        if self.state.conformance_strict:
            fault = self._server_chain_fault(
                certificate_der,
                other_certificates,
                self.ROLE_OIDS_DP_AUTH + self.ROLE_OIDS_DS_AUTH,
            )
        else:
            fault = self._issuer_chain_fault(certificate, other_certificates)
        if fault is not None:
            return {"ci_unknown": 7, "invalid_certificate": 1, "invalid_role": 5}[fault]

        raw_signature = bytes(parsed.get("server_signature", b""))
        if len(raw_signature) != 64:
            return 2
        der_signature = asym_utils.encode_dss_signature(
            int.from_bytes(raw_signature[:32], "big", signed=False),
            int.from_bytes(raw_signature[32:], "big", signed=False),
        )
        try:
            certificate.public_key().verify(
                der_signature,
                bytes(parsed.get("server_signed1_raw", b"")),
                ec.ECDSA(hashes.SHA256()),
            )
        except (InvalidSignature, TypeError, ValueError):
            return 2
        return None

    @staticmethod
    def _certificate_authority_key_identifier(certificate: crypto_x509.Certificate) -> bytes:
        try:
            extension = certificate.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_KEY_IDENTIFIER)
        except Exception:
            return b""
        key_identifier = getattr(extension.value, "key_identifier", None)
        if isinstance(key_identifier, bytes):
            return bytes(key_identifier)
        return b""

    @staticmethod
    def _certificate_policy_oids(certificate: crypto_x509.Certificate) -> set[str]:
        try:
            policies = certificate.extensions.get_extension_for_class(crypto_x509.CertificatePolicies).value
        except crypto_x509.ExtensionNotFound:
            return set()
        return {policy.policy_identifier.dotted_string for policy in policies}

    def _ci_public_keys_by_skid(self) -> dict[bytes, Any]:
        """Public keys of the eSIM CA RootCAs the eUICC holds, keyed by subjectKeyIdentifier."""
        keys: dict[bytes, Any] = {}
        for certificate_der in [*self.state.ci_certificates, self._ci_certificate_der]:
            if len(bytes(certificate_der or b"")) == 0:
                continue
            try:
                certificate = crypto_x509.load_der_x509_certificate(bytes(certificate_der))
            except ValueError:
                continue
            key_identifier = self._certificate_subject_key_identifier(certificate)
            if len(key_identifier) > 0:
                keys[key_identifier] = certificate.public_key()
        return keys

    def _server_chain_fault(
        self,
        leaf_der: bytes,
        other_certificates_der: list[bytes],
        role_oids: tuple[str, ...],
    ) -> str | None:
        """Verify an RSP Server certificate chain up to a held eSIM CA RootCA, and its role.

        SGP.22 v3.1 §4.5.2.2 / §5.7.13: the chain is checked by _issuer_chain_fault, and the
        leaf carries digitalSignature and its role OID in certificatePolicies (Table 13).
        Answers None, "ci_unknown", "invalid_certificate" or "invalid_role".
        """
        try:
            leaf = crypto_x509.load_der_x509_certificate(bytes(leaf_der))
        except ValueError:
            return "invalid_certificate"
        fault = self._issuer_chain_fault(leaf, other_certificates_der)
        if fault is not None:
            return fault
        try:
            key_usage = leaf.extensions.get_extension_for_class(crypto_x509.KeyUsage).value
        except crypto_x509.ExtensionNotFound:
            return "invalid_certificate"
        if key_usage.digital_signature is False:
            return "invalid_certificate"
        if len(self._certificate_policy_oids(leaf) & set(role_oids)) == 0:
            return "invalid_role"
        return None

    def _issuer_chain_fault(
        self,
        leaf: crypto_x509.Certificate,
        other_certificates_der: list[bytes],
    ) -> str | None:
        """Check each certificate of a chain with the key its authorityKeyIdentifier names.

        SGP.22 v3.1 §5.7.13 (p.334): the chain is verified with the PK.CI.SIG that the
        authorityKeyIdentifier of its last certificate names, and an unknown PK.CI.SIG is
        ciPKUnknown. Issuer keys come from otherCertsInChain or from a RootCA whose key the
        eUICC holds (§2.4.2 p.32), so a CI known only by a configured PKID is unknown, and so
        is the issuer of a certificate without an authorityKeyIdentifier.
        Answers None, "ci_unknown" or "invalid_certificate".
        """
        try:
            intermediates = [crypto_x509.load_der_x509_certificate(bytes(der)) for der in other_certificates_der]
        except ValueError:
            return "invalid_certificate"
        ci_keys = self._ci_public_keys_by_skid()
        intermediates_by_skid = {
            self._certificate_subject_key_identifier(item): item
            for item in intermediates
            if len(self._certificate_subject_key_identifier(item)) > 0
        }
        current = leaf
        for _ in range(len(intermediates) + 1):
            authority_key_id = self._certificate_authority_key_identifier(current)
            if authority_key_id in intermediates_by_skid:
                issuer_key = intermediates_by_skid[authority_key_id].public_key()
                next_certificate = intermediates_by_skid[authority_key_id]
            elif authority_key_id in ci_keys:
                issuer_key = ci_keys[authority_key_id]
                next_certificate = None
            else:
                return "ci_unknown"
            if isinstance(issuer_key, ec.EllipticCurvePublicKey) is False:
                return "invalid_certificate"
            try:
                issuer_key.verify(
                    current.signature,
                    current.tbs_certificate_bytes,
                    ec.ECDSA(current.signature_hash_algorithm),
                )
            except (InvalidSignature, UnsupportedAlgorithm, TypeError, ValueError):
                return "invalid_certificate"
            if next_certificate is None:
                return None
            current = next_certificate
        return "invalid_certificate"

    @staticmethod
    def _certificate_name_text(name: Any) -> str:
        try:
            return str(name.rfc4514_string() or "").strip()
        except Exception:
            return ""

    @staticmethod
    def _certificate_name_identity(name: Any, fields: tuple[Any, ...]) -> tuple[tuple[str, str], ...]:
        rows: list[tuple[str, str]] = []
        try:
            for oid in fields:
                values = [str(attribute.value).strip() for attribute in name.get_attributes_for_oid(oid)]
                for value in values:
                    if len(value) > 0:
                        rows.append((oid.dotted_string, value))
        except Exception:
            return ()
        return tuple(rows)

    def _parse_prepare_download_request(self, payload: bytes) -> dict[str, bytes] | None:
        try:
            root_tag, root_value, _, _ = read_tlv(payload, 0)
            if root_tag != bytes.fromhex("BF21"):
                return None
            transaction_id = b""
            smdp_signed2_raw = b""
            smdp_signature = b""
            smdp_certificate_der = b""
            sequence_count = 0
            offset = 0
            while offset < len(root_value):
                field_tag, field_value, field_raw, next_offset = read_tlv(root_value, offset)
                if field_tag == b"\x30":
                    sequence_count += 1
                    if sequence_count == 1:
                        smdp_signed2_raw = field_raw
                        inner_offset = 0
                        while inner_offset < len(field_value):
                            inner_tag, inner_value, _, inner_next = read_tlv(field_value, inner_offset)
                            if inner_tag == b"\x80":
                                transaction_id = inner_value
                            inner_offset = inner_next
                    elif sequence_count == 2 and len(smdp_certificate_der) == 0:
                        smdp_certificate_der = field_raw
                elif field_tag == bytes.fromhex("5F37"):
                    smdp_signature = field_value
                offset = next_offset
            if len(transaction_id) == 0:
                return None
            return {
                "transaction_id": transaction_id,
                "smdp_signed2_raw": smdp_signed2_raw,
                "smdp_signature": smdp_signature,
                "smdp_certificate_der": smdp_certificate_der,
            }
        except Exception:
            return None

    def _validate_prepare_download_request(
        self,
        parsed: dict[str, bytes],
        session: SimSgpSession,
    ) -> int | None:
        """CERT.DPpb.SIG and smdpSignature2 checks of SGP.22 v3.1 §5.7.5 (p.327), as
        DownloadErrorCode: invalidCertificate(1), invalidSignature(2), unsupportedCurve(3).

        The certificate is valid (§4.5.2.2), names the same SM-DP+ OID in subjectAltName as
        CERT.DPauth.SIG and has the same authorityKeyIdentifier keyIdentifier. In both modes the
        chain is verified up to an eSIM CA RootCA the eUICC holds, with the AuthenticateServer
        otherCertsInChain; conformance_strict adds the keyUsage and DPpb role OID checks.
        """
        certificate_der = bytes(parsed.get("smdp_certificate_der", b""))
        if len(certificate_der) == 0:
            return 1
        try:
            certificate = crypto_x509.load_der_x509_certificate(certificate_der)
        except ValueError:
            return 1
        if self._certificate_is_revoked(certificate):
            return 1
        # SGP.22 v3.1 §2.5.6: the PIR's smdpOid is the SM-DP+ OID of CERT.DPpb.SIG, carried as
        # its subjectAltName registeredID; a certificate without it cannot be used.
        dppb_oids = set(self._certificate_registered_ids(certificate))
        if len(dppb_oids) == 0:
            return 1
        try:
            dpauth = crypto_x509.load_der_x509_certificate(bytes(session.smdp_certificate or b""))
        except ValueError:
            dpauth = None
        dpauth_oids = set(self._certificate_registered_ids(dpauth)) if dpauth is not None else set()
        if self.state.conformance_strict:
            if self._server_chain_fault(
                certificate_der,
                list(session.smdp_other_certificates),
                self.ROLE_OIDS_DP_PB,
            ) is not None:
                return 1
            if dpauth is None or len(dppb_oids & dpauth_oids) == 0:
                return 1
            dpauth_aki = self._certificate_authority_key_identifier(dpauth)
            if len(dpauth_aki) == 0 or self._certificate_authority_key_identifier(certificate) != dpauth_aki:
                return 1
        else:
            if len(dpauth_oids) > 0 and len(dppb_oids & dpauth_oids) == 0:
                return 1
            if self._prepare_download_certificate_continuation_valid(certificate_der, certificate, session) is False:
                return 1
            if self._issuer_chain_fault(certificate, list(session.smdp_other_certificates)) is not None:
                return 1
        public_key = certificate.public_key()
        if isinstance(public_key, ec.EllipticCurvePublicKey) is False:
            return 3
        curve_name = str(getattr(getattr(public_key, "curve", None), "name", "") or "").lower()
        if curve_name not in ("secp256r1", "prime256v1"):
            return 3

        raw_signature = bytes(parsed.get("smdp_signature", b""))
        smdp_signed2_raw = bytes(parsed.get("smdp_signed2_raw", b""))
        euicc_signature1 = bytes(session.euicc_signature1 or b"")
        if len(raw_signature) != 64 or len(smdp_signed2_raw) == 0 or len(euicc_signature1) != 64:
            return 2
        # smdpSignature2 covers smdpSigned2 followed by euiccSignature1 (p.328).
        signed_data = smdp_signed2_raw + tlv("5F37", euicc_signature1)
        der_signature = asym_utils.encode_dss_signature(
            int.from_bytes(raw_signature[:32], "big", signed=False),
            int.from_bytes(raw_signature[32:], "big", signed=False),
        )
        try:
            public_key.verify(der_signature, signed_data, ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, TypeError, ValueError):
            return 2
        return None

    def _prepare_download_certificate_continuation_valid(
        self,
        certificate_der: bytes,
        certificate: crypto_x509.Certificate,
        session: SimSgpSession,
    ) -> bool:
        previous_der = bytes(session.smdp_certificate or b"")
        if len(previous_der) == 0:
            return True
        if certificate_der == previous_der:
            return True
        try:
            previous_certificate = crypto_x509.load_der_x509_certificate(previous_der)
        except Exception:
            return False
        current_aki = self._certificate_authority_key_identifier(certificate)
        previous_aki = self._certificate_authority_key_identifier(previous_certificate)
        if len(current_aki) == 0 or len(previous_aki) == 0:
            return False
        if current_aki != previous_aki:
            return False
        current_subject = self._certificate_name_text(certificate.subject)
        previous_subject = self._certificate_name_text(previous_certificate.subject)
        current_issuer = self._certificate_name_text(certificate.issuer)
        previous_issuer = self._certificate_name_text(previous_certificate.issuer)
        if len(current_issuer) == 0 or current_issuer != previous_issuer:
            return False
        if len(current_subject) > 0 and current_subject == previous_subject:
            return True
        stable_identity_fields = (
            NameOID.COUNTRY_NAME,
            NameOID.ORGANIZATION_NAME,
            NameOID.ORGANIZATIONAL_UNIT_NAME,
        )
        current_identity = self._certificate_name_identity(certificate.subject, stable_identity_fields)
        previous_identity = self._certificate_name_identity(previous_certificate.subject, stable_identity_fields)
        if len(current_identity) == 0 or current_identity != previous_identity:
            return False
        return True

    def _build_euicc_signed1(
        self,
        transaction_id: bytes,
        server_address: str,
        server_challenge: bytes,
        ctx_params_raw: bytes,
    ) -> bytes:
        if len(ctx_params_raw) == 0:
            ctx_params_raw = tlv("A0", tlv("A1", tlv("04", b"YGGDRA")))
        value = (
            tlv("80", bytes(transaction_id))
            + tlv("83", server_address.encode("utf-8"))
            + tlv("84", bytes(server_challenge))
            + self._build_euicc_info2_response()
            + bytes(ctx_params_raw)
        )
        return tlv("30", value)

    def _section_from_container_tag(self, tag: bytes) -> str:
        mapping = {
            b"\xA0": "a0",
            b"\xA1": "a1",
            b"\xA2": "a2",
            b"\xA3": "a3",
        }
        return mapping.get(bytes(tag), "")

    def _section_from_member_tag(self, tag: bytes) -> str:
        session = self.state.sgp_session
        if tag == b"\x88":
            return "a1"
        if tag == b"\x86":
            return "a3"
        if tag == b"\x87":
            if session.bpp_section in ("a0", "a2"):
                return session.bpp_section
            if len(session.bpp_store_metadata_request) > 0:
                return "a2"
            return "a0"
        return ""

    def _split_tlv_sequence(self, value: bytes) -> list[bytes]:
        members: list[bytes] = []
        offset = 0
        while offset < len(value):
            _, _, raw_tlv, next_offset = read_tlv(value, offset)
            members.append(raw_tlv)
            offset = next_offset
        return members

    def _validate_configure_isdp_request(self, plaintext: bytes) -> None:
        tag, _, _, end = read_tlv(plaintext, 0)
        if tag != bytes.fromhex("BF24") or end != len(plaintext):
            raise ValueError("Expected BF24 ConfigureISDPRequest.")

    def _parse_store_metadata_request(self, plaintext: bytes) -> dict[str, Any]:
        root_tag, root_value, _, end = read_tlv(plaintext, 0)
        if root_tag != bytes.fromhex("BF25") or end != len(plaintext):
            raise ValueError("Expected BF25 StoreMetadataRequest.")
        result: dict[str, Any] = {
            "iccid": "",
            "service_provider": "",
            "profile_name": "",
            "profile_class": "operational",
            "notification_address": self._default_notification_address(),
        }
        offset = 0
        while offset < len(root_value):
            field_tag, field_value, _, next_offset = read_tlv(root_value, offset)
            if field_tag == b"\x5A":
                result["iccid"] = decode_bcd_digits(field_value)
            elif field_tag == b"\x91":
                result["service_provider"] = field_value.decode("utf-8", "ignore")
            elif field_tag == b"\x92":
                result["profile_name"] = field_value.decode("utf-8", "ignore")
            elif field_tag == b"\x95":
                class_map = {0: "test", 1: "provisioning", 2: "operational"}
                result["profile_class"] = class_map.get(int.from_bytes(field_value, "big", signed=False), "operational")
            elif field_tag == bytes.fromhex("B6"):
                configuration = self._parse_notification_configuration_info(field_value)
                result["notification_configuration"] = configuration
                if len(configuration) > 0:
                    result["notification_address"] = configuration[0][1]
            elif field_tag == bytes.fromhex("9F67"):
                # SGP.32 v1.3 §5.5 StoreMetadataRequest fallbackAllowed [103] BOOLEAN.
                if len(field_value) != 1:
                    raise ValueError("fallbackAllowed is a one-octet BOOLEAN.")
                result["fallback_allowed"] = field_value != b"\x00"
            offset = next_offset
        if len(result["profile_name"]) == 0 and len(result["service_provider"]) > 0:
            result["profile_name"] = result["service_provider"]
        if len(result["iccid"]) == 0:
            raise ValueError("StoreMetadataRequest did not contain ICCID.")
        return result

    def _parse_notification_configuration_info(self, value: bytes) -> list[tuple[int, str]]:
        """Decode notificationConfigurationInfo into (NotificationEvent bit, address) pairs.

        SGP.22 v3.1 §5.5.3: NotificationConfigurationInformation has no tagged component in an
        AUTOMATIC TAGS module, so each entry is 30 { 80 NotificationEvent, 81 UTF8String }; one
        event bit may appear in several entries, one per recipient address.
        """
        configuration: list[tuple[int, str]] = []
        for raw_entry in self._split_tlv_sequence(value):
            entry_tag, entry_value, _, _ = read_tlv(raw_entry, 0)
            if entry_tag != b"\x30":
                raise ValueError("NotificationConfigurationInformation entry is not a SEQUENCE.")
            event_value = b""
            address = ""
            offset = 0
            while offset < len(entry_value):
                field_tag, field_value, _, next_offset = read_tlv(entry_value, offset)
                if field_tag == b"\x80":
                    event_value = field_value
                elif field_tag == b"\x81":
                    # UTF8String is a typed ASN.1 field: malformed input
                    # must reject the metadata request instead of silently
                    # deleting bytes and persisting a different address.
                    address = field_value.decode("utf-8", "strict")
                offset = next_offset
            if len(event_value) == 0 or len(address) == 0:
                raise ValueError("NotificationConfigurationInformation entry lacks its event or address.")
            for bit in sorted(self._notification_event_bits(event_value)):
                configuration.append((bit, address))
        return configuration

    @staticmethod
    def _notification_event_bits(value: bytes) -> set[int]:
        """Set bit positions of a NotificationEvent BIT STRING (first octet = unused bits)."""
        if len(value) < 1 or int(value[0]) > 7:
            raise ValueError("Malformed NotificationEvent BIT STRING.")
        content = value[1:]
        significant_bits = (len(content) * 8) - int(value[0])
        return {
            bit
            for bit in range(max(0, significant_bits))
            if content[bit // 8] & (0x80 >> (bit % 8))
        }

    def _parse_replace_session_keys_request(self, plaintext: bytes) -> dict[str, bytes]:
        root_tag, root_value, _, end = read_tlv(plaintext, 0)
        if root_tag != bytes.fromhex("BF26") or end != len(plaintext):
            raise ValueError("Expected BF26 ReplaceSessionKeysRequest.")
        fields: list[bytes] = []
        tagged_fields: dict[bytes, bytes] = {}
        offset = 0
        while offset < len(root_value):
            field_tag, field_value, _, next_offset = read_tlv(root_value, offset)
            if field_tag == b"\x04":
                fields.append(field_value)
            elif field_tag in (b"\x80", b"\x81", b"\x82"):
                tagged_fields[field_tag] = field_value
            else:
                raise ValueError("ReplaceSessionKeysRequest contained unexpected tag.")
            offset = next_offset
        if len(tagged_fields) > 0:
            if set(tagged_fields.keys()) != {b"\x80", b"\x81", b"\x82"}:
                raise ValueError("ReplaceSessionKeysRequest must contain 80/81/82 fields.")
            return {
                "initialMacChainingValue": tagged_fields[b"\x80"],
                "ppkEnc": tagged_fields[b"\x81"],
                "ppkCmac": tagged_fields[b"\x82"],
            }
        if len(fields) != 3:
            raise ValueError("ReplaceSessionKeysRequest must contain exactly three OCTET STRING fields.")
        return {
            "initialMacChainingValue": fields[0],
            "ppkEnc": fields[1],
            "ppkCmac": fields[2],
        }

    def _create_installed_profile_from_bpp(self) -> SimProfileEntry:
        session = self.state.sgp_session
        metadata = dict(session.bpp_store_metadata)
        if len(metadata) == 0:
            raise ValueError("StoreMetadataRequest was not decrypted before A3.")

        profile_name = str(metadata.get("profile_name", "")).strip() or f"Installed Profile {len(self.state.profiles) + 1}"
        service_provider = str(metadata.get("service_provider", "")).strip() or "YggdraSIM Lab"
        profile_class = str(metadata.get("profile_class", "operational")).strip().lower() or "operational"
        notification_address = (
            str(metadata.get("notification_address", "")).strip() or self._default_notification_address()
        )
        requested_iccid = str(metadata.get("iccid", "")).strip()
        try:
            check_profile_package_framing(session.bpp_unprotected_profile)
        except ValueError as error:
            raise BppProfileInterpretationError(str(error)) from error
        profile_image = decode_profile_image(
            session.bpp_unprotected_profile,
            default_iccid=requested_iccid,
            default_name=profile_name,
        )
        decoded_iccid = ""
        if profile_image is not None:
            decoded_iccid = str(profile_image.iccid or "").strip()
        if len(requested_iccid) > 0 and len(decoded_iccid) > 0 and requested_iccid != decoded_iccid:
            raise BppIccidMismatchError("StoreMetadata ICCID did not match decoded profile ICCID.")
        effective_iccid = requested_iccid or decoded_iccid or self._next_generated_iccid()
        if any(profile.iccid == effective_iccid for profile in self.state.profiles):
            raise BppDuplicateIccidError("Profile ICCID already exists on simulated eUICC.")
        aid = self._next_generated_profile_aid()
        if profile_image is not None:
            profile_image.iccid = effective_iccid
            profile_image.profile_name = str(profile_image.profile_name or "").strip() or profile_name
            self._upsert_profile_image_iccid(profile_image, effective_iccid)
        profile_imsi = ""
        profile_impi = ""
        if profile_image is not None:
            profile_imsi = str(profile_image.imsi or "").strip()
            profile_impi = str(profile_image.impi or "").strip()

        profile_auth_config = None
        if profile_image is not None:
            carried_config = getattr(profile_image, "auth_config", None)
            if carried_config is not None:
                profile_auth_config = carried_config

        profile = SimProfileEntry(
            aid=aid,
            iccid=effective_iccid,
            state="disabled",
            profile_class=profile_class,
            nickname=profile_name,
            service_provider=service_provider,
            profile_name=profile_name,
            imsi=profile_imsi,
            impi=profile_impi,
            notification_address=notification_address,
            upp_bytes=bytes(session.bpp_unprotected_profile),
            profile_image=profile_image,
            profile_source="upp",
            auth_config=profile_auth_config,
            notification_configuration=list(metadata.get("notification_configuration", [])),
            fallback_allowed=metadata.get("fallback_allowed"),
        )
        self.state.profiles.append(profile)
        rebuild_runtime_filesystem(self.state)
        self._sync_profile_store()
        return profile

    def _upsert_profile_image_iccid(self, profile_image, iccid: str) -> None:
        iccid_node = self._find_profile_image_node(profile_image, ("MF", "EF.ICCID"))
        if iccid_node is None:
            profile_image.nodes.append(
                self._make_profile_image_node(
                    path=("MF", "EF.ICCID"),
                    name="EF.ICCID",
                    kind="ef",
                    fid="2FE2",
                    structure="transparent",
                    data=encode_iccid_ef(iccid),
                    sfi=0x02,
                )
            )
            return
        iccid_node.data = encode_iccid_ef(iccid)
        iccid_node.records = []

    @staticmethod
    def _find_profile_image_node(profile_image, path: tuple[str, ...]):
        if profile_image is None:
            return None
        for node in getattr(profile_image, "nodes", []):
            if getattr(node, "path", ()) == path:
                return node
        return None

    @staticmethod
    def _make_profile_image_node(
        *,
        path: tuple[str, ...],
        name: str,
        kind: str,
        fid: str = "",
        structure: str = "transparent",
        data: bytes = b"",
        sfi: int | None = None,
    ):
        from SIMCARD.state import SimProfileFsNode

        return SimProfileFsNode(
            path=path,
            name=name,
            kind=kind,
            fid=fid,
            structure=structure,
            data=data,
            sfi=sfi,
        )

    def _next_generated_profile_aid(self) -> str:
        return next_generated_profile_aid(self.state.profiles)

    def _next_generated_iccid(self) -> str:
        used = {profile.iccid for profile in self.state.profiles}
        suffix = len(self.state.profiles) + 11
        while True:
            candidate = f"898811111111111111{suffix:02d}"
            if candidate not in used:
                return candidate
            suffix += 1

    def _parse_bf23(self, raw_tlv: bytes) -> dict[str, Any] | None:
        try:
            tag, value, _, _ = read_tlv(raw_tlv, 0)
            if tag != bytes.fromhex("BF23"):
                return None
            result: dict[str, Any] = {
                "remote_op_id": 0,
                "transaction_id": b"",
                "control_ref_template": {"keyType": b"", "keyLen": b"", "hostId": b""},
                "smdp_otpk": b"",
                "smdp_sign": b"",
                "remote_op_id_raw": b"",
                "transaction_id_raw": b"",
                "control_ref_template_raw": b"",
                "smdp_otpk_raw": b"",
            }
            offset = 0
            while offset < len(value):
                field_tag, field_value, field_raw, next_offset = read_tlv(value, offset)
                if field_tag == b"\x82":
                    result["remote_op_id"] = int.from_bytes(field_value, "big", signed=False)
                    result["remote_op_id_raw"] = field_raw
                elif field_tag == b"\x80":
                    result["transaction_id"] = field_value
                    result["transaction_id_raw"] = field_raw
                elif field_tag == b"\xA6":
                    result["control_ref_template_raw"] = field_raw
                    result["control_ref_template"] = self._parse_control_ref_template(field_value)
                elif field_tag == bytes.fromhex("5F49"):
                    result["smdp_otpk"] = field_value
                    result["smdp_otpk_raw"] = field_raw
                elif field_tag == bytes.fromhex("5F37"):
                    result["smdp_sign"] = field_value
                offset = next_offset
            return result
        except Exception:
            return None

    def _parse_control_ref_template(self, value: bytes) -> dict[str, bytes]:
        result = {"keyType": b"", "keyLen": b"", "hostId": b""}
        offset = 0
        while offset < len(value):
            field_tag, field_value, _, next_offset = read_tlv(value, offset)
            if field_tag == b"\x80":
                result["keyType"] = field_value
            elif field_tag == b"\x81":
                result["keyLen"] = field_value
            elif field_tag == b"\x84":
                result["hostId"] = field_value
            offset = next_offset
        return result

    def _verify_bf23_signature(self, bf23_info: dict[str, Any], session: SimSgpSession) -> bool:
        certificate_der = bytes(session.smdp_certificate or b"")
        if len(certificate_der) == 0:
            return False
        raw_signature = bytes(bf23_info.get("smdp_sign", b""))
        if len(raw_signature) != 64:
            return False
        signed_data = (
            bytes(bf23_info.get("remote_op_id_raw", b""))
            + bytes(bf23_info.get("transaction_id_raw", b""))
            + bytes(bf23_info.get("control_ref_template_raw", b""))
            + bytes(bf23_info.get("smdp_otpk_raw", b""))
            + tlv("5F49", bytes(session.euicc_otpk))
        )
        certificate = crypto_x509.load_der_x509_certificate(certificate_der)
        if self._certificate_is_revoked(certificate):
            return False
        public_key = certificate.public_key()
        der_signature = asym_utils.encode_dss_signature(
            int.from_bytes(raw_signature[:32], "big", signed=False),
            int.from_bytes(raw_signature[32:], "big", signed=False),
        )
        try:
            public_key.verify(der_signature, signed_data, ec.ECDSA(hashes.SHA256()))
        except Exception:
            return False
        return True

    def _raw_ecdsa_signature(
        self,
        private_key: ec.EllipticCurvePrivateKey,
        payload: bytes,
    ) -> bytes:
        signature_der = private_key.sign(bytes(payload), ec.ECDSA(hashes.SHA256()))
        r_value, s_value = asym_utils.decode_dss_signature(signature_der)
        return r_value.to_bytes(32, "big") + s_value.to_bytes(32, "big")

    def _build_self_signed_certificate(
        self,
        *,
        common_name: str = "Simulated eUICC",
        private_key: ec.EllipticCurvePrivateKey | None = None,
    ) -> bytes:
        key = private_key or ec.generate_private_key(ec.SECP256R1())
        name = crypto_x509.Name(
            [
                crypto_x509.NameAttribute(NameOID.COUNTRY_NAME, "XX"),
                crypto_x509.NameAttribute(NameOID.ORGANIZATION_NAME, "YggdraSIM"),
                crypto_x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            ]
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        certificate = (
            crypto_x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(crypto_x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .sign(key, hashes.SHA256())
        )
        return certificate.public_bytes(serialization.Encoding.DER)
