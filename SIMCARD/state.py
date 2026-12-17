# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Simulated SIM persistent state: profile FS nodes, auth config, PIN/PUK entries, and SD key records serialised to JSON."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, TypeVar


DEFAULT_SIM_ATR = bytes.fromhex("3B9F96801FC78031A073BE21136743200718000001A5")

_DEFAULT_HISTORY_ENTRIES = 256


def _resolve_history_cap() -> int:
    raw = str(os.environ.get("YGGDRASIM_SIM_HISTORY_CAP", "")).strip()
    if len(raw) == 0:
        return _DEFAULT_HISTORY_ENTRIES
    try:
        parsed = int(raw, 10)
    except ValueError:
        return _DEFAULT_HISTORY_ENTRIES
    if parsed < 1:
        return _DEFAULT_HISTORY_ENTRIES
    return parsed


MAX_HISTORY_ENTRIES = _resolve_history_cap()

_HistoryItem = TypeVar("_HistoryItem")


def append_bounded(
    target: list[_HistoryItem],
    value: _HistoryItem,
    maxlen: int = 0,
) -> list[_HistoryItem]:
    """Append *value* to *target*, dropping oldest entries past the cap.

    The engine is a process-wide singleton, so a list that grows once per
    APDU or per envelope grows for the life of the process. The list type
    stays ``list`` -- callers that index ``[-1]``, compare against a
    literal list, or take ``len(...)`` keep working; only entries older
    than the cap disappear. ``maxlen`` of 0 means MAX_HISTORY_ENTRIES,
    which ``YGGDRASIM_SIM_HISTORY_CAP`` overrides at import time.
    """
    cap = MAX_HISTORY_ENTRIES if maxlen <= 0 else maxlen
    target.append(value)
    excess = len(target) - cap
    if excess > 0:
        del target[:excess]
    return target


def _default_stk_imei_bcd() -> bytes:
    """ETSI TS 102 223 §8.20 / 3GPP TS 24.008 §10.5.1.4 IMEI encoding.

    Default IMEI ``086543245654321`` mirrors the controller-side
    default in :mod:`SCP03.logic.stk`. The byte layout is:

    - Byte 1: high nibble = first IMEI digit, low nibble = ``0xA``
      (type-of-identity ``010`` for IMEI, parity bit ``1`` for the
      odd 15-digit count).
    - Bytes 2-8: BCD nibble-swapped digit pairs (digits 2-15).
    """
    digits = "086543245654321"
    out = bytearray(8)
    out[0] = ((int(digits[0]) & 0x0F) << 4) | 0x0A
    for index in range(1, 8):
        low_digit = int(digits[2 * index - 1]) & 0x0F
        high_digit = int(digits[2 * index]) & 0x0F
        out[index] = (high_digit << 4) | low_digit
    return bytes(out)


def _default_stk_location_information() -> bytes:
    """ETSI TS 102 223 §8.19 / 3GPP TS 24.008 §10.5.1.3 GSM Location.

    7 bytes: 3-byte packed-BCD PLMN (MCC=001 / MNC=01, the default test
    USIM PLMN of 3GPP TS 31.124 v18.7 §27.22.2A) + 2-byte LAC (0x0001) + 2-byte Cell ID
    (0x0001).
    """
    return bytes.fromhex("00F110000100 01".replace(" ", ""))


@dataclass
class SimProfileFsNode:
    path: tuple[str, ...]
    name: str
    kind: str
    fid: str = ""
    aid: str = ""
    label: str = ""
    structure: str = "transparent"
    data: bytes = b""
    records: list[bytes] = field(default_factory=list)
    sfi: int | None = None
    # ETSI TS 102 221 §9 / TS 31.102 §4 access condition for UPDATE
    # operations. Recognized values:
    #   "always" - permissive, default. Honoured for backwards-compat
    #              with profile stores written before this field existed.
    #   "never"  - reject all writes (returns 6982).
    #   "pin1"   - require CHV1/PIN1 (P2=0x01) verified.
    #   "adm"    - require an authenticated SCP03 session OR any of the
    #              ADM CHVs (0x0A..0x0E) verified.
    write_acl: str = "always"
    # ETSI TS 102 221 §11.1.13/§11.1.14/§11.1.16/§11.1.17 file
    # lifecycle. The byte is echoed back in the FCP 8A tag and gates
    # READ/UPDATE/SEARCH:
    #   0x05 -- operational (activated). Default.
    #   0x04 -- operational (deactivated) after DEACTIVATE FILE.
    #   0x0C -- terminated. Set by TERMINATE EF / TERMINATE DF and
    #           irreversible -- subsequent ACTIVATE FILE is rejected.
    # Other values from §11.1.1.4.9 (creation, initialisation) are
    # accepted but never set by the simulator.
    lifecycle_state: int = 0x05
    # TCA SAIP v3.4.1 §8.3.2 ``linkPath``
    # (``Fcp.linkPath``, ``[PRIVATE 7]`` OCTET STRING). Concatenation
    # of 2-byte FIDs walking from the MF (or, for ADF-rooted paths,
    # from the temporary ADF FID) down to the file this slot
    # mirrors. An empty tuple means "no link" -- the file is
    # independent or its content is supplied directly. A non-empty
    # tuple instructs the runtime FS rebuild to copy ``data`` /
    # ``records`` / ``structure`` from the resolved target before
    # the Annex H mirror or template-default fallbacks fire.
    link_path: tuple[str, ...] = field(default_factory=tuple)


@dataclass
class SimProfileAuthConfig:
    algorithm: str = "milenage"
    ki: bytes = b""
    opc: bytes = b""
    op: bytes = b""
    amf: bytes = bytes.fromhex("8000")
    sqn: bytes = b"\x00" * 6
    # TUAK specific. Ignored for MILENAGE. Number of Keccak-f[1600] iterations.
    number_of_keccak: int = 1
    # Optional SAIP-sourced counter bound. Empty when unused.
    auth_counter_max: bytes = b""


@dataclass
class SimProfilePinEntry:
    """``PINConfiguration`` of a TCA SAIP v3.4.1 §8.5.1 Pin Code PE.

    ``key_reference`` is the ``PINKeyReferenceValue``, which equals the
    ETSI TS 102 221 §9.5.1 P2 byte: 0x01..0x08 = global PIN of App 1..8,
    0x0A..0x0E = ADM1..ADM5, 0x81..0x88 = local PIN of App 1..8,
    0x8A..0x8E = ADM6..ADM10; SAIP supports no universal PIN. ``value`` is
    the 8-byte PIN block exactly as the card would compare it (left-aligned
    ASCII digits, right-padded with 0xFF).
    """

    key_reference: int = 0x01
    value: bytes = b""
    unblock_reference: int = 0
    attributes: int = 0x00
    max_attempts: int = 3
    retries_remaining: int = 3


@dataclass
class SimProfilePukEntry:
    """``PUKConfiguration`` of a TCA SAIP v3.4.1 §8.5.2 PUK Code PE."""

    key_reference: int = 0x01
    value: bytes = b""
    max_attempts: int = 10
    retries_remaining: int = 10


@dataclass
class SimProfileSecurityDomainKey:
    """GP Card Spec v2.3.1 §11.5 PUT KEY entry materialised from
    ``securityDomain.keyList``. ``usage_qualifier`` and ``access`` carry
    the GP-defined bitmaps verbatim so downstream GP Registry / SCP03
    bring-up can reuse them without re-parsing the SAIP shape.
    """

    usage_qualifier: int = 0x00
    key_identifier: int = 0x00
    key_version: int = 0x00
    key_type: int = 0x00
    key_data: bytes = b""
    mac_length: int = 8
    counter: bytes = b""
    access: int = 0x00


@dataclass
class SimProfileSecurityDomain:
    """TCA SAIP v3.4.1 §8.6.1 Security Domain PE (``PE-SecurityDomain``).

    Mirrors the on-card GP §11.4 application registry tuple plus the
    SCP03/SCP02 keyset that is normally provisioned by INSTALL [for
    personalization] / STORE DATA.
    """

    instance_aid: str = ""
    class_aid: str = ""
    load_package_aid: str = ""
    privileges: bytes = b""
    lifecycle_state: int = 0x07
    install_parameters: bytes = b""
    uicc_toolkit_parameters: bytes = b""
    keys: list[SimProfileSecurityDomainKey] = field(default_factory=list)
    perso_data: list[bytes] = field(default_factory=list)


@dataclass
class SimProfileRfmInstance:
    """TCA SAIP v3.4.1 §8.8 RFM Parameters PE (``PE-RFM``).

    Captures the OTA SAT remote-file-management applet binding so
    SCP80 / SCP81 dispatch can match incoming TARs to the right
    instance and access policy. ``adf_aid`` is empty for MF/DF-scoped
    instances; ETSI TS 102 226 §8.4 limits each RFM instance to a
    single ADF binding.
    """

    instance_aid: str = ""
    tar_list: list[bytes] = field(default_factory=list)
    minimum_security_level: int = 0x00
    uicc_access_domain: bytes = b""
    uicc_admin_access_domain: bytes = b""
    adf_aid: str = ""
    adf_access_domain: bytes = b""
    adf_admin_access_domain: bytes = b""


@dataclass
class SimProfileCdmaParameter:
    """SAIP ``cdmaParameter`` ProfileElement projection."""

    authentication_key: bytes = b""
    ssd: bytes = b""
    hrpd_access_authentication_data: bytes = b""
    simple_ip_authentication_data: bytes = b""
    mobile_ip_authentication_data: bytes = b""


@dataclass
class SimProfileApplicationPackage:
    """SAIP ``application.loadBlock`` package payload."""

    load_package_aid: str = ""
    security_domain_aid: str = ""
    non_volatile_code_limit: bytes = b""
    load_block_object: bytes = b""


@dataclass
class SimProfileApplicationInstance:
    """SAIP ``application.instanceList`` application registry entry."""

    application_load_package_aid: str = ""
    class_aid: str = ""
    instance_aid: str = ""
    privileges: bytes = b""
    lifecycle_state: int = 0x07
    application_specific_parameters: bytes = b""
    uicc_toolkit_parameters: bytes = b""
    uicc_access_parameters: bytes = b""
    process_data: list[bytes] = field(default_factory=list)


@dataclass
class SimProfileNonStandardBlob:
    """SAIP ``nonStandard`` vendor extension payload."""

    issuer_oid: str = ""
    content: bytes = b""


@dataclass
class SimProfileSsimEaptlsBundle:
    """SAIP 3.4 ``ssimEaptls`` certificate/key bundle."""

    instance_aid: str = ""
    ca_certificate: bytes = b""
    client_certificate: bytes = b""
    client_certificate_chain: bytes = b""
    client_private_key: bytes = b""


@dataclass
class SimProfileImage:
    profile_name: str = ""
    iccid: str = ""
    imsi: str = ""
    impi: str = ""
    nodes: list[SimProfileFsNode] = field(default_factory=list)
    auth_config: SimProfileAuthConfig | None = None
    # SAIP profileHeader.connectivityParameters (TCA SAIP v3.4.1
    # §8.2.1 Profile header definition). Captured verbatim from the
    # SAIP image so SGP.32 ES10b.GetConnectivityParameters can echo the
    # same TLV stream a real card would. Empty bytes mean "not
    # provisioned".
    connectivity_params_http: bytes = b""
    # TCA SAIP v3.4.1 §8.5 PIN and PUK codes extracted from the BPP.
    # The runtime ``rebuild_runtime_filesystem`` path applies these to
    # ``SimCardState.chv_references`` so VERIFY PIN / UNBLOCK PIN react
    # to the issuer's secrets rather than the simulator's lab defaults.
    pin_codes: list[SimProfilePinEntry] = field(default_factory=list)
    puk_codes: list[SimProfilePukEntry] = field(default_factory=list)
    # TCA SAIP v3.4.1 §8.6.1 Security Domain PE instances (MNO-SD,
    # SSDs, RFM hosts). Holds GP keys + lifecycle state so the runtime
    # can bring up SCP03/SCP80 secure channels with the
    # issuer-provisioned material.
    security_domains: list[SimProfileSecurityDomain] = field(default_factory=list)
    # TCA SAIP v3.4.1 §8.8 RFM Parameters bindings. Non-functional
    # placeholders today but available to ``SIMCARD.scp80`` so OTA
    # dispatch can be wired up without re-parsing the BPP.
    rfm_instances: list[SimProfileRfmInstance] = field(default_factory=list)
    # ProfileHeader metadata not already projected to top-level fields.
    header_major_version: int = 0
    header_minor_version: int = 0
    header_pol: bytes = b""
    header_mandatory_services: tuple[str, ...] = field(default_factory=tuple)
    header_mandatory_gfste: tuple[str, ...] = field(default_factory=tuple)
    header_mandatory_aids: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    header_iot_pix: bytes = b""
    # SAIP metadata PEs that do not directly materialise EF nodes.
    cdma_parameter: SimProfileCdmaParameter | None = None
    application_packages: list[SimProfileApplicationPackage] = field(default_factory=list)
    application_instances: list[SimProfileApplicationInstance] = field(default_factory=list)
    non_standard_blobs: list[SimProfileNonStandardBlob] = field(default_factory=list)
    ssim_eaptls_bundles: list[SimProfileSsimEaptlsBundle] = field(default_factory=list)


@dataclass
class SimProfileEntry:
    aid: str
    iccid: str
    state: str = "enabled"
    profile_class: str = "test"
    nickname: str = ""
    service_provider: str = ""
    profile_name: str = ""
    imsi: str = ""
    impi: str = ""
    notification_address: str = ""
    upp_bytes: bytes = b""
    profile_image: SimProfileImage | None = None
    profile_source: str = "json"
    auth_config: SimProfileAuthConfig | None = None
    # SGP.32 §2.11.1.1 fallbackAttribute. At most one Profile on the
    # eUICC carries this flag at any time. ExecuteFallbackMechanism
    # consults this to pick the target Profile and ReturnFromFallback
    # uses it to clear the marker.
    fallback_attribute: bool = False
    # SGP.32 v1.3 §4.4 fallbackAllowed ('9F67', BOOLEAN OPTIONAL): whether the
    # Profile Owner authorises Fallback. None means the Profile Metadata
    # carried no such data item, and GetProfilesInfo omits it.
    fallback_allowed: bool | None = None
    # SGP.32 §5.9.16 enable.rollbackFlag. Set when the eIM-issued
    # ``enable`` PSMO requested rollback authorisation; cleared when
    # rollback is consumed or the IPA confirms attach.
    rollback_armed: bool = False
    # SGP.32 §2.5.x / §5.9.22 ecallIndication. Marks the Emergency
    # Profile (eCall) candidate so EnableEmergencyProfile /
    # DisableEmergencyProfile can locate it. At most one Profile per
    # eUICC carries this flag.
    ecall_indication: bool = False
    # SGP.32 §5.9.24 GetConnectivityParameters httpParams (also used
    # for CoAP). Sourced from the SAIP profile's ConnectivityParameters
    # element when present, or set explicitly via tooling/tests. Empty
    # bytes mean "parametersNotAvailable".
    connectivity_params_http: bytes = b""
    # SGP.22 v3.1 §5.5.3 notificationConfigurationInfo as (NotificationEvent bit, address)
    # pairs; one event bit may appear with several addresses. None means the Profile came
    # without Profile Metadata (seeded or imported), and one Notification goes to
    # notification_address; an empty list means metadata without the object, so no
    # Notification is generated.
    notification_configuration: list[tuple[int, str]] | None = None
    # The eSIM Port the Profile is enabled on under Multiple Enabled Profiles
    # (SGP.22 v3.1 §2.12; enabledOnEsimPort '9F24', §5.7.15); None for a disabled
    # Profile and on a single-interface card.
    esim_port: int | None = None


@dataclass
class SimFileNode:
    node_id: str
    name: str
    kind: str
    fid: str = ""
    aid: str = ""
    label: str = ""
    parent_id: str = ""
    structure: str = "transparent"
    data: bytes = b""
    records: list[bytes] = field(default_factory=list)
    children: list[str] = field(default_factory=list)
    sfi: int | None = None
    # See ``SimProfileFsNode.write_acl``. Carried at runtime so
    # ``EtsiFileSystem.update_binary`` / ``update_record`` can enforce
    # the policy without a second image lookup on the hot path.
    write_acl: str = "always"
    # ETSI TS 102 221 §11.1.1.4.9 file lifecycle (FCP tag 8A). Mirrors
    # ``SimProfileFsNode.lifecycle_state`` so DEACTIVATE / ACTIVATE FILE
    # can flip the runtime state without touching the persistent image
    # in the same code path.
    lifecycle_state: int = 0x05
    # TCA SAIP v3.4.1 §8.3.2 ``Fcp.linkPath`` -- chain of 2-byte FIDs
    # walking from the MF down to the file this node mirrors. Carried from
    # the parsed ``SimProfileFsNode.link_path`` so the runtime FS
    # builder and any later read-time alias resolver can follow the
    # link without re-walking the BPP image. See
    # ``etsi_fs._apply_explicit_file_links_from_profile``.
    link_path: tuple[str, ...] = field(default_factory=tuple)

    @property
    def total_size(self) -> int:
        if self.structure == "linear-fixed":
            return sum(len(record) for record in self.records)
        return len(self.data)

    @property
    def record_length(self) -> int:
        if len(self.records) == 0:
            return 0
        return len(self.records[0])


@dataclass
class SimNotificationEntry:
    seq_number: int
    operation: int
    address: str
    iccid: str
    aid: str = ""
    payload: bytes = b""


@dataclass
class SimEuiccPackageResultEntry:
    """SGP.32 §2.11.2.1 EuiccPackageResult held by the eUICC.

    The eUICC keeps the signed result in store until the IPA confirms
    delivery to the eIM via ES10b.RemoveNotificationFromList referencing
    ``seq_number``. Only the *signed* result variants
    (``euiccPackageResultSigned``) are persisted, per §2.11.2 paragraph 4.
    Verification-time errors (``euiccPackageErrorUnsigned`` /
    ``euiccPackageErrorSigned``) are returned but never stored.
    """

    seq_number: int
    eim_id: str
    counter_value: int
    eim_transaction_id: bytes = b""
    payload: bytes = b""


@dataclass
class SimScp03Session:
    key_version: int = 0x30
    host_challenge: bytes = b""
    card_challenge: bytes = b""
    security_level: int = 0
    authenticated: bool = False
    chaining_value: bytes = b"\x00" * 16
    ssc: int = 0
    selected_aid: str = ""


@dataclass
class SimSgpSession:
    card_challenge: bytes = b""
    transaction_id: bytes = b""
    server_address: str = ""
    server_challenge: bytes = b""
    authenticate_server_request: bytes = b""
    authenticate_server_response: bytes = b""
    prepare_download_request: bytes = b""
    prepare_download_response: bytes = b""
    euicc_signed1: bytes = b""
    euicc_signature1: bytes = b""
    euicc_signed2: bytes = b""
    euicc_signature2: bytes = b""
    euicc_otpk: bytes = b""
    euicc_ot_private_key: Any = None
    smdp_certificate: bytes = b""
    # otherCertsInChain of AuthenticateServer; CERT.DPpb.SIG shares its issuer with
    # CERT.DPauth.SIG (SGP.22 v3.1 §5.7.5), so PrepareDownload verifies against this chain.
    smdp_other_certificates: list[bytes] = field(default_factory=list)
    session_open: bool = False
    # SGP.32 v1.2 §5.9.6: granted at AuthenticateServer when immediate Profile enabling is
    # activated, CtxParams1 has no MatchingID and the server's OID and FQDN are the default
    # SM-DP+ data; ES10b.ImmediateEnable reads it after the installation.
    immediate_enable_granted: bool = False
    prepare_download_done: bool = False
    pending_bpp_segments: list[bytes] = field(default_factory=list)
    install_command_id: int = 0
    bpp_bsp: Any = None
    bpp_section: str = ""
    bpp_section_remaining: int = -1
    bpp_configure_isdp_request: bytes = b""
    bpp_store_metadata_request: bytes = b""
    bpp_store_metadata: dict[str, Any] = field(default_factory=dict)
    bpp_replace_session_keys_request: bytes = b""
    bpp_unprotected_profile: bytes = b""


@dataclass
class SimEuiccExtCardResources:
    system_apps_count: int = 3
    free_nvm: int = 0x02EC08
    free_ram: int = 0x2400


@dataclass
class SimIotSpecificInfo:
    iot_versions: list[bytes] = field(default_factory=lambda: [bytes.fromhex("010200")])
    ecall_supported: bool = True
    fallback_supported: bool = True


@dataclass
class SimEuiccInfoConfig:
    info1_svn: bytes = bytes.fromhex("020600")
    profile_version: bytes = bytes.fromhex("020301")
    svn: bytes = bytes.fromhex("020600")
    firmware_version: bytes = bytes.fromhex("030100")
    ts102241_version: bytes = bytes.fromhex("030300")
    globalplatform_version: bytes = bytes.fromhex("020300")
    uicc_capability_bits: list[int] = field(default_factory=lambda: [1, 2, 4, 13, 16, 17])
    # SGP.22 v3.1 EuiccRspCapability (p.220): additionalProfile(0), testProfileSupport(3).
    # rpmSupport(2) stays off while ES10b.LoadRPMPackage is not implemented, since an SM-DP+
    # adds rpmConfiguration to the Profile Metadata for an eUICC that declares it (p.294).
    rsp_capability_bits: list[int] = field(default_factory=lambda: [0, 3])
    euicc_category: int = 2
    forbidden_profile_policy_bits: list[int] = field(default_factory=lambda: [1, 2])
    pp_version: bytes = bytes.fromhex("030000")
    sas_accreditation_number: str = "KN-DN-UP-0327"
    ipa_mode: int = 1
    ext_card_resources: SimEuiccExtCardResources = field(default_factory=SimEuiccExtCardResources)
    iot_specific_info: SimIotSpecificInfo = field(default_factory=SimIotSpecificInfo)
    additional_pp_versions: list[bytes] = field(default_factory=lambda: [bytes.fromhex("030301")])


@dataclass
class SimEuiccConfiguredData:
    root_smds_address: str = "root-smds.example.com"
    additional_root_smds_addresses: list[str] = field(
        default_factory=lambda: ["smds2.yggdrasim.test", "smds3.yggdrasim.test"]
    )
    allowed_ci_pkids: list[bytes] = field(default_factory=list)
    ci_list: list[bytes] = field(default_factory=list)


@dataclass
class SimEimEntry:
    eim_id: str
    eim_fqdn: str = ""
    eim_id_type: int = 1
    counter_value: int = 1
    association_token: int = 1
    supported_protocol_bits: list[int] = field(default_factory=lambda: [0])
    euicc_ci_pkid: bytes = b""
    indirect_profile_download: bool = True
    eim_public_key_data: bytes = b""
    trusted_tls_public_key_data: bytes = b""


@dataclass
class SimScp03StaticKeys:
    kenc: bytes = bytes.fromhex("1122334455667788AABBCCDDEEFF0011")
    kmac: bytes = bytes.fromhex("1122334455667788AABBCCDDEEFF0011")
    dek: bytes = bytes.fromhex("1122334455667788AABBCCDDEEFF0011")
    kvn: int = 0x30


@dataclass
class SimScp80SecurityConfig:
    spi: str = "1621"
    kic: str = "15"
    kid: str = "15"
    tar: str = "B00000"
    key_enc: bytes = bytes.fromhex("1111111111111111")
    key_mac: bytes = bytes.fromhex("1111111111111111")
    # The counter of the last Command Packet taken under a checking SPI (TS
    # 102 225 v19 clause 5.1.4); held for the card's life in this process.
    counter: int = 0
    # A low counter answered with the unsecured '06' (Unidentified security
    # error, CNTR zero, no CC, nothing ciphered) where Table 5 gives '02'
    # (CNTR low), as a card that cannot secure its PoR does under clause 4.1
    # rule 4. Off: '02'. The shared engine also takes it from
    # YGGDRASIM_SIM_OTA_LOW_COUNTER_06.
    low_counter_unsecured_06: bool = False


@dataclass
class SimToolkitMenuItem:
    identifier: int
    text: str


@dataclass
class SimToolkitState:
    bootstrap_enabled: bool = True
    provide_imei: bool = True
    menu_title: str = ""
    menu_items: list[SimToolkitMenuItem] = field(
        default_factory=lambda: [
            SimToolkitMenuItem(identifier=0x80, text="Add Profile"),
            SimToolkitMenuItem(identifier=0x81, text="List Profiles"),
            SimToolkitMenuItem(identifier=0x82, text="Get Eim Package"),
        ]
    )
    event_list: list[int] = field(default_factory=lambda: [0x03, 0x09, 0x0A, 0x12])
    poll_strategy: str = "timer"
    timer_management_seconds: int = 30
    timer_management_id: int = 1
    timer_management_auto_rearm: bool = True
    poll_interval_seconds: int = 60
    language: bytes = b"en"
    location_information: bytes = field(default_factory=_default_stk_location_information)
    imei: bytes = field(default_factory=_default_stk_imei_bcd)
    # ETSI TS 102 223 §6.4.15 PROVIDE LOCAL INFORMATION carry-along
    # state. The terminal supplies these via TERMINAL RESPONSE; the
    # simulator caches the most recent value so an STK applet (or a
    # test) can query "what did the terminal last report".
    #   date_time_timezone: TS 102 223 §8.39 raw 7-byte bcd payload.
    #   imeisv: §8.66 raw 16-digit BCD identifier.
    #   battery_state: TS 102 223 v18.3 §8.76 single byte (0=very low ... 4=full).
    #   access_technology: §8.61 single byte (0=GSM, 3=UTRAN, 8=E-UTRAN, 11=NG-RAN).
    date_time_timezone: bytes = b""
    imeisv: bytes = b""
    battery_state: int = 0
    access_technology: int = 0
    terminal_profile: bytes = b""
    # The last TERMINAL CAPABILITY data field as sent; the decoded values follow.
    terminal_capability: bytes = b""
    # ETSI TS 102 221 v18.4 clause 11.1.19 Terminal Capability decoded
    # fields. Each TERMINAL CAPABILITY APDU carries the objects of the
    # template 'A9' (clause 11.1.19.2); the latest decoded values are
    # latched here so an applet / test can introspect terminal support
    # without walking the raw blob list, and cleared at card reset.
    #   terminal_extended_logical_channels: stays 0; clause 11.1.19.2.2
    #     has the UICC read every '81' as if it had zero length.
    #   terminal_extended_logical_channels_declared: an '81' arrived in
    #     this card session, at any length (clause 11.1.19.2.2).
    #   terminal_euicc_capabilities / terminal_sgp32_euicc_capabilities:
    #     '83' (GSMA SGP.22) and '84' (GSMA SGP.32), clause 11.1.19.2.4.
    terminal_power_supply: int = 0
    terminal_extended_logical_channels: int = 0
    terminal_extended_logical_channels_declared: bool = False
    terminal_additional_interfaces: bytes = b""
    terminal_euicc_capabilities: bytes = b""
    terminal_sgp32_euicc_capabilities: bytes = b""
    envelope_history: list[bytes] = field(default_factory=list)
    last_terminal_response: bytes = b""
    bootstrap_initialized: bool = False
    active_proactive_command: bytes = b""
    next_command_number: int = 1
    open_channel_active: bool = False
    open_channel_protocol: str = ""
    open_channel_endpoint: str = ""
    open_channel_network_access_name: str = ""
    open_channel_transport_protocol_type: int = 0
    bip_bootstrap_phase: str = ""
    bip_bootstrap_dns_query: bytes = b""
    bip_bootstrap_resolved_address: str = ""
    # ETSI TS 102 223 §8.7 / §8.56 -- channel identifier reported by
    # the terminal in the OPEN CHANNEL TR channel-status TLV
    # (``38 02 [byte1] [byte2]``, channel id = byte1 & 0x07). Stored
    # so the SEND DATA / RECEIVE DATA / CLOSE CHANNEL builders can
    # encode the destination device identity as ``0x20 + ch_id``
    # rather than the generic terminal id (0x82); reference cards
    # that fail us with general-result 0x3A / additional-info 0x03
    # ("Channel identifier not valid") rely on this exact dest byte.
    open_channel_id: int = 0
    last_channel_data_sent: int = 0
    last_received_channel_data: bytes = b""
    received_channel_history: list[bytes] = field(default_factory=list)
    # ETSI TS 102 223 §7.5 Event Download bookkeeping. The simulator
    # records the most recent event-code delivered by the terminal so
    # an STK applet can poll "did we just see an idle-screen / browser
    # termination / network-rejection notification". Bounded by
    # ``append_bounded``; the oldest entries drop past the cap.
    event_history: list[int] = field(default_factory=list)
    last_event_code: int = 0
    idle_screen_available: bool = False
    last_browser_termination_cause: int = 0
    last_network_rejection_cause: bytes = b""
    # ETSI TS 102 223 §7.5.14 Local Connection event ('0D'). Tracks
    # whether the most recent local-bearer notification reported the
    # connection as established (True) or terminated (False).
    local_connection_active: bool = False
    # ETSI TS 102 223 §6.4.27 TIMER MANAGEMENT bookkeeping. The card
    # tracks up to 8 timers per spec (timer-id 0x01..0x08); this map
    # is keyed by id and stores the remaining seconds. ``None`` means
    # "not running".
    timer_table: dict[int, int] = field(default_factory=dict)
    last_expired_timer_id: int = 0
    # TIMER MANAGEMENT can be used as the primary proactive bring-up,
    # with POLL INTERVAL retained as a legacy fallback.
    # ETSI TS 102 223 §6.4.7 POLLING OFF state. Set when the terminal
    # acknowledges POLLING OFF; cleared by SET UP IDLE MODE / new
    # POLL INTERVAL.
    polling_off_active: bool = False
    # ETSI TS 102 223 §6.4.34 DECLARE SERVICE registrations. Each
    # entry is the raw service-record TLV blob; the order is
    # preserved so an STK applet can replay them after a session
    # reset.
    declared_services: list[bytes] = field(default_factory=list)
    # ETSI TS 102 223 §6.4.32 / §6.4.33 service-discovery scratch
    # space. ``last_service_search_result`` caches the matching
    # service-record blob (or empty if not found) returned in the
    # most recent SERVICE SEARCH terminal response.
    # ``last_service_information`` stores the service-info blob
    # returned by GET SERVICE INFORMATION.
    last_service_search_result: bytes = b""
    last_service_information: bytes = b""
    # ETSI TS 102 223 §6.4.11..14 multi-card terminal API. The
    # simulator caches the most recent values so an STK applet can
    # query the readers it has interacted with.
    powered_card_readers: set[int] = field(default_factory=set)
    last_reader_status: bytes = b""
    last_card_apdu_response: bytes = b""
    last_card_apdu_reader: int = 0
    # ETSI TS 102 223 v18.3 §6.4.23 RUN AT COMMAND terminal-response
    # bookkeeping. The simulator stores both the raw bytes and a
    # utf-8 best-effort decode so test fixtures can match either
    # against the recorded modem reply.
    last_at_response: bytes = b""
    last_at_response_text: str = ""
    # ETSI TS 102 223 v18.3 §7.5.18 HCI connectivity event. Tracks
    # whether the most recent embedded-SE HCI gate notification
    # signalled the gate as connected (True) or disconnected
    # (False).
    hci_connectivity_active: bool = False
    # ETSI TS 102 223 v18.3 §6.4.35 SET FRAMES bookkeeping. The card
    # advertises one or more frames (sub-rectangles of the display)
    # via this proactive; on a successful TR the layout is cached
    # so a follow-on toolkit applet can render relative to the
    # negotiated geometry.
    last_set_frames_layout: bytes = b""
    last_set_frames_default_id: int = 0
    # ETSI TS 102 223 v18.3 §6.4.36 GET FRAME STATUS. The Frames
    # Information TLV (tag 0x49 / 0xC9) returned by the terminal
    # describes how many frames are available and which is active.
    last_frames_information: bytes = b""
    # ETSI TS 102 223 v18.3 §7.5.19 Contactless state request event
    # (event code 0x16) bookkeeping. The status byte (TLV 0x40)
    # tracks whether the contactless front-end is currently
    # active.
    contactless_active: bool = False
    # 3GPP TS 31.111 v19.4 §7.5.21 IMS Registration Event (0x17) and
    # §7.5.20 Incoming IMS Data event (0x18). The simulator caches the
    # most recent registration-status byte plus the IMS payload so
    # an STK applet can correlate the two without scraping the
    # event history.
    ims_registered: bool = False
    last_ims_event_data: bytes = b""
    # 3GPP TS 23.041 §9.4.1 Cell Broadcast Download (envelope D2)
    # bookkeeping. The CB page TLV (0x8C) carries 88 bytes split
    # into Serial Number (2), Message Identifier (2), DCS (1),
    # Page parameter (1) and 82 bytes of content; the simulator
    # caches each field plus the raw page so an STK applet can
    # match either encoding.
    last_cb_serial_number: int = 0
    last_cb_message_id: int = 0
    last_cb_dcs: int = 0
    last_cb_page_parameter: int = 0
    last_cb_content: bytes = b""
    last_cb_page_raw: bytes = b""
    cb_pages_received: int = 0
    # ETSI TS 102 223 §7.5.6 Menu Selection (envelope D3) latch.
    # The terminal forwards the user-selected item identifier (TLV
    # 0x90) plus an optional help-request flag (qualifier byte 0
    # bit 0). The simulator stores the most recent selection so an
    # STK applet does not have to scrape the envelope history.
    last_menu_item_id: int = 0
    last_menu_help_request: bool = False
    menu_selections: list[int] = field(default_factory=list)
    # ETSI TS 102 223 §6.4 proactive-response latches (round 11).
    # Each "send" / "play" / "notify" proactive that previously
    # had no dedicated TR handler now persists its outcome here.
    last_send_ss_result: int = 0
    last_send_ss_additional: bytes = b""
    last_send_ss_response: bytes = b""
    last_send_ussd_result: int = 0
    last_send_ussd_response_text: str = ""
    last_send_ussd_response_dcs: int = 0
    last_send_short_message_result: int = 0
    last_send_dtmf_result: int = 0
    last_play_tone_result: int = 0
    last_language_notification_result: int = 0
    # ETSI TS 102 223 §6.4.21 LAUNCH BROWSER TR-side latch (round
    # 14). The terminal response only echoes a result code per
    # §6.6.21; the corresponding browser-termination event already
    # latches into ``last_browser_termination_cause``. Keeping the
    # outcome of the launch itself separate lets a polling tool
    # distinguish "browser refused to start" from "browser ran and
    # the user closed it later".
    last_launch_browser_result: int = 0
    # ETSI TS 102 223 §6.4.5 REFRESH TR-side latch (round 15). The
    # terminal response carries only a result code per §6.6.5; the
    # simulator caches the refresh-mode that the TR confirmed plus a
    # monotonic attempt counter so an STK applet can distinguish
    # "refresh accepted" from "REFRESH already in progress" without
    # walking the command queue.
    last_refresh_result: int = 0
    last_refresh_mode: int = 0
    refresh_attempts: int = 0
    # ETSI TS 102 223 §6.4.13 SET UP CALL TR-side latch (round 15).
    # The TR per §6.6.13 carries the result code and may include
    # Additional Information (TLV ``1A`` / ``9A``) describing the
    # network-side cause when the call could not be established.
    # The simulator caches the result, the additional-info blob,
    # and the dialled number echoed by the proactive command so
    # tests can correlate a SET UP CALL with its outcome.
    last_set_up_call_result: int = 0
    last_set_up_call_additional: bytes = b""
    last_set_up_call_address: str = ""
    # ETSI TS 102 223 §6.4.1 DISPLAY TEXT (round 16). The TR per
    # §6.6.1 only echoes a result code; the simulator caches it
    # so a polling tool can confirm the text actually rendered.
    last_display_text_result: int = 0
    # ETSI TS 102 223 §6.4.2 GET INKEY (round 16). The TR per
    # §6.6.2 carries the user-typed character in TLV ``0D`` /
    # ``8D`` (DCS + 1 unit). The simulator latches the result
    # plus the decoded character (best-effort; UCS-2 is decoded
    # to a single code point when possible).
    last_get_inkey_result: int = 0
    last_get_inkey_text: str = ""
    last_get_inkey_dcs: int = 0
    # ETSI TS 102 223 §6.4.3 GET INPUT (round 16). The TR per
    # §6.6.3 carries the user-typed string in TLV ``0D`` / ``8D``
    # plus a result. The simulator caches both so a paired test
    # can validate the text the modem returned.
    last_get_input_result: int = 0
    last_get_input_text: str = ""
    last_get_input_dcs: int = 0
    # ETSI TS 102 223 §6.4.4 SELECT ITEM (round 16). The TR per
    # §6.6.4 carries the chosen item identifier in TLV ``10`` /
    # ``90``. The simulator latches the result + chosen id.
    last_select_item_result: int = 0
    last_select_item_id: int = 0
    # ETSI TS 102 223 §6.4.5 SET UP MENU (round 16). TR carries
    # only a result code; the simulator latches it independently
    # of the menu selections envelope so a tool can know whether
    # the menu was actually committed by the terminal.
    last_set_up_menu_result: int = 0
    # ETSI TS 102 223 §6.4.20 SET UP IDLE MODE TEXT (round 16).
    # TR carries only a result code.
    last_set_up_idle_mode_text_result: int = 0
    # ETSI TS 102 223 §6.4.2 / §6.4.3 simple proactive TR latches
    # (round 13). MORE TIME and POLL INTERVAL only carry a result
    # code on the TR side; POLL INTERVAL additionally echoes the
    # negotiated polling duration the terminal accepted.
    last_more_time_result: int = 0
    last_poll_interval_result: int = 0
    last_poll_interval_negotiated_seconds: int = 0
    last_poll_interval_negotiated_raw: bytes = b""
    # ETSI TS 102 223 v18.3 §7.5.1-§7.5.3 MT call / call connected /
    # call disconnected event downloads (round 12). The simulator
    # captures the per-event metadata so STK
    # applets can correlate MT-call -> Call-Connected -> Call-
    # Disconnected without scraping ``event_history``.
    last_mt_call_transaction_id: int = 0
    last_mt_call_address: str = ""
    last_mt_call_subaddress: bytes = b""
    last_call_connected_transaction_id: int = 0
    last_call_disconnected_transaction_id: int = 0
    last_call_disconnected_cause: bytes = b""
    call_active: bool = False
    # TS 102 223 v18.3 §7.5.5 User activity event. The terminal
    # raises this when the user touches a key / dial; the simulator just bumps a
    # monotonic counter so an STK applet polling for activity
    # gets a non-decreasing signal.
    user_activity_count: int = 0
    # TS 102 223 v18.3 §7.5.12 Access Technology Change Event.
    # Byte 0 is the code of TS 102 223 v18.3 §8.61 Access technology
    # (0x00 = GSM, 0x03 = UTRAN, 0x08 = E-UTRAN, 0x0A = 3GPP NG-RAN).
    last_access_technology: int = 0
    access_technology_changes: int = 0
    # TS 102 223 v18.3 §7.5.13 Display parameters changed event. The
    # TLV payload carries terminal-side display geometry; the simulator caches
    # the raw blob plus a counter so a UI-aware applet can react
    # without parsing every event.
    last_display_parameters: bytes = b""
    display_parameters_changes: int = 0
    # ETSI TS 102 223 v18.3 §7.5.4 Location status event download
    # (round 17). The 1-byte status TLV (0x9B / 0x1B) takes one
    # of three values:
    #   0x00 normal service
    #   0x01 limited service
    #   0x02 no service
    # The simulator latches the latest reading plus an events-
    # received counter that bumps on every envelope. The counter
    # mirrors the behaviour of ``display_parameters_changes`` so
    # an applet that just wants "did I get any Location Status
    # event since boot?" can read the counter without comparing
    # values.
    last_location_status: int = 0
    location_status_changes: int = 0
    # ETSI TS 102 223 v18.3 §7.5.10 Data available event download
    # (round 17). The terminal raises this with TLV 0x37 (Channel
    # Data Length) -- and optionally TLV 0x38 (Channel Status) --
    # when a BIP socket has accumulated received data ready for
    # the applet to drain via RECEIVE DATA. The simulator latches
    # the announced length plus a counter so polling tests can
    # detect the trigger without scraping event_history. The
    # browser_termination_cause branch on the same event code
    # remains untouched.
    last_data_available_channel_length: int = 0
    last_data_available_channel_status: bytes = b""
    data_available_events: int = 0
    # ETSI TS 102 223 v18.3 §7.5.17 Frames Information changed event
    # (round 17). When the user reshapes the terminal display
    # the modem forwards the new layout under TLV 0x49 (Frames
    # Information). The simulator already exposes
    # ``last_frames_information`` from SET FRAMES TR responses;
    # this counter increments on each event so applets can tell
    # how many times the user reshaped the display since boot.
    frames_information_changes: int = 0
    # ETSI TS 102 223 v18.3 §7.5.7 Card reader status event download
    # (round 17). Multi-card terminals broadcast a 1-byte status
    # under TLV 0xA0 (Card Reader Status) describing the reader
    # whose state changed (bit 7 = card present, bit 6 = card
    # powered, bits 0..3 = reader id). The simulator latches the
    # raw byte and the affected reader id so an applet that
    # registered for the event can react without re-parsing.
    last_card_reader_status: int = 0
    last_card_reader_id: int = 0
    card_reader_status_events: int = 0
    # ETSI TS 102 223 §6.4.16 SET UP EVENT LIST TR latch (round
    # 18). The TR per §6.6.16 carries only a result byte. The
    # corresponding event-list registration flow is exercised by
    # the SCP03 helper that builds the proactive command; this
    # latch lets a polling tool confirm that the terminal accepted
    # the new list (vs. responding with terminal busy / unable).
    last_set_up_event_list_result: int = 0
    # ETSI TS 102 223 §6.4.4 POLLING OFF TR latch (round 18). The
    # TR per §6.6.4 echoes only a result byte; the simulator
    # already toggles ``polling_off_active`` on success. The
    # result-code latch records non-success outcomes too so a
    # polling applet can detect a "terminal refused to disable
    # polling" without scraping the command queue.
    last_polling_off_result: int = 0
    # ETSI TS 102 223 §6.4.27 TIMER MANAGEMENT TR latch (round
    # 18). The TR carries the result byte plus the timer-id /
    # timer-value TLVs already consumed by
    # _apply_timer_management_response. The result-code field
    # mirrors the other proactive latches so a polling applet can
    # tell "terminal accepted start" (0x00) from "terminal busy"
    # (0x20) without inspecting timer_table.
    last_timer_management_result: int = 0
    # ETSI TS 102 223 §6.4.15 PROVIDE LOCAL INFORMATION TR latch
    # (round 18). The qualifier byte selects which datum the
    # terminal must return (0x00 location info, 0x01 IMEI, 0x03
    # date/time, ..) and the simulator already harvests each
    # decoded field via _apply_provide_local_information_response.
    # The result-code latch + echoed qualifier lets a polling tool
    # confirm "I asked for X and the terminal answered with X"
    # without comparing every individual cache.
    last_provide_local_information_result: int = 0
    last_provide_local_information_qualifier: int = 0
    # 3GPP TS 31.111 §7.3.1.1 Call Control by USIM envelope decode
    # (round 19). The terminal forwards every MO call attempt to
    # the SIM via the D4 envelope so the operator can intercept /
    # blacklist / re-route. The simulator now extracts the dialled
    # number (TLV 06/86), TON/NPI byte, optional sub-address
    # (08/88), Capability Configuration Parameters (07/87) and
    # the calling-area Location Information (13/93). The envelope
    # response remains the canned "Allowed, no modification" reply
    # because vendor-specific call-control logic belongs in an
    # applet, not the simulator core.
    last_cc_address: str = ""
    last_cc_address_ton_npi: int = 0
    last_cc_subaddress: bytes = b""
    last_cc_capability_params: bytes = b""
    last_cc_location_information: bytes = b""
    cc_envelopes_received: int = 0
    # 3GPP TS 31.111 §7.3.2.1 MO Short Message Control envelope
    # decode (round 19). The terminal forwards every MO SMS to
    # the SIM via the D5 envelope so the operator can intercept
    # the destination address or override the SC. The simulator
    # extracts the destination (RP-DA, first Address TLV) and
    # the SC address (RP-OA, second Address TLV) plus the
    # calling-area Location Information.
    last_mo_sms_destination_address: str = ""
    last_mo_sms_destination_ton_npi: int = 0
    last_mo_sms_sc_address: str = ""
    last_mo_sms_sc_ton_npi: int = 0
    last_mo_sms_location_information: bytes = b""
    mo_sms_envelopes_received: int = 0
    # 3GPP TS 31.111 v19.4 §7.6.2 ENVELOPE (USSD Data Download) decode (round
    # 19). The terminal forwards an MT USSD that the network
    # initiated, wrapped in the D9 envelope; the body carries the
    # USSD String TLV (8A) with byte 0 = DCS, bytes 1.. = encoded
    # text. The simulator latches the DCS, the raw bytes, and a
    # best-effort decoded string so an applet can react without
    # reparsing the envelope.
    last_ussd_download_dcs: int = 0
    last_ussd_download_text: str = ""
    last_ussd_download_raw: bytes = b""
    ussd_downloads_received: int = 0


@dataclass
class SimChvReference:
    reference: int
    value: str = ""
    unblock_value: str = ""
    enabled: bool = True
    verified: bool = False
    retry_limit: int = 3
    retries_remaining: int = 3
    unblock_retry_limit: int = 10
    unblock_retries_remaining: int = 10


@dataclass
class SimGpAppEntry:
    """GP Card Spec v2.3.1 §11.4 registry entry.

    ``kind`` is one of:

    - ``"sd"``       Security Domain (ISD, ECASD, ISD-P, MNO-SD, SSD).
    - ``"application"`` Java Card applet instance.
    - ``"elf"``      Executable Load File (CAP package).
    - ``"module"``   Executable Module (applet class within a CAP).

    ``lifecycle_state`` follows §11.1.1 / §11.1.2:

    - 0x01 LOADED          (ELF only)
    - 0x03 INSTALLED       (Application only)
    - 0x07 SELECTABLE      (Application; for SDs this is "PERSONALIZED")
    - 0x0F PERSONALIZED    (Application)
    - 0x83 LOCKED          (Application and Security Domain: b8 set with
                            b2 b1 = 1 1, GPC v2.3.1 tables 11-4 and 11-5;
                            0x7F is the card's CARD_LOCKED, table 11-6)
    """

    aid: str = ""
    privileges: bytes = b""
    lifecycle_state: int = 0x07
    kind: str = "application"
    associated_elf: str = ""
    modules: list[str] = field(default_factory=list)


@dataclass
class SimGpInstallContext:
    """Mirror of an in-flight INSTALL [for load] / LOAD chain.

    The simulator does not actually verify CAP file bytecode, so the
    accumulated ``load_buffer`` is retained only so the caller can
    inspect it during tests; once the LOAD sequence completes the
    ELF AID is registered into ``SimCardState.gp_apps`` and the
    context is reset.
    """

    pending_elf_aid: str = ""
    pending_sd_aid: str = ""
    load_buffer: bytes = b""
    expected_block: int = 0
    last_block_seen: bool = False


@dataclass
class SimGbaKeyMaterial:
    """GBA_U key material one application holds (TS 31.102 v19.5 §7.1.1.4 / §7.1.1.5).

    ``ks`` (CK || IK) and ``rand`` come from the last Bootstrapping Mode run;
    a new run replaces both and leaves the NAF keys alone. ``naf_keys`` maps a
    NAF_ID (hex) to its Ks_int_NAF and B-TID, at most one pair per NAF_ID,
    oldest evicted past ``MAX_HISTORY_ENTRIES``. ``naf_record_order`` lists
    EF_GBANL record numbers, the most recently derived first: the overwrite
    order §7.1.1.5 gives when no record is free.
    """

    ks: bytes = b""
    rand: bytes = b""
    naf_keys: dict[str, tuple[bytes, bytes]] = field(default_factory=dict)
    naf_record_order: list[int] = field(default_factory=list)


@dataclass
class SimMepConfig:
    """The simulated eUICC's Multiple Enabled Profiles capability (SGP.22 v3.1 §2.12).

    Off while ``modes`` is empty: the card is a single-interface card, its ATR
    offers no LSIs and MANAGE LSI is not an instruction it knows. On, the ATR
    sets b8 and b1 of the first tBi after T = 15 (ETSI TS 102 221 v18.4 §6.3.3,
    Table 6.7) and the card answers MANAGE LSI (§11.1.25).

    - ``modes``: the MEP modes the eUICC supports, '01' MEP-A1, '02' MEP-A2,
      '03' MEP-B (SGP.22 v3.1 §3.4.1.1, Table 6d), in the order the configure
      LSIs answer lists them ("in arbitrary order", Table 6e).
    - ``highest_lsi``: the highest LSI the card offers (at most '1F', TS 102 221
      v18.4 §7.5); ``enabled_max``: how many Profiles it can hold enabled.
    - ``nad``: LSI indication by the NAD byte (Table 11.34d). The facade has no
      NAD, so it stays off.
    - ``lsi_used_without_pps``: take LSIs as indicated for every card session in
      place of the PPS2 a PC/SC-shaped facade cannot carry (§7.5).
    - ``strict_isdr_port``: under MEP-B, refuse ES10 on a port without a
      TERMINAL PROFILE in its LSE session.
    - ``multi_profile_state``: the profileState GetProfilesInfo reports under
      MEP-B for a Profile enabled on a port other than the Command Port, which
      SGP.22 v3.1 §5.7.15 leaves EUM specific ("enabled" or "disabled").
    - ``a2_refresh_command_error``: under MEP-A2 answer a set refreshFlag with
      commandError, the option SGP.22 v3.1 §5.7.16 gives the eUICC ("MAY").
    """

    modes: list[int] = field(default_factory=list)
    highest_lsi: int = 2
    enabled_max: int = 2
    nad: bool = False
    lsi_used_without_pps: bool = True
    strict_isdr_port: bool = True
    multi_profile_state: str = "enabled"
    a2_refresh_command_error: bool = True

    def enabled(self) -> bool:
        return len(self.modes) > 0


@dataclass
class SimLseSession:
    """What the LSE base agreed for the current card session (ETSI TS 102 221 v18.4 §7.5, §11.1.25).

    Forgotten at every reset of the physical interface; LSI 0 is selected at the
    start of a card session.
    """

    used: bool = False
    configured: bool = False
    selected: int = 0
    highest: int = 0
    nad: bool = False
    mode: int = 0
    enabled_max: int = 0
    terminal_modes: tuple[int, ...] = ()


@dataclass
class SimCardState:
    atr: bytes
    eid: str
    iccid: str
    imsi: str
    default_dp_address: str
    root_ci_pkid: bytes
    isdr_aid: str = ""
    isdr_label: str = "ISDR"
    ecasd_aid: str = ""
    ecasd_label: str = "ECASD"
    mno_sd_aid: str = ""
    mno_sd_label: str = "MNO-SD"
    euicc_store_path: str = ""
    profile_store_path: str = ""
    euicc_info: SimEuiccInfoConfig = field(default_factory=SimEuiccInfoConfig)
    configured_data: SimEuiccConfiguredData = field(default_factory=SimEuiccConfiguredData)
    eim_entries: list[SimEimEntry] = field(default_factory=list)
    eum_certificate_der: bytes = b""
    euicc_certificate_der: bytes = b""
    # SK.EUICC.ECDSA (PKCS#8 PEM) when the SGP.26 Variant O key cannot be read:
    # generated once and kept with euicc_certificate_der in the eUICC store, so
    # the certificate and every signature use one key across processes.
    euicc_private_key_pem: bytes = b""
    scp03_keys: SimScp03StaticKeys = field(default_factory=SimScp03StaticKeys)
    scp80_security: SimScp80SecurityConfig = field(default_factory=SimScp80SecurityConfig)
    current_node_id: str = "3F00"
    # Counters, not lists: the engine is a process-wide singleton and both
    # of these grew once per APDU / per OTA payload for the life of the
    # process. Only the count was ever read.
    ota_count: int = 0
    apdu_count: int = 0
    pending_fetch_queue: list[bytes] = field(default_factory=list)
    current_protocol: int | None = None
    # Monotonic per-engine reset generation used by read-only validation to
    # detect state changes between previewed APDU commands.
    reset_counter: int = 0
    profiles: list[SimProfileEntry] = field(default_factory=list)
    nodes: dict[str, SimFileNode] = field(default_factory=dict)
    base_nodes: dict[str, SimFileNode] = field(default_factory=dict)
    active_profile_aid: str = ""
    notifications: list[SimNotificationEntry] = field(default_factory=list)
    next_notification_seq: int = 1
    # SGP.32 §2.11.2 stored eUICC Package Results (signed). Drained by the
    # IPA via ES10b.RemoveNotificationFromList referencing ``seq_number``.
    euicc_package_results: list[SimEuiccPackageResultEntry] = field(default_factory=list)
    # The result of the last eUICC Package, kept after the IPA deleted it from the list above:
    # a successful ES10b.ProfileRollback returns it again with a rollbackResult appended
    # (SGP.32 v1.3 §5.9.16). One entry, replaced by every package.
    last_euicc_package_result: SimEuiccPackageResultEntry | None = None
    # SGP.22 §5.7.13 LoadCRL persistence. Each entry is one canonical,
    # signature-validated X.509 CRL in DER form. Server certificates are
    # checked against current entries during authenticated RSP flows.
    loaded_crls: list[bytes] = field(default_factory=list)
    # eSIM CA RootCA certificates (DER) whose public keys verify RSP Server certificate chains
    # (SGP.22 v3.1 §5.7.13, §4.5.2.2); a test persona supplies them. The built-in test CI from
    # the Workspace is used as well.
    ci_certificates: list[bytes] = field(default_factory=list)
    # SGP.32 §2.11.1 monotonic association-token allocator. Starts at 0 and
    # increments to produce the next association token; it MUST NOT be
    # resettable by eUICC Memory Reset, hence its own counter.
    association_token_counter: int = 0
    # Off by default. When set, the simulator follows the specification where it otherwise
    # keeps a convenience behaviour, e.g. ES10b.AddInitialEim refuses once an eIM is associated
    # and rejects an associationToken other than -1 (SGP.32 v1.2 §5.9.4).
    conformance_strict: bool = False
    # SGP.32 §5.9.17 ConfigureImmediateProfileEnabling persistence. The
    # eUICC retains ``immediate_enable_flag`` plus the default SM-DP+
    # OID and address used by the IPA for direct-trigger downloads.
    immediate_enable_flag: bool = False
    immediate_enable_smdp_oid: str = ""
    immediate_enable_smdp_address: str = ""
    # SGP.32 §5.9.16 ProfileRollback bookkeeping. When ``enable``
    # PSMO carries the rollbackFlag the eUICC remembers the previously
    # enabled Profile so it can revert on a successful ProfileRollback.
    previous_enabled_aid: str = ""
    # SGP.32 §5.9.22 / §5.9.23 Emergency Profile bookkeeping. Tracks
    # whether the eCall feature is currently active (an Emergency
    # Profile is enabled) and which Profile to restore when the
    # Emergency Profile is disabled. Distinct from the rollback
    # bookkeeping because Emergency activation is sticky across
    # IoT Device restarts (per spec) whereas rollback is single-shot.
    emergency_profile_active: bool = False
    emergency_pre_aid: str = ""
    store_data_buffer: bytes = b""
    store_data_expected_block: int = 0
    scp03_session: SimScp03Session = field(default_factory=SimScp03Session)
    # Persistent SCP03 secure-channel sequence counter. GP Card Spec v2.3.1
    # Amendment D §7.1.1.4.3 requires the 3-byte counter to be appended to the
    # INITIALIZE UPDATE response when the pseudo-random card challenge option
    # is in use (i-byte bit 4 = 0).
    scp03_sequence_counter: int = 0
    sgp_session: SimSgpSession = field(default_factory=SimSgpSession)
    toolkit: SimToolkitState = field(default_factory=SimToolkitState)
    chv_references: dict[int, SimChvReference] = field(default_factory=dict)
    # Logical channels that are currently open. Channel 0 is the basic
    # channel and is implicitly available. ISO 7816-4 §7.1.2 / GP Card
    # Spec v2.3.1 §11.1.2 allow channels 1..3 on a baseline card.
    open_logical_channels: set[int] = field(default_factory=lambda: {0})
    # Extended logical channels 4 to 19 (ETSI TS 102 221 v18.4
    # clause 11.1.17.1, classes '4X'/'CX' of clause 10.1.1). Off: channels 1 to 3
    # only. On: 4 to 19 are assigned once 1 to 3 are taken, after the
    # terminal declared tag '81' in TERMINAL CAPABILITY in the card session
    # (clause 11.1.19.2.2). The shared engine also takes it from
    # YGGDRASIM_SIM_EXTENDED_LOGICAL_CHANNELS.
    extended_logical_channels: bool = False
    # GP Card Spec v2.3.1 §11.4 application registry plus an INSTALL/LOAD
    # context. INSTALL [for load] populates ``gp_install``; LOAD blocks
    # accumulate into ``gp_install.load_buffer``; on the final block the
    # ELF graduates to ``gp_apps`` and ``gp_install`` is reset.
    gp_apps: list[SimGpAppEntry] = field(default_factory=list)
    gp_install: SimGpInstallContext = field(default_factory=SimGpInstallContext)
    # TCA SAIP v3.4.1 §8.8 RFM Parameters bindings activated for the
    # currently enabled Profile. Populated by ``rebuild_runtime_filesystem`` from
    # ``SimProfileImage.rfm_instances`` so SCP80/SCP81 dispatch can
    # resolve incoming TARs against the correct ADF + access policy
    # without reaching back into the BPP.
    rfm_instances: list[SimProfileRfmInstance] = field(default_factory=list)
    # ETSI TS 102 221 §11.1.7 GET CHALLENGE freshness echo. The most
    # recently issued challenge is kept around so OTA / SCP cryptogram
    # paths and tests can correlate it with subsequent host commands.
    last_challenge_bytes: bytes = b""
    # ETSI TS 102 221 §11.1.22 SUSPEND UICC bookkeeping. The card
    # returns an 8-byte resume token plus a negotiated suspend duration
    # so a follow-up RESUME can correlate. Empty bytes mean "no
    # outstanding suspend session".
    last_suspend_token: bytes = b""
    last_suspend_duration_seconds: int = 0
    # ETSI TS 102 221 §11.1.18 TERMINATE CARD USAGE. Once set, the card
    # is logically bricked: every APDU except STATUS / SELECT is
    # answered with 6F00 ("no precise diagnosis") and the lifecycle
    # cannot be reversed. The flag lives on the volatile session
    # because the simulator is reset between processes -- a real card
    # would persist this in the OS image.
    terminated_card_usage: bool = False
    # ETSI TS 102 221 §11.1.12 GET RESPONSE buffer. Populated whenever
    # a previous command produced a deferred response (e.g. when the
    # quirk layer rewrites a 9000 reply into 61 LL). GET RESPONSE
    # consumes this buffer and clears it on read; an empty buffer
    # responds with 6985 ("conditions of use not satisfied") just
    # like a commercial UICC after the response window has elapsed.
    last_response_buffer: bytes = b""
    # ETSI TS 102 221 §11.1.14 / §11.1.15 RETRIEVE DATA / SET DATA
    # registry. Keyed by the 16-bit data-object tag (P1||P2) carried
    # in the C-APDU; the value is the verbatim TLV body the card
    # returns. Pre-populated by ``_seed_default_card_data_objects``
    # with the canonical Card Capabilities, Card Service Data,
    # Application Identifier list and Extended Card Resources blobs
    # so that capability discovery completes without additional
    # operator personalisation.
    card_data_objects: dict[int, bytes] = field(default_factory=dict)
    # GBA_U key material per application name ("ADF.USIM", "ADF.ISIM"):
    # TS 31.102 v19.5 §7.1.1.4 and TS 31.103 v19 §7.1.1.2 each have the
    # application store its own. The B-TID and key lifetime are not kept
    # here; the ME writes them to EF_GBABP after the BSF answers.
    gba_key_material: dict[str, SimGbaKeyMaterial] = field(default_factory=dict)
    # The Multiple Enabled Profiles capability (platform, persisted) and the LSE
    # base's agreement for this card session; ``esim_port`` is the LSI of the
    # LSE whose fields are loaded (SIMCARD/lse_base.py).
    mep: SimMepConfig = field(default_factory=SimMepConfig)
    lse_session: SimLseSession = field(default_factory=SimLseSession)
    esim_port: int = 0


# The split of SimCardState between the LSE base (the platform) and each logical
# secure element (ETSI TS 102 221 v18.4 §8.10: an LSE has its own file system,
# applications, AIDs, security status, CAT session and runtime). The engine
# keeps one SimCardState; the fields in LSE_FIELDS are swapped in and out when
# the selected LSI changes (SIMCARD/lse_base.py). Every field of SimCardState is
# in exactly one list; tests/test_simcard_lse_split.py fails on a field in
# neither or both. Reasons beside a field where the placement is not obvious.
LSE_FIELDS: tuple[str, ...] = (
    "current_node_id",
    "nodes",
    # The Profile enabled on this LSE's eSIM Port.
    "active_profile_aid",
    "iccid",
    "imsi",
    "open_logical_channels",
    "pending_fetch_queue",
    # The CAT session: "several of them can run interleaved in parallel on the
    # different LSIs" (§8.10).
    "toolkit",
    "scp03_session",
    "chv_references",
    "last_response_buffer",
    # A chained STORE DATA belongs to the interface it arrives on.
    "store_data_buffer",
    "store_data_expected_block",
    "rfm_instances",
    "last_challenge_bytes",
    "last_suspend_token",
    "last_suspend_duration_seconds",
    "terminated_card_usage",
    "gba_key_material",
    # RETRIEVE DATA / SET DATA objects answer for the logical UICC (§11.0).
    "card_data_objects",
    "extended_logical_channels",
    # Rewritten in place from the enabled Profile's MNO-SD
    # (etsi_fs._hydrate_mno_scp03_keys, SIMCARD/scp80.py); each LSE holds its
    # own objects.
    "scp03_keys",
    "scp03_sequence_counter",
    "mno_sd_aid",
    "scp80_security",
    # The GP registry follows the enabled Profile
    # (etsi_fs._apply_security_domains_from_profile drops the other Profile's
    # SD rows), and an LSE has its own applications (§8.10). The design's
    # starting proposal placed both on the platform.
    "gp_apps",
    "gp_install",
    "esim_port",
)
PLATFORM_FIELDS: tuple[str, ...] = (
    "atr",
    "eid",
    "default_dp_address",
    "root_ci_pkid",
    "isdr_aid",
    "isdr_label",
    "ecasd_aid",
    "ecasd_label",
    "mno_sd_label",
    "euicc_store_path",
    "profile_store_path",
    "euicc_info",
    "configured_data",
    "eim_entries",
    "eum_certificate_der",
    "euicc_certificate_der",
    "euicc_private_key_pem",
    "ota_count",
    "apdu_count",
    # The protocol of the physical interface.
    "current_protocol",
    "reset_counter",
    "profiles",
    # The template every LSE's file system is built from.
    "base_nodes",
    "notifications",
    "next_notification_seq",
    "euicc_package_results",
    "last_euicc_package_result",
    "loaded_crls",
    "ci_certificates",
    "association_token_counter",
    "conformance_strict",
    "immediate_enable_flag",
    "immediate_enable_smdp_oid",
    "immediate_enable_smdp_address",
    "previous_enabled_aid",
    "emergency_profile_active",
    "emergency_pre_aid",
    # One RSP session per eUICC (SGP.22 v3.1 §3.0.3).
    "sgp_session",
    "mep",
    "lse_session",
)
# The engine's sub-modules' own attributes, split the same way: the LSE's are
# saved and loaded by their ``save_lse`` / ``load_lse``.
LSE_MODULE_ATTRIBUTES: dict[str, tuple[str, ...]] = {
    "naa": ("_verified_references",),
    "scp03": (
        "_static_keys",
        "_session_keys",
        "_authenticated_channel",
        "_last_command_ins",
        "_last_command_channel",
    ),
    # Chained INSTALL and DELETE belong to the interface they arrive on.
    "gp": ("_install_chain", "_delete_chain"),
    # A concatenated short message arrives through one LSE's toolkit session.
    "scp80": ("_concat_asm_key", "_concat_asm_parts", "_concat_first"),
}
PLATFORM_MODULE_ATTRIBUTES: dict[str, tuple[str, ...]] = {
    "fs": ("state",),
    "naa": ("state",),
    "auth": ("state", "fs"),
    "identity": ("state", "fs"),
    "scp03": ("state",),
    "gp": ("state",),
    "sgp": (
        "state",
        "_store_data_extensions",
        "_immediate_enable_context",
        "_sim_eim_identity_path_override",
        "_ci_certificate_der",
        "_ci_private_key",
        "_eum_private_key",
        "_builtin_euicc_private_key",
        "_euicc_key_cache",
    ),
    "scp80": ("state", "_transmit", "_follow_environment"),
    "toolkit": ("state", "_extensions"),
}
