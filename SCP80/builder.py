# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""SCP80 OTA packet builder: assembles RAM/RFM envelope APDUs from key material and script payload (ETSI TS 102 225)."""
# -----------------------------------------------------------------------------
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
# -----------------------------------------------------------------------------

from dataclasses import dataclass
from typing import List, Optional

if __package__:
    from .utils import Utils, Colors
    from .crypto import (
        CC_LENGTH,
        CHECKSUM_CC,
        CHECKSUM_NONE,
        CHECKSUM_RC,
        CryptoEngine,
        checksum_length,
        compute_rc,
        spi1_checksum,
        spi1_ciphered,
    )
    from .config import ConfigManager, enforce_demo_key_policy
else:
    from utils import Utils, Colors
    from crypto import (
        CC_LENGTH,
        CHECKSUM_CC,
        CHECKSUM_NONE,
        CHECKSUM_RC,
        CryptoEngine,
        checksum_length,
        compute_rc,
        spi1_checksum,
        spi1_ciphered,
    )
    from config import ConfigManager, enforce_demo_key_policy


@dataclass
class OtaEnvelopeApdu:
    index: int
    total: int
    apdu_hex: str
    tp_ud_length: int
    is_concatenated: bool
    concat_ref: Optional[int]


@dataclass
class OtaBuildPlan:
    apdus: List[OtaEnvelopeApdu]
    reader_apdus: List[str]
    cipher_mode: str
    mac_mode: str
    cntr_hex: str
    block_0348: bytes
    payload_hex: str

    @property
    def is_concatenated(self) -> bool:
        return len(self.apdus) > 1


class OtaPacketBuilder:
    # SMS-DELIVER through TP-SCTS (TS 23.040 §9.2.2.1). TP-UDL follows and
    # is computed from the user data, so it is not part of the prefix.
    # TP-PID '7F' is (U)SIM Data download and TP-DCS 'F6' is class 2,
    # 8-bit data (TS 23.040 §9.2.3.9); ``sms_deliver_tpdu`` overwrites both
    # from the configuration.
    USIM_DATA_DOWNLOAD_PID = 0x7F
    SMS_TPDU_PREFIX = bytes.fromhex("4005811250F37FF622222222222222")
    TPDU_PID_OFFSET = 6
    TPDU_DCS_OFFSET = 7
    # ENVELOPE (SMS-PP DOWNLOAD): device identities tag '02', the source
    # from the ``sender`` setting and destination UICC '81' (TS 102 223
    # v18.3 §8.7: '82' terminal, '83' network), then the Service Centre
    # address object. TS 31.111 v19.4 §7.1.1.2 has a modem name the
    # network; the setting defaults to '82', and 'set sender 83' gives the
    # modem's value.
    UICC_DEVICE_IDENTITY = 0x81
    SC_ADDRESS = bytes.fromhex("06028001")
    # TS 31.115 v19 clause 4.3: the first short message of a concatenated
    # Command Packet carries the concatenation element (IEIa '00' with
    # reference, total and sequence) and the CPI (IEIb '70', null IED), so
    # its UDHL is '07'; every later one carries the concatenation element
    # alone, UDHL '05' ("The CPI, CPL and Command Header shall not be
    # present").
    CONCAT_UDH_PREFIX = bytes.fromhex("070003")
    CONCAT_UDH_CPI = bytes.fromhex("7000")
    CONCAT_UDH_LATER_PREFIX = bytes.fromhex("050003")
    # TS 31.115 v19 clause 4.2: UDHL '02', IEIa CPI '70', IEIDL '00'.
    SINGLE_UDH = bytes.fromhex("027000")
    DEFAULT_TP_UD_MAX = 140
    # TP-UD octets the header of the first segment takes (UDHL, the
    # concatenation element, the CPI) and of every later one (UDHL and the
    # concatenation element).
    CONCAT_UDH_LEN = len(CONCAT_UDH_PREFIX) + 3 + len(CONCAT_UDH_CPI)
    CONCAT_UDH_LATER_LEN = len(CONCAT_UDH_LATER_PREFIX) + 3
    # How the reader transport delivers a concatenated packet: one ENVELOPE
    # per short message as a modem does (TS 31.111 v19.4 clause 7.1.1.2), or
    # the whole packet in one extended ENVELOPE, which no network sends and
    # which needs T=1.
    READER_CONCAT_MODES = ("segments", "reassembled")
    # The layout ``_build_0348_block`` emits for the default SPI ('16 21'):
    # CPL (2) and CHL (1), then SPI (2), KIc (1), KID (1) and TAR (3) in
    # clear; the ciphered part opens with CNTR (5), PCNTR (1) and the 8-octet
    # CC ahead of the secured data. The sizing helpers take another checksum
    # length or no ciphering as keywords.
    COMMAND_HEADER_LEN = 3 + 7
    CIPHERED_PREFIX_LEN = 5 + 1 + 8

    def __init__(self, config: ConfigManager):
        self.cfg = config

    @staticmethod
    def _encode_ber_length(length: int) -> bytes:
        if length <= 0x7F:
            return bytes([length])
        if length <= 0xFF:
            return bytes([0x81, length])
        if length <= 0xFFFF:
            return bytes([0x82, (length >> 8) & 0xFF, length & 0xFF])
        raise ValueError("OTA BER length exceeds two-octet long-form support.")

    @staticmethod
    def _block_size_for_cipher(cipher_mode: str) -> int:
        if cipher_mode == "AES":
            return 16
        return 8

    @classmethod
    def estimate_segment_count(
        cls, payload_len: int, cipher_mode: str, max_tp_ud: int = None,
        *, checksum_length: int = CC_LENGTH, ciphered: bool = True,
    ) -> int:
        """Return the number of SMS segments required for *payload_len* bytes with *cipher_mode* (TS 102 225 §7)."""
        tp_ud_max = cls.DEFAULT_TP_UD_MAX if max_tp_ud is None else max_tp_ud
        block_size = cls._block_size_for_cipher(cipher_mode)
        pcntr = CryptoEngine.compute_pcntr(payload_len, block_size, checksum_length) if ciphered else 0
        ct_len = 5 + 1 + checksum_length + payload_len + pcntr
        block_0348_len = cls.COMMAND_HEADER_LEN + ct_len
        return cls.estimate_segment_count_for_block(block_0348_len, tp_ud_max)

    @classmethod
    def estimate_segment_count_for_block(cls, block_0348_len: int, tp_ud_max: int) -> int:
        """Return the short messages a Command Packet of *block_0348_len* octets takes (TS 31.115 v19 clause 4.3)."""
        single_tp_ud_len = len(cls.SINGLE_UDH) + block_0348_len
        if single_tp_ud_len <= tp_ud_max:
            return 1
        first_budget, later_budget = cls._concat_budgets(tp_ud_max)
        rest = max(0, block_0348_len - first_budget)
        return 1 + (rest + later_budget - 1) // later_budget

    @classmethod
    def _concat_budgets(cls, tp_ud_max: int) -> tuple:
        """Octets of the Command Packet the first and each later segment carry."""
        first_budget = tp_ud_max - cls.CONCAT_UDH_LEN
        later_budget = tp_ud_max - cls.CONCAT_UDH_LATER_LEN
        if first_budget <= 0:
            raise ValueError("TP-UD ceiling too small for concatenated SMS.")
        return first_budget, later_budget

    @classmethod
    def single_sms_payload_limit(
        cls, cipher_mode: str, max_tp_ud: int = None,
        *, checksum_length: int = CC_LENGTH, ciphered: bool = True,
    ) -> int:
        """Return the largest payload ``build_plan`` still delivers in one SMS.

        Mirrors the layout ``_build_0348_block`` emits: the single-SMS UDH,
        the command header, then the secured part, padded to the block size
        of *cipher_mode* when it is ciphered. A caller sizing LOAD blocks for
        the compact remote format subtracts the five TPDU header octets from
        this value.
        """
        tp_ud_max = cls.DEFAULT_TP_UD_MAX if max_tp_ud is None else max_tp_ud
        block_size = cls._block_size_for_cipher(cipher_mode)
        secured_max = tp_ud_max - len(cls.SINGLE_UDH) - cls.COMMAND_HEADER_LEN
        if ciphered:
            secured_max -= secured_max % block_size
        return max(0, secured_max - (5 + 1 + checksum_length))

    def _get_tp_ud_max(self) -> int:
        configured = self.cfg.get_int("tp_ud_max")
        if configured <= 0:
            return self.DEFAULT_TP_UD_MAX
        if configured > 140:
            return 140
        return configured

    def _reader_concat_mode(self) -> str:
        # A config object written before the builder read ``reader_concat``
        # has none.
        try:
            raw_value = str(self.cfg.get("reader_concat") or "").strip().lower()
        except KeyError:
            raw_value = ""
        if raw_value in self.READER_CONCAT_MODES:
            return raw_value
        return self.READER_CONCAT_MODES[0]

    def _concat_enabled(self) -> bool:
        raw_value = self.cfg.get("concat_sms").strip().lower()
        if raw_value in ["", "1", "true", "on", "yes", "y"]:
            return True
        return False

    @staticmethod
    def _concat_reference(cntr_hex: str) -> int:
        try:
            return int(cntr_hex, 16) & 0xFF
        except ValueError:
            return 0

    def _build_0348_block(self, payload: bytes) -> tuple:
        spi_hex = self.cfg.get("spi")
        kic_ind_hex = self.cfg.get("kic_indicator")
        kid_ind_hex = self.cfg.get("kid_indicator")
        tar_hex = self.cfg.get("tar")
        cntr_hex = self.cfg.get("cntr")
        spi_bytes = Utils.to_bytes(spi_hex)[:2]
        if len(spi_bytes) != 2:
            raise ValueError(f"SPI {spi_hex!r} is not two octets (TS 102 225 v19 clause 5.1.1).")
        spi1 = spi_bytes[0]
        ciphered = spi1_ciphered(spi1)
        checksum = spi1_checksum(spi1)
        kic_ind = Utils.to_bytes(kic_ind_hex)[:1]
        kid_ind = Utils.to_bytes(kid_ind_hex)[:1]
        check_len = checksum_length(checksum, kid_ind[0] if kid_ind else 0)

        cipher_mode = CryptoEngine.get_algo_type(kic_ind_hex)
        mac_mode = CryptoEngine.get_algo_type(kid_ind_hex)
        if checksum == CHECKSUM_RC:
            mac_mode = "CRC32" if check_len == 4 else "CRC16"
        elif checksum == CHECKSUM_NONE:
            mac_mode = "none"
        if ciphered is False:
            cipher_mode = "none"
        if ciphered or checksum == CHECKSUM_CC:
            enforce_demo_key_policy(self.cfg.get("kic"), self.cfg.get("kid"))
        block_size = self._block_size_for_cipher(cipher_mode)

        # TS 102 225 v19 clause 5.1: a field the SPI leaves unused is set to
        # zero by the Sending Entity: KIc without ciphering, KID without an
        # RC/CC/DS.
        if ciphered is False:
            kic_ind = b"\x00"
        if checksum == CHECKSUM_NONE:
            kid_ind = b"\x00"
        param_data = spi_bytes + kic_ind + kid_ind + Utils.to_bytes(tar_hex)[:3]
        cntr_bytes = Utils.to_bytes(cntr_hex)[:5]

        # PCNTR counts the padding of ciphering (Table 1); without ciphering
        # there is none and it is zero.
        pcntr = CryptoEngine.compute_pcntr(len(payload), block_size, check_len) if ciphered else 0
        pcntr_byte = bytes([pcntr])
        payload_padded = payload + (b"\x00" * pcntr)

        secured_len = 5 + 1 + check_len + len(payload_padded)
        # TS 31.115 v19 clause 4.2 Table 1: on SMS-PP the CPI is the UDH
        # element IEIa '70', not a body octet, and the packet opens with CPL
        # over two octets, a null CHI and a one-octet CHL. CHL counts from the
        # SPI to the end of the RC/CC/DS (2+1+1+3+5+1 and the checksum: '0D',
        # '0F' or '11' for none, CRC 16 or CRC 32, '15' for an 8-octet CC);
        # CPL counts from the CHI to the end of the secured data. Both go
        # into the checksum.
        chl_byte = bytes([len(param_data) + 5 + 1 + check_len])
        cpl_val = len(chl_byte) + len(param_data) + secured_len
        cpl_bytes = cpl_val.to_bytes(2, "big")
        header_blob = cpl_bytes + chl_byte

        # Table 2: the checksum is computed first, over the header and the
        # data in clear, and the ciphering applied after it.
        check_input = header_blob + param_data + cntr_bytes + pcntr_byte + payload_padded
        if checksum == CHECKSUM_CC:
            cc = CryptoEngine.compute_cc(mac_mode, Utils.to_bytes(self.cfg.get("kid")), check_input)
        elif checksum == CHECKSUM_RC:
            cc = compute_rc(kid_ind[0], check_input)
        else:
            cc = b""
        secured = cntr_bytes + pcntr_byte + cc + payload_padded
        if ciphered:
            ct = CryptoEngine.encrypt_ct(cipher_mode, Utils.to_bytes(self.cfg.get("kic")), secured)
        else:
            ct = secured
        block_0348 = header_blob + param_data + ct

        return (
            block_0348,
            cipher_mode,
            mac_mode,
            cntr_hex,
            cpl_bytes,
            chl_byte,
            param_data,
            cntr_bytes,
            pcntr,
            cc,
            ct,
        )

    def _build_single_sms_tpdu(self, block_0348: bytes) -> tuple:
        tp_ud = self.SINGLE_UDH + block_0348
        sms_tpdu = sms_deliver_tpdu(tp_ud, pid=int(self.cfg.get("pid"), 16), dcs=int(self.cfg.get("dcs"), 16))
        return sms_tpdu, len(tp_ud)

    def _build_concat_sms_tpdu(
        self, fragment: bytes, concat_ref: int, total: int, sequence: int
    ) -> tuple:
        if sequence == 1:
            header = self.CONCAT_UDH_PREFIX + bytes([concat_ref, total, sequence]) + self.CONCAT_UDH_CPI
        else:
            header = self.CONCAT_UDH_LATER_PREFIX + bytes([concat_ref, total, sequence])
        tp_ud = header + fragment
        sms_tpdu = sms_deliver_tpdu(tp_ud, pid=int(self.cfg.get("pid"), 16), dcs=int(self.cfg.get("dcs"), 16))
        return sms_tpdu, len(tp_ud)

    def _envelope_prefix(self) -> bytes:
        # A config object written before the builder read ``sender`` has none.
        sender = str(self.cfg.get("sender") or "") or ConfigManager.DEFAULTS["sender"]
        return _sms_pp_envelope_prefix(int(sender, 16))

    def _wrap_sms_tpdu(self, sms_tpdu: bytes, allow_extended_apdu: bool = False) -> str:
        sender = str(self.cfg.get("sender") or "") or ConfigManager.DEFAULTS["sender"]
        apdu = sms_pp_download_apdu(
            sms_tpdu,
            cla=int(self.cfg.get("cla"), 16),
            source=int(sender, 16),
            allow_extended_apdu=allow_extended_apdu,
        )
        return apdu.hex().upper()

    def build_plan(
        self, verbose: bool = False, override_payload: str = None
    ) -> OtaBuildPlan:
        """Build the full OTA send plan: SPI bytes, CC, CT, and SMS-PP APDU list (TS 102 225 §7).

        Returns an ``OtaBuildPlan`` dataclass with the APDU hex list, keyset summary,
        and debug fields. Raises ``ValueError`` when the payload is empty.
        """
        payload_hex = override_payload if override_payload else self.cfg.get("payload")
        if not payload_hex:
            raise ValueError("Payload is empty")

        payload = Utils.to_bytes(payload_hex)
        block_data = self._build_0348_block(payload)
        block_0348 = block_data[0]
        cipher_mode = block_data[1]
        mac_mode = block_data[2]
        cntr_hex = block_data[3]
        cpl_bytes = block_data[4]
        chl_byte = block_data[5]
        param_data = block_data[6]
        cntr_bytes = block_data[7]
        pcntr = block_data[8]
        cc = block_data[9]
        ct = block_data[10]

        tp_ud_max = self._get_tp_ud_max()
        single_tp_ud_len = len(self.SINGLE_UDH) + len(block_0348)
        apdus: List[OtaEnvelopeApdu] = []
        reader_apdus: List[str] = []

        if single_tp_ud_len <= tp_ud_max:
            sms_tpdu, tp_ud_length = self._build_single_sms_tpdu(block_0348)
            apdu_hex = self._wrap_sms_tpdu(sms_tpdu)
            apdus.append(
                OtaEnvelopeApdu(
                    index=0,
                    total=1,
                    apdu_hex=apdu_hex,
                    tp_ud_length=tp_ud_length,
                    is_concatenated=False,
                    concat_ref=None,
                )
            )
            reader_apdus.append(apdu_hex)
        else:
            if not self._concat_enabled():
                raise ValueError(
                    "Payload exceeds single-SMS capacity and concatenation is disabled."
                )

            first_budget, later_budget = self._concat_budgets(tp_ud_max)
            concat_ref = self._concat_reference(cntr_hex)
            total = self.estimate_segment_count_for_block(len(block_0348), tp_ud_max)
            if total > 0xFF:
                raise ValueError(
                    f"Command packet needs {total} short messages; TS 23.040 v19 clause "
                    "9.2.3.24.1 numbers at most 255."
                )

            start = 0
            sequence = 1
            while start < len(block_0348):
                end = start + (first_budget if sequence == 1 else later_budget)
                fragment = block_0348[start:end]
                sms_tpdu, tp_ud_length = self._build_concat_sms_tpdu(
                    fragment,
                    concat_ref,
                    total,
                    sequence,
                )
                apdus.append(
                    OtaEnvelopeApdu(
                        index=sequence - 1,
                        total=total,
                        apdu_hex=self._wrap_sms_tpdu(sms_tpdu),
                        tp_ud_length=tp_ud_length,
                        is_concatenated=True,
                        concat_ref=concat_ref,
                    )
                )
                start = end
                sequence += 1

            if self._reader_concat_mode() == "reassembled":
                single_sms_tpdu, _ = self._build_single_sms_tpdu(block_0348)
                reader_apdus.append(
                    self._wrap_sms_tpdu(single_sms_tpdu, allow_extended_apdu=True)
                )
            else:
                reader_apdus.extend(apdu.apdu_hex for apdu in apdus)

        plan = OtaBuildPlan(
            apdus=apdus,
            reader_apdus=reader_apdus,
            cipher_mode=cipher_mode,
            mac_mode=mac_mode,
            cntr_hex=cntr_hex,
            block_0348=block_0348,
            payload_hex=payload_hex,
        )

        if verbose:
            self._print_verbose(
                plan,
                cpl_bytes,
                chl_byte,
                param_data,
                cntr_bytes,
                pcntr,
                cc,
                ct,
            )
        return plan

    def build(self, verbose: bool = False, override_payload: str = None) -> str:
        plan = self.build_plan(verbose=verbose, override_payload=override_payload)
        if len(plan.apdus) != 1:
            raise ValueError(
                "Payload requires concatenated SMS. Use build_plan() to inspect all segments."
            )
        return plan.apdus[0].apdu_hex

    def _print_verbose(self, plan: OtaBuildPlan, cpl, chl, params, cntr, pcntr, cc, ct):
        print(f"\n{Colors.CYAN}[=== 03.48 BLOCK BREAKDOWN ===]{Colors.ENDC}")
        print(f"ALG:    {plan.cipher_mode} / {plan.mac_mode}")
        print(f"CNTR:   {plan.cntr_hex}")
        pid_hex = str(self.cfg.get("pid") or "").strip().upper()
        if pid_hex != f"{self.USIM_DATA_DOWNLOAD_PID:02X}":
            print(
                f"{Colors.FAIL}TP-PID: {pid_hex} is not (U)SIM Data download "
                f"('7F', TS 23.040 §9.2.3.9); a modem will not hand this "
                f"short message to the UICC. Use 'set pid 7F'.{Colors.ENDC}"
            )
        if plan.is_concatenated:
            print(f"SMS:    {len(plan.apdus)} concatenated segments")
        else:
            print("SMS:    single segment")
        for apdu in plan.apdus:
            label = "APDU"
            if plan.is_concatenated:
                label = f"APDU[{apdu.index + 1}/{apdu.total}]"
            print(f"{label}: {Colors.GREEN}{apdu.apdu_hex}{Colors.ENDC}")
        if plan.is_concatenated and len(plan.reader_apdus) == 1:
            print("READER: direct reader mode uses reassembled ENVELOPE APDU")


# TS 102 223 v18.3 §8.7 device identity of the network, the source TS 31.111
# v19.4 §7.1.1.2 has a terminal name in ENVELOPE (SMS-PP DOWNLOAD).
NETWORK_DEVICE_IDENTITY = 0x83
# TS 23.040 v19 §3.1: a short message carries up to 140 octets.
MAX_TP_UD_OCTETS = 140
# TS 31.115 v19 §4.2: the Command Packet Identifier maps to IEIa '70'.
COMMAND_PACKET_IEI = 0x70


def sms_deliver_tpdu(tp_ud: bytes, *, pid: int = OtaPacketBuilder.USIM_DATA_DOWNLOAD_PID, dcs: int = 0xF6) -> bytes:
    """SMS-DELIVER carrying *tp_ud* behind a user data header (TS 23.040 §9.2.2.1).

    The first octet sets TP-UDHI, so *tp_ud* opens with its UDHL. TP-PID and
    TP-DCS default to (U)SIM Data download and class 2, 8-bit data, the pair
    TS 31.111 v19.4 §7.1.1.1 has the ME hand to the UICC.
    """
    prefix = bytearray(OtaPacketBuilder.SMS_TPDU_PREFIX)
    prefix[OtaPacketBuilder.TPDU_PID_OFFSET] = int(pid) & 0xFF
    prefix[OtaPacketBuilder.TPDU_DCS_OFFSET] = int(dcs) & 0xFF
    data = bytes(tp_ud)
    if len(data) > 0xFF:
        raise ValueError(f"TP-UD of {len(data)} octets does not fit the one-octet TP-UDL.")
    return bytes(prefix) + bytes([len(data)]) + data


def _sms_pp_envelope_prefix(source: int) -> bytes:
    return (
        bytes([0x02, 0x02, int(source) & 0xFF, OtaPacketBuilder.UICC_DEVICE_IDENTITY])
        + OtaPacketBuilder.SC_ADDRESS
    )


def sms_pp_download_apdu(
    sms_tpdu: bytes,
    *,
    cla: int = 0x80,
    source: int = NETWORK_DEVICE_IDENTITY,
    allow_extended_apdu: bool = False,
) -> bytes:
    """ENVELOPE (SMS-PP DOWNLOAD) around one SMS-DELIVER TPDU (TS 31.111 v19.4 §7.1.1.2).

    Device identities (*source* to the UICC), the Service Centre address, then
    the SMS TPDU object '8B' inside tag 'D1'.
    """
    tpdu = bytes(sms_tpdu)
    d1_content = (
        _sms_pp_envelope_prefix(source)
        + bytes([0x8B])
        + OtaPacketBuilder._encode_ber_length(len(tpdu))
        + tpdu
    )
    d1_tag = bytes([0xD1]) + OtaPacketBuilder._encode_ber_length(len(d1_content)) + d1_content
    cla_byte = int(cla) & 0xFF
    if len(d1_tag) <= 0xFF:
        return bytes([cla_byte, 0xC2, 0x00, 0x00, len(d1_tag)]) + d1_tag
    if not allow_extended_apdu:
        raise ValueError("OTA envelope exceeds APDU short-length capacity.")
    if len(d1_tag) > 0xFFFF:
        raise ValueError("OTA envelope exceeds APDU extended-length capacity.")
    return (
        bytes([cla_byte, 0xC2, 0x00, 0x00, 0x00, (len(d1_tag) >> 8) & 0xFF, len(d1_tag) & 0xFF])
        + d1_tag
    )


def short_message_command_packet(tp_ud: bytes) -> bytes:
    """The octets behind the user data header of *tp_ud*, b"" when the header does not read."""
    if __package__:
        from .transport import Transport
    else:
        from transport import Transport

    split = Transport._user_data_header(bytes(tp_ud or b""))
    return bytes(split[1]) if split is not None else b""


def secured_short_message_tp_ud(data: bytes) -> bytes:
    """The TP-UD of one short message carrying an already secured command packet.

    *data* is either the whole TP-UD (a user data header holding the Command
    Packet Identifier, TS 31.115 v19 §4.2, then the command packet) or the
    command packet alone, which gets the single-message header '02 70 00'.
    The packet is sent as it is: nothing here ciphers, signs or counts.
    A later segment of a concatenated packet (TS 31.115 v19 clause 4.3: its
    header holds the concatenation element alone, "The CPI, CPL and Command
    Header shall not be present") is taken as given; ``concatenated_series``
    holds a run of segments together.
    Raises ``ValueError`` for a header that does not read, a header without
    the identifier, a CPL that disagrees with the octets of a single message,
    or more than 140 octets.
    """
    from yggdrasim_common import secured_packet

    if __package__:
        from .transport import Transport
    else:
        from transport import Transport

    raw = bytes(data or b"")
    if len(raw) == 0:
        raise ValueError("the OTA payload is empty.")
    tp_ud = raw
    split = Transport._user_data_header(raw)
    elements = split[0] if split is not None else []
    has_cpi = any(iei == COMMAND_PACKET_IEI for iei, _ in elements)
    segment = concatenation_element(raw)
    if has_cpi is False and segment is not None and segment[2] > 1:
        if len(raw) > MAX_TP_UD_OCTETS:
            raise ValueError(
                f"the OTA payload is {len(raw)} octets of TP-UD; one short message carries at most {MAX_TP_UD_OCTETS}."
            )
        return raw
    if has_cpi is False:
        # A bare command packet opens with its own CPL, which then counts
        # every octet behind it.
        if len(raw) >= 2 and int.from_bytes(raw[0:2], "big") == len(raw) - 2:
            tp_ud = OtaPacketBuilder.SINGLE_UDH + raw
            split = Transport._user_data_header(tp_ud)
            elements = split[0] if split is not None else []
        elif split is None:
            raise ValueError("the OTA payload opens with neither a readable user data header nor a command packet length.")
        else:
            raise ValueError(
                "the OTA payload's user data header carries no Command Packet Identifier element '70' "
                "(TS 31.115 v19 §4.2)."
            )
    if len(tp_ud) > MAX_TP_UD_OCTETS:
        raise ValueError(
            f"the OTA payload is {len(tp_ud)} octets of TP-UD; one short message carries at most {MAX_TP_UD_OCTETS}."
        )
    packet = split[1] if split is not None else b""
    concatenated = any(iei == 0x00 for iei, _ in elements)
    secured_packet.command_packet_rows(packet)
    if concatenated is False and int.from_bytes(packet[0:2], "big") != len(packet) - 2:
        raise ValueError(
            f"the command packet length says {int.from_bytes(packet[0:2], 'big')} octets follow, "
            f"{len(packet) - 2} do."
        )
    return tp_ud


def concatenation_element(tp_ud: bytes) -> tuple[int, int, int] | None:
    """``(reference, total, sequence)`` of the concatenation element in *tp_ud*'s header, None without one.

    TS 23.040 v19 clause 9.2.3.24.1 ('00', 8-bit reference) and clause
    9.2.3.24.8 ('08', 16-bit reference); an element with a zero total, or a
    sequence of zero or above the total, counts as none.
    """
    if __package__:
        from .transport import Transport
    else:
        from transport import Transport

    split = Transport._user_data_header(bytes(tp_ud or b""))
    if split is None:
        return None
    for iei, data in split[0]:
        if iei == 0x00 and len(data) == 3:
            reference, total, sequence = data[0], data[1], data[2]
        elif iei == 0x08 and len(data) == 4:
            reference, total, sequence = (data[0] << 8) | data[1], data[2], data[3]
        else:
            continue
        if total == 0 or sequence == 0 or sequence > total:
            return None
        return reference, total, sequence
    return None


def concatenated_series(tp_uds: list[bytes]) -> list[int]:
    """Hold the segments among *tp_uds* together; return for each message the index of its series' first.

    A message is single (its own index) or a segment of a concatenated
    command packet: the segments of one packet follow one another in the
    order of their sequence numbers, 1 to the total, under one reference,
    and the CPL of the first counts the octets of all of them behind it
    (TS 31.115 v19 clause 4.3). Raises ``ValueError`` naming the message
    that breaks a series.
    """
    firsts: list[int] = []
    open_series: tuple[int, int, int, int] | None = None
    packet_octets = 0
    declared = 0
    for index, tp_ud in enumerate(tp_uds):
        element = concatenation_element(tp_ud)
        number = index + 1
        if open_series is not None:
            reference, total, expected, first = open_series
            if element is None or element[:2] != (reference, total) or element[2] != expected:
                raise ValueError(
                    f"OTA short message {number} is not segment {expected} of {total} of the concatenated "
                    f"command packet that message {first + 1} opens; its segments go one after another, in order."
                )
            packet_octets += len(short_message_command_packet(tp_ud))
            firsts.append(first)
            if expected == total:
                if declared != packet_octets - 2:
                    raise ValueError(
                        f"the CPL of OTA short message {first + 1} says {declared} octets follow, its "
                        f"{total} segments carry {packet_octets - 2}."
                    )
                open_series = None
            else:
                open_series = (reference, total, expected + 1, first)
            continue
        if element is not None and element[2] != 1:
            raise ValueError(
                f"OTA short message {number} is segment {element[2]} of {element[1]} without the segments before it."
            )
        firsts.append(index)
        if element is not None and element[1] > 1:
            packet = short_message_command_packet(tp_ud)
            declared = int.from_bytes(packet[0:2], "big")
            packet_octets = len(packet)
            open_series = (element[0], element[1], 2, index)
    if open_series is not None:
        reference, total, expected, first = open_series
        raise ValueError(
            f"the concatenated command packet that OTA short message {first + 1} opens lacks segment(s) "
            f"{expected} to {total}."
        )
    return firsts
