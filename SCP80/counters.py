# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""OTA counters per card, profile, key set and TAR (TS 102 225 v19 clause 5.1.1, Annex A.1).

A card checks the counter of a Command Packet against the one it keeps; TS
102 225 v19 Annex A.1 has one per key version of a security domain, and a
card may keep one per TAR as well. No standard command reads a card's TARs
or counters back, so the store learns them: every entry is keyed by the EID,
the ICCID of the profile the packet goes to, the key versions of KIc and KID
and the TAR, and holds the next counter to send and the last one a Response
Packet confirmed. A TAR enters by the configuration, by a Response Packet
that names it, by a profile package's install parameters, or by an INSTALL
[for install] the SCP03 shell sent. A profile that moves to another eUICC is
a new EID and ICCID pair, with counters of its own. Under Multiple Enabled
Profiles the ICCID is that of the profile enabled on the eSIM Port the
packets go to, when the configuration names the port.
"""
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

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

INITIAL_COUNTER = "0000000001"
COUNTER_MASK = 0xFFFFFFFFFF
TAR_SOURCES = ("parameters", "response", "package", "install")
# TS 102 225 v19 clause 5.1.1, SPI first octet b5..b4.
COUNTER_MODE_NONE = 0
COUNTER_MODE_INFORMATION = 1
COUNTER_MODE_HIGHER = 2
COUNTER_MODE_ONE_HIGHER = 3


# TS 102 226 v19 clause 8.2.1.3.2: the install parameters field's objects that carry TAR Value(s).
TAG_SYSTEM_SPECIFIC = "EF"
TAG_SIM_TOOLKIT = "CA"
TAG_UICC_SYSTEM_SPECIFIC = "EA"
TAG_UICC_TOOLKIT = "80"
# SGP.02 v4.3 clause 2.2.3 (the ISD-R's AID); SGP.22 v3.1 clause 5.7.20 (GetEID: GetEuiccDataRequest
# with the tag list '5A') and clause 5.7.15 (GetProfilesInfo with the tag list ICCID '5A', profileState
# '9F70' and enabledOnEsimPort '9F24'), each one STORE DATA with Le '00' (clause 5.7.2, Table 47).
ISD_R_AID = "A0000005591010FFFFFFFF8900000100"
GET_EID_REQUEST = "BF3E035C015A"
GET_PROFILES_PORT_REQUEST = "BF2D075C055A9F709F24"
# A command APDU in hex to (response data, status word), with any '61xx' already collected.
Sender = Callable[[str], "tuple[bytes, int]"]


class CounterIdentityUnknown(ValueError):
    """Neither the card nor the configuration gives the EID and ICCID a counter is keyed by."""


def keyset_ref(kic_indicator: str, kid_indicator: str) -> str:
    """The key versions of KIc and KID (b8..b5, TS 102 225 v19 Annex A.2), e.g. '33'."""
    kic_version = (int(str(kic_indicator or "0"), 16) >> 4) & 0x0F
    kid_version = (int(str(kid_indicator or "0"), 16) >> 4) & 0x0F
    return f"{kic_version:X}{kid_version:X}"


def counter_mode(spi_hex: str) -> int:
    """SPI first octet b5..b4 (TS 102 225 v19 clause 5.1.1)."""
    try:
        first = bytes.fromhex(str(spi_hex or ""))[0]
    except (ValueError, IndexError):
        return COUNTER_MODE_NONE
    return (first >> 3) & 0x03


def _hex_counter(value: int) -> str:
    return f"{value & COUNTER_MASK:010X}"


def toolkit_parameter_tars(field: bytes, access_domain: bool = False) -> list[str]:
    """TAR Value(s) of a toolkit application's parameters field.

    TS 102 226 v19 clause 8.2.1.3.2.2.1 lays out the UICC toolkit application
    specific parameters field (tag '80' in the UICC System Specific
    Parameters, and SAIP's uiccToolkitApplicationSpecificParametersField):
    priority, timers, menu text length, the menu entries, channels, the
    Minimum Security Level, then the TAR Value(s) (clause 8.2.1.3.2.7, three
    octets each). The SIM file access and toolkit field (tag 'CA', clause
    8.2.1.3.2.1) puts an Access Domain in front: *access_domain*. An empty
    list when the field carries none or does not read to the TAR field.
    """
    raw = bytes(field or b"")
    try:
        offset = 1 + raw[0] if access_domain else 0
        offset += 3  # priority, timers, maximum text length
        menu_entries = raw[offset]
        offset += 1 + 2 * menu_entries
        offset += 1  # maximum number of channels
        offset += 1 + raw[offset]  # Minimum Security Level
        tar_length = raw[offset]
    except IndexError:
        return []
    tars = raw[offset + 1 : offset + 1 + tar_length]
    if tar_length % 3 != 0 or len(tars) != tar_length:
        return []
    return [tars[index : index + 3].hex().upper() for index in range(0, len(tars), 3)]


def _ber_objects(data: bytes) -> list[tuple[str, bytes]]:
    """The BER-TLV objects of *data* in order, as (tag hex, value); ValueError when one runs past the end.

    TS 101 220 clause 7.1.1: a tag whose first octet ends in '1F' goes on
    while b8 is set; a length of '81' to '83' gives one to three octets.
    """
    objects: list[tuple[str, bytes]] = []
    offset = 0
    while offset < len(data):
        start = offset
        offset += 1
        if data[start] & 0x1F == 0x1F:
            while offset < len(data) and data[offset] & 0x80:
                offset += 1
            offset += 1
        if offset >= len(data):
            raise ValueError("TLV object without a length")
        tag = data[start:offset].hex().upper()
        length = data[offset]
        offset += 1
        if length & 0x80:
            size = length & 0x7F
            if size < 1 or size > 3 or offset + size > len(data):
                raise ValueError("TLV length field runs past the data")
            length = int.from_bytes(data[offset : offset + size], "big")
            offset += size
        if offset + length > len(data):
            raise ValueError("TLV value runs past the data")
        objects.append((tag, data[offset : offset + length]))
        offset += length
    return objects


def install_parameter_tars(parameters: bytes) -> list[str]:
    """TAR Value(s) an INSTALL [for install] gives in its install parameters field.

    TS 102 226 v19 clause 8.2.1.3.2: the UICC System Specific Parameters
    ('EA') carry the UICC toolkit application specific parameters field
    ('80', clause 8.2.1.3.2.2.1); the System Specific Parameters ('EF')
    carry the SIM file access and toolkit field ('CA', clause 8.2.1.3.2.1).
    A TAR left to the AID is not derived. An empty list for a field that
    names none or does not parse.
    """
    tars: list[str] = []
    try:
        for tag, value in _ber_objects(bytes(parameters or b"")):
            if tag == TAG_UICC_SYSTEM_SPECIFIC:
                found = [toolkit_parameter_tars(field) for inner, field in _ber_objects(value) if inner == TAG_UICC_TOOLKIT]
            elif tag == TAG_SYSTEM_SPECIFIC:
                found = [
                    toolkit_parameter_tars(field, access_domain=True)
                    for inner, field in _ber_objects(value)
                    if inner == TAG_SIM_TOOLKIT
                ]
            else:
                continue
            for listed in found:
                tars.extend(tar for tar in listed if tar not in tars)
    except ValueError:
        return []
    return tars


def _iccid_digits(raw: bytes) -> str:
    """The ICCID digits of a SAIP header's 'iccid' (swapped nibbles, 'F' filler)."""
    digits = []
    for octet in bytes(raw or b""):
        digits.append(f"{octet & 0x0F:X}")
        digits.append(f"{octet >> 4:X}")
    return "".join(digits).rstrip("F")


def _find_toolkit_fields(value: Any) -> Iterable[bytes]:
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "uiccToolkitApplicationSpecificParametersField" and isinstance(item, (bytes, bytearray)):
                yield bytes(item)
            else:
                yield from _find_toolkit_fields(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _find_toolkit_fields(item)


def tars_from_profile_package(pe_sequence: Any) -> tuple[str, list[str]]:
    """The ICCID of a profile package and the TAR Value(s) its install parameters give.

    *pe_sequence* is pySim's ``ProfileElementSequence``. The TARs are those of
    the security domain and application PEs' UICC toolkit parameters (TS 102
    226 v19 clause 8.2.1.3.2.7); a TAR left to the AID is not derived.
    """
    iccid = ""
    tars: list[str] = []
    for pe in getattr(pe_sequence, "pe_list", []) or []:
        pe_type = getattr(pe, "type", "")
        decoded = getattr(pe, "decoded", {}) or {}
        if pe_type == "header":
            iccid = _iccid_digits(decoded.get("iccid", b""))
        elif pe_type in ("securityDomain", "application"):
            for field in _find_toolkit_fields(decoded):
                for tar in toolkit_parameter_tars(field):
                    if tar not in tars:
                        tars.append(tar)
    return iccid, tars


def _channel_cla(channel: int, proprietary: bool) -> str:
    """The class byte of a command on *channel* (TS 102 221 v18.4 clause 10.1.1)."""
    if channel <= 3:
        return f"{(0x80 if proprietary else 0x00) | channel:02X}"
    return f"{(0xC0 if proprietary else 0x40) | (channel - 4):02X}"


def _on_own_channel(send: Sender, read: Callable[[int], Any], empty: Any) -> Any:
    """Run *read* on a logical channel opened for it and closed after; *empty* when the card opens none."""
    data, sw = send("0070000001")
    if sw != 0x9000 or len(data) != 1 or not 1 <= data[0] <= 19:
        return empty
    channel = data[0]
    try:
        return read(channel)
    finally:
        # Closed from the basic channel, P2 naming it (TS 102 221 v18.4 clause 11.1.17.1).
        send(f"007080{channel:02X}")


def _es10_on(send: Sender, channel: int, request: str) -> Optional[bytes]:
    """SELECT the ISD-R on *channel*, then one ES10 STORE DATA with Le '00'."""
    _, sw = send(f"{_channel_cla(channel, False)}A40400{len(ISD_R_AID) // 2:02X}{ISD_R_AID}00")
    if sw != 0x9000:
        return None
    data, sw = send(f"{_channel_cla(channel, True)}E29100{len(request) // 2:02X}{request}00")
    if sw != 0x9000:
        return None
    return data


def _first(objects: list[tuple[str, bytes]], tag: str) -> Optional[bytes]:
    return next((value for found, value in objects if found == tag), None)


def eid_from_euicc_data(data: bytes) -> str:
    """The EID of a GetEUICCData answer ('BF3E' with '5A', 16 octets), or ''."""
    try:
        root = _first(_ber_objects(bytes(data or b"")), "BF3E")
        eid = _first(_ber_objects(root or b""), "5A")
    except ValueError:
        return ""
    return eid.hex().upper() if eid is not None and len(eid) == 16 else ""


def iccid_on_port(profiles_info: bytes, port: int) -> str:
    """The ICCID of the profile a GetProfilesInfo answer shows enabled on eSIM Port *port*, or ''.

    SGP.22 v3.1 clause 2.12: each eSIM Port holds at most one Enabled
    Profile, and ProfileInfo's enabledOnEsimPort ('9F24') names it. A card
    that names no port for any profile (no MEP) has one enabled profile,
    which is port 0's.
    """
    try:
        root = _first(_ber_objects(bytes(profiles_info or b"")), "BF2D")
        listed = _first(_ber_objects(root or b""), "A0")
        entries = [value for tag, value in _ber_objects(listed or b"") if tag == "E3"]
        profiles = [dict(_ber_objects(entry)) for entry in entries]
    except ValueError:
        return ""
    with_ports = [profile for profile in profiles if "9F24" in profile]
    for profile in with_ports:
        if int.from_bytes(profile["9F24"], "big") == port and "5A" in profile:
            return _iccid_digits(profile["5A"])
    if with_ports or port != 0:
        return ""
    enabled = [profile for profile in profiles if profile.get("9F70") == b"\x01" and "5A" in profile]
    return _iccid_digits(enabled[0]["5A"]) if len(enabled) == 1 else ""


def read_card_identities(send: Sender, port: Optional[int] = None) -> dict[str, str]:
    """The EID and the ICCID of the card behind *send*, read on a logical channel of its own.

    The EID comes from GetEUICCData through the ISD-R; the ICCID from
    EF.ICCID ('2FE2', selected by path from the MF), or, when *port* names
    an eSIM Port, from GetProfilesInfo (``iccid_on_port``). The basic
    channel's selection, and a secure session on it, are left as they were.
    A value the card does not give is ''.
    """

    def read(channel: int) -> dict[str, str]:
        identities = {"iccid": "", "eid": ""}
        if port is None:
            _, sw = send(f"{_channel_cla(channel, False)}A4080C022FE2")
            if sw == 0x9000:
                data, sw = send(f"{_channel_cla(channel, False)}B000000A")
                if sw == 0x9000 and len(data) == 10:
                    identities["iccid"] = _iccid_digits(data)
        eid_answer = _es10_on(send, channel, GET_EID_REQUEST)
        identities["eid"] = eid_from_euicc_data(eid_answer or b"")
        if port is not None:
            profiles = _es10_on(send, channel, GET_PROFILES_PORT_REQUEST)
            identities["iccid"] = iccid_on_port(profiles or b"", port)
        return identities

    return _on_own_channel(send, read, {"iccid": "", "eid": ""})


def log_install_tars(parameters: bytes, card_identities: dict, config: Any = None) -> Optional[str]:
    """Log the TAR Value(s) of an INSTALL [for install] the card took; a line to report, or None.

    The entry is keyed by the card's EID and ICCID (or the OTA
    configuration's card_eid and card_iccid) and the configuration's active
    key set, as a package import is: the INSTALL names the TAR, not the keys
    of the packets that will address it. A TAR already in the store keeps
    its counters.
    """
    tars = install_parameter_tars(parameters)
    if not tars:
        return None
    listed = ", ".join(tars)
    try:
        if config is None:
            from SCP80.config import ConfigManager

            config = ConfigManager()
        eid, iccid = config.counter_identity(card_identities)
        store = config.counter_store()
        keyset = config.active_keyset()
        store.check_pair(eid, iccid)
        for tar in tars:
            store.log_tar(eid, iccid, keyset, tar, "install")
    except (OSError, ValueError) as error:
        # CounterIdentityUnknown is a ValueError: no EID and ICCID from the card or the configuration.
        return f"TAR {listed} not logged in the OTA counters: {error}"
    return f"TAR {listed} logged in the OTA counters: EID {eid}, ICCID {iccid}, KVN {keyset}."


def unsecured_security_error(por: Any) -> bool:
    """A PoR of status '06' sent without security and with CNTR zero (TS 102 225 v19 clause 4.1 rule 4, Table 5).

    A card that finds the counter low but cannot secure the PoR as SPI2 asks
    may answer so instead of '02' (CNTR low); the status says nothing more
    of the cause, so it is reported as possibly the counter.
    """
    if not isinstance(por, dict):
        return False
    status = str(por.get("status_code") or "").upper()
    echoed = str(por.get("cntr") or "").replace(" ", "")
    try:
        zero = len(echoed) == 0 or int(echoed, 16) == 0
    except ValueError:
        return False
    return status == "06" and str(por.get("security") or "") == "unsecured" and zero


def counter_resync_suggested(por: Any) -> bool:
    """Whether a PoR calls for the operator's counter correction: '02' (CNTR low), or the unsecured '06'."""
    if not isinstance(por, dict):
        return False
    return str(por.get("status_code") or "").upper() == "02" or unsecured_security_error(por)


class CounterStore:
    """The workspace file: ``cards[EID][ICCID][key set][TAR]`` and the pairs seen."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.data: dict[str, Any] = {"version": 2, "cards": {}, "pairs": {}, "migrated": False}
        if self.path.exists():
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                loaded = None
            if isinstance(loaded, dict):
                self.data.update({key: loaded[key] for key in self.data if key in loaded})

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.data, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(temporary, self.path)

    def check_pair(self, eid: str, iccid: str) -> Optional[str]:
        """Record an EID and ICCID pair; return a line for a pair not seen before, else None.

        A profile moves between eUICCs, so the same ICCID under several EIDs
        is ordinary: each pair is an entry of its own, with its own counters.
        """
        if not eid or not iccid:
            return None
        eids = self.data["pairs"].setdefault(iccid, [])
        if eid in eids:
            return None
        eids.append(eid)
        self.save()
        return f"new card and profile pair: EID {eid}, ICCID {iccid}."

    def eids_of(self, iccid: str) -> list[str]:
        return list(self.data["pairs"].get(iccid, []))

    def entry(self, eid: str, iccid: str, keyset: str, tar: str) -> Optional[dict[str, Any]]:
        found = self.data["cards"].get(eid, {}).get(iccid, {}).get(keyset, {}).get(str(tar).upper())
        return dict(found) if isinstance(found, dict) else None

    def _entry(self, eid: str, iccid: str, keyset: str, tar: str, source: str, legacy: str = "") -> dict[str, Any]:
        by_tar = self.data["cards"].setdefault(eid, {}).setdefault(iccid, {}).setdefault(keyset, {})
        tar = str(tar).upper()
        if tar not in by_tar:
            # The single counter of earlier versions seeds the first entry
            # used; every later one starts at the value a fresh card's
            # counter is one below.
            seed = INITIAL_COUNTER
            if not self.data.get("migrated") and legacy:
                seed = str(legacy).upper()
                self.data["migrated"] = True
            by_tar[tar] = {"cntr": seed, "card_cntr": None, "status": None, "source": source}
        return by_tar[tar]

    def log_tar(self, eid: str, iccid: str, keyset: str, tar: str, source: str) -> None:
        if source not in TAR_SOURCES:
            raise ValueError(f"unknown TAR source {source!r}.")
        self._entry(eid, iccid, keyset, tar, source)
        self.save()

    def next_counter(self, eid: str, iccid: str, keyset: str, tar: str, mode: int, legacy: str = "") -> str:
        """The counter of the next packet to (EID, ICCID, key set, TAR), by the SPI's counter mode.

        TS 102 225 v19 clause 5.1.1: '11' wants exactly one above the card's
        counter and '10' anything above it, so once a Response Packet has
        confirmed a counter the next is one above it unless the entry was set
        higher; without a confirmation the entry's own value stands.
        """
        entry = self._entry(eid, iccid, keyset, tar, "parameters", legacy)
        self.save()
        stored = int(entry["cntr"], 16)
        confirmed = entry.get("card_cntr")
        if confirmed is None or mode not in (COUNTER_MODE_HIGHER, COUNTER_MODE_ONE_HIGHER):
            return entry["cntr"]
        following = (int(confirmed, 16) + 1) & COUNTER_MASK
        if mode == COUNTER_MODE_ONE_HIGHER:
            return _hex_counter(following)
        return _hex_counter(max(stored, following))

    def set_counter(self, eid: str, iccid: str, keyset: str, tar: str, counter: str) -> None:
        """Set the next counter of an entry (a configuration's correction)."""
        self._entry(eid, iccid, keyset, tar, "parameters")["cntr"] = str(counter).upper()
        self.data["migrated"] = True
        self.save()

    def record_response(
        self, eid: str, iccid: str, keyset: str, sent_counter: str, por: dict[str, Any]
    ) -> Optional[str]:
        """Log what a Response Packet shows; return a line to report, or None.

        TS 102 225 v19 clause 5.2: the response's TAR and CNTR are copies of
        the command's, so a PoR names the TAR it answers (logged as found by
        a response) and confirms the counter only by its status: '00' means
        the card took the sent counter, '02' (CNTR low) that the card's
        counter is at or above it, '03' (CNTR high) that it is too far below,
        '04' that it is blocked (Table 5). A response sent without security
        carries CNTR zero (clause 4.1, rule 4) and says nothing of it; one of
        status '06' (Unidentified security error) is reported as possibly the
        counter, with the last counter the card confirmed. No entry moves:
        the correction is the operator's.
        """
        if not isinstance(por, dict) or not por.get("valid") or not por.get("tar"):
            return None
        tar = str(por["tar"]).replace(" ", "").upper()
        entry = self._entry(eid, iccid, keyset, tar, "response")
        status = str(por.get("status_code") or "").upper()
        echoed = str(por.get("cntr") or "").replace(" ", "").upper()
        entry["status"] = status
        line = None
        if echoed and int(echoed, 16) != 0 and echoed != str(sent_counter).upper():
            line = f"the PoR for TAR {tar} echoes CNTR {echoed}, not the {sent_counter} sent."
        elif status == "00" and echoed:
            entry["card_cntr"] = echoed
            following = _hex_counter(int(echoed, 16) + 1)
            if int(entry["cntr"], 16) < int(following, 16):
                entry["cntr"] = following
        elif status == "02":
            line = f"the card's counter for TAR {tar} is at or above {sent_counter} (CNTR low)."
        elif status == "03":
            line = f"the card's counter for TAR {tar} is more than one below {sent_counter} (CNTR high)."
        elif status == "04":
            line = f"the card's counter for TAR {tar} is blocked."
        elif unsecured_security_error(por):
            confirmed = entry.get("card_cntr")
            known = (f"the card's last confirmed counter is {confirmed}" if confirmed
                     else "no counter of the card is confirmed yet")
            line = (f"the card answered '06' (Unidentified security error) without security for TAR {tar}: "
                    f"possibly the counter (or another security check); {known}, {sent_counter} was sent.")
        self.save()
        return line
