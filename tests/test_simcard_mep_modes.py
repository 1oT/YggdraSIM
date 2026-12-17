# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
"""The simulated eUICC in MEP-A1, MEP-A2 and MEP-B, driven by raw APDUs.

SGP.22 v3.1 §2.12 (Multiple Enabled Profiles, the three modes), §3.0.3 (RSP Sessions, one at a time), §3.2.1 and §5.7.16
(EnableProfile), §3.2.2 and §5.7.17 (DisableProfile), §5.7.15 (enabledOnEsimPort
'9F24'), §3.3.2 (eUICC Memory Reset asks for a UICC Platform Reset under MEP) and
§3.4.1 (ISD-R not multi-selectable); TS 102 223 V18.3 §6.4.45 (LSI COMMAND) and
§6.4.7 (REFRESH); TS 102 221 v18.4 §11.1.25 (MANAGE LSI). Test identifiers only:
ICCIDs 8988..., the SGP.26 EID of the default card.
"""
from __future__ import annotations

import pytest

from SIMCARD.engine import SimulatedSimCardEngine
from SIMCARD.state import (
    SimMepConfig,
    SimProfileEntry,
    SimProfileImage,
    SimProfileSecurityDomain,
    SimProfileSecurityDomainKey,
)
from SIMCARD.utils import encode_iccid_ef, read_tlv
from yggdrasim_common.stk_terminal import (
    MAXIMAL_TERMINAL_PROFILE,
    generic_terminal_response_apdu,
)

ICCIDS = ("89882000000000000001", "89882000000000000002", "89882000000000000003")
AIDS = (
    "A0000005591010FFFFFFFF8900001100",
    "A0000005591010FFFFFFFF8900001200",
    "A0000005591010FFFFFFFF8900001300",
)
ISD_R = "A0000005591010FFFFFFFF8900000100"
A1, A2, B = 0x01, 0x02, 0x03
# TERMINAL PROFILE without byte 34 b6 (REFRESH "eUICC Profile State Change").
PROFILE_WITHOUT_STATE_CHANGE = MAXIMAL_TERMINAL_PROFILE[:33] + bytes([MAXIMAL_TERMINAL_PROFILE[33] & ~0x20 & 0xFF]) + MAXIMAL_TERMINAL_PROFILE[34:]


def _tlv(tag: str, value: bytes) -> bytes:
    length = len(value)
    header = bytes([length]) if length < 0x80 else bytes([0x81, length])
    return bytes.fromhex(tag) + header + value


def _keys(kvn: int, fill: int) -> SimProfileImage:
    domain = SimProfileSecurityDomain(
        instance_aid="A000000151000000",
        privileges=b"\x80\x00\x00",
        keys=[
            SimProfileSecurityDomainKey(key_identifier=key_id, key_version=kvn, key_type=0x88, key_data=bytes([fill + key_id]) * 16)
            for key_id in (0x01, 0x02, 0x03)
        ],
    )
    return SimProfileImage(security_domains=[domain])


class Card:
    """The simulated eUICC with three test Profiles and the MEP capability on."""

    def __init__(self, tmp_path, mode: int, ports: dict[int, int], *, highest: int = 2, enabled_max: int = 2, images: bool = False, **config) -> None:
        engine = SimulatedSimCardEngine(euicc_store_root=str(tmp_path / "euicc"), private=True)
        profiles = []
        for index, (iccid, aid) in enumerate(zip(ICCIDS, AIDS)):
            port = ports.get(index)
            profiles.append(
                SimProfileEntry(
                    aid=aid,
                    iccid=iccid,
                    state="enabled" if port is not None else "disabled",
                    profile_class="operational",
                    esim_port=port,
                    profile_image=_keys(0x30 + index, 0x10 * (index + 1)) if images else None,
                )
            )
        engine.state.profiles = profiles
        engine.state.mep = SimMepConfig(modes=[A1, A2, B], highest_lsi=highest, enabled_max=enabled_max, **config)
        engine.reset()
        self.engine = engine
        self.mode = mode
        self.highest = highest
        self.enabled_max = enabled_max

    def tx(self, apdu_hex: str) -> tuple[str, str]:
        data, sw1, sw2 = self.engine.transmit(bytes.fromhex(apdu_hex))
        return bytes(data).hex().upper(), f"{sw1:02X}{sw2:02X}"

    def configure(self) -> tuple[str, str]:
        data = f"8001{self.highest:02X}" + f"9001{self.mode:02X}" + f"9101{self.enabled_max:02X}"
        return self.tx("807C0400" + f"{len(data) // 2:02X}" + data + "00")

    def lsi(self, port: int) -> None:
        assert self.tx(f"807C00{port:02X}")[1] == "9000"

    def drain(self, sw: str) -> list[str]:
        """FETCH and answer OK whatever a '91xx' announces; the commands fetched."""
        fetched: list[str] = []
        for _ in range(8):
            if not sw.startswith("91"):
                break
            command, fetch_sw = self.tx("80120000" + sw[2:])
            assert fetch_sw == "9000"
            fetched.append(command)
            sw = self.tx(generic_terminal_response_apdu(bytes.fromhex(command)).hex())[1]
        return fetched

    def terminal_profile(self, port: int, profile: bytes = MAXIMAL_TERMINAL_PROFILE) -> None:
        self.lsi(port)
        sw = self.tx("80100000" + f"{len(profile):02X}" + profile.hex())[1]
        self.drain(sw)

    def es10(self, payload: bytes) -> tuple[str, str]:
        return self.tx("80E29100" + f"{len(payload):02X}" + payload.hex())

    def enable(self, index: int, refresh: bool, target: int | None = None) -> tuple[str, str]:
        body = _tlv("A0", _tlv("5A", encode_iccid_ef(ICCIDS[index]))) + _tlv("81", b"\xFF" if refresh else b"\x00")
        if target is not None:
            body += _tlv("82", bytes([target]))
        return self.es10(_tlv("BF31", body))

    def disable(self, index: int, refresh: bool) -> tuple[str, str]:
        body = _tlv("A0", _tlv("5A", encode_iccid_ef(ICCIDS[index]))) + _tlv("81", b"\xFF" if refresh else b"\x00")
        return self.es10(_tlv("BF32", body))

    def profiles(self, request: str = "BF2D075C055A9F709F24") -> dict[str, tuple[int, int | None]]:
        """GetProfilesInfo with the tag list ICCID, profileState, enabledOnEsimPort: ICCID -> (profileState, port)."""
        data, sw = self.es10(bytes.fromhex(request))
        assert sw.startswith("90") or sw.startswith("91")
        _tag, outer, _raw, _ = read_tlv(bytes.fromhex(data), 0)
        _tag, entries, _raw, _ = read_tlv(outer, 0)
        result: dict[str, tuple[int, int | None]] = {}
        offset = 0
        while offset < len(entries):
            _tag, entry, _raw, offset = read_tlv(entries, offset)
            fields: dict[bytes, bytes] = {}
            inner = 0
            while inner < len(entry):
                tag, value, _raw, inner = read_tlv(entry, inner)
                fields[bytes(tag)] = bytes(value)
            iccid = ICCIDS[[encode_iccid_ef(item) for item in ICCIDS].index(fields[b"\x5A"])]
            port = fields.get(b"\x9F\x24")
            result[iccid] = (fields[b"\x9F\x70"][0], None if port is None else port[0])
        return result

    def iccid_on(self, port: int) -> str:
        self.lsi(port)
        assert self.tx("00A40004023F00")[1] == "9000"
        if self.tx("00A40004022FE2")[1] != "9000":
            return ""
        data, sw = self.tx("00B000000A")
        return data if sw == "9000" else ""

    def status(self, port: int) -> str:
        self.lsi(port)
        return self.tx("80F2000000")[1]

    def state(self, index: int) -> tuple[str, int | None]:
        profile = self.engine.state.profiles[index]
        return profile.state, profile.esim_port


def _command(fetched_hex: str) -> tuple[int, int, bytes]:
    """(type of command, qualifier, LSI numbers) of a fetched proactive command."""
    data = bytes.fromhex(fetched_hex)
    body = data[2:]
    kind = qualifier = -1
    numbers = b""
    offset = 0
    while offset + 1 < len(body):
        tag, length = body[offset], body[offset + 1]
        value = body[offset + 2:offset + 2 + length]
        if tag in (0x01, 0x81):
            kind, qualifier = value[1], value[2]
        if tag in (0x12, 0x92):
            numbers = value
        offset += 2 + length
    return kind, qualifier, numbers


def _ef_iccid(index: int) -> str:
    return encode_iccid_ef(ICCIDS[index]).hex().upper()


def _result(answer: str) -> int:
    _tag, value, _raw, _ = read_tlv(bytes.fromhex(answer), 0)
    _tag, result, _raw, _ = read_tlv(value, 0)
    return int.from_bytes(result, "big")


def _target(answer: str) -> int | None:
    _tag, value, _raw, _ = read_tlv(bytes.fromhex(answer), 0)
    offset = 0
    while offset < len(value):
        tag, field, _raw, offset = read_tlv(value, offset)
        if tag == b"\x81":
            return field[0]
    return None


MODE_PORTS = {A1: {0: 1, 1: 2}, A2: {0: 1, 1: 2}, B: {0: 0, 1: 1}}


@pytest.mark.parametrize("mode", [A1, A2, B])
class TestCommonToTheModes:
    def _card(self, tmp_path, mode: int) -> Card:
        card = Card(tmp_path, mode, MODE_PORTS[mode])
        data, sw = card.configure()
        assert sw == "9000"
        return card

    def test_configure_agrees_the_mode_once(self, tmp_path, mode: int) -> None:
        card = Card(tmp_path, mode, MODE_PORTS[mode])
        # A command on LSI 1 before configure LSIs is refused.
        assert card.tx("807C0001")[1] == "6985"
        data, sw = card.configure()
        assert sw == "9000"
        assert f"9004{mode:02X}010203" in data
        assert card.configure()[1] == "6985"
        assert card.engine.state.lse_session.mode == mode

    def test_reset_lse_answers_the_atr_and_selects_the_port(self, tmp_path, mode: int) -> None:
        card = self._card(tmp_path, mode)
        data, sw = card.tx("807C010100")
        assert sw == "9000" and data.startswith("80")
        assert card.engine.lse.selected == 1

    def test_each_profile_answers_on_its_own_port(self, tmp_path, mode: int) -> None:
        card = self._card(tmp_path, mode)
        ports = MODE_PORTS[mode]
        assert card.iccid_on(ports[0]) == _ef_iccid(0)
        assert card.iccid_on(ports[1]) == _ef_iccid(1)
        if mode in (A1, A2):
            # Port 0 is the ISD-R's and holds no Profile (SGP.22 v3.1 §3.4.1.1 Additional TLVs for MANAGE LSI, NOTE 3).
            assert card.iccid_on(0) not in (_ef_iccid(0), _ef_iccid(1))

    def test_a_pin_verified_on_one_port_is_not_verified_on_the_other(self, tmp_path, mode: int) -> None:
        card = self._card(tmp_path, mode)
        first, second = MODE_PORTS[mode][0], MODE_PORTS[mode][1]
        for port in (first, second):
            card.lsi(port)
            assert card.tx("002800010831323334FFFFFFFF")[1] == "9000"
        assert card.tx(f"807C01{second:02X}00")[1] == "9000"
        assert card.tx("00200001")[1] == "63C3"
        card.lsi(first)
        assert card.tx("00200001")[1] == "9000"

    def test_a_second_get_euicc_challenge_discards_the_open_session(self, tmp_path, mode: int) -> None:
        card = self._card(tmp_path, mode)
        port = 0
        card.terminal_profile(port)
        first = card.es10(bytes.fromhex("BF2E00"))
        assert first[1] == "9000"
        second = card.es10(bytes.fromhex("BF2E00"))
        assert second[1] == "9000" and second[0] != first[0]
        assert card.engine.state.sgp_session.card_challenge.hex().upper() in second[0]
        assert card.engine.rsp_session_port == port

    def test_profile_list_shows_ports_and_notifications_do_not(self, tmp_path, mode: int) -> None:
        card = self._card(tmp_path, mode)
        card.terminal_profile(0)
        listed = card.profiles()
        assert listed[ICCIDS[0]] == (1, MODE_PORTS[mode][0])
        assert listed[ICCIDS[2]] == (0, None)
        # '9F24' is not a default ProfileInfo object (SGP.22 v3.1 §5.7.15 GetProfilesInfo, the (*) marks).
        assert card.profiles("BF2D00")[ICCIDS[0]] == (1, None)
        # A Notification carries no port (SGP.22 v3.1 §5.7.9 ListNotification, NotificationMetadata).
        card.lsi(0)
        answer = card.disable(0, refresh=False)
        assert answer[1] in ("9000",) or answer[1].startswith("91")
        notifications, sw = card.es10(bytes.fromhex("BF2800"))
        assert sw.startswith("90") or sw.startswith("91")
        assert "9F24" not in notifications

    def test_reset_lse_on_one_port_leaves_the_other_ports_file(self, tmp_path, mode: int) -> None:
        card = self._card(tmp_path, mode)
        first, second = MODE_PORTS[mode][0], MODE_PORTS[mode][1]
        assert card.iccid_on(first) == _ef_iccid(0)
        assert card.iccid_on(second) == _ef_iccid(1)
        assert card.tx(f"807C01{second:02X}00")[1] == "9000"
        assert card.tx("00B000000A")[1] != "9000"
        card.lsi(first)
        assert card.tx("00B000000A") == (_ef_iccid(0), "9000")


def _refresh_card(tmp_path, mode: int, **config) -> tuple[Card, int, int]:
    """A card with Profile 0 enabled and a free port; the port Enable uses and the Command Port."""
    if mode == B:
        card = Card(tmp_path, mode, {0: 1}, **config)
        card.configure()
        return card, 0, 0
    card = Card(tmp_path, mode, {0: 1}, **config)
    card.configure()
    return card, 2, 0


@pytest.mark.parametrize("mode", [A1, A2, B])
class TestRefreshFlagSet:
    def _config(self, mode: int) -> dict:
        return {"a2_refresh_command_error": False} if mode == A2 else {}

    def _enable(self, card: Card, mode: int, target: int, command_port: int) -> tuple[str, str]:
        card.lsi(command_port)
        return card.enable(1, refresh=True, target=target if mode == A1 else None)

    def test_without_terminal_profile_on_the_target_port_command_error(self, tmp_path, mode: int) -> None:
        card, target, command_port = _refresh_card(tmp_path, mode, **self._config(mode))
        if mode == B:
            # Under MEP-B the Command Port is the Target Port; without strict_isdr_port the ES10 reaches the ISD-R.
            card.engine.state.mep.strict_isdr_port = False
        else:
            card.terminal_profile(command_port)
        answer = self._enable(card, mode, target, command_port)
        assert _result(answer[0]) == 7
        assert card.state(1) == ("disabled", None)

    def _to_refresh(self, card: Card, mode: int, target: int, command_port: int, profile: bytes = MAXIMAL_TERMINAL_PROFILE) -> str:
        """Enable with the refreshFlag; the REFRESH fetched on the Target Port, not yet answered."""
        card.terminal_profile(target, profile)
        if command_port != target:
            card.terminal_profile(command_port)
        answer, sw = self._enable(card, mode, target, command_port)
        assert _result(answer) == 0
        if mode == A1:
            assert sw.startswith("91")
            lsi_command, fetch_sw = card.tx("80120000" + sw[2:])
            assert fetch_sw == "9000"
            assert _command(lsi_command) == (0x79, 0x00, bytes([target]))
            assert card.tx(generic_terminal_response_apdu(bytes.fromhex(lsi_command)).hex())[1] == "9000"
            sw = card.status(target)
        elif mode == A2:
            sw = card.status(target)
        assert sw.startswith("91")
        refresh, fetch_sw = card.tx("80120000" + sw[2:])
        assert fetch_sw == "9000"
        return refresh

    def test_a_temporary_problem_leaves_both_profiles(self, tmp_path, mode: int) -> None:
        card, target, command_port = _refresh_card(tmp_path, mode, **self._config(mode))
        refresh = self._to_refresh(card, mode, target, command_port)
        response = generic_terminal_response_apdu(bytes.fromhex(refresh), result=0x20)
        assert card.tx(response.hex())[1] == "9000"
        assert card.state(1) == ("disabled", None)
        assert card.state(0) == ("enabled", 1)

    def test_the_refresh_mode_follows_the_terminal_profile(self, tmp_path, mode: int) -> None:
        card, target, command_port = _refresh_card(tmp_path, mode, **self._config(mode))
        refresh = self._to_refresh(card, mode, target, command_port)
        assert _command(refresh)[:2] == (0x01, 0x09)
        other, target, command_port = _refresh_card(tmp_path / "b", mode, **self._config(mode))
        # Port 1 holds Profile 0 in every mode here; its EF.ICCID is left selected.
        assert other.iccid_on(1) == _ef_iccid(0)
        refresh = self._to_refresh(other, mode, target, command_port, PROFILE_WITHOUT_STATE_CHANGE)
        assert _command(refresh)[:2] == (0x01, 0x04)
        # UICC Reset: no TERMINAL RESPONSE; the terminal resets the Target Port only.
        assert other.tx(f"807C01{target:02X}00")[1] == "9000"
        assert other.state(1) == ("enabled", target)
        other.lsi(1)
        assert other.tx("00B000000A") == (_ef_iccid(0), "9000")
        assert other.iccid_on(target) == _ef_iccid(1)

    def test_ok_makes_the_change(self, tmp_path, mode: int) -> None:
        card, target, command_port = _refresh_card(tmp_path, mode, **self._config(mode))
        refresh = self._to_refresh(card, mode, target, command_port)
        assert card.tx(generic_terminal_response_apdu(bytes.fromhex(refresh)).hex())[1] == "9000"
        assert card.state(1) == ("enabled", target)
        assert card.iccid_on(target) == _ef_iccid(1)
        # A new proactive session only after a new TERMINAL PROFILE (SGP.22 v3.1 §5.7.16 EnableProfile).
        assert card.engine.mep_card.cat_initialised(target) is False


class TestMepA1:
    def _card(self, tmp_path, ports=None, **kwargs) -> Card:
        card = Card(tmp_path, A1, {0: 1} if ports is None else ports, **kwargs)
        assert card.configure()[1] == "9000"
        return card

    def test_the_isd_r_is_refused_on_another_port(self, tmp_path) -> None:
        card = self._card(tmp_path)
        card.lsi(1)
        assert card.tx("00A4040010" + ISD_R)[1] == "6A82"
        card.lsi(0)
        assert card.tx("00A4040010" + ISD_R)[1] == "9000"

    def test_enable_with_refresh_takes_the_lsi_command_path(self, tmp_path) -> None:
        card = self._card(tmp_path)
        card.terminal_profile(0)
        card.terminal_profile(2)
        card.lsi(0)
        answer, sw = card.enable(1, refresh=True, target=2)
        assert _result(answer) == 0 and _target(answer) is None
        assert sw.startswith("91")
        command, _ = card.tx("80120000" + sw[2:])
        assert _command(command) == (0x79, 0x00, b"\x02")
        assert card.tx(generic_terminal_response_apdu(bytes.fromhex(command)).hex())[1] == "9000"
        # The profile changes only on the REFRESH's TERMINAL RESPONSE on port 2.
        assert card.state(1) == ("disabled", None)
        sw = card.status(2)
        refresh, _ = card.tx("80120000" + sw[2:])
        assert _command(refresh)[:2] == (0x01, 0x09)
        assert card.tx(generic_terminal_response_apdu(bytes.fromhex(refresh)).hex())[1] == "9000"
        assert card.state(1) == ("enabled", 2)
        card.lsi(0)
        assert card.profiles()[ICCIDS[1]] == (1, 2)

    def test_enable_with_refresh_needs_cat_on_the_command_port(self, tmp_path) -> None:
        card = self._card(tmp_path)
        card.terminal_profile(2)
        card.lsi(0)
        answer, _ = card.enable(1, refresh=True, target=2)
        assert _result(answer) == 7

    def test_enable_without_refresh_is_at_once_and_silent(self, tmp_path) -> None:
        card = self._card(tmp_path)
        card.terminal_profile(0)
        card.terminal_profile(2)
        card.lsi(0)
        answer, sw = card.enable(1, refresh=False, target=2)
        assert (_result(answer), sw) == (0, "9000")
        assert card.state(1) == ("enabled", 2)
        assert card.status(0) == "9000"
        assert card.status(2) == "9000"
        assert card.iccid_on(2) == _ef_iccid(1)

    def test_enable_onto_a_port_disables_only_its_profile(self, tmp_path) -> None:
        card = self._card(tmp_path, {0: 1, 1: 2})
        card.lsi(0)
        answer, _ = card.enable(2, refresh=False, target=1)
        assert _result(answer) == 0
        assert card.state(0) == ("disabled", None)
        assert card.state(1) == ("enabled", 2)
        assert card.state(2) == ("enabled", 1)
        assert card.iccid_on(1) == _ef_iccid(2)
        assert card.iccid_on(2) == _ef_iccid(1)

    def test_disable_with_refresh_takes_the_lsi_command_path(self, tmp_path) -> None:
        card = self._card(tmp_path, {0: 1, 1: 2})
        card.terminal_profile(0)
        card.terminal_profile(2)
        card.lsi(0)
        answer, sw = card.disable(1, refresh=True)
        assert _result(answer) == 0 and sw.startswith("91")
        command, _ = card.tx("80120000" + sw[2:])
        assert _command(command) == (0x79, 0x00, b"\x02")
        assert card.state(1) == ("enabled", 2)
        card.tx(generic_terminal_response_apdu(bytes.fromhex(command)).hex())
        sw = card.status(2)
        refresh, _ = card.tx("80120000" + sw[2:])
        card.tx(generic_terminal_response_apdu(bytes.fromhex(refresh)).hex())
        assert card.state(1) == ("disabled", None)

    def test_disable_with_refresh_and_no_cat_on_the_target_port_is_at_once(self, tmp_path) -> None:
        card = self._card(tmp_path, {0: 1, 1: 2})
        card.terminal_profile(0)
        card.lsi(0)
        answer, sw = card.disable(1, refresh=True)
        assert (_result(answer), sw) == (0, "9000")
        assert card.state(1) == ("disabled", None)

    def test_a_target_port_that_holds_no_profile_slot_is_refused(self, tmp_path) -> None:
        card = self._card(tmp_path)
        card.lsi(0)
        assert _result(card.enable(1, refresh=False, target=0)[0]) == 7
        assert _result(card.enable(1, refresh=False, target=5)[0]) == 7

    def test_memory_reset_of_an_enabled_profile_asks_for_a_platform_reset(self, tmp_path) -> None:
        card = self._card(tmp_path, {0: 1, 1: 2})
        card.terminal_profile(0)
        card.lsi(0)
        # EuiccMemoryResetRequest { resetOptions [2] deleteOperationalProfiles(0) }.
        answer, sw = card.es10(bytes.fromhex("BF340482020780"))
        assert sw.startswith("91"), answer
        command, _ = card.tx("80120000" + sw[2:])
        assert _command(command)[:3] == (0x79, 0x01, b"")


class TestMepA2:
    def _card(self, tmp_path, ports=None, **kwargs) -> Card:
        card = Card(tmp_path, A2, {0: 1} if ports is None else ports, **kwargs)
        assert card.configure()[1] == "9000"
        return card

    def test_the_isd_r_is_refused_on_another_port(self, tmp_path) -> None:
        card = self._card(tmp_path)
        card.lsi(2)
        assert card.tx("00A4040010" + ISD_R)[1] == "6A82"

    def test_enable_names_the_port_and_sends_no_proactive_command(self, tmp_path) -> None:
        card = self._card(tmp_path)
        for port in (0, 1, 2):
            card.terminal_profile(port)
        card.lsi(0)
        answer, sw = card.enable(1, refresh=False)
        assert (_result(answer), _target(answer), sw) == (0, 2, "9000")
        for port in (0, 1, 2):
            assert card.status(port) == "9000"
        assert card.iccid_on(2) == _ef_iccid(1)

    def test_enable_with_refresh_is_command_error_by_default(self, tmp_path) -> None:
        card = self._card(tmp_path)
        card.terminal_profile(0)
        card.terminal_profile(2)
        card.lsi(0)
        assert _result(card.enable(1, refresh=True)[0]) == 7
        assert card.state(1) == ("disabled", None)

    def test_enable_without_a_free_port(self, tmp_path) -> None:
        card = self._card(tmp_path, {0: 1, 1: 2})
        card.lsi(0)
        assert _result(card.enable(2, refresh=False)[0]) == 10

    def test_disable_without_refresh_sends_no_refresh(self, tmp_path) -> None:
        card = self._card(tmp_path, {0: 1, 1: 2})
        card.terminal_profile(0)
        card.terminal_profile(2)
        card.lsi(0)
        answer, sw = card.disable(1, refresh=False)
        assert (_result(answer), sw) == (0, "9000")
        assert card.status(2) == "9000"
        assert card.state(1) == ("disabled", None)
        # The port's state after the change: PIN status reset, a new TERMINAL PROFILE owed.
        assert card.engine.mep_card.cat_initialised(2) is False


class TestMepB:
    def _card(self, tmp_path, ports=None, **kwargs) -> Card:
        card = Card(tmp_path, B, {0: 0, 1: 1} if ports is None else ports, **kwargs)
        assert card.configure()[1] == "9000"
        return card

    def test_the_isd_r_is_selectable_on_any_port_one_at_a_time(self, tmp_path) -> None:
        card = self._card(tmp_path)
        for port in (0, 1, 2):
            card.lsi(port)
            assert card.tx("00A4040010" + ISD_R)[1] == "9000", port
            assert card.tx("00A40004023F00")[1] == "9000"
        card.lsi(0)
        assert card.tx("00A4040010" + ISD_R)[1] == "9000"
        card.lsi(1)
        assert card.tx("00A4040010" + ISD_R)[1] == "6985"
        card.tx("807C010000")
        card.lsi(1)
        assert card.tx("00A4040010" + ISD_R)[1] == "9000"

    def test_enable_on_the_target_port_with_refresh(self, tmp_path) -> None:
        card = self._card(tmp_path, {0: 0})
        card.terminal_profile(1)
        answer, sw = card.enable(1, refresh=True)
        assert _result(answer) == 0 and sw.startswith("91")
        refresh, _ = card.tx("80120000" + sw[2:])
        assert _command(refresh)[:2] == (0x01, 0x09)
        card.tx(generic_terminal_response_apdu(bytes.fromhex(refresh)).hex())
        assert card.state(1) == ("enabled", 1)
        assert card.state(0) == ("enabled", 0)

    def test_enable_without_refresh_is_processed_without_one(self, tmp_path) -> None:
        card = self._card(tmp_path, {0: 0})
        card.terminal_profile(1)
        answer, sw = card.enable(1, refresh=False)
        assert (_result(answer), sw) == (0, "9000")
        assert card.state(1) == ("enabled", 1)

    def test_es10_on_a_port_without_terminal_profile_is_refused(self, tmp_path) -> None:
        card = self._card(tmp_path)
        card.lsi(1)
        assert card.es10(bytes.fromhex("BF2D00"))[1] == "6985"
        card.engine.state.mep.strict_isdr_port = False
        assert card.es10(bytes.fromhex("BF2D00"))[1] == "9000"

    def test_an_rsp_session_moving_port_is_discarded(self, tmp_path) -> None:
        card = self._card(tmp_path)
        card.terminal_profile(0)
        card.terminal_profile(1)
        card.lsi(0)
        assert card.es10(bytes.fromhex("BF2E00"))[1] == "9000"
        assert len(card.engine.state.sgp_session.card_challenge) > 0
        card.lsi(1)
        # CancelSession of the session's transaction, sent on another port.
        answer, sw = card.es10(bytes.fromhex("BF41068001008101 00".replace(" ", "")))
        assert sw == "9000"
        # cancelSessionResponseError ('81') invalidTransactionId(5): the session is gone (§5.7.14).
        assert answer == "BF4103810105"
        assert card.engine.state.sgp_session.card_challenge == b""
        assert card.engine.rsp_session_port is None

    def test_the_session_stays_on_its_own_port(self, tmp_path) -> None:
        card = self._card(tmp_path)
        card.terminal_profile(0)
        card.lsi(0)
        assert card.es10(bytes.fromhex("BF2E00"))[1] == "9000"
        challenge = card.engine.state.sgp_session.card_challenge
        card.lsi(0)
        assert card.engine.rsp_session_port == 0
        assert card.engine.state.sgp_session.card_challenge == challenge

    @pytest.mark.parametrize(("setting", "expected"), [("enabled", 1), ("disabled", 0)])
    def test_profile_state_on_another_port(self, tmp_path, setting: str, expected: int) -> None:
        card = self._card(tmp_path, multi_profile_state=setting)
        card.terminal_profile(0)
        card.lsi(0)
        listed = card.profiles()
        assert listed[ICCIDS[0]] == (1, 0)
        assert listed[ICCIDS[1]] == (expected, 1)

    def test_disable_on_another_port_when_the_target_has_no_cat(self, tmp_path) -> None:
        card = self._card(tmp_path)
        card.terminal_profile(0)
        card.lsi(0)
        answer, sw = card.disable(1, refresh=True)
        assert (_result(answer), sw) == (0, "9000")
        assert card.state(1) == ("disabled", None)


class TestSecureChannelKeysPerPort:
    def test_each_port_answers_initialize_update_with_its_profiles_keys(self, tmp_path) -> None:
        card = Card(tmp_path, A1, {0: 1, 1: 2}, images=True)
        assert card.configure()[1] == "9000"
        answers: dict[int, str] = {}
        for port in (1, 2):
            card.lsi(port)
            data, sw = card.tx("8050000008" + "11" * 8 + "00")
            assert sw == "9000"
            answers[port] = data
        # Key version number, the byte after the ten of key diversification data
        # (GPC Amendment D v1.2 §7.1.1.6, Table 7-3), of each port's Profile's MNO-SD.
        assert answers[1][20:22] == "30"
        assert answers[2][20:22] == "31"
        # Each port keeps its own secure channel session: port 2's INITIALIZE UPDATE
        # did not replace port 1's card challenge (bytes 13 to 20 of the answer).
        card.lsi(1)
        assert card.engine.state.scp03_session.card_challenge.hex().upper() == answers[1][26:42]
        assert card.engine.state.scp03_session.key_version == 0x30


class TestPersistence:
    def test_the_port_of_an_enabled_profile_survives_a_new_engine(self, tmp_path) -> None:
        from SIMCARD.euicc_store import sync_euicc_store

        card = Card(tmp_path, A1, {0: 1})
        assert card.configure()[1] == "9000"
        card.lsi(0)
        assert _result(card.enable(1, refresh=False, target=2)[0]) == 0
        sync_euicc_store(card.engine.state)
        again = SimulatedSimCardEngine(euicc_store_root=str(tmp_path / "euicc"), private=True)
        assert again.state.mep.enabled() is True
        ports = {profile.iccid: (profile.state, profile.esim_port) for profile in again.state.profiles}
        assert ports[ICCIDS[0]] == ("enabled", 1)
        assert ports[ICCIDS[1]] == ("enabled", 2)
        assert ports[ICCIDS[2]] == ("disabled", None)


class TestOff:
    def test_enable_and_disable_follow_the_single_interface_rule_when_off(self, tmp_path) -> None:
        engine = SimulatedSimCardEngine(euicc_store_root=str(tmp_path / "euicc"), private=True)
        assert engine.state.mep.enabled() is False
        assert engine.mep_card.active() is False
        data, sw1, sw2 = engine.transmit(bytes.fromhex("80E2910003BF2D00"))
        assert (sw1, sw2) == (0x90, 0x00)
        assert b"\x9F\x24" not in bytes(data)
