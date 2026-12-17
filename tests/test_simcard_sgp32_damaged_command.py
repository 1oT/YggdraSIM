# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The simulated eUICC's answer to a PSMO or eCO it cannot interpret (SGP.32 v1.3 clause 5.9.1, p.124).

"If a PSMO or an eCO in the eUICC Package is unknown or unsupported, or the
command data cannot be interpreted, the error code SHALL be
unknownOrDamagedCommand": the items before it run, then processingTerminated
'02 01 02' ends the sequence, in a signed result whose counter is taken. A
list item whose length runs past the list is such a command, never an
exception out of LoadEuiccPackage.
"""

from __future__ import annotations

import unittest

from SIMCARD import sgp32_packages
from SIMCARD.utils import read_tlv, tlv
from tests.test_simcard_sgp32_load_euicc_package import _sign_euicc_package, _Sgp32TestBase

# processingTerminated INTEGER unknownOrDamagedCommand(2) (SGP.32 v1.3 clause 2.11.2.1, p.40).
_TERMINATED_DAMAGED = bytes.fromhex("020102")
# Command data that does not read: a member '80' claiming five octets where one follows.
_DAMAGED_DATA = bytes.fromhex("800500")
_ICCID_TLV = bytes.fromhex("5A0A98001032547698103214")

# The Psmo CHOICE of clause 2.11.1.1.3 (p.34-35) and the Eco CHOICE of clause
# 2.11.1.1.2 (p.33), transcribed again: (kind, tag) -> a well-formed sample.
_ALTERNATIVES: dict[tuple[str, str], bytes] = {
    ("psmo", "A3"): _ICCID_TLV + bytes.fromhex("0500"),  # enable
    ("psmo", "A4"): _ICCID_TLV,  # disable
    ("psmo", "A5"): _ICCID_TLV,  # delete
    ("psmo", "BF2D"): bytes.fromhex("5C015A"),  # listProfileInfo, a tag list
    ("psmo", "A6"): b"",  # getRAT
    ("psmo", "A7"): bytes.fromhex("8000"),  # configureImmediateEnable
    ("psmo", "A8"): _ICCID_TLV,  # setFallbackAttribute
    ("psmo", "A9"): b"",  # unsetFallbackAttribute
    ("psmo", "BF65"): bytes.fromhex("800F") + b"smdp.example.te",  # setDefaultDpAddress
    ("eco", "A8"): bytes.fromhex("8003") + b"eim" + bytes.fromhex("810100"),  # addEim
    ("eco", "A9"): bytes.fromhex("8003") + b"eim",  # deleteEim
    ("eco", "AA"): bytes.fromhex("8003") + b"eim" + bytes.fromhex("830105"),  # updateEim
    ("eco", "AB"): b"",  # listEim
}


def _item(tag_hex: str, value: bytes) -> bytes:
    return tlv(bytes.fromhex(tag_hex), value)


def _result_items(response: bytes) -> list[bytes]:
    """The EuiccResultData of a euiccPackageResultSigned, in order."""
    _tag, outer, _raw, _end = read_tlv(response, 0)
    choice_tag, choice, _raw, _end = read_tlv(outer, 0)
    if choice_tag != b"\xA0":
        raise AssertionError(f"not a euiccPackageResultSigned: {response.hex().upper()}")
    _tag, data_signed, _raw, _end = read_tlv(choice, 0)
    offset = 0
    sequence = b""
    while offset < len(data_signed):
        tag, value, _raw, offset = read_tlv(data_signed, offset)
        if tag == b"\x30":
            sequence = value
    items: list[bytes] = []
    offset = 0
    while offset < len(sequence):
        _tag, _value, raw, offset = read_tlv(sequence, offset)
        items.append(raw)
    return items


class CommandTableTests(unittest.TestCase):
    def test_the_table_has_every_alternative_of_both_choices(self) -> None:
        self.assertEqual(
            {(kind, tag.hex().upper()) for kind, tag in sgp32_packages.COMMAND_MEMBERS},
            set(_ALTERNATIVES),
        )
        self.assertEqual(len(sgp32_packages.COMMAND_MEMBERS), 13)

    def test_every_alternative_reads_when_well_formed(self) -> None:
        for (kind, tag_hex), value in _ALTERNATIVES.items():
            with self.subTest(kind=kind, tag=tag_hex):
                self.assertTrue(sgp32_packages.command_readable(kind, _item(tag_hex, value)))

    def test_every_alternative_with_damaged_data_does_not(self) -> None:
        for kind, tag_hex in _ALTERNATIVES:
            with self.subTest(kind=kind, tag=tag_hex):
                self.assertFalse(sgp32_packages.command_readable(kind, _item(tag_hex, _DAMAGED_DATA)))

    def test_a_member_the_alternative_lacks_or_a_missing_iccid_does_not(self) -> None:
        self.assertFalse(sgp32_packages.command_readable("psmo", _item("A6", bytes.fromhex("8000"))))
        self.assertFalse(sgp32_packages.command_readable("eco", _item("AB", bytes.fromhex("0500"))))
        self.assertFalse(sgp32_packages.command_readable("psmo", _item("A4", b"")))
        self.assertFalse(sgp32_packages.command_readable("psmo", _item("A4", _ICCID_TLV + _ICCID_TLV)))
        self.assertFalse(sgp32_packages.command_readable("eco", _item("A9", b"")))

    def test_an_alternative_the_choice_lacks_does_not(self) -> None:
        self.assertFalse(sgp32_packages.command_readable("psmo", _item("AA", b"")))
        self.assertFalse(sgp32_packages.command_readable("eco", _item("A3", _ICCID_TLV)))
        self.assertFalse(sgp32_packages.command_readable("psmo", b""))
        self.assertFalse(sgp32_packages.command_readable("psmo", bytes.fromhex("A6")))

    def test_a_list_breaks_off_at_an_item_past_its_end(self) -> None:
        self.assertEqual(sgp32_packages.split_list_items(bytes.fromhex("A600A9")), ([bytes.fromhex("A600")], True))
        self.assertEqual(sgp32_packages.split_list_items(bytes.fromhex("A600BF2D05")), ([bytes.fromhex("A600")], True))
        self.assertEqual(sgp32_packages.split_list_items(bytes.fromhex("A600A900")), ([bytes.fromhex("A600"), bytes.fromhex("A900")], False))
        self.assertEqual(sgp32_packages.split_list_items(b""), ([], False))


class LoadEuiccPackageTests(_Sgp32TestBase):
    def _load(self, choice_tag: bytes, items: bytes, counter: int = 1) -> bytes:
        request = _sign_euicc_package(
            self.eim_key,
            eim_id=self.eim_id,
            eid_hex=self.state.eid,
            counter_value=counter,
            inner_choice_tag=choice_tag,
            inner_items=items,
        )
        response, sw1, sw2 = self.logic.handle_store_data(request)
        self.assertEqual((sw1, sw2), (0x90, 0x00))
        return response

    def test_an_item_past_the_end_of_the_list_is_answered_not_raised(self) -> None:
        response = self._load(b"\xA0", bytes.fromhex("A600") + bytes.fromhex("BF2D0500"))

        results = _result_items(response)
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0][:1], b"\xA6")  # getRAT ran
        self.assertEqual(results[1], _TERMINATED_DAMAGED)
        # Signature, EID and counter passed: the counter is taken.
        self.assertEqual(self.state.eim_entries[0].counter_value, 1)

    def test_damaged_command_data_is_unknown_or_damaged_for_every_alternative(self) -> None:
        counter = 0
        for kind, tag_hex in _ALTERNATIVES:
            with self.subTest(kind=kind, tag=tag_hex):
                counter += 1
                choice = b"\xA0" if kind == "psmo" else b"\xA1"
                response = self._load(choice, _item(tag_hex, _DAMAGED_DATA), counter)
                self.assertEqual(_result_items(response), [_TERMINATED_DAMAGED])

    def test_the_items_before_the_damaged_one_run_and_none_after_it(self) -> None:
        damaged = _item("A6", _DAMAGED_DATA)
        response = self._load(b"\xA1", _item("AB", b"") + damaged + _item("AB", b""))

        results = _result_items(response)
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0][:1], b"\xAB")  # listEim ran
        self.assertEqual(results[1], _TERMINATED_DAMAGED)


if __name__ == "__main__":
    unittest.main()
