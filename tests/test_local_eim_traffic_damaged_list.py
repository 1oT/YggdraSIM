# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The traffic narrator tells a package whose PSMO or eCO command data does not read; it never raises.

QUEUE --fault damaged-list serves a signed list whose first item's command
data cannot be interpreted (SGP.32 v1.3 section 5.9.1). The narrator read that
item's TLVs unguarded, so describing the exchange raised "TLV value overruns
input" and the shell's OP stopped before the timeline's served package.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest import mock

from SCP11.eim_local.engine import codec, traffic
from SCP11.eim_local.engine.catalogue import DAMAGED_COMMAND_DATA, damaged_items
from SCP11.eim_local.engine.esipa import handle_asn1
from SCP11.eim_local.engine.service import OperationRequest
from tests.test_local_eim_service import ServiceTestBase
from tests.test_local_eim_traffic import _request


class DamagedListNarrationTests(ServiceTestBase):
    def _served(self, type_name: str, params: dict | None = None) -> tuple[int, bytes, bytes]:
        operation_id = self.engine.submit([OperationRequest(
            eid=self.card.eid, type=type_name, params=dict(params or {}), fault="damaged-list")])[0].id
        request = _request(self.card.eid)
        _status, answer = handle_asn1(self.engine, request)
        return operation_id, request, answer

    def test_the_get_eim_package_exchange_is_told_with_the_damaged_item_named(self) -> None:
        operation_id, request, answer = self._served("PROFILE_INFO_LIST")
        view = traffic.describe_exchange(traffic.BINDING_ESIPA_ASN1, request, answer, 200)
        self.assertEqual((view.request, view.error), ("GetEimPackageRequest", ""))
        damaged = [row for row in view.rows if row.tag == "BF2D"]
        self.assertEqual(len(damaged), 1)
        self.assertTrue(damaged[0].value.startswith("command data not readable: "), damaged[0].value)
        self.assertIn("listProfileInfo command data not readable", view.summary)
        # The served package and the shell's OP read the same, and OP goes on to its end.
        operation = self.engine.operation(operation_id)
        rows = traffic.describe_package(bytes.fromhex(operation.served_hex))
        self.assertEqual([row.tag for row in rows], ["BF51", "BF2D", "5F37"])
        from SCP11.eim_local.engine_shell import EngineVerbs

        lines: list[str] = []
        EngineVerbs(SimpleNamespace(session=None), emit=lines.append).cmd_op(str(operation_id))
        self.assertTrue(any(line.lstrip().startswith("BF2D ") and "not readable" in line for line in lines), lines)
        self.assertTrue(any(line.lstrip().startswith("5F37 ") for line in lines), lines)

    def test_a_damaged_enable_is_told_as_well(self) -> None:
        disabled = next(profile.iccid for profile in self.card.state.profiles if profile.iccid != self.card.state.iccid)
        _operation_id, request, answer = self._served("ENABLE_PROFILE", {"iccid": disabled})
        view = traffic.describe_exchange(traffic.BINDING_ESIPA_ASN1, request, answer, 200)
        self.assertEqual([row.value for row in view.rows if row.tag == "A3"][0][:26], "command data not readable:")

    def test_a_damaged_eco_keeps_the_items_after_it(self) -> None:
        update = codec.tlv(b"\xAA", codec.tlv(b"\x80", b"eim.example.test"))
        listed = bytes.fromhex("AB00")
        items = damaged_items(update + listed)
        signed = codec.tlv(b"\x30", codec.tlv(b"\x80", b"eim.example.test") + codec.tlv(b"\xA1", items))
        package = codec.tlv(b"\xBF\x51", signed + codec.tlv(b"\x5F\x37", bytes(64)))
        rows = traffic.describe_package(package)
        self.assertEqual([row.tag for row in rows], ["BF51", "AA", "AB", "5F37"])
        self.assertIn(DAMAGED_COMMAND_DATA.hex().upper(), package.hex().upper())
        self.assertTrue(rows[1].value.startswith("command data not readable: "))
        self.assertEqual(rows[2].name, "listEim")

    def test_a_signed_part_that_does_not_read_is_named(self) -> None:
        # A psmoList whose own items overrun it: the list is named, the signature still told.
        signed = codec.tlv(b"\x30", codec.tlv(b"\x80", b"eim.example.test") + bytes.fromhex("A003800500"))
        package = codec.tlv(b"\xBF\x51", signed + codec.tlv(b"\x5F\x37", bytes(64)))
        rows = traffic.describe_package(package)
        self.assertEqual([row.tag for row in rows], ["BF51", "A0", "5F37"])
        self.assertTrue(rows[1].value.startswith("not readable: "))
        # euiccPackageSigned itself overrunning its SEQUENCE: the heading says so.
        signed = bytes.fromhex("3005") + codec.tlv(b"\x80", b"e")
        package = codec.tlv(b"\xBF\x51", signed + codec.tlv(b"\x5F\x37", bytes(64)))
        rows = traffic.describe_package(package)
        self.assertTrue(rows[0].value.startswith("not readable: "), rows[0])

    def test_no_decoder_error_leaves_describe_exchange(self) -> None:
        request = _request(self.card.eid)
        with mock.patch.object(traffic, "_esipa_asn1", side_effect=ValueError("overrun")):
            view = traffic.describe_exchange(traffic.BINDING_ESIPA_ASN1, request, b"\xBF\x4F\x00", 200)
        self.assertEqual(view.error, "not readable: overrun")
        self.assertIn("not readable: overrun", view.summary)
