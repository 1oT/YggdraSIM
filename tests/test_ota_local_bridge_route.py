# SPDX-License-Identifier: GPL-3.0-or-later
#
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

"""Local OTA platform, the bridge route: SEND through a live HIL bridge's ENVELOPE injection.

No bridge runs: ``FakeBridge`` answers as ``Tools/HilBridge/router.py``
``inject_envelope`` does (the bridge's own form checks, the ENVELOPE, the GET
RESPONSEs after '61xx', the answer as JSON) over the tests' own receiving
entity, ``tests/ota_local_support.FakeOtaCard``. A '91xx' leaves the PoR by
SEND SHORT MESSAGE with the card, which the modem fetches (3GPP TS 31.111
v19.4 clause 7.1.1.1); the test fetches it as the modem would and imports it.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ota_local_support import EID, ICCID, KEY_ENC, KEY_MAC, FakeOtaCard  # noqa: E402

from SCP80.ota_local import por as por_module  # noqa: E402
from SCP80.ota_local.service import OtaPlatform  # noqa: E402
from SCP80.ota_local.store import ROUTE_BRIDGE, ROUTES, STATE_CREATED, STATE_DONE, STATE_ERROR, STATE_SENT, OtaStore  # noqa: E402
from Tools.HilBridge import envelope_inject  # noqa: E402

READ_ICCID = "00A40004022FE2\n00B000000A"


class FakeBridge:
    """``POST /envelope`` as the bridge answers it, over a card; *refuse* maps a call number to (status, error)."""

    def __init__(self, card: FakeOtaCard, refuse: dict[int, tuple[int, str]] | None = None,
                 sw_override: dict[int, str] | None = None) -> None:
        self.card = card
        self.refuse = dict(refuse or {})
        self.sw_override = dict(sw_override or {})
        self.calls: list[bytes] = []

    def __call__(self, apdu: bytes) -> tuple[int, dict]:
        self.calls.append(bytes(apdu))
        number = len(self.calls)
        problem = envelope_inject.sms_pp_envelope_refusal(apdu)
        if problem is not None:
            return 400, {"error": problem}
        if number in self.refuse:
            status, error = self.refuse[number]
            return status, {"error": error}
        if number in self.sw_override:
            sw = self.sw_override[number]
            return 200, {"data": "", "sw1": sw[:2], "sw2": sw[2:], "getResponses": 0}
        data, sw = self.card._answer(apdu)
        collected = bytes(data)
        while sw >> 8 == 0x61:
            more, sw = self.card._answer(bytes([0x00, 0xC0, 0x00, 0x00, sw & 0xFF]))
            collected += more
        return 200, {"data": collected.hex().upper(), "sw1": f"{sw >> 8:02X}", "sw2": f"{sw & 0xFF:02X}",
                     "proactiveCommandPending": sw >> 8 == 0x91}


@pytest.fixture(autouse=True)
def _demo_keys_quiet(monkeypatch):
    monkeypatch.setenv("YGGDRASIM_ALLOW_DEMO_KEYS", "1")


@pytest.fixture
def platform(tmp_path: Path) -> OtaPlatform:
    platform = OtaPlatform(OtaStore(tmp_path / "ota.sqlite3"), counter_path=tmp_path / "ota_counters.json")
    platform.add_card("card", eid=EID, iccid=ICCID, route=ROUTE_BRIDGE)
    return platform


def _keyset(platform: OtaPlatform, *, spi: str = "1639") -> None:
    platform.put_scp80_keyset("card", "rfm", domain="MNO-SD", tar="B00120", kic=KEY_ENC.hex(), kid=KEY_MAC.hex(),
                              kic_indicator="12", kid_indicator="12", spi=spi)


def _next(platform: OtaPlatform, operation_id: int) -> str:
    """The counter the operation would be sent with now (PREVIEW)."""
    return platform.preview(operation_id)["counter"]


def test_the_route_is_a_card_field_and_drives_no_reader(platform):
    assert ROUTE_BRIDGE in ROUTES
    _keyset(platform)
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    assert platform.send_reader(operation.id, "Some Reader 00 00") == ""


def test_a_por_in_the_acknowledgement_is_read_at_once(platform):
    """SPI2 '19': the PoR is the last ENVELOPE's response data (TS 31.115 v19 clause 4.2), ciphered with a CC."""
    _keyset(platform, spi="1619")
    card = FakeOtaCard()
    bridge = FakeBridge(card)
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    outcome = platform.send(operation.id, injector=bridge)
    done = outcome.operation
    assert done.state == STATE_DONE, outcome.lines
    assert done.data["route"] == ROUTE_BRIDGE
    assert done.data["por"]["status_code"] == "00"
    assert done.data["por"]["security"] == por_module.VERIFIED
    assert [call.hex().upper() for call in bridge.calls] == done.data["envelopes"]
    assert card.counters[bytes.fromhex("B00120")] == int(done.data["counter"], 16)
    assert platform.counters.entry(EID, ICCID, "11", "B00120")["card_cntr"] == done.data["counter"]


def test_a_por_by_sms_submit_waits_for_the_modem_then_is_imported(platform):
    """SPI2 '39': the card answers '91xx'; the modem fetches the SEND SHORT MESSAGE, and POR imports it."""
    _keyset(platform, spi="1639")
    card = FakeOtaCard()
    operation = platform.queue("card", "rfm", kind="rfm", fmt="expanded", script_text=READ_ICCID)
    outcome = platform.send(operation.id, injector=FakeBridge(card))
    assert outcome.operation.state == STATE_SENT, outcome.lines
    assert outcome.operation.data["sw"].startswith("91")
    assert "the modem fetches it" in outcome.operation.data["result"]
    fetched, _ = card._answer(bytes.fromhex("8012000000"))
    imported = platform.import_por(operation.id, fetched.hex())
    assert imported.operation.state == STATE_DONE, imported.lines
    assert platform.counters.entry(EID, ICCID, "11", "B00120")["card_cntr"] == outcome.operation.data["counter"]


@pytest.mark.parametrize("refusal", [(403, "ENVELOPE injection is off"), (409, "No live session")])
def test_a_refused_first_envelope_leaves_the_operation_created_and_its_counter_unspent(platform, refusal):
    _keyset(platform, spi="1619")
    card = FakeOtaCard()
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    before = _next(platform, operation.id)
    outcome = platform.send(operation.id, injector=FakeBridge(card, refuse={1: refusal}))
    assert outcome.operation.state == STATE_CREATED
    assert refusal[1] in outcome.lines[0]
    assert "stays CREATED" in outcome.lines[1]
    assert _next(platform, operation.id) == before
    assert card.envelopes == 0
    again = platform.send(operation.id, injector=FakeBridge(card))
    assert again.operation.state == STATE_DONE, again.lines


def test_a_busy_toolkit_takes_nothing_in(platform):
    _keyset(platform, spi="1619")
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    outcome = platform.send(operation.id, injector=FakeBridge(FakeOtaCard(), sw_override={1: "9300"}))
    assert outcome.operation.state == STATE_CREATED
    assert "busy" in outcome.lines[0]


def test_segments_go_in_order_and_a_later_refusal_is_not_delivered(platform):
    """TS 31.115 v19 clause 4.3: every segment through the bridge; one refused after the first is an ERROR."""
    _keyset(platform)
    script = "\n".join(["00A40004026F07", "00D6000064" + "A5" * 100, "00D6006464" + "5A" * 100])
    card = FakeOtaCard(files={"6F07": bytes(200)})
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=script)
    before = _next(platform, operation.id)
    outcome = platform.send(operation.id, injector=FakeBridge(card, refuse={2: (409, "modem answer pending")}))
    assert outcome.operation.state == STATE_ERROR
    assert "ENVELOPE 2" in outcome.operation.data["error"]
    whole = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=script)
    assert _next(platform, whole.id) == before

    bridge = FakeBridge(FakeOtaCard(files={"6F07": bytes(200)}))
    sent = platform.send(whole.id, injector=bridge)
    assert sent.operation.data["segments"] == len(bridge.calls) == 2
    assert sent.operation.state == STATE_SENT, sent.lines


def test_a_card_error_is_not_delivered(platform):
    _keyset(platform, spi="1619")
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    outcome = platform.send(operation.id, injector=FakeBridge(FakeOtaCard(), sw_override={1: "6F00"}))
    assert outcome.operation.state == STATE_ERROR
    assert "'6F00'" in outcome.operation.data["error"]


def test_send_uses_the_bridge_client_by_default(platform, monkeypatch):
    _keyset(platform, spi="1619")
    bridge = FakeBridge(FakeOtaCard())
    monkeypatch.setattr(envelope_inject, "inject_envelope", bridge)
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    assert platform.send(operation.id).operation.state == STATE_DONE
    assert len(bridge.calls) == 1


def test_an_unreachable_bridge_is_a_refusal(platform):
    _keyset(platform, spi="1619")

    def unreachable(apdu: bytes):
        raise RuntimeError("No running HIL bridge relay found (no relay marker); give --url.")

    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)
    outcome = platform.send(operation.id, injector=unreachable)
    assert outcome.operation.state == STATE_CREATED
    assert "No running HIL bridge" in outcome.lines[0]


def test_the_gui_offers_the_route_and_its_send_claims_no_reader(tmp_path, monkeypatch):
    from yggdrasim_common import reader_claims
    from yggdrasim_common.gui_server.actions import ota_local as gui

    platform = OtaPlatform(OtaStore(tmp_path / "ota.sqlite3"), counter_path=tmp_path / "ota_counters.json")
    monkeypatch.setattr(gui, "_platform", lambda: platform)
    spec = next(spec for spec in gui.SPECS if spec.id.endswith("card_add"))
    route = next(field for field in spec.inputs if field.name == "route")
    assert "bridge" in route.choices
    gui._dispatch_card_add(None, name="card", eid=EID, iccid=ICCID, route="bridge")
    _keyset(platform, spi="1619")
    operation = platform.queue("card", "rfm", kind="rfm", fmt="compact", script_text=READ_ICCID)

    def no_claim(*args, **kwargs):
        raise AssertionError("a bridge send claims no reader")

    monkeypatch.setattr(reader_claims, "held", no_claim)
    monkeypatch.setattr(envelope_inject, "inject_envelope", FakeBridge(FakeOtaCard()))
    result = gui._dispatch_send(None, operation=operation.id)
    assert result["operation"]["state"] == STATE_DONE


def test_the_shell_help_names_the_route():
    from SCP80.ota_local import shell

    assert "route=reader|bridge|export" in shell.HELP
