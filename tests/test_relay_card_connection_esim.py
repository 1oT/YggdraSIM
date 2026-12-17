# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""RelayCardConnection with an eSIM port, and create_card_connection(esim_port=...) on a relay.

The relay transport (``_request_card_relay_json``) is replaced by an in-process
router to a card bridge started with ``--esim`` over a fake channel (no socket,
no reader). The far side runs the card session; this process runs none over the
relay (yggdrasim-mep design 7.5).
"""

from __future__ import annotations

import threading
import unittest
from io import StringIO
from typing import Any
from unittest import mock

from Tools.CardBridge.server import CardBridgeConfig, run_card_bridge
from Tools.HilBridge.apdu_relay import HilBridgeApduRelayService
from tests.esim_fake_channel import READ_BINARY, FakeLsiChannel, lse_atr, reset_lse_apdu
from yggdrasim_common import card_backend
from yggdrasim_common.card_backend import CARD_BACKEND_ENV, CARD_RELAY_URL_ENV, RelayCardConnection
from yggdrasim_common.esim_ports import esim_card_sessions

_RELAY_URL = "http://127.0.0.1:9/apdu"


class _UnboundRelay(HilBridgeApduRelayService):
    instances: list["_UnboundRelay"] = []

    def start(self) -> None:
        _UnboundRelay.instances.append(self)

    def stop(self) -> None:
        return


def _far_side(channel: FakeLsiChannel) -> HilBridgeApduRelayService:
    stop_event = threading.Event()
    stop_event.set()
    _UnboundRelay.instances.clear()
    config = CardBridgeConfig(port=8642, card_channel_factory=lambda index, name: channel, esim=True)
    with mock.patch("Tools.CardBridge.server.HilBridgeApduRelayService", _UnboundRelay):
        run_card_bridge(config, output=StringIO(), stop_event=stop_event)
    return _UnboundRelay.instances[-1]


class _Transport:
    """Stands in for the HTTP round trip: each request goes to the far side's service methods."""

    def __init__(self, service: HilBridgeApduRelayService) -> None:
        self.service = service
        self.requests: list[tuple[str, str, dict[str, Any] | None]] = []

    def __call__(self, url: str, *, method: str, request_json: dict[str, Any] | None = None, **_kwargs: Any):
        self.requests.append((url, method, request_json))
        body = dict(request_json or {})
        port = body.get("port")
        if url.endswith("/status"):
            return self.service.status_payload()
        if url.endswith("/card/reset"):
            kwargs: dict[str, Any] = {"session_id": body.get("sessionId", ""), "boundary": body.get("boundary", "")}
            if port is not None:
                kwargs["port"] = port
            return self.service.request_card_reset(**kwargs)
        apdu = bytes.fromhex(body["apdu"])
        if port is None:
            data, sw1, sw2 = self.service.exchange_apdu(apdu, session_id=body.get("sessionId", ""))
        else:
            data, sw1, sw2 = self.service.exchange_apdu(apdu, session_id=body.get("sessionId", ""), port=port)
        return {"data": data.hex().upper(), "sw1": f"{sw1:02X}", "sw2": f"{sw2:02X}"}

    def bodies(self, suffix: str) -> list[dict[str, Any]]:
        return [dict(body or {}) for url, _method, body in self.requests if url.endswith(suffix)]


class RelayCardConnectionPortTests(unittest.TestCase):
    def setUp(self) -> None:
        self.channel = FakeLsiChannel()
        self.transport = _Transport(_far_side(self.channel))
        patcher = mock.patch.object(card_backend, "_request_card_relay_json", self.transport)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_every_request_carries_the_port(self) -> None:
        connection = RelayCardConnection(_RELAY_URL, esim_port=2)
        data, sw1, sw2 = connection.transmit(list(READ_BINARY))
        self.assertEqual((data, sw1, sw2), ([0xE2], 0x90, 0x00))
        self.assertEqual(self.transport.bodies("/apdu")[-1]["port"], 2)
        connection.disconnect()
        ended = self.transport.bodies("/card/reset")[-1]
        self.assertEqual((ended["boundary"], ended["port"]), ("end", 2))
        # The far side reset port 2's LSE, not the card.
        self.assertEqual(self.channel.physical_resets, 0)

    def test_without_a_port_nothing_changes_on_the_wire(self) -> None:
        connection = RelayCardConnection(_RELAY_URL)
        connection.transmit(list(READ_BINARY))
        self.assertNotIn("port", self.transport.bodies("/apdu")[-1])

    def test_connect_takes_the_ports_lse_atr_once_open(self) -> None:
        RelayCardConnection(_RELAY_URL, esim_port=2).transmit(list(READ_BINARY))
        connection = RelayCardConnection(_RELAY_URL, esim_port=2)
        self.assertEqual(bytes(connection.getATR()), lse_atr(2))
        self.assertIsInstance(connection.esim_generation, int)

    def test_esim_port_reset_is_reset_lse_on_the_far_side(self) -> None:
        connection = RelayCardConnection(_RELAY_URL, esim_port=1)
        self.assertEqual(connection.esim_port_reset(), lse_atr(1))
        self.assertEqual(self.channel.lsi_of(reset_lse_apdu(1)), [0])
        self.assertEqual(self.channel.physical_resets, 0)

    def test_esim_port_reset_needs_a_port(self) -> None:
        with self.assertRaises(RuntimeError):
            RelayCardConnection(_RELAY_URL).esim_port_reset()


class CreateCardConnectionOnARelayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.channel = FakeLsiChannel()
        self.transport = _Transport(_far_side(self.channel))
        for patcher in (
            mock.patch.object(card_backend, "_request_card_relay_json", self.transport),
            mock.patch.dict("os.environ", {CARD_BACKEND_ENV: "reader", CARD_RELAY_URL_ENV: _RELAY_URL}),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(_close_sessions)

    def test_a_port_on_a_relay_is_a_relay_connection_that_sends_the_port(self) -> None:
        def no_readers():
            raise AssertionError("a relay port never enumerates local readers")

        connection = card_backend.create_card_connection(esim_port=2, readers_func=no_readers)
        self.assertIsInstance(connection, RelayCardConnection)
        self.assertEqual(connection.esim_port, 2)
        data, _sw1, _sw2 = connection.transmit(list(READ_BINARY))
        self.assertEqual(data, [0xE2])
        # No card session of this process runs over the relay: no MANAGE LSI went out from here.
        self.assertFalse(any(body["apdu"].startswith("807C") for body in self.transport.bodies("/apdu")))
        self.assertEqual([key for key in esim_card_sessions() if key.startswith("relay:")], [])

    def test_isdr_on_a_relay(self) -> None:
        connection = card_backend.create_card_connection(esim_port="isdr", readers_func=lambda: [])
        self.assertEqual(connection.esim_port, "isdr")
        connection.transmit(list(READ_BINARY))
        self.assertEqual(self.transport.bodies("/apdu")[-1]["port"], "isdr")


def _close_sessions() -> None:
    from yggdrasim_common.esim_ports import close_all_sessions

    close_all_sessions()


if __name__ == "__main__":
    unittest.main()
