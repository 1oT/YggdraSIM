# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Tests for ``Tools.HilBridge.apdu_relay.HilBridgeApduRelayService`` helpers.

Covers: expected_token, peer_throttle, exchange_apdu, request_card_reset,
record_apdu_audit, and the private _build_audit_record static method.
No sockets are opened; the exchange and status callbacks are mocked.
"""

from __future__ import annotations

import socket
import time
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import MagicMock, patch

from Tools.HilBridge.apdu_relay import (
    ApduRelayConfig,
    HilBridgeApduRelayService,
    _ApduRelayHandler,
    _ApduRelayHttpServer,
)


def _make_service(
    *,
    auth_token: str = "",
    audit_enabled: bool = False,
    audit_full_apdu: bool = False,
    with_card_reset: bool = False,
) -> HilBridgeApduRelayService:
    config = ApduRelayConfig(
        auth_token=auth_token,
        audit_enabled=audit_enabled,
        audit_full_apdu=audit_full_apdu,
    )
    exchange_cb = MagicMock(return_value=(b"\x90\x00", 0x90, 0x00))
    status_cb = MagicMock(return_value={})
    reset_cb = MagicMock(return_value={"status": "reset"}) if with_card_reset else None
    return HilBridgeApduRelayService(
        config=config,
        exchange_callback=exchange_cb,
        status_callback=status_cb,
        card_reset_callback=reset_cb,
    )


class RelayAddressFamilyTests(unittest.TestCase):
    def test_ipv6_bind_selects_af_inet6_before_server_creation(self) -> None:
        with patch.object(ThreadingHTTPServer, "__init__", return_value=None) as initialize:
            server = _ApduRelayHttpServer(
                ("::1", 0),
                _ApduRelayHandler,
                MagicMock(),
            )

        self.assertEqual(server.address_family, socket.AF_INET6)
        initialize.assert_called_once_with(("::1", 0), _ApduRelayHandler)

    def test_ipv6_base_url_uses_rfc_3986_brackets(self) -> None:
        service = HilBridgeApduRelayService(
            config=ApduRelayConfig(host="::1", port=8642),
            exchange_callback=MagicMock(return_value=(b"", 0x90, 0x00)),
            status_callback=MagicMock(return_value={}),
        )

        self.assertEqual(service.base_url, "http://[::1]:8642")
        self.assertEqual(service.apdu_url, "http://[::1]:8642/apdu")


class ExpectedTokenTests(unittest.TestCase):

    def test_empty_token(self) -> None:
        svc = _make_service(auth_token="")
        self.assertEqual(svc.expected_token, "")

    def test_non_empty_token(self) -> None:
        svc = _make_service(auth_token="secret-token-xyz")
        self.assertEqual(svc.expected_token, "secret-token-xyz")

    def test_returns_string(self) -> None:
        self.assertIsInstance(_make_service().expected_token, str)


class PeerThrottleTests(unittest.TestCase):

    def test_returns_peer_throttle_instance(self) -> None:
        svc = _make_service()
        from Tools.HilBridge.apdu_relay import _PeerThrottle
        self.assertIsInstance(svc.peer_throttle, _PeerThrottle)

    def test_same_object_each_call(self) -> None:
        svc = _make_service()
        self.assertIs(svc.peer_throttle, svc.peer_throttle)


class ExchangeApduTests(unittest.TestCase):

    def test_delegates_to_callback(self) -> None:
        svc = _make_service()
        svc._exchange_callback.return_value = (b"\xDE\xAD", 0x90, 0x00)
        data, sw1, sw2 = svc.exchange_apdu(b"\x00\xA4\x04\x00")
        self.assertEqual(data, b"\xDE\xAD")
        svc._exchange_callback.assert_called_once()

    def test_apdu_forwarded_to_callback(self) -> None:
        svc = _make_service()
        apdu = b"\x00\xA4\x04\x00\x04\xA0\x00\x00\x05"
        svc.exchange_apdu(apdu)
        call_args = svc._exchange_callback.call_args
        self.assertEqual(call_args[0][0], apdu)

    def test_returns_three_tuple(self) -> None:
        svc = _make_service()
        result = svc.exchange_apdu(b"\x00\xC0\x00\x00")
        self.assertIsInstance(result, tuple)
        self.assertEqual(len(result), 3)


class RequestCardResetTests(unittest.TestCase):

    def test_raises_when_no_callback(self) -> None:
        svc = _make_service(with_card_reset=False)
        with self.assertRaises(RuntimeError):
            svc.request_card_reset()

    def test_delegates_when_callback_present(self) -> None:
        svc = _make_service(with_card_reset=True)
        result = svc.request_card_reset(session_id="scp11-test")
        self.assertIsInstance(result, dict)
        svc._card_reset_callback.assert_called_once_with(session_id="scp11-test")


class RecordApduAuditTests(unittest.TestCase):

    def test_no_op_when_audit_disabled(self) -> None:
        svc = _make_service(audit_enabled=False)
        # Should complete without exception and not call the logger.
        svc.record_apdu_audit(
            peer="127.0.0.1",
            apdu=b"\x00\xA4\x04\x00",
            response_data=b"",
            sw1=0x90,
            sw2=0x00,
            started_at=time.monotonic(),
            session_id="",
            error="",
        )

    def test_emits_when_audit_enabled(self) -> None:
        svc = _make_service(audit_enabled=True)
        with self.assertLogs(level="INFO") as cm:
            svc.record_apdu_audit(
                peer="192.0.2.1",
                apdu=bytes.fromhex("00A40400"),
                response_data=b"",
                sw1=0x90,
                sw2=0x00,
                started_at=time.monotonic(),
                session_id="sid1",
                error="",
            )
        self.assertTrue(any("9000" in line for line in cm.output))

    def test_full_apdu_included_when_opted_in(self) -> None:
        svc = _make_service(audit_enabled=True, audit_full_apdu=True)
        with self.assertLogs(level="INFO") as cm:
            svc.record_apdu_audit(
                peer="192.0.2.1",
                apdu=bytes.fromhex("00A40400"),
                response_data=b"\x01",
                sw1=0x90,
                sw2=0x00,
                started_at=time.monotonic(),
                session_id="sid2",
                error="",
            )
        combined = " ".join(cm.output)
        self.assertIn("00A40400", combined.upper())


class BuildAuditRecordTests(unittest.TestCase):

    def _record(self, apdu: bytes, **kw) -> dict:
        return HilBridgeApduRelayService._build_audit_record(
            peer=kw.get("peer", "127.0.0.1"),
            apdu=apdu,
            response_data=kw.get("response_data", b""),
            sw1=kw.get("sw1", 0x90),
            sw2=kw.get("sw2", 0x00),
            started_at=time.monotonic(),
            session_id=kw.get("session_id", ""),
            error=kw.get("error", ""),
        )

    def test_sw_field_formatted(self) -> None:
        record = self._record(b"\x00\xA4\x04\x00", sw1=0x6A, sw2=0x82)
        self.assertEqual(record["sw"], "6A82")

    def test_cla_ins_p1_p2_extracted(self) -> None:
        record = self._record(bytes.fromhex("00B00000"))
        self.assertEqual(record["cla"], "00")
        self.assertEqual(record["ins"], "B0")
        self.assertEqual(record["p1"], "00")
        self.assertEqual(record["p2"], "00")

    def test_lc_included_for_5plus_bytes(self) -> None:
        record = self._record(bytes.fromhex("00D60000" "0A" + "00" * 10))
        self.assertIn("lc", record)

    def test_short_apdu_no_cla(self) -> None:
        record = self._record(b"\x00\xA4")
        self.assertNotIn("cla", record)

    def test_error_field_included(self) -> None:
        record = self._record(b"\x00\xA4\x04\x00", error="timeout")
        self.assertEqual(record["error"], "timeout")

    def test_no_error_field_when_empty(self) -> None:
        record = self._record(b"\x00\xA4\x04\x00", error="")
        self.assertNotIn("error", record)

    def test_returns_dict(self) -> None:
        self.assertIsInstance(self._record(b"\x00\xA4\x04\x00"), dict)


if __name__ == "__main__":
    unittest.main()


# -- eSIM ports on the relay (yggdrasim-mep design 7.5) ----------------------------------

import http.client  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from Tools.HilBridge.apdu_relay import (  # noqa: E402
    CardLeaseConflict,
    RelayPortRefused,
    _CardLeaseRegistry,
    lease_key_for_port,
)
from yggdrasim_common.card_bridge_auth import CARD_LEASE_HEADER  # noqa: E402
from yggdrasim_common.esim_ports import RAW_MANAGE_LSI_REFUSAL  # noqa: E402


def _call_handler(service, method: str, path: str, body: dict | None = None, headers: dict | None = None):
    """Drive the relay's request handler in this process: no socket, no thread."""
    raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
    header_lines = [f"Content-Length: {len(raw_body)}", "Content-Type: application/json"]
    for name, value in (headers or {}).items():
        header_lines.append(f"{name}: {value}")
    header_bytes = ("\r\n".join(header_lines) + "\r\n\r\n").encode("latin-1")
    handler = _ApduRelayHandler.__new__(_ApduRelayHandler)
    handler.rfile = io.BytesIO(raw_body)
    handler.wfile = io.BytesIO()
    handler.headers = http.client.parse_headers(io.BytesIO(header_bytes))
    handler.server = SimpleNamespace(service=service)
    handler.path = path
    handler.command = method
    handler.request_version = "HTTP/1.1"
    handler.requestline = f"{method} {path} HTTP/1.1"
    handler.client_address = ("127.0.0.1", 50000)
    handler.close_connection = True
    getattr(handler, f"do_{method}")()
    response = handler.wfile.getvalue().decode("utf-8")
    status_line, _, rest = response.partition("\r\n")
    status = int(status_line.split()[1])
    payload_text = rest.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in rest else ""
    return status, (json.loads(payload_text) if payload_text.startswith("{") else payload_text)


class ExchangeApduPortTests(unittest.TestCase):
    def test_port_is_passed_to_the_callback(self) -> None:
        service = _make_service()
        service.exchange_apdu(b"\x00\xb0\x00\x00\x01", session_id="s", port=2)
        service._exchange_callback.assert_called_once_with(b"\x00\xb0\x00\x00\x01", session_id="s", port=2)

    def test_isdr_is_passed_to_the_callback(self) -> None:
        service = _make_service()
        service.exchange_apdu(b"\x00\xb0\x00\x00\x01", port="isdr")
        self.assertEqual(service._exchange_callback.call_args.kwargs["port"], "isdr")

    def test_no_port_keeps_the_historical_call_shape(self) -> None:
        service = _make_service()
        service.exchange_apdu(b"\x00\xb0\x00\x00\x01", session_id="s")
        service._exchange_callback.assert_called_once_with(b"\x00\xb0\x00\x00\x01", session_id="s")

    def test_raw_manage_lsi_for_a_port_is_refused_before_the_card(self) -> None:
        service = _make_service()
        with self.assertRaises(RelayPortRefused) as caught:
            service.exchange_apdu(bytes.fromhex("807C0001"), port=1)
        self.assertEqual(str(caught.exception), RAW_MANAGE_LSI_REFUSAL)
        service._exchange_callback.assert_not_called()

    def test_card_reset_with_a_port_is_passed_through(self) -> None:
        service = _make_service(with_card_reset=True)
        service.request_card_reset(session_id="s", port=1)
        service._card_reset_callback.assert_called_once_with(session_id="s", boundary="", port=1)

    def test_card_reset_without_a_port_keeps_the_historical_call_shape(self) -> None:
        service = _make_service(with_card_reset=True)
        service.request_card_reset(session_id="s")
        service._card_reset_callback.assert_called_once_with(session_id="s")


class PortLeaseRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = [100.0]
        self.registry = _CardLeaseRegistry(clock=lambda: self.now[0])

    def test_keys(self) -> None:
        self.assertEqual(lease_key_for_port(None), "")
        self.assertEqual(lease_key_for_port(3), "P3")
        self.assertEqual(lease_key_for_port("isdr"), "ISDR")

    def test_two_clients_on_two_ports_each_hold_a_lease(self) -> None:
        first = self.registry.claim(holder="shell-1", key="P1")
        second = self.registry.claim(holder="shell-2", key="P2")
        self.assertNotEqual(first, second)
        self.assertTrue(self.registry.authorize(first, "P1"))
        self.assertTrue(self.registry.authorize(second, "P2"))
        self.assertFalse(self.registry.authorize(first, "P2"))
        self.assertFalse(self.registry.authorize(second, "P1"))
        # A port nobody leased is open to both.
        self.assertTrue(self.registry.authorize(first, "P3"))
        self.assertEqual(sorted(self.registry.states()), ["P1", "P2"])

    def test_the_same_port_collides(self) -> None:
        self.registry.claim(holder="shell-1", key="P1")
        with self.assertRaises(CardLeaseConflict) as caught:
            self.registry.claim(holder="shell-2", key="P1")
        self.assertEqual(caught.exception.holder, "shell-1")

    def test_the_isdr_lease_is_its_own(self) -> None:
        isdr = self.registry.claim(holder="lpa", key="ISDR")
        port = self.registry.claim(holder="shell", key="P1")
        self.assertFalse(self.registry.authorize(port, "ISDR"))
        self.assertTrue(self.registry.authorize(isdr, "ISDR"))

    def test_the_whole_card_excludes_ports_held_by_others(self) -> None:
        self.registry.claim(holder="shell-1", key="P1")
        with self.assertRaises(CardLeaseConflict):
            self.registry.claim(holder="whole", key="")
        # A request without a port needs every held lease.
        self.assertFalse(self.registry.authorize("", ""))

    def test_a_port_is_refused_under_another_whole_card_lease(self) -> None:
        whole = self.registry.claim(holder="whole", key="")
        with self.assertRaises(CardLeaseConflict) as caught:
            self.registry.claim(holder="shell", key="P1")
        self.assertEqual(caught.exception.holder, "whole")
        self.assertFalse(self.registry.authorize("", "P1"))
        self.assertTrue(self.registry.authorize(whole, "P1"))

    def test_the_whole_card_holder_may_also_take_a_port(self) -> None:
        whole = self.registry.claim(holder="whole", key="")
        token = self.registry.claim(holder="whole", key="P1", renew_token=whole)
        self.assertEqual(token, whole)
        self.assertTrue(self.registry.authorize(whole, ""))

    def test_port_leases_expire_and_release_by_key(self) -> None:
        token = self.registry.claim(holder="shell", key="P1", ttl_seconds=5)
        self.assertFalse(self.registry.release(lease_token=token, key="P2"))
        self.assertTrue(self.registry.release(lease_token=token, key="P1"))
        self.registry.claim(holder="shell", key="P2", ttl_seconds=5)
        self.now[0] += 6
        self.assertEqual(self.registry.states(), {})

    def test_whole_card_behaviour_without_ports_is_unchanged(self) -> None:
        token = self.registry.claim(holder="only")
        self.assertTrue(self.registry.authorize(token))
        self.assertFalse(self.registry.authorize("other"))
        self.assertEqual(self.registry.state().holder, "only")


class RelayHandlerPortTests(unittest.TestCase):
    """The /apdu, /card/reset and /lease routes with a port, through the handler in-process."""

    def _service(self) -> HilBridgeApduRelayService:
        config = ApduRelayConfig(auth_token="relay-token")
        return HilBridgeApduRelayService(
            config=config,
            exchange_callback=MagicMock(return_value=(b"\xe2", 0x90, 0x00)),
            status_callback=MagicMock(return_value={"esim": {"generation": 3, "ports": []}}),
            card_reset_callback=MagicMock(return_value={"status": "reset", "atr": "3B9F96801FC2"}),
        )

    def _auth(self, lease: str = "") -> dict:
        headers = {"Authorization": "Bearer relay-token"}
        if len(lease) > 0:
            headers[CARD_LEASE_HEADER] = lease
        return headers

    def test_apdu_with_a_port_reaches_the_callback(self) -> None:
        service = self._service()
        status, payload = _call_handler(
            service, "POST", "/apdu", {"apdu": "00B0000001", "sessionId": "s", "port": 2}, self._auth()
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["data"], "E2")
        self.assertEqual(service._exchange_callback.call_args.kwargs["port"], 2)

    def test_apdu_with_a_bad_port_is_a_400(self) -> None:
        service = self._service()
        for bad in (32, "seven", True):
            status, payload = _call_handler(
                service, "POST", "/apdu", {"apdu": "00B0000001", "port": bad}, self._auth()
            )
            self.assertEqual(status, 400, bad)
        service._exchange_callback.assert_not_called()

    def test_raw_manage_lsi_with_a_port_is_a_409_with_the_reason(self) -> None:
        service = self._service()
        status, payload = _call_handler(
            service, "POST", "/apdu", {"apdu": "807C0001", "port": 1}, self._auth()
        )
        self.assertEqual(status, 409)
        self.assertEqual(payload["error"], RAW_MANAGE_LSI_REFUSAL)
        service._exchange_callback.assert_not_called()

    def test_a_port_lease_refuses_another_client_on_that_port_only(self) -> None:
        service = self._service()
        status, payload = _call_handler(
            service, "POST", "/lease", {"holder": "shell-1", "port": 1}, self._auth()
        )
        self.assertEqual(status, 200)
        token = payload["leaseToken"]
        self.assertEqual(payload["key"], "P1")
        self.assertEqual(payload["ports"]["P1"]["holder"], "shell-1")
        status, payload = _call_handler(
            service, "POST", "/apdu", {"apdu": "00B0000001", "port": 1}, self._auth()
        )
        self.assertEqual(status, 409)
        self.assertEqual(payload["holder"], "shell-1")
        status, _ = _call_handler(service, "POST", "/apdu", {"apdu": "00B0000001", "port": 2}, self._auth())
        self.assertEqual(status, 200)
        status, _ = _call_handler(service, "POST", "/apdu", {"apdu": "00B0000001", "port": 1}, self._auth(token))
        self.assertEqual(status, 200)
        # A request without a port is the whole card: refused while a port is leased by another.
        status, _ = _call_handler(service, "POST", "/apdu", {"apdu": "00B0000001"}, self._auth())
        self.assertEqual(status, 409)

    def test_two_clients_lease_two_ports_over_http(self) -> None:
        service = self._service()
        status_1, first = _call_handler(service, "POST", "/lease", {"holder": "a", "port": 1}, self._auth())
        status_2, second = _call_handler(service, "POST", "/lease", {"holder": "b", "port": "isdr"}, self._auth())
        self.assertEqual((status_1, status_2), (200, 200))
        self.assertEqual(sorted(second["ports"]), ["ISDR", "P1"])
        status, payload = _call_handler(
            service, "DELETE", "/lease", {"leaseToken": first["leaseToken"], "port": 1}, self._auth()
        )
        self.assertEqual(status, 200)
        self.assertTrue(payload["released"])
        self.assertEqual(sorted(payload["ports"]), ["ISDR"])

    def test_card_reset_with_a_port_reaches_the_callback_under_the_port_lease(self) -> None:
        service = self._service()
        _, lease = _call_handler(service, "POST", "/lease", {"holder": "shell", "port": 2}, self._auth())
        status, _ = _call_handler(service, "POST", "/card/reset", {"port": 2}, self._auth())
        self.assertEqual(status, 409)
        status, payload = _call_handler(
            service, "POST", "/card/reset", {"sessionId": "s", "port": 2}, self._auth(lease["leaseToken"])
        )
        self.assertEqual(status, 200)
        self.assertEqual(service._card_reset_callback.call_args.kwargs["port"], 2)

    def test_status_reports_the_card_session_and_port_leases(self) -> None:
        service = self._service()
        _call_handler(service, "POST", "/lease", {"holder": "shell", "port": 1}, self._auth())
        status, payload = _call_handler(service, "GET", "/status", None, self._auth())
        self.assertEqual(status, 200)
        self.assertEqual(payload["esim"]["generation"], 3)
        self.assertEqual(payload["cardLease"]["ports"]["P1"]["holder"], "shell")
        self.assertFalse(payload["cardLease"]["held"])

    def test_without_a_port_the_handler_answers_as_before(self) -> None:
        service = self._service()
        status, payload = _call_handler(service, "POST", "/apdu", {"apdu": "00B0000001"}, self._auth())
        self.assertEqual(status, 200)
        service._exchange_callback.assert_called_once_with(b"\x00\xb0\x00\x00\x01", session_id="")
        status, payload = _call_handler(service, "GET", "/lease", None, self._auth())
        self.assertNotIn("ports", payload)
