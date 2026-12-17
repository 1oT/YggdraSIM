# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The HIL bridge puts a workstation's ENVELOPE (SMS-PP DOWNLOAD) on the card of a live session.

The bridge relayed only what the modem sent, so a secured packet of the Local
OTA platform reached a card in a modem by export alone. POST /envelope on the
relay puts one ENVELOPE on the card between two modem TPDUs, as a modem does
with a short message it received (3GPP TS 31.111 v19.4 clause 7.1.1.1). It is
refused, each time with its own reason, unless the bridge was started with
--allow-envelope-injection, the command is an SMS-PP download (ETSI TS 102 221
v18.4 clause 11.2.2.2; TS 31.111 v19.4 clause 7.1.1.2, tag 'D1' of clause
9.1), a board is connected on the bankd link with a card session under way,
and the modem's last command is not waiting on its answer. Built from fakes:
no reader, no board, no bridge sockets; the relay's HTTP tests bind an
ephemeral loopback port.
"""

from __future__ import annotations

import contextlib
import io
import json
import queue
import threading
from unittest.mock import MagicMock
from urllib import error as urllib_error
from urllib import request as urllib_request

import pytest

from Tools.HilBridge import envelope_inject
from Tools.HilBridge.apdu_relay import ApduRelayConfig, HilBridgeApduRelayService
from Tools.HilBridge.envelope_inject import EnvelopeInjectionRefused, sms_pp_envelope_refusal
from Tools.HilBridge.router import BridgeConfig, BridgeSession, CardWorker, HilBridgeServer

# An SMS-PP download: device identities (network to UICC), an address, and an
# SMS-DELIVER TPDU with TP-PID '7F' and TP-DCS 'F6' (test content only).
_TLVS = bytes.fromhex("82028381" "8605911032547698" "8B0E" "040281F17FF6" "00000000000000" + "00")
_SMS_PP = bytes([0xD1, len(_TLVS)]) + _TLVS
ENVELOPE = bytes([0x80, 0xC2, 0x00, 0x00, len(_SMS_PP)]) + _SMS_PP
POR = bytes.fromhex("027100000B0AB0000000000000010000")


class _Card:
    """A card behind the bridge: answers from a script and records what reached it."""

    backend_name = "reader"
    reader_label = "test reader"

    def __init__(self, lock: threading.Lock, answers: dict[bytes, tuple[bytes, int, int]]) -> None:
        self._lock = lock
        self.answers = answers
        self.sent: list[bytes] = []
        self.locked_while_sent: list[bool] = []

    def transmit(self, apdu: bytes, *, timeout_ms: int | None = None) -> tuple[bytes, int, int]:
        self.sent.append(bytes(apdu))
        self.locked_while_sent.append(self._lock.locked())
        return self.answers.get(bytes(apdu), (b"", 0x90, 0x00))


def _server(*, enabled: bool = True, answers=None, bankd: bool = True, in_session: bool = True):
    lock = threading.Lock()
    card = _Card(lock, dict(answers or {}))
    session = BridgeSession(config=BridgeConfig(envelope_injection_enabled=enabled), card=card, gsmtap=MagicMock())
    if bankd:
        session.bankd = MagicMock(closed=False)
    session.atr_sent = in_session
    session.awaiting_first_tpdu = not in_session
    server = object.__new__(HilBridgeServer)
    server._config = session.config
    server._session = session
    server._card = card
    server._card_lock = lock
    server._card_worker = CardWorker(card, lock, apdu_timeout_ms=2000)
    server._queue_rspro_pdu = MagicMock()
    server._pending_card_resync = queue.SimpleQueue()
    return server, card


def _modem_tpdu(server: HilBridgeServer, apdu: bytes) -> None:
    """One modem TPDU through the worker, as the event loop submits it, waited for."""
    session = server._session
    session.modem_tpdu_sequence += 1
    server._card_worker.submit_async(
        apdu,
        context=MagicMock(closed=False),
        tag=session.modem_tpdu_sequence,
        bank_slot=session.bank_slot,
        client_slot=session.client_slot,
        card_session=session.card_session,
        sequence=session.modem_tpdu_sequence,
    )
    server._card_worker.drain(timeout=5.0)


@pytest.fixture
def stop_workers():
    workers: list[CardWorker] = []
    yield workers
    for worker in workers:
        worker.shutdown()


def _refusal(server: HilBridgeServer, apdu: bytes = ENVELOPE) -> EnvelopeInjectionRefused:
    with pytest.raises(EnvelopeInjectionRefused) as caught:
        server.inject_envelope(apdu)
    return caught.value


# --- The command's form -----------------------------------------------------------------------------


def test_an_sms_pp_download_passes_the_form_check() -> None:
    assert sms_pp_envelope_refusal(ENVELOPE) is None
    assert sms_pp_envelope_refusal(ENVELOPE + b"\x00") is None
    long_tlvs = bytes.fromhex("82028381") + bytes.fromhex("8B81") + bytes([0x80]) + bytes(0x80)
    long_envelope = bytes([0xD1, 0x81, len(long_tlvs)]) + long_tlvs
    assert sms_pp_envelope_refusal(bytes([0x80, 0xC2, 0x00, 0x00, len(long_envelope)]) + long_envelope) is None


@pytest.mark.parametrize(
    ("apdu", "reason"),
    (
        (ENVELOPE[:4], "header and an Lc"),
        (bytes([0x81]) + ENVELOPE[1:], "class '80'"),
        (bytes([0x00, 0xA4]) + ENVELOPE[2:], "class '80'"),
        (ENVELOPE[:2] + b"\x01\x00" + ENVELOPE[4:], "P1 P2"),
        (ENVELOPE[:4] + b"\x00", "without data"),
        (ENVELOPE[:-1], "does not match"),
        (ENVELOPE[:5] + b"\xD2" + ENVELOPE[6:], "tag 'D2'"),
        (ENVELOPE[:6] + bytes([ENVELOPE[6] - 1]) + ENVELOPE[7:], "does not cover"),
        (bytes([0x80, 0xC2, 0x00, 0x00, 0x03, 0xD1, 0x82, 0x00]), "one or two bytes"),
        (bytes([0x80, 0xC2, 0x00, 0x00, 0x03, 0xD1, 0x81, 0x05]), "one or two bytes"),
    ),
)
def test_a_command_that_is_not_an_sms_pp_download_is_refused_with_its_reason(apdu: bytes, reason: str) -> None:
    refusal = sms_pp_envelope_refusal(apdu)
    assert refusal is not None and reason in refusal, refusal


# --- The bridge's guards ------------------------------------------------------------------------------


def test_injection_is_off_unless_the_bridge_was_started_with_it(stop_workers) -> None:
    assert BridgeConfig().envelope_injection_enabled is False
    server, card = _server(enabled=False)
    stop_workers.append(server._card_worker)
    refused = _refusal(server)
    assert refused.http_status == 403 and "--allow-envelope-injection" in refused.reason
    assert card.sent == []


def test_a_malformed_envelope_never_reaches_the_card(stop_workers) -> None:
    server, card = _server()
    stop_workers.append(server._card_worker)
    refused = _refusal(server, ENVELOPE[:5] + b"\xD2" + ENVELOPE[6:])
    assert refused.http_status == 400 and "not 'D1'" in refused.reason
    assert card.sent == []


@pytest.mark.parametrize("closed", (None, True))
def test_without_a_board_on_the_bankd_link_injection_is_refused(stop_workers, closed) -> None:
    server, card = _server(bankd=closed is not None)
    stop_workers.append(server._card_worker)
    if closed is not None:
        server._session.bankd = MagicMock(closed=True)
    refused = _refusal(server)
    assert refused.http_status == 409 and "no board is connected" in refused.reason
    assert card.sent == []


def test_before_the_modem_s_first_command_injection_is_refused(stop_workers) -> None:
    server, card = _server(in_session=False)
    stop_workers.append(server._card_worker)
    refused = _refusal(server)
    assert refused.http_status == 409 and "No card session yet" in refused.reason
    assert card.sent == []


@pytest.mark.parametrize("sw1", (0x61, 0x6C, 0x9F))
def test_while_the_modem_waits_on_its_answer_injection_is_refused(stop_workers, sw1: int) -> None:
    select_mf = bytes.fromhex("00A40004023F00")
    server, card = _server(answers={select_mf: (b"", sw1, 0x20)})
    stop_workers.append(server._card_worker)
    _modem_tpdu(server, select_mf)
    refused = _refusal(server)
    assert refused.http_status == 409 and f"'{sw1:02X}xx'" in refused.reason
    assert card.sent == [select_mf]
    # Once the modem has taken its answer, the ENVELOPE goes in.
    _modem_tpdu(server, bytes([0x00, 0xC0, 0x00, 0x00, 0x20]))
    assert server.inject_envelope(ENVELOPE)["sw1"] == "90"
    assert card.sent[-1] == ENVELOPE


# --- The injection ---------------------------------------------------------------------------------------


def test_the_envelope_and_its_get_response_reach_the_card_as_one_unit(stop_workers) -> None:
    get_response = bytes([0x00, 0xC0, 0x00, 0x00, len(POR)])
    server, card = _server(answers={ENVELOPE: (b"", 0x61, len(POR)), get_response: (POR, 0x90, 0x00)})
    stop_workers.append(server._card_worker)
    _modem_tpdu(server, bytes.fromhex("80F2000000"))
    answer = server.inject_envelope(ENVELOPE)
    assert answer == {
        "data": POR.hex().upper(),
        "sw1": "90",
        "sw2": "00",
        "getResponses": 1,
        "proactiveCommandPending": False,
        "note": "",
    }
    assert card.sent == [bytes.fromhex("80F2000000"), ENVELOPE, get_response]
    # Both exchanges of the unit ran with the card lock held.
    assert card.locked_while_sent[1:] == [True, True]
    # Nothing of it went to the modem.
    server._queue_rspro_pdu.assert_not_called()


def test_an_injection_that_timed_out_never_reaches_the_card(stop_workers, monkeypatch) -> None:
    from Tools.HilBridge import router
    from Tools.HilBridge.pcsc import PcscBridgeError

    server, card = _server()
    stop_workers.append(server._card_worker)
    release = threading.Event()
    original = card.transmit

    def slow(apdu: bytes, *, timeout_ms: int | None = None):
        if apdu == bytes.fromhex("80F2000000"):
            release.wait(5.0)
        return original(apdu, timeout_ms=timeout_ms)

    card.transmit = slow
    monkeypatch.setattr(router, "ENVELOPE_INJECTION_TIMEOUT_MS", 200)
    session = server._session
    session.modem_tpdu_sequence += 1
    server._card_worker.submit_async(bytes.fromhex("80F2000000"), context=MagicMock(closed=False), tag=1,
                                     bank_slot=session.bank_slot, client_slot=session.client_slot,
                                     card_session=session.card_session, sequence=session.modem_tpdu_sequence)
    with pytest.raises(PcscBridgeError, match="timed out"):
        server.inject_envelope(ENVELOPE)
    release.set()
    server._card_worker.drain(timeout=5.0)
    assert card.sent == [bytes.fromhex("80F2000000")]


def test_a_proactive_answer_is_left_with_the_card_and_reported(stop_workers) -> None:
    server, card = _server(answers={ENVELOPE: (b"", 0x91, 0x1E)})
    stop_workers.append(server._card_worker)
    answer = server.inject_envelope(ENVELOPE)
    assert answer["sw1"] == "91" and answer["proactiveCommandPending"] is True
    assert "fetches it" in answer["note"]
    assert card.sent == [ENVELOPE]


def test_the_status_payload_says_whether_injection_is_on(stop_workers) -> None:
    for enabled in (False, True):
        server, _card = _server(enabled=enabled)
        stop_workers.append(server._card_worker)
        server._apdu_relay = MagicMock(apdu_url="http://127.0.0.1:1/apdu", status_url="http://127.0.0.1:1/status")
        server._card.proactive_status_payload = lambda: {}
        server._session.proactive = MagicMock(status_payload=lambda: {})
        assert server._build_relay_status_payload()["envelopeInjection"] is enabled


# --- The relay's POST /envelope and the client ----------------------------------------------------------


def _post(url: str, payload: dict, *, token: str = "") -> tuple[int, dict]:
    request = urllib_request.Request(
        url, data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"}, method="POST"
    )
    if len(token) > 0:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib_request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8") or "{}")
    except urllib_error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            return exc.code, json.loads(raw or "{}")
        except json.JSONDecodeError:
            return exc.code, {"_raw": raw}


@contextlib.contextmanager
def _relay(envelope_callback, *, token: str = ""):
    service = HilBridgeApduRelayService(
        ApduRelayConfig(host="127.0.0.1", port=0, enabled=True, auth_token=token),
        exchange_callback=lambda apdu, session_id="": (b"", 0x90, 0x00),
        status_callback=lambda: {"status": "ok"},
        envelope_callback=envelope_callback,
    )
    service.start()
    try:
        yield service
    finally:
        service.stop()


def test_the_relay_routes_post_envelope_to_the_bridge_and_maps_a_refusal() -> None:
    seen: list[bytes] = []

    def callback(apdu: bytes) -> dict:
        seen.append(apdu)
        if apdu[5] != 0xD1:
            raise EnvelopeInjectionRefused("not an SMS-PP download", http_status=400)
        raise EnvelopeInjectionRefused("No live session: no board is connected on the bankd link.", http_status=409)

    with _relay(callback) as service:
        assert service.status_payload()["envelopeUrl"] == service.envelope_url
        status, body = _post(service.envelope_url, {"apdu": ENVELOPE.hex()})
        assert (status, body) == (409, {"error": "No live session: no board is connected on the bankd link."})
        status, body = _post(service.envelope_url, {"apdu": "zz"})
        assert status == 400 and "Invalid APDU hex" in body["error"]
    assert seen == [ENVELOPE]


def test_the_relay_holds_post_envelope_to_its_token_and_lease() -> None:
    calls: list[bytes] = []
    with _relay(lambda apdu: calls.append(apdu) or {"sw1": "90", "sw2": "00", "data": ""}, token="t0ken") as service:
        status, _body = _post(service.envelope_url, {"apdu": ENVELOPE.hex()})
        assert status == 401
        service.lease.claim(holder="another consumer", ttl_seconds=60.0, renew_token="")
        status, body = _post(service.envelope_url, {"apdu": ENVELOPE.hex()}, token="t0ken")
        assert status == 409 and "leased" in body["error"]
    assert calls == []


def test_a_relay_without_the_bridge_s_callback_has_no_envelope_route() -> None:
    with _relay(None) as service:
        assert "envelopeUrl" not in service.status_payload()
        status, _body = _post(service.envelope_url, {"apdu": ENVELOPE.hex()})
        assert status == 404


def test_the_client_posts_the_envelope_and_prints_the_card_s_answer() -> None:
    answer = {"data": POR.hex().upper(), "sw1": "90", "sw2": "00", "note": ""}
    with _relay(lambda apdu: dict(answer)) as service:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            assert envelope_inject.main([ENVELOPE.hex(), "--url", service.apdu_url]) == 0
        assert f"Card answered {POR.hex().upper()} SW 9000" in out.getvalue()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            assert envelope_inject.main([ENVELOPE[:5].hex() + "D2" + ENVELOPE[6:].hex(), "--url", service.apdu_url]) == 1
        assert "not 'D1'" in out.getvalue()


def test_the_bridge_cli_flag_turns_injection_on() -> None:
    import argparse

    from Tools.HilBridge.main import add_bridge_runtime_arguments, build_bridge_config_from_args

    parser = argparse.ArgumentParser()
    add_bridge_runtime_arguments(parser, include_list_readers=False)
    assert build_bridge_config_from_args(parser.parse_args([])).envelope_injection_enabled is False
    flagged = parser.parse_args(["--allow-envelope-injection"])
    assert build_bridge_config_from_args(flagged).envelope_injection_enabled is True



class _IdleUsbMonitor:
    def snapshot(self):
        raise AssertionError("snapshot is not needed for command construction")

    def wait_for_change(self, timeout_seconds: float) -> None:
        del timeout_seconds


def test_the_supervisor_passes_the_flag_to_the_bridge_it_starts() -> None:
    # The supervisor's parser carries the bridge's runtime options; the flag
    # was parsed into its configuration and dropped from the child's command.
    from Tools.HilBridge import main as bridge_main
    from Tools.HilBridge import supervisor as supervisor_module

    for supervisor_args, expected in (([], False), (["--allow-envelope-injection"], True)):
        args = supervisor_module._build_parser().parse_args(supervisor_args)
        config = supervisor_module.build_supervisor_config_from_args(args)
        assert config.bridge.envelope_injection_enabled is expected
        supervisor = supervisor_module.HilBridgeSupervisor(config=config, usb_monitor=_IdleUsbMonitor())
        command = supervisor._build_bridge_command()
        assert ("--allow-envelope-injection" in command) is expected
        child_args = bridge_main._build_parser().parse_args(command[command.index("--host"):])
        assert bridge_main.build_bridge_config_from_args(child_args).envelope_injection_enabled is expected


def test_the_supervisor_status_says_whether_injection_is_on(tmp_path) -> None:
    from Tools.HilBridge.supervisor import (
        HilBridgeSupervisor,
        HilBridgeSupervisorConfig,
        RemsimClientConfig,
        UsbPresenceSnapshot,
    )

    for enabled in (False, True):
        state_path = tmp_path / f"supervisor-{enabled}.json"
        supervisor = HilBridgeSupervisor(
            config=HilBridgeSupervisorConfig(
                bridge=BridgeConfig(envelope_injection_enabled=enabled),
                remsim_client=RemsimClientConfig(enabled=False),
                state_path=str(state_path),
            ),
            usb_monitor=_IdleUsbMonitor(),
        )
        supervisor._write_state(
            status="waiting",
            snapshot=UsbPresenceSnapshot(source="test", present=False),
            reason="test",
        )
        payload = json.loads(state_path.read_text(encoding="utf-8"))
        assert payload["envelopeInjectionEnabled"] is enabled
        assert ("--allow-envelope-injection" in payload["bridgeCommand"]) is enabled
