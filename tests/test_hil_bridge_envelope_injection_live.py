# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Live: one ENVELOPE (SMS-PP DOWNLOAD) through a running HIL bridge onto the card of a board's session.

Skipped unless the operator runs it inside a live session of their own: a bridge
started with --allow-envelope-injection, a board and modem in a card session
with it (the modem's radio off for a test identity), and the ENVELOPE to send in
YGGDRASIM_HIL_LIVE_ENVELOPE_HEX (a Command Packet for the test profile, from the
Local OTA platform's EXPORT). It finds the bridge by its relay marker.
"""

from __future__ import annotations

import json
import os
import urllib.request

import pytest

from Tools.HilBridge import envelope_inject

LIVE_ENVELOPE_ENV = "YGGDRASIM_HIL_LIVE_ENVELOPE_HEX"

pytestmark = pytest.mark.skipif(
    len(os.environ.get(LIVE_ENVELOPE_ENV, "").strip()) == 0,
    reason=f"live HIL session only: set {LIVE_ENVELOPE_ENV} inside the operator's own session",
)


def test_the_envelope_reaches_the_card_of_the_live_session() -> None:
    apdu = bytes.fromhex(os.environ[LIVE_ENVELOPE_ENV].replace(" ", ""))
    assert envelope_inject.sms_pp_envelope_refusal(apdu) is None
    base, token = envelope_inject._relay_base_url_and_token("", "")
    request = urllib.request.Request(base + "/status")
    if len(token) > 0:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=10) as response:
        status = json.loads(response.read().decode("utf-8"))
    assert status.get("envelopeInjection") is True, "the bridge was not started with --allow-envelope-injection"
    assert status.get("bankdConnected") is True, "no board is in session with the bridge"
    http_status, answer = envelope_inject.inject_envelope(apdu)
    assert http_status == 200, answer
    # TS 31.111 v19.4 clause 7.1.1.1: '9000', '91xx' (a proactive command, the PoR by
    # SEND SHORT MESSAGE or an OPEN CHANNEL), '62xx'/'63xx'/'6Fxx' acknowledged, '9300' busy.
    assert answer["sw1"] in ("90", "91", "62", "63", "6F", "93"), answer
