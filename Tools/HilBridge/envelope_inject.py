# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""HIL-Bridge ENVELOPE injection: put a workstation's SMS-PP download on the card behind a live bridge.

The bridge relays what the modem sends. This puts one ENVELOPE (SMS-PP
DOWNLOAD) of the workstation's on the card between two of the modem's
commands, as a modem does with a short message it received (3GPP TS 31.111
v19.4 clause 7.1.1.1), so the Local OTA platform's packets reach a card in a
modem without the radio. The bridge refuses it unless it was started with
``--allow-envelope-injection`` and a board is in a card session with it; the
checks here are the command's own form, run by the bridge before the card
sees anything.

Usage, beside a running bridge (the relay marker names its URL and token)::

    python -m Tools.HilBridge.envelope_inject 80C20000..
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ENVELOPE_INJECTION_PATH = "/envelope"

ENVELOPE_CLA = 0x80
ENVELOPE_INS = 0xC2
# 3GPP TS 31.111 v19.4 clause 9.1: the BER-TLV tag of the SMS-PP download.
SMS_PP_DOWNLOAD_TAG = 0xD1


class EnvelopeInjectionRefused(Exception):
    """The bridge will not put this ENVELOPE on the card now; *reason* says why."""

    def __init__(self, reason: str, *, http_status: int) -> None:
        super().__init__(reason)
        self.reason = str(reason)
        self.http_status = int(http_status)


def sms_pp_envelope_refusal(apdu: bytes) -> str | None:
    """Why *apdu* is not an ENVELOPE (SMS-PP DOWNLOAD) to inject, or None.

    ETSI TS 102 221 v18.4 clause 11.2.2.2 and Table 10.5: class '80' (the
    basic channel), INS 'C2', P1 and P2 '00', a short Lc with the data and an
    optional Le. 3GPP TS 31.111 v19.4 clause 7.1.1.2: the data is one BER-TLV,
    the SMS-PP download tag 'D1' (clause 9.1) with a length of one or two
    bytes that covers the rest of the data.
    """
    command = bytes(apdu or b"")
    if len(command) < 5:
        return f"an ENVELOPE has a header and an Lc; {len(command)} bytes given"
    if command[0] != ENVELOPE_CLA or command[1] != ENVELOPE_INS:
        return f"not an ENVELOPE on the basic channel (class '80', INS 'C2'): {command[:2].hex().upper()}"
    if command[2] != 0x00 or command[3] != 0x00:
        return f"ENVELOPE P1 P2 are '0000', not {command[2:4].hex().upper()}"
    lc = command[4]
    if lc == 0:
        return "ENVELOPE without data (Lc '00')"
    if len(command) not in (5 + lc, 6 + lc):
        return f"Lc {lc} does not match the {len(command) - 5} bytes after the header"
    data = command[5 : 5 + lc]
    if data[0] != SMS_PP_DOWNLOAD_TAG:
        return f"not an SMS-PP download: tag '{data[0]:02X}', not 'D1'"
    if len(data) < 2:
        return "SMS-PP download without a length"
    if data[1] < 0x80:
        length, header = data[1], 2
    elif data[1] == 0x81 and len(data) >= 3 and data[2] >= 0x80:
        length, header = data[2], 3
    else:
        return f"SMS-PP download length '{data[1]:02X}' is not one or two bytes"
    if header + length != len(data):
        return f"SMS-PP download length {length} does not cover the {len(data) - header} bytes of data"
    return None


def _relay_base_url_and_token(url: str, token_file: str) -> tuple[str, str]:
    """The relay's base URL and bearer token: the arguments, else the running bridge's relay marker."""
    base = str(url or "").strip()
    token_path = str(token_file or "").strip()
    if len(base) == 0:
        from yggdrasim_common.card_backend import read_card_relay_marker

        marker = read_card_relay_marker()
        apdu_url = str(marker.get("apduUrl") or marker.get("url") or "").strip()
        if len(apdu_url) == 0:
            raise RuntimeError("No running HIL bridge relay found (no relay marker); give --url.")
        base = apdu_url
        if len(token_path) == 0:
            token_path = str(marker.get("tokenFile") or "").strip()
    for suffix in ("/apdu", ENVELOPE_INJECTION_PATH):
        if base.rstrip("/").endswith(suffix):
            base = base.rstrip("/")[: -len(suffix)]
    token = ""
    if len(token_path) > 0:
        from yggdrasim_common.card_bridge_auth import read_token_file

        token = read_token_file(Path(token_path).expanduser())
    return base.rstrip("/"), token


def inject_envelope(
    apdu: bytes,
    *,
    url: str = "",
    token_file: str = "",
    timeout_seconds: float = 30.0,
) -> tuple[int, dict[str, Any]]:
    """POST *apdu* to the bridge's ENVELOPE injection and return (HTTP status, answer)."""
    refusal = sms_pp_envelope_refusal(apdu)
    if refusal is not None:
        return 400, {"error": refusal}
    base, token = _relay_base_url_and_token(url, token_file)
    body = json.dumps({"apdu": bytes(apdu).hex().upper()}).encode("utf-8")
    request = urllib.request.Request(base + ENVELOPE_INJECTION_PATH, data=body, method="POST")
    request.add_header("Content-Type", "application/json")
    if len(token) > 0:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
            return int(response.status), json.loads(response.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as error:
        try:
            answer = json.loads(error.read().decode("utf-8") or "{}")
        except ValueError:
            answer = {"error": str(error)}
        return int(error.code), answer


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Put one ENVELOPE (SMS-PP DOWNLOAD) on the card behind a running HIL bridge. "
            "The bridge refuses it unless it was started with --allow-envelope-injection "
            "and a board is in a card session with it."
        )
    )
    parser.add_argument("apdu", help="The ENVELOPE as hex: 80C20000 Lc D1 ...")
    parser.add_argument("--url", default="", help="The bridge's relay URL (default: from its relay marker).")
    parser.add_argument("--token-file", default="", help="The relay's bearer token file (default: from its marker).")
    args = parser.parse_args(argv)
    try:
        apdu = bytes.fromhex(str(args.apdu).replace(" ", ""))
    except ValueError as error:
        print(f"[-] Not hex: {error}")
        return 1
    try:
        status, answer = inject_envelope(apdu, url=args.url, token_file=args.token_file)
    except (OSError, RuntimeError) as error:
        print(f"[-] {error}")
        return 1
    if status != 200:
        print(f"[-] Refused ({status}): {answer.get('error', answer)}")
        return 1
    print(f"[+] Card answered {answer.get('data', '')} SW {answer.get('sw1', '')}{answer.get('sw2', '')}")
    note = str(answer.get("note", "") or "")
    if len(note) > 0:
        print(f"[*] {note}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
