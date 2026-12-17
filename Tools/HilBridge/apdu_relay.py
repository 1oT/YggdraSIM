# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""HIL-Bridge APDU relay: forwards C-APDUs from a network client to the connected physical SIM and returns R-APDUs."""
from __future__ import annotations

import json
import logging
import socket
import threading
import time
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

from .envelope_inject import ENVELOPE_INJECTION_PATH, EnvelopeInjectionRefused
from yggdrasim_common import esim_ports
from yggdrasim_common.card_bridge_auth import (
    CARD_LEASE_HEADER,
    compare as _token_compare,
    fingerprint as _token_fingerprint,
    generate_token as _generate_lease_token,
    is_loopback_host,
    parse_bearer_header,
)

APDU_RELAY_PATH = "/apdu"
APDU_RELAY_PING_PATH = "/ping"
APDU_RELAY_STATUS_PATH = "/status"
APDU_RELAY_CARD_RESET_PATH = "/card/reset"

# Reject request bodies larger than this. An extended APDU tops out at
# ~65 KiB of payload; the hex-encoded JSON envelope still fits
# comfortably inside 1 MiB, so anything past this is either a buggy
# caller or an attempt to hold the handler thread on an obviously
# oversized read.
_APDU_RELAY_MAX_BODY_BYTES = 1 * 1024 * 1024

DEFAULT_AUDIT_LOGGER_NAME = "yggdrasim.card_bridge.audit"


class _OversizedRequestBodyError(ValueError):
    """Raised when Content-Length exceeds the relay's request-body cap."""


CARD_LEASE_PATH = "/lease"

# A lease is short by design. It is renewed for as long as its holder is
# alive, so the only thing the ceiling decides is how long a card stays
# unreachable after a holder dies without releasing it -- on a rig that
# may be in another building behind a hub with no per-port power.
DEFAULT_LEASE_TTL_SECONDS = 120.0
MIN_LEASE_TTL_SECONDS = 5.0
MAX_LEASE_TTL_SECONDS = 900.0


class CardLeaseConflict(RuntimeError):
    """Raised when a lease operation collides with another holder."""

    def __init__(self, holder: str, expires_in_seconds: float) -> None:
        super().__init__(
            f"Card lease is held by {holder or 'another consumer'}."
        )
        self.holder = holder
        self.expires_in_seconds = expires_in_seconds


@dataclass(frozen=True, slots=True)
class CardLeaseState:
    """Public view of the lease. Never carries the lease token itself."""

    held: bool
    holder: str = ""
    expires_in_seconds: float = 0.0
    ttl_seconds: float = 0.0


class _LeaseRecord:
    """One held lease: its token, holder and expiry."""

    __slots__ = ("token", "holder", "last_holder", "expires_at", "ttl_seconds")

    def __init__(self) -> None:
        self.token = ""
        self.holder = ""
        # Who held it last, kept only so a renewal arriving after the
        # lease lapsed can re-establish it with its attribution intact.
        # Never reported: state() carries a holder only while held.
        self.last_holder = ""
        self.expires_at = 0.0
        self.ttl_seconds = 0.0

    def clear(self) -> None:
        if len(self.holder) > 0:
            self.last_holder = self.holder
        self.token = ""
        self.holder = ""
        self.expires_at = 0.0
        self.ttl_seconds = 0.0


def lease_key_for_port(port: int | str | None) -> str:
    """The lease key of an eSIM port: "" for the whole card, "P<n>" for a port, "ISDR" for the ISD-R view."""
    if port is None:
        return WHOLE_CARD_LEASE_KEY
    if str(port).strip().lower() == "isdr":
        return "ISDR"
    return f"P{int(port)}"


WHOLE_CARD_LEASE_KEY = ""


def is_raw_manage_lsi(apdu: bytes) -> bool:
    """True for a MANAGE LSI command (ETSI TS 102 221 v18.4 clause 11.1.25: INS '7C', a proprietary class)."""
    return len(apdu) >= 2 and (apdu[0] & 0x80) != 0 and apdu[1] == esim_ports.MANAGE_LSI_INS


def parse_relay_port(value: Any) -> int | str | None:
    """The "port" of a relay request: absent, a port number 0 to 31, or "isdr"."""
    if isinstance(value, bool):
        raise ValueError("port must be a number 0-31 or 'isdr'.")
    return esim_ports.parse_esim_port(value)


class _CardLeaseRegistry:
    """Cooperative leases over the card behind this relay: the whole card, or one eSIM port of it.

    Two consumers driving one card interleave on the same logical
    channels and the same secure channel, which corrupts card state in a
    way that reads as a card fault rather than as a collision. The lease
    makes that collision a refusal instead.

    It is cooperative, not an access control: anyone holding the relay's
    bearer token can break it, and the relay refuses to grant one at all
    when it has no bearer token, where a lease would only look like
    protection.

    A card with logical secure element interfaces (ETSI TS 102 221 v18.4
    clause 7.5) is shared by port: each eSIM port ("P<n>") and the ISD-R
    view ("ISDR") has a lease of its own, so two consumers on two ports each
    hold one (yggdrasim_common/esim_ports.py serialises their exchanges).
    The whole-card lease ("") excludes every port lease held by another
    token, and a port lease is refused while another token holds the whole
    card. At most one record per key, and keys are bounded by the LSI range.
    """

    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._records: dict[str, _LeaseRecord] = {}

    def _record(self, key: str) -> _LeaseRecord:
        record = self._records.get(key)
        if record is None:
            record = _LeaseRecord()
            self._records[key] = record
        return record

    def _expire_locked(self, now: float) -> None:
        for record in self._records.values():
            if len(record.token) > 0 and now >= record.expires_at:
                record.clear()

    def _held_locked(self) -> dict[str, _LeaseRecord]:
        return {key: record for key, record in self._records.items() if len(record.token) > 0}

    @staticmethod
    def _state_of(record: _LeaseRecord | None, now: float) -> CardLeaseState:
        if record is None or len(record.token) == 0:
            return CardLeaseState(held=False)
        return CardLeaseState(
            held=True,
            holder=record.holder,
            expires_in_seconds=max(0.0, record.expires_at - now),
            ttl_seconds=record.ttl_seconds,
        )

    def state(self, key: str = WHOLE_CARD_LEASE_KEY) -> CardLeaseState:
        with self._lock:
            now = self._clock()
            self._expire_locked(now)
            return self._state_of(self._records.get(key), now)

    def states(self) -> dict[str, CardLeaseState]:
        """Every lease held now, by key."""
        with self._lock:
            now = self._clock()
            self._expire_locked(now)
            return {key: self._state_of(record, now) for key, record in sorted(self._held_locked().items())}

    def _conflict(self, record: _LeaseRecord, now: float) -> CardLeaseConflict:
        return CardLeaseConflict(record.holder, max(0.0, record.expires_at - now))

    def claim(
        self,
        *,
        holder: str,
        ttl_seconds: float = DEFAULT_LEASE_TTL_SECONDS,
        renew_token: str = "",
        key: str = WHOLE_CARD_LEASE_KEY,
    ) -> str:
        """Take or renew the lease of *key* and return its token.

        Presenting the current token renews rather than collides, so a
        holder keeps the card by heartbeating instead of by asking for a
        TTL long enough to outlive its own failure.

        A renewal that arrives after the lease has already lapsed
        re-establishes it under the same token. Minting a new one instead
        would orphan the holder that is still renewing: it would keep
        presenting a token the relay no longer knows, and the first call
        that actually needs the lease -- a card reset at a session
        boundary -- would be refused by a lease nobody can present.
        """
        ttl = min(max(float(ttl_seconds), MIN_LEASE_TTL_SECONDS), MAX_LEASE_TTL_SECONDS)
        with self._lock:
            now = self._clock()
            self._expire_locked(now)
            held = self._held_locked()
            if key == WHOLE_CARD_LEASE_KEY:
                for other_key, other in held.items():
                    if other_key != key and _token_compare(renew_token, other.token) is False:
                        raise self._conflict(other, now)
            else:
                whole = held.get(WHOLE_CARD_LEASE_KEY)
                if whole is not None and _token_compare(renew_token, whole.token) is False:
                    raise self._conflict(whole, now)
            record = self._record(key)
            if len(record.token) > 0:
                if _token_compare(renew_token, record.token) is False:
                    raise self._conflict(record, now)
            elif len(renew_token) > 0:
                record.token = renew_token
                record.holder = holder or record.last_holder
            else:
                record.token = _generate_lease_token()
                record.holder = holder
            record.expires_at = now + ttl
            record.ttl_seconds = ttl
            return record.token

    def release(self, *, lease_token: str = "", force: bool = False, key: str = WHOLE_CARD_LEASE_KEY) -> bool:
        """Drop the lease of *key*. Returns False when none was held."""
        with self._lock:
            now = self._clock()
            self._expire_locked(now)
            record = self._records.get(key)
            if record is None or len(record.token) == 0:
                return False
            if force is False and _token_compare(lease_token, record.token) is False:
                raise self._conflict(record, now)
            record.clear()
            return True

    def authorize(self, presented: str, key: str = WHOLE_CARD_LEASE_KEY) -> bool:
        """True when the caller may reach the card (whole card) or the port *key* names.

        No lease held means the relay behaves exactly as it did before
        leases existed, which is what keeps every current consumer working.
        The whole card needs every held lease; a port needs the whole-card
        lease, when one is held, and its own.
        """
        with self._lock:
            now = self._clock()
            self._expire_locked(now)
            held = self._held_locked()
            if key == WHOLE_CARD_LEASE_KEY:
                needed = list(held.values())
            else:
                needed = [record for record_key, record in held.items() if record_key in (WHOLE_CARD_LEASE_KEY, key)]
            return all(_token_compare(presented, record.token) for record in needed)

    def blocking_state(self, presented: str, key: str = WHOLE_CARD_LEASE_KEY) -> CardLeaseState:
        """The lease that refuses *presented* for *key*, for the 409 answer."""
        with self._lock:
            now = self._clock()
            self._expire_locked(now)
            held = self._held_locked()
            order = sorted(held.items(), key=lambda item: item[0] != key)
            for record_key, record in order:
                if key != WHOLE_CARD_LEASE_KEY and record_key not in (WHOLE_CARD_LEASE_KEY, key):
                    continue
                if _token_compare(presented, record.token) is False:
                    return self._state_of(record, now)
            return CardLeaseState(held=False)


class RelayPortRefused(RuntimeError):
    """A relayed request for an eSIM port this relay cannot serve; answered 409 with the reason."""


@dataclass(frozen=True, slots=True)
class ApduRelayConfig:
    """Bind + security configuration for the APDU relay HTTP service.

    Defaults reproduce the historical HilBridge behaviour (loopback,
    no auth, no audit) so existing single-machine deployments keep
    working without changes. Operators who expose the relay to anything
    other than ``127.0.0.1`` / ``::1`` must supply a non-empty
    :attr:`auth_token`; the service refuses to start otherwise -- see
    :meth:`HilBridgeApduRelayService.start`.
    """

    host: str = "127.0.0.1"
    port: int = 0
    enabled: bool = True
    # Bearer token presented by clients in ``Authorization: Bearer ...``.
    # Empty token + loopback bind = unauthenticated (back-compat).
    # Empty token + non-loopback bind = service refuses to start.
    auth_token: str = ""
    # Per-peer auth-failure throttle. Three failures inside
    # ``auth_lockout_window_seconds`` lock the peer out for
    # ``auth_lockout_duration_seconds``; afterwards the peer's failure
    # log is cleared.
    auth_lockout_failures: int = 3
    auth_lockout_window_seconds: float = 30.0
    auth_lockout_duration_seconds: float = 60.0
    # Structured audit emission. Header-only by default -- never logs
    # APDU data bytes or response payloads. The full-hex form must be
    # opted into explicitly because PIN material rides through here.
    audit_enabled: bool = False
    audit_full_apdu: bool = False
    audit_logger_name: str = DEFAULT_AUDIT_LOGGER_NAME


class _PeerThrottle:
    """Thread-safe sliding-window throttle keyed by peer IP.

    Counts authentication failures per peer and locks the peer out
    when the failure count breaches :attr:`failures` inside
    :attr:`window_seconds`. Successful authentications reset the peer's
    state so a legitimate operator who fat-fingered the token once
    isn't held out longer than they have to be.
    """

    def __init__(
        self,
        *,
        failures: int,
        window_seconds: float,
        lockout_seconds: float,
    ) -> None:
        self._failures = max(1, int(failures))
        self._window = max(0.1, float(window_seconds))
        self._lockout = max(0.1, float(lockout_seconds))
        self._lock = threading.Lock()
        self._failure_log: dict[str, list[float]] = {}
        self._lockouts: dict[str, float] = {}

    def is_locked(self, peer: str, now: float) -> bool:
        """Return True when the relay channel is locked (a PCSC session holds exclusive access)."""
        with self._lock:
            until = self._lockouts.get(peer)
            if until is None:
                return False
            if now >= until:
                self._lockouts.pop(peer, None)
                return False
            return True

    def record_failure(self, peer: str, now: float) -> bool:
        """Append a failure timestamp for *peer* and return ``True`` if locked."""
        with self._lock:
            stamps = self._failure_log.setdefault(peer, [])
            cutoff = now - self._window
            kept = [stamp for stamp in stamps if stamp >= cutoff]
            kept.append(now)
            if len(kept) >= self._failures:
                self._lockouts[peer] = now + self._lockout
                self._failure_log[peer] = []
                return True
            self._failure_log[peer] = kept
            return False

    def record_success(self, peer: str) -> None:
        with self._lock:
            self._failure_log.pop(peer, None)
            self._lockouts.pop(peer, None)


class _ApduRelayHttpServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        service: "HilBridgeApduRelayService",
    ) -> None:
        self.service = service
        host, port = server_address
        normalized_host = str(host or "").strip()
        if normalized_host.startswith("[") and normalized_host.endswith("]"):
            normalized_host = normalized_host[1:-1]
        if ":" in normalized_host:
            self.address_family = socket.AF_INET6
        super().__init__((normalized_host, port), handler_class)


class _ApduRelayHandler(BaseHTTPRequestHandler):
    server_version = "YggdraSIMHilRelay/1.0"
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        """Handle HTTP GET requests on the relay endpoint (APDU fetch)."""
        normalized_path = self.path.rstrip("/") or "/"
        if normalized_path == APDU_RELAY_PING_PATH:
            # Liveness probe stays unauthenticated. It carries no card
            # data and is the canonical way for an SSH-tunnelled
            # consumer to confirm the LocalForward is wired up.
            self._send_text_response(HTTPStatus.OK, b"pong\n")
            return
        if normalized_path == APDU_RELAY_STATUS_PATH:
            if self._enforce_authorization() is False:
                return
            self._send_json_response(
                HTTPStatus.OK, self.server.service.status_payload()
            )
            return
        if normalized_path == CARD_LEASE_PATH:
            if self._enforce_authorization() is False:
                return
            self._send_json_response(
                HTTPStatus.OK, self.server.service.lease_payload()
            )
            return
        self._send_text_response(HTTPStatus.NOT_FOUND, b"not found\n")

    def do_POST(self) -> None:
        """Handle HTTP POST requests on the relay endpoint (APDU transmit)."""
        normalized_path = self.path.rstrip("/") or "/"
        if normalized_path == APDU_RELAY_PATH:
            if self._enforce_authorization() is False:
                return
            request = self._ported_request_json()
            if request is None:
                return
            self._handle_apdu_post(*request)
            return
        if normalized_path == APDU_RELAY_CARD_RESET_PATH:
            if self._enforce_authorization() is False:
                return
            request = self._ported_request_json()
            if request is None:
                return
            self._handle_card_reset_post(*request)
            return
        if normalized_path == ENVELOPE_INJECTION_PATH and self.server.service.envelope_injection_offered:
            if self._enforce_authorization() is False:
                return
            if self._enforce_card_lease() is False:
                return
            self._handle_envelope_post()
            return
        if normalized_path == CARD_LEASE_PATH:
            if self._enforce_authorization() is False:
                return
            self._handle_lease_post()
            return
        self._send_text_response(HTTPStatus.NOT_FOUND, b"not found\n")

    def do_DELETE(self) -> None:
        """Handle HTTP DELETE requests (lease release only)."""
        normalized_path = self.path.rstrip("/") or "/"
        if normalized_path == CARD_LEASE_PATH:
            if self._enforce_authorization() is False:
                return
            self._handle_lease_delete()
            return
        self._send_text_response(HTTPStatus.NOT_FOUND, b"not found\n")

    def log_message(self, format: str, *args: Any) -> None:
        # Silence stdlib's default access log; the audit log is the
        # authoritative record and the BaseHTTPRequestHandler default
        # is far too noisy for a smartcard relay.
        return

    def _send_json_response(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        close_connection: bool = False,
    ) -> None:
        encoded = json.dumps(payload, sort_keys=True).encode("utf-8")
        if close_connection is True:
            # The rejected request body remains unread. HTTP/1.1
            # keep-alive would otherwise interpret those bytes as the
            # next request on this connection.
            self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        if close_connection is True:
            self.send_header("Connection", "close")
        self.end_headers()
        if len(encoded) > 0:
            self.wfile.write(encoded)

    def _send_text_response(self, status: int, payload: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if len(payload) > 0:
            self.wfile.write(payload)

    def _peer_address(self) -> str:
        try:
            return str(self.client_address[0] or "").strip()
        except (AttributeError, IndexError, TypeError):
            return ""

    def _enforce_authorization(self) -> bool:
        """Return ``True`` if the caller may proceed; ``False`` after sending error.

        Wraps the throttle check + bearer comparison so the per-route
        plumbing in :meth:`do_GET` / :meth:`do_POST` stays a one-liner.
        On rejection we have already emitted the response, so the
        caller must simply return.
        """
        service: HilBridgeApduRelayService = self.server.service
        peer = self._peer_address()
        now = time.monotonic()

        if service.peer_throttle.is_locked(peer, now) is True:
            self._send_json_response(
                HTTPStatus.TOO_MANY_REQUESTS,
                {"error": "Too many authentication failures; peer temporarily locked out."},
            )
            return False

        expected = service.expected_token
        if len(expected) == 0:
            # Backward-compatible loopback-only mode. The non-loopback
            # bind path is gated up at start() so we know the listen
            # interface is loopback when we get here.
            return True

        presented = parse_bearer_header(
            self.headers.get("Authorization", "")
        )
        if _token_compare(presented, expected) is True:
            service.peer_throttle.record_success(peer)
            return True

        locked_now = service.peer_throttle.record_failure(peer, now)
        if locked_now is True:
            self._send_json_response(
                HTTPStatus.TOO_MANY_REQUESTS,
                {"error": "Too many authentication failures; peer temporarily locked out."},
            )
        else:
            self._send_json_response(
                HTTPStatus.UNAUTHORIZED,
                {"error": "Missing or invalid bearer token."},
            )
        return False

    def _enforce_card_lease(self, port: int | str | None = None) -> bool:
        """Return True if the caller may reach the card (or *port* of it), else send 409."""
        service: HilBridgeApduRelayService = self.server.service
        presented = str(self.headers.get(CARD_LEASE_HEADER, "") or "").strip()
        key = lease_key_for_port(port)
        if service.lease.authorize(presented, key) is True:
            return True
        state = service.lease.blocking_state(presented, key)
        self._send_json_response(
            HTTPStatus.CONFLICT,
            {
                "error": "The card is leased by another consumer.",
                "holder": state.holder,
                "expiresInSeconds": round(state.expires_in_seconds, 3),
            },
        )
        return False

    def _ported_request_json(self) -> tuple[dict[str, Any], int | str | None, float] | None:
        """Read the body of a card request, its eSIM port and the lease for it.

        Answers the error itself and returns None when the caller may not go
        on. A body that cannot be read is checked against the whole-card
        lease first, so a leased card answers 409 to it as it did before the
        port existed; a port that cannot be parsed is a 400.
        """
        started_at = time.monotonic()
        try:
            request_json = self._read_request_json()
        except _OversizedRequestBodyError as exc:
            if self._enforce_card_lease() is False:
                return None
            self._send_json_response(HTTPStatus.BAD_REQUEST, {"error": str(exc)}, close_connection=True)
            return None
        except ValueError as exc:
            if self._enforce_card_lease() is False:
                return None
            self._send_json_response(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return None
        try:
            port = parse_relay_port(request_json.get("port"))
        except ValueError as exc:
            if self._enforce_card_lease() is False:
                return None
            self._send_json_response(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return None
        if self._enforce_card_lease(port) is False:
            return None
        return request_json, port, started_at

    def _lease_port(self, request_json: dict[str, Any]) -> tuple[bool, str]:
        """The lease key a lease request names, or sends 400 and returns (False, "")."""
        try:
            return True, lease_key_for_port(parse_relay_port(request_json.get("port")))
        except ValueError as exc:
            self._send_json_response(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return False, ""

    def _lease_request_json(self) -> dict[str, Any] | None:
        """Read a lease request body, sending the error response itself."""
        try:
            return self._read_request_json()
        except _OversizedRequestBodyError as exc:
            self._send_json_response(
                HTTPStatus.BAD_REQUEST, {"error": str(exc)}, close_connection=True
            )
            return None
        except ValueError as exc:
            self._send_json_response(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return None

    def _handle_lease_post(self) -> None:
        service: HilBridgeApduRelayService = self.server.service
        if len(service.expected_token) == 0:
            self._send_json_response(
                HTTPStatus.FORBIDDEN,
                {
                    "error": (
                        "This relay has no bearer token, so a card lease would "
                        "protect nothing. Start it with a token to use leases."
                    )
                },
            )
            return
        request_json = self._lease_request_json()
        if request_json is None:
            return
        holder = str(request_json.get("holder", "") or "").strip()
        renew_token = str(request_json.get("leaseToken", "") or "").strip()
        if len(holder) == 0 and len(renew_token) == 0:
            self._send_json_response(
                HTTPStatus.BAD_REQUEST,
                {"error": "holder is required to claim a card lease."},
            )
            return
        try:
            ttl_seconds = float(
                request_json.get("ttlSeconds", DEFAULT_LEASE_TTL_SECONDS)
            )
        except (TypeError, ValueError):
            self._send_json_response(
                HTTPStatus.BAD_REQUEST, {"error": "ttlSeconds must be a number."}
            )
            return
        port_ok, lease_key = self._lease_port(request_json)
        if port_ok is False:
            return
        try:
            lease_token = service.lease.claim(
                holder=holder,
                ttl_seconds=ttl_seconds,
                renew_token=renew_token,
                key=lease_key,
            )
        except CardLeaseConflict as exc:
            self._send_json_response(
                HTTPStatus.CONFLICT,
                {
                    "error": str(exc),
                    "holder": exc.holder,
                    "expiresInSeconds": round(exc.expires_in_seconds, 3),
                },
            )
            return
        payload = service.lease_payload(lease_key)
        payload["leaseToken"] = lease_token
        self._send_json_response(HTTPStatus.OK, payload)

    def _handle_lease_delete(self) -> None:
        service: HilBridgeApduRelayService = self.server.service
        request_json = self._lease_request_json()
        if request_json is None:
            return
        lease_token = str(request_json.get("leaseToken", "") or "").strip()
        force = bool(request_json.get("force", False))
        port_ok, lease_key = self._lease_port(request_json)
        if port_ok is False:
            return
        try:
            released = service.lease.release(lease_token=lease_token, force=force, key=lease_key)
        except CardLeaseConflict as exc:
            self._send_json_response(
                HTTPStatus.CONFLICT,
                {
                    "error": str(exc),
                    "holder": exc.holder,
                    "expiresInSeconds": round(exc.expires_in_seconds, 3),
                },
            )
            return
        payload = service.lease_payload(lease_key)
        payload["released"] = released
        self._send_json_response(HTTPStatus.OK, payload)

    def _read_request_json(self) -> dict[str, Any]:
        try:
            content_length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            raise ValueError("Invalid Content-Length header.")
        if content_length < 0:
            raise ValueError("Negative Content-Length header.")
        if content_length > _APDU_RELAY_MAX_BODY_BYTES:
            raise _OversizedRequestBodyError(
                f"Request body of {content_length} bytes exceeds the "
                f"{_APDU_RELAY_MAX_BODY_BYTES}-byte cap."
            )
        raw_body = self.rfile.read(content_length)
        try:
            request_json = json.loads(raw_body.decode("utf-8")) if len(raw_body) > 0 else {}
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON body: {exc}") from exc
        if isinstance(request_json, dict) is False:
            raise ValueError("Request body must be a JSON object.")
        return request_json

    def _handle_apdu_post(self, request_json: dict[str, Any], port: int | str | None, started_at: float) -> None:
        apdu_hex = str(request_json.get("apdu", "") or "").strip()
        session_id = str(request_json.get("sessionId", "") or "").strip()
        if len(apdu_hex) == 0:
            self._send_json_response(HTTPStatus.BAD_REQUEST, {"error": "Request body is missing 'apdu'."})
            return

        try:
            apdu = bytes.fromhex(apdu_hex)
        except ValueError as exc:
            self._send_json_response(HTTPStatus.BAD_REQUEST, {"error": f"Invalid APDU hex: {exc}"})
            return

        try:
            response_data, sw1, sw2 = self.server.service.exchange_apdu(apdu, session_id=session_id, port=port)
        except RelayPortRefused as refused:
            self.server.service.record_apdu_audit(
                peer=self._peer_address(),
                apdu=apdu,
                response_data=b"",
                sw1=0,
                sw2=0,
                started_at=started_at,
                session_id=session_id,
                error=str(refused),
            )
            self._send_json_response(HTTPStatus.CONFLICT, {"error": str(refused)})
            return
        except Exception as exc:
            self.server.service.record_apdu_audit(
                peer=self._peer_address(),
                apdu=apdu,
                response_data=b"",
                sw1=0,
                sw2=0,
                started_at=started_at,
                session_id=session_id,
                error=str(exc),
            )
            self._send_json_response(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
            return

        self.server.service.record_apdu_audit(
            peer=self._peer_address(),
            apdu=apdu,
            response_data=response_data,
            sw1=sw1,
            sw2=sw2,
            started_at=started_at,
            session_id=session_id,
            error="",
        )
        self._send_json_response(
            HTTPStatus.OK,
            {
                "data": response_data.hex().upper(),
                "sw1": f"{sw1:02X}",
                "sw2": f"{sw2:02X}",
            },
        )

    def _handle_envelope_post(self) -> None:
        """POST /envelope: one ENVELOPE (SMS-PP DOWNLOAD) on the card of a live session (envelope_inject)."""
        started_at = time.monotonic()
        try:
            request_json = self._read_request_json()
        except _OversizedRequestBodyError as exc:
            self._send_json_response(
                HTTPStatus.BAD_REQUEST,
                {"error": str(exc)},
                close_connection=True,
            )
            return
        except ValueError as exc:
            self._send_json_response(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        apdu_hex = str(request_json.get("apdu", "") or "").strip()
        try:
            apdu = bytes.fromhex(apdu_hex)
        except ValueError as exc:
            self._send_json_response(HTTPStatus.BAD_REQUEST, {"error": f"Invalid APDU hex: {exc}"})
            return
        service: HilBridgeApduRelayService = self.server.service
        try:
            payload = service.inject_envelope(apdu)
        except EnvelopeInjectionRefused as refused:
            service.record_apdu_audit(
                peer=self._peer_address(),
                apdu=apdu,
                response_data=b"",
                sw1=0,
                sw2=0,
                started_at=started_at,
                session_id="envelope-injection",
                error=refused.reason,
            )
            self._send_json_response(refused.http_status, {"error": refused.reason})
            return
        except Exception as exc:
            service.record_apdu_audit(
                peer=self._peer_address(),
                apdu=apdu,
                response_data=b"",
                sw1=0,
                sw2=0,
                started_at=started_at,
                session_id="envelope-injection",
                error=str(exc),
            )
            self._send_json_response(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
            return
        service.record_apdu_audit(
            peer=self._peer_address(),
            apdu=apdu,
            response_data=bytes.fromhex(str(payload.get("data", "") or "")),
            sw1=int(str(payload.get("sw1", "00")), 16),
            sw2=int(str(payload.get("sw2", "00")), 16),
            started_at=started_at,
            session_id="envelope-injection",
            error="",
        )
        self._send_json_response(HTTPStatus.OK, payload)

    def _handle_card_reset_post(self, request_json: dict[str, Any], port: int | str | None, started_at: float) -> None:
        del started_at
        session_id = str(request_json.get("sessionId", "") or "").strip()
        boundary = str(request_json.get("boundary", "") or "").strip()
        try:
            payload = self.server.service.request_card_reset(
                session_id=session_id,
                boundary=boundary,
                port=port,
            )
        except RelayPortRefused as refused:
            self._send_json_response(HTTPStatus.CONFLICT, {"error": str(refused)})
            return
        except Exception as exc:
            self._send_json_response(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
            return
        self._send_json_response(HTTPStatus.OK, payload)


class HilBridgeApduRelayService:
    def __init__(
        self,
        config: ApduRelayConfig,
        *,
        exchange_callback: Callable[[bytes], tuple[bytes, int, int]] | Callable[..., tuple[bytes, int, int]],
        status_callback: Callable[[], dict[str, Any]],
        card_reset_callback: Callable[[], dict[str, Any]] | Callable[..., dict[str, Any]] | None = None,
        envelope_callback: Callable[[bytes], dict[str, Any]] | None = None,
    ) -> None:
        self._config = config
        self._exchange_callback = exchange_callback
        self._status_callback = status_callback
        self._card_reset_callback = card_reset_callback
        self._envelope_callback = envelope_callback
        self._server: _ApduRelayHttpServer | None = None
        self._thread: threading.Thread | None = None
        self._peer_throttle = _PeerThrottle(
            failures=config.auth_lockout_failures,
            window_seconds=config.auth_lockout_window_seconds,
            lockout_seconds=config.auth_lockout_duration_seconds,
        )
        self._audit_logger = logging.getLogger(
            config.audit_logger_name or DEFAULT_AUDIT_LOGGER_NAME
        )
        self._lease = _CardLeaseRegistry()

    @property
    def enabled(self) -> bool:
        return self._config.enabled

    @property
    def lease(self) -> _CardLeaseRegistry:
        return self._lease

    @property
    def lease_url(self) -> str:
        return self.base_url + CARD_LEASE_PATH

    def lease_payload(self, key: str = WHOLE_CARD_LEASE_KEY) -> dict[str, Any]:
        """Describe the lease of *key* (the whole card by default) without disclosing its token.

        "ports" lists every eSIM port lease held now (P<n>, ISDR), present
        only while one is held, so a payload of a relay whose consumers never
        name a port reads as it always did.
        """
        state = self._lease.state(key)
        payload: dict[str, Any] = {
            "held": state.held,
            "holder": state.holder,
            "ttlSeconds": state.ttl_seconds,
            "expiresInSeconds": round(state.expires_in_seconds, 3),
            "leaseSupported": len(self._config.auth_token) > 0,
        }
        if key != WHOLE_CARD_LEASE_KEY:
            payload["key"] = key
        ports = self._port_lease_states()
        if len(ports) > 0:
            payload["ports"] = ports
        return payload

    def _port_lease_states(self) -> dict[str, dict[str, Any]]:
        return {
            key: {
                "holder": state.holder,
                "expiresInSeconds": round(state.expires_in_seconds, 3),
            }
            for key, state in self._lease.states().items()
            if key != WHOLE_CARD_LEASE_KEY
        }

    @property
    def base_url(self) -> str:
        """Return the base URL string for this relay server instance."""
        host = self._config.host
        port = self._config.port
        if self._server is not None:
            host = str(self._server.server_address[0])
            port = int(self._server.server_address[1])
        normalized_host = str(host or "").strip()
        if normalized_host.startswith("[") and normalized_host.endswith("]"):
            normalized_host = normalized_host[1:-1]
        url_host = f"[{normalized_host}]" if ":" in normalized_host else normalized_host
        return f"http://{url_host}:{port}"

    @property
    def apdu_url(self) -> str:
        return self.base_url + APDU_RELAY_PATH

    @property
    def status_url(self) -> str:
        return self.base_url + APDU_RELAY_STATUS_PATH

    @property
    def card_reset_url(self) -> str:
        return self.base_url + APDU_RELAY_CARD_RESET_PATH

    @property
    def envelope_url(self) -> str:
        return self.base_url + ENVELOPE_INJECTION_PATH

    @property
    def envelope_injection_offered(self) -> bool:
        """Whether POST /envelope exists here; the bridge's own guards decide each request."""
        return self._envelope_callback is not None

    @property
    def expected_token(self) -> str:
        return self._config.auth_token

    @property
    def token_fingerprint(self) -> str:
        return _token_fingerprint(self._config.auth_token)

    @property
    def peer_throttle(self) -> _PeerThrottle:
        return self._peer_throttle

    @property
    def audit_logger(self) -> logging.Logger:
        return self._audit_logger

    def start(self) -> None:
        """Start the APDU relay: open both sockets and begin the forwarding loop."""
        if self.enabled is False:
            return
        if self._server is not None:
            return

        # Refuse to expose a card to the network without authentication.
        # SSH ``-L`` deployments still hit this branch with loopback,
        # which is exactly what we want.
        if (
            is_loopback_host(self._config.host) is False
            and len(self._config.auth_token) == 0
        ):
            raise RuntimeError(
                f"Refusing to bind {self._config.host}:{self._config.port} without "
                f"a bearer token. Set ApduRelayConfig.auth_token to a non-empty "
                f"value or bind to a loopback address (127.0.0.1 / ::1) and route "
                f"remote access via SSH LocalForward."
            )

        self._server = _ApduRelayHttpServer(
            (self._config.host, int(self._config.port)),
            _ApduRelayHandler,
            self,
        )
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="hilbridge-apdu-relay",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        """Stop the APDU relay and close all open sockets."""
        server = self._server
        thread = self._thread
        self._server = None
        self._thread = None
        if server is None:
            return
        try:
            server.shutdown()
        except (OSError, RuntimeError):
            pass
        try:
            server.server_close()
        except OSError:
            pass
        if thread is not None:
            try:
                thread.join(timeout=1.0)
            except RuntimeError:
                pass

    def status_payload(self) -> dict[str, Any]:
        """Return a status payload dict describing the current relay state."""
        payload = dict(self._status_callback())
        payload.setdefault("status", "ok")
        payload.setdefault("url", self.apdu_url)
        payload.setdefault("apduUrl", self.apdu_url)
        payload.setdefault("statusUrl", self.status_url)
        if self._card_reset_callback is not None:
            payload.setdefault("cardResetUrl", self.card_reset_url)
        if self._envelope_callback is not None:
            payload.setdefault("envelopeUrl", self.envelope_url)
        # Surface auth posture so SSH-tunnelled consumers can confirm
        # they're hitting a daemon that requires a token. We never
        # publish the token itself -- the fingerprint is enough for an
        # operator to correlate with the on-disk file.
        payload["authRequired"] = len(self._config.auth_token) > 0
        if len(self._config.auth_token) > 0:
            payload["tokenFingerprint"] = self.token_fingerprint
        # Who is driving this card, if anyone. A card can be busy with a
        # consumer that lives on another machine, which every local view
        # of the reader would otherwise report as idle. Names the holder,
        # never the lease itself.
        lease = self._lease.state()
        payload["cardLease"] = {
            "held": lease.held,
            "holder": lease.holder,
            "expiresInSeconds": round(lease.expires_in_seconds, 3),
        }
        ports = self._port_lease_states()
        if len(ports) > 0:
            payload["cardLease"]["ports"] = ports
        return payload

    def exchange_apdu(
        self, apdu: bytes, *, session_id: str = "", port: int | str | None = None
    ) -> tuple[bytes, int, int]:
        """Hand *apdu* to the card side, for eSIM *port* when one is named.

        Without a port the callback is called as it always was. A raw
        MANAGE LSI is refused here for a port, as the card session refuses
        it (esim_ports.RAW_MANAGE_LSI_REFUSAL): the port is the card
        session's to select.
        """
        if port is None:
            return self._exchange_callback(apdu, session_id=session_id)
        if is_raw_manage_lsi(bytes(apdu)):
            raise RelayPortRefused(esim_ports.RAW_MANAGE_LSI_REFUSAL)
        return self._exchange_callback(apdu, session_id=session_id, port=port)

    def inject_envelope(self, apdu: bytes) -> dict[str, Any]:
        if self._envelope_callback is None:
            raise RuntimeError("ENVELOPE injection is not offered by this relay.")
        return self._envelope_callback(apdu)

    def request_card_reset(
        self, *, session_id: str = "", boundary: str = "", port: int | str | None = None
    ) -> dict[str, Any]:
        if self._card_reset_callback is None:
            raise RuntimeError("Card reset control is not enabled.")
        normalized_boundary = str(boundary or "").strip()
        if port is not None:
            # A reset of one eSIM port is reset LSE on its LSI (ETSI TS 102 221
            # v18.4 clause 11.1.25), not a reset of the card.
            return self._card_reset_callback(session_id=session_id, boundary=normalized_boundary, port=port)
        if len(normalized_boundary) == 0:
            # Keep the historical call shape for plain reset requests so
            # backends that only take a session id stay callable.
            return self._card_reset_callback(session_id=session_id)
        return self._card_reset_callback(
            session_id=session_id,
            boundary=normalized_boundary,
        )

    def record_apdu_audit(
        self,
        *,
        peer: str,
        apdu: bytes,
        response_data: bytes,
        sw1: int,
        sw2: int,
        started_at: float,
        session_id: str,
        error: str,
    ) -> None:
        """Emit a structured audit record for one APDU exchange.

        Header-only by default. The header bytes (CLA/INS/P1/P2) plus
        ``Lc``/``Le`` and the status word leak no secret material. PIN
        bodies and AUTHENTICATE responses ride in the data fields and
        are deliberately omitted unless ``audit_full_apdu`` is set --
        which the operator must opt into and which logs a startup
        warning at the call site so they know what's on disk.
        """
        if self._config.audit_enabled is False:
            return
        record = self._build_audit_record(
            peer=peer,
            apdu=apdu,
            response_data=response_data,
            sw1=sw1,
            sw2=sw2,
            started_at=started_at,
            session_id=session_id,
            error=error,
        )
        if self._config.audit_full_apdu is True:
            record["apduHex"] = apdu.hex().upper()
            record["respHex"] = response_data.hex().upper()
        # Use a deterministic, log-friendly text format. Consumers who
        # need JSON can attach a structured handler to the named logger.
        message = " ".join(f"{key}={value}" for key, value in record.items())
        self._audit_logger.info("apdu_relay %s", message, extra={"audit": record})

    @staticmethod
    def _build_audit_record(
        *,
        peer: str,
        apdu: bytes,
        response_data: bytes,
        sw1: int,
        sw2: int,
        started_at: float,
        session_id: str,
        error: str,
    ) -> dict[str, Any]:
        elapsed_ms = max(0.0, (time.monotonic() - started_at) * 1000.0)
        record: dict[str, Any] = {
            "peer": peer or "?",
            "session": session_id or "-",
            "len": len(apdu),
            "respLen": len(response_data),
            "sw": f"{sw1:02X}{sw2:02X}",
            "latMs": f"{elapsed_ms:.2f}",
        }
        if len(apdu) >= 4:
            record["cla"] = f"{apdu[0]:02X}"
            record["ins"] = f"{apdu[1]:02X}"
            record["p1"] = f"{apdu[2]:02X}"
            record["p2"] = f"{apdu[3]:02X}"
        if len(apdu) >= 5:
            record["lc"] = f"{apdu[4]:02X}"
        if len(error) > 0:
            record["error"] = error
        return record
