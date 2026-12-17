# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Remote Administration Server of GP Amendment B v1.2 (SCP81): PSK TLS and the HTTP admin protocol.

TLS is Python's ``ssl`` (OpenSSL) with the PSK key exchange of RFC 4279
(``SSLContext.set_psk_server_callback``, Python 3.13 and later): TLS 1.2
with the suites of Table 3-2, TLS_PSK_WITH_AES_128_CBC_SHA256 and
TLS_PSK_WITH_NULL_SHA256, and TLS 1.3 in PSK mode. The PSK Identity a card
presents names its SCP81 key set, and so its card; the key is the PSK TLS key
(type '85', clause 3.1) as loaded. A session (clause 3.3) serves the scripts
queued for that key set one per POST response (clause 3.4.2: 200 with
X-Admin-Next-URI, then 204 without it to end), reads each response string
(clause 3.4.1, X-Admin-Script-Status), and closes the operations. A session
broken during the HTTP dialog is kept, so a POST with ``X-Admin-Resume:
true`` (clause 3.5) continues it: to the next URI, the script before it was
processed and its response is lost; to the same URI again, the script is
served again. Each resume is held against the Session Retry Policy the
platform set for the domain (clause 3.8.3).
"""

from __future__ import annotations

import argparse
import http.client
import io
import json
import os
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from SCP80.ota_local.scripts import KIND_RAM
from SCP80.ota_local.service import OtaPlatform
from SCP80.ota_local.store import STATE_SENT, OtaStore, Session, store_directory, utc_now
from yggdrasim_common.frozen_dispatch import build_module_command

PROTOCOL = "globalplatform-remote-admin/1.0"
# Clause 3.4.2 (RAM) and TS 102 225 v19 clause 8 (RFM and the other ETSI applications).
CONTENT_RAM = "application/vnd.globalplatform.card-content-mgt;version=1.0"
CONTENT_RAM_RESPONSE = "application/vnd.globalplatform.card-content-mgt-response;version=1.0"
CONTENT_ETSI = "application/vnd.etsi.scp.command-data;version=1.0"
CONTENT_ETSI_RESPONSE = "application/vnd.etsi.scp.response-data;version=1.0"
# Clause 3.4.1: the values of X-Admin-Script-Status.
SCRIPT_STATUSES = ("ok", "unknown-application", "not-a-security-domain", "security-error")
# Table 3-2, TLS 1.2 (OpenSSL's names). The NULL suite needs security level 0.
TLS12_CIPHERS = "PSK-AES128-CBC-SHA256:PSK-NULL-SHA256:@SECLEVEL=0"
# OpenSSL's SSL_OP_ALLOW_NO_DHE_KEX (ssl.h SSL_OP_BIT(10)), which Python's ssl does not name: psk_ke in TLS 1.3.
OP_ALLOW_NO_DHE_KEX = 1 << 10
TLS_CHOICES = ("1.2", "1.3", "both")
# Table 3-2 in OpenSSL's names. Python's ssl cannot set the TLS 1.3 suites, so the background server is started
# under an OpenSSL configuration that names them (OPENSSL_CONF); an in-process server offers OpenSSL's defaults,
# which hold TLS_AES_128_GCM_SHA256 but not TLS_AES_128_CCM_SHA256, and a session on another suite is noted.
TABLE_3_2_SUITES = ("PSK-AES128-CBC-SHA256", "PSK-NULL-SHA256", "TLS_AES_128_CCM_SHA256", "TLS_AES_128_GCM_SHA256")
OPENSSL_CONF_FILE = "ras-openssl.cnf"
OPENSSL_CONF_TEXT = """# Written by the Local OTA platform: the TLS 1.3 suites of GP Amendment B v1.2 Table 3-2.
openssl_conf = default_conf
[default_conf]
ssl_conf = ssl_sect
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
Ciphersuites = TLS_AES_128_CCM_SHA256:TLS_AES_128_GCM_SHA256
"""
DEFAULT_PORT = 8443
DEFAULT_URI_BASE = "/ota/admin"
STATUS_FILE = "ras.json"
MAX_BODY = 64 * 1024
MAX_REQUESTS = 256
INACTIVITY_SECONDS = 60.0
# Sessions a broken dialog leaves for a resume (clause 3.5), newest kept.
MAX_OPEN_SESSIONS = 64

ENDING_FINAL = "final"
ENDING_BROKEN = "broken"
ENDING_TLS = "tls"
ENDING_REFUSED = "refused"


class Scp81Unavailable(RuntimeError):
    """This Python's ssl cannot run a PSK TLS server."""


def psk_supported() -> bool:
    return hasattr(ssl.SSLContext, "set_psk_server_callback")


def aid_header(aid_hex: str) -> str:
    """X-Admin-Targeted-Application: ``//aid/<RID>/<PIX>`` in hexadecimal characters (clause 3.4.2)."""
    raw = bytes.fromhex(aid_hex)
    if not 5 <= len(raw) <= 16:
        raise ValueError(f"an AID takes 5 to 16 octets, not {len(raw)}.")
    return f"//aid/{raw[:5].hex().upper()}/{raw[5:].hex().upper()}"


def agent_eid(agent: str) -> str:
    """The EID in an X-Admin-From of SGP.02 v4.3 clause 2.4.4.2 (``//se-id/eid/<EID>;//aa-id/aid/...``)."""
    for part in str(agent or "").split(";"):
        part = part.strip()
        if part.lower().startswith("//se-id/eid/"):
            return part[len("//se-id/eid/"):].upper()
    return ""


def read_request(stream: io.BufferedReader) -> Optional[tuple[str, str, str, http.client.HTTPMessage, bytes]]:
    """One HTTP/1.1 request: its line, headers (Python's parser) and body (Content-Length or chunked)."""
    line = stream.readline(8192)
    if not line:
        return None
    parts = line.decode("latin-1").rstrip("\r\n").split(" ")
    if len(parts) != 3:
        raise ValueError(f"request line {line!r} does not read.")
    method, uri, version = parts
    headers = http.client.parse_headers(stream)
    body = b""
    if (headers.get("Transfer-Encoding") or "").lower() == "chunked":
        while True:
            size_line = stream.readline(1024).decode("latin-1")
            size = int(size_line.split(";", 1)[0].strip() or "0", 16)
            if size == 0:
                while stream.readline(1024) not in (b"\r\n", b"\n", b""):
                    pass
                break
            body += stream.read(size)
            stream.readline(8)
            if len(body) > MAX_BODY:
                raise ValueError("the body exceeds the server's limit.")
    elif headers.get("Content-Length") is not None:
        length = int(headers["Content-Length"])
        if length > MAX_BODY:
            raise ValueError("the body exceeds the server's limit.")
        body = stream.read(length)
    return method, uri, version, headers, body


def http_response(status: str, headers: list[str], body: bytes = b"") -> bytes:
    lines = [f"HTTP/1.1 {status}", f"X-Admin-Protocol: {PROTOCOL}"] + headers
    if body:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


@dataclass
class _OpenSession:
    """What the server keeps of a session between its connections (clause 3.5)."""

    session_id: int
    keyset_id: int
    identity: str
    step: int = 0
    served: Optional[int] = None
    served_kind: str = ""
    broken_at: Optional[float] = None
    resumes: int = 0
    uris: list[str] = field(default_factory=list)
    # The connection serving the session; a resume takes the session over from it (generation + 1).
    connection: Any = None
    generation: int = 0


class RemoteAdministrationServer:
    def __init__(self, platform: OtaPlatform, *, host: str = "127.0.0.1", port: int = DEFAULT_PORT,
                 tls: str = "both", uri_base: str = DEFAULT_URI_BASE) -> None:
        if not psk_supported():
            raise Scp81Unavailable("this Python's ssl has no PSK server callback (Python 3.13 or later is needed).")
        if tls not in TLS_CHOICES:
            raise ValueError(f"tls is one of {', '.join(TLS_CHOICES)}.")
        self.platform = platform
        self.host = host
        self.port = int(port)
        self.tls = tls
        self.uri_base = uri_base.rstrip("/")
        self._local = threading.local()
        self._open: dict[int, _OpenSession] = {}
        self._lock = threading.Lock()
        self._listener: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stopping = threading.Event()
        self.context = self._context()

    # -- TLS -------------------------------------------------------------------

    def _context(self) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3 if self.tls == "1.3" else ssl.TLSVersion.TLSv1_2
        context.maximum_version = ssl.TLSVersion.TLSv1_2 if self.tls == "1.2" else ssl.TLSVersion.TLSv1_3
        if self.tls != "1.3":
            context.set_ciphers(TLS12_CIPHERS)
        if self.tls != "1.2":
            context.options |= OP_ALLOW_NO_DHE_KEX
        context.set_psk_server_callback(self._psk, identity_hint=None)
        return context

    def _psk(self, identity: Optional[str]) -> bytes:
        """The PSK TLS key of the key set the identity names; none (the handshake fails) for an unknown one."""
        self._local.identity = identity or ""
        keyset = self.platform.keyset_for_identity(identity or "")
        if keyset is None:
            return b""
        return bytes.fromhex(keyset.get("psk"))

    # -- life ------------------------------------------------------------------

    def start(self) -> int:
        """Listen and serve in a thread; return the port."""
        listener = socket.socket(socket.AF_INET6 if ":" in self.host else socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((self.host, self.port))
        listener.listen(8)
        listener.settimeout(0.5)
        self._listener = listener
        self.port = listener.getsockname()[1]
        self._thread = threading.Thread(target=self._accept_loop, name="scp81-ras", daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._stopping.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        if self._listener is not None:
            self._listener.close()

    def _accept_loop(self) -> None:
        assert self._listener is not None
        while not self._stopping.is_set():
            try:
                raw, peer = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self.handle, args=(raw, peer), name="scp81-session", daemon=True).start()

    # -- one connection ------------------------------------------------------------

    def handle(self, raw: socket.socket, peer: Any = None) -> None:
        raw.settimeout(INACTIVITY_SECONDS)
        self._local.identity = ""
        try:
            connection = self.context.wrap_socket(raw, server_side=True)
        except (ssl.SSLError, OSError) as error:
            # Clause 3.3.1.1: a failure of the TLS session is fatal; the card does not retry it.
            identity = getattr(self._local, "identity", "")
            keyset = self.platform.keyset_for_identity(identity) if identity else None
            session = self.platform.store.insert_session(
                keyset.card_id if keyset else None, keyset.id if keyset else None, identity,
                {"peer": str(peer), "notes": [f"TLS handshake failed: {type(error).__name__}: {error}"]},
            )
            self._end(session, ENDING_TLS)
            raw.close()
            return
        identity = getattr(self._local, "identity", "")
        tls_info = {"version": connection.version(), "cipher": (connection.cipher() or ("",))[0]}
        if tls_info["cipher"] not in TABLE_3_2_SUITES:
            tls_info["note"] = f"{tls_info['cipher']} is not a suite of GP Amendment B v1.2 Table 3-2."
        try:
            self._dialog(connection, identity, tls_info, peer)
        finally:
            try:
                connection.close()
            except OSError:
                pass

    def _dialog(self, connection: ssl.SSLSocket, identity: str, tls_info: dict[str, str], peer: Any) -> None:
        # The socket stays open while its file object is (socket._io_refs), so the file is closed with it.
        with connection.makefile("rb") as stream:
            self._requests(connection, stream, identity, tls_info, peer)

    def _requests(self, connection: ssl.SSLSocket, stream: Any, identity: str, tls_info: dict[str, str],
                  peer: Any) -> None:
        keyset = self.platform.keyset_for_identity(identity)
        state: Optional[_OpenSession] = None
        session: Optional[Session] = None
        expected_uri = ""
        generation = 0
        for _ in range(MAX_REQUESTS):
            try:
                request = read_request(stream)
            except (ValueError, OSError) as error:
                if state is not None and state.generation != generation:
                    return
                if session is not None:
                    self._note(session, f"request does not read: {error}")
                request = None
            if state is not None and state.generation != generation:
                # A resume on another connection took the session over (clause 3.5); this one says no more.
                return
            if request is None:
                if session is not None and state is not None:
                    self._broken(state, session)
                return
            method, uri, version, headers, body = request
            if session is None:
                state, session, refusal = self._first(headers, uri, body, keyset, identity, tls_info, peer,
                                                      connection)
                if state is not None:
                    generation = state.generation
                if refusal is not None:
                    connection.sendall(http_response(refusal, []))
                    if session is not None:
                        self._end(session, ENDING_REFUSED)
                    return
            elif uri != expected_uri:
                self._note(session, f"POST to {uri}, not the next URI {expected_uri} (clause 3.4.2).")
                connection.sendall(http_response("400 Bad Request", []))
                self._end(session, ENDING_REFUSED, state)
                return
            elif headers.get("X-Admin-Resume"):
                self._note(session, "X-Admin-Resume in a request after the first (clause 3.4.1).")
            assert state is not None and session is not None
            session.data["requests"] = int(session.data.get("requests", 0)) + 1
            if method != "POST" or version != "HTTP/1.1" or headers.get("X-Admin-Protocol") != PROTOCOL:
                self._note(session, f"{method} {version} with X-Admin-Protocol {headers.get('X-Admin-Protocol')!r}.")
                connection.sendall(http_response("400 Bad Request", []))
                self._end(session, ENDING_REFUSED, state)
                return
            self._take_result(state, session, uri, headers, body)
            answer, expected_uri = self._next(state, session)
            connection.sendall(answer)
            if not expected_uri:
                self._end(session, ENDING_FINAL, state)
                return

    def _first(self, headers: http.client.HTTPMessage, uri: str, body: bytes, keyset: Any, identity: str,
               tls_info: dict[str, str], peer: Any,
               connection: Any = None) -> tuple[Optional[_OpenSession], Optional[Session], Optional[str]]:
        agent = headers.get("X-Admin-From") or ""
        if headers.get("X-Admin-Resume", "").lower() == "true":
            state = self._resumed(uri, identity)
            if state is not None:
                session = self.platform.store.session(state.session_id)
                if state.broken_at is None:
                    # The card lost its bearer without closing (no FIN), so this server still holds the old
                    # connection: the resume takes the session over and the old connection is shut.
                    self._note(session, "resumed while the previous connection was still open; it is closed.")
                    state.generation += 1
                    try:
                        state.connection.shutdown(socket.SHUT_RDWR)
                    except (OSError, AttributeError):
                        pass
                state.connection = connection
                self._resume_policy(state, session)
                session.ending = ""
                session.ended_at = None
                session.data.setdefault("connections", []).append({"tls": tls_info, "resumed_at": utc_now()})
                return state, session, None
            session = self.platform.store.insert_session(
                keyset.card_id if keyset else None, keyset.id if keyset else None, identity,
                {"agent": agent, "peer": str(peer), "tls": tls_info,
                 "notes": [f"resume of a session this server does not hold ({uri}) (clause 3.5)."]},
            )
            return None, session, "404 Not Found"
        session = self.platform.store.insert_session(
            keyset.card_id if keyset else None, keyset.id if keyset else None, identity,
            {"agent": agent, "host": headers.get("Host") or "", "uri": uri, "peer": str(peer), "tls": tls_info,
             "requests": 0, "served": [], "notes": []},
        )
        if keyset is None:
            self._note(session, f"PSK Identity {identity!r} names no key set.")
            return None, session, "403 Forbidden"
        # Clause 3.4.1: "The first POST request of a new Administration Session shall not contain any optional
        # header field and no body."
        optional = sorted({name.lower() for name in headers.keys()} - {"host", "x-admin-protocol", "x-admin-from"})
        if optional or body:
            self._note(session, f"the first request carries {', '.join(optional) or 'a body'} (clause 3.4.1).")
        card = self.platform.store.card(keyset.card_id)
        eid = agent_eid(agent)
        if eid and card.eid and eid != card.eid:
            self._note(session, f"X-Admin-From names EID {eid}, card {card.name!r} is EID {card.eid}.")
        state = _OpenSession(session_id=session.id, keyset_id=keyset.id, identity=identity, uris=[uri],
                             connection=connection)
        with self._lock:
            self._open[session.id] = state
            while len(self._open) > MAX_OPEN_SESSIONS:
                self._open.pop(next(iter(self._open)))
        return state, session, None

    def _resumed(self, uri: str, identity: str) -> Optional[_OpenSession]:
        with self._lock:
            for state in self._open.values():
                if uri in state.uris[-2:] and state.identity == identity:
                    return state
        return None

    def _resume_policy(self, state: _OpenSession, session: Session) -> None:
        """Clause 3.5 seen from the server: which script the resume answers, and the clause 3.8.3 policy held."""
        keyset = self.platform.store.keyset_by_id(state.keyset_id)
        state.resumes += 1
        waited = time.monotonic() - (state.broken_at or time.monotonic())
        session.data["resumes"] = state.resumes
        retry_counter = keyset.data.get("retry_counter")
        delay = int(keyset.data.get("retry_delay") or 0)
        if retry_counter is not None and state.resumes > int(retry_counter):
            self._note(session, f"resume {state.resumes} is past the domain's retry counter {retry_counter} "
                                "(clause 3.8.3).")
        if delay and waited < delay:
            # Clause 3.8.3: after a card reset the delay may be skipped, so this is a note, not a refusal.
            self._note(session, f"resumed {waited:.0f} s after the break, under the waiting delay of {delay} s "
                                "(clause 3.8.3; allowed after a card reset).")
        state.broken_at = None

    def _take_result(self, state: _OpenSession, session: Session, uri: str, headers: http.client.HTTPMessage,
                     body: bytes) -> None:
        if state.served is None:
            return
        served = state.served
        if (headers.get("X-Admin-Resume") or "").lower() == "true":
            # Clause 3.5: a resume to the next URI follows a script the card processed whole and carries no
            # response of it; a resume to the URI that fetched the script repeats that request, so the
            # script is served again.
            if uri == state.uris[-1]:
                self.platform.scp81_lost(served, "processed by the card; its response was lost with the "
                                                 "connection (GP Amendment B v1.2 clause 3.5).")
                self._note(session, f"resume after operation {served}: processed, response lost (clause 3.5).")
            else:
                self.platform.scp81_requeue(served, f"served again on the resume of session {session.id}")
                self._note(session, f"resume before operation {served}'s response: served again (clause 3.5).")
                state.uris.pop()
                state.step -= 1
            state.served = None
            return
        status = (headers.get("X-Admin-Script-Status") or "").strip()
        if not status:
            self._note(session, f"no X-Admin-Script-Status for operation {served} (clause 3.4.1).")
            status = "ok" if body else "missing"
        if status not in SCRIPT_STATUSES:
            self._note(session, f"X-Admin-Script-Status {status!r} is not one of clause 3.4.1.")
        expected = CONTENT_RAM_RESPONSE if state.served_kind == KIND_RAM else CONTENT_ETSI_RESPONSE
        if body and headers.get("Content-Type") != expected:
            self._note(session, f"response of operation {served} as {headers.get('Content-Type')!r}, not {expected}.")
        self.platform.scp81_result(served, status, body)
        state.served = None

    def _next(self, state: _OpenSession, session: Session) -> tuple[bytes, str]:
        waiting = [op for op in self.platform.scp81_waiting(self.platform.store.keyset_by_id(state.keyset_id).card_id)
                   if op.keyset_id == state.keyset_id]
        if not waiting:
            return http_response("204 No Content", []), ""
        operation = waiting[0]
        state.step += 1
        next_uri = f"{self.uri_base}/{state.session_id}/{state.step}"
        state.uris.append(next_uri)
        headers = [f"X-Admin-Next-URI: {next_uri}",
                   f"Content-Type: {CONTENT_RAM if operation.kind == KIND_RAM else CONTENT_ETSI}"]
        target = str(operation.data.get("target_aid") or "")
        if target:
            headers.append(f"X-Admin-Targeted-Application: {aid_header(target)}")
        self.platform.scp81_served(operation, session.id, next_uri)
        state.served = operation.id
        state.served_kind = operation.kind
        session.data.setdefault("served", []).append(operation.id)
        self.platform.store.save_session(session)
        return http_response("200 OK", headers, bytes.fromhex(operation.data["secured"])), next_uri

    def _broken(self, state: _OpenSession, session: Session) -> None:
        state.broken_at = time.monotonic()
        self._note(session, "the connection ended inside the HTTP dialog; the session waits for a resume (clause 3.5).")
        session.ending = ENDING_BROKEN
        session.ended_at = utc_now()
        self.platform.store.save_session(session)

    def _note(self, session: Session, text: str) -> None:
        notes = session.data.setdefault("notes", [])
        if len(notes) < 32:
            notes.append(text)
        self.platform.store.save_session(session)

    def _end(self, session: Session, ending: str, state: Optional[_OpenSession] = None) -> None:
        session.ending = ending
        session.ended_at = utc_now()
        self.platform.store.save_session(session)
        if state is not None:
            with self._lock:
                self._open.pop(state.session_id, None)
            if state.served is not None:
                operation = self.platform.store.operation(state.served)
                if operation.state == STATE_SENT:
                    self.platform.scp81_requeue(state.served, f"session {session.id} ended before its response")


# -- the background process ------------------------------------------------------------


def status_path() -> Path:
    return store_directory() / STATUS_FILE


def read_status() -> Optional[dict[str, Any]]:
    try:
        status = json.loads(status_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    pid = int(status.get("pid") or 0)
    if pid <= 0 or not _pid_is_server(pid):
        return None
    return status


def _pid_is_server(pid: int) -> bool:
    """True when *pid* runs this module (its command line names it), so a stop never hits another process."""
    try:
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
    except OSError:
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        return True
    return "SCP80.ota_local.scp81" in cmdline


def start_background(host: str, port: int, tls: str) -> dict[str, Any]:
    import subprocess

    running = read_status()
    if running is not None:
        return running
    status_path().parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    conf = store_directory() / OPENSSL_CONF_FILE
    conf.write_text(OPENSSL_CONF_TEXT, encoding="utf-8")
    root = str(Path(__file__).resolve().parents[2])
    env = dict(os.environ, OPENSSL_CONF=str(conf),
               PYTHONPATH=os.pathsep.join(part for part in (root, os.environ.get("PYTHONPATH", "")) if part))
    with open(store_directory() / "ras.log", "ab") as log:
        process = subprocess.Popen(
            build_module_command("SCP80.ota_local.scp81", ["--host", host, "--port", str(port), "--tls", tls]),
            stdout=log, stderr=log, stdin=subprocess.DEVNULL, start_new_session=True, cwd=root, env=env,
        )
    for _ in range(50):
        status = read_status()
        if status is not None and int(status.get("pid", 0)) == process.pid:
            return status
        if process.poll() is not None:
            raise RuntimeError(f"the server ended at start (exit {process.returncode}); see {store_directory()}/ras.log")
        time.sleep(0.1)
    raise RuntimeError("the server did not report its port within 5 s.")


def stop_background() -> bool:
    import signal

    status = read_status()
    if status is None:
        return False
    os.kill(int(status["pid"]), signal.SIGTERM)
    try:
        status_path().unlink()
    except OSError:
        pass
    return True


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Remote Administration Server (GP Amendment B v1.2) of the Local OTA platform")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--tls", choices=TLS_CHOICES, default="both")
    args = parser.parse_args(argv)
    try:
        server = RemoteAdministrationServer(OtaPlatform(OtaStore.default()), host=args.host, port=args.port,
                                            tls=args.tls)
    except Scp81Unavailable as error:
        print(f"[!] {error}")
        return 1
    port = server.start()
    suites = [cipher["name"] for cipher in server.context.get_ciphers()]
    status_path().write_text(json.dumps({"pid": os.getpid(), "host": args.host, "port": port, "tls": args.tls,
                                         "suites": suites, "started_at": utc_now()}), encoding="utf-8")
    print(f"[+] Remote Administration Server on {args.host}:{port} (TLS {args.tls})", flush=True)
    import signal

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    try:
        while not stop.wait(1.0):
            pass
    except KeyboardInterrupt:
        pass
    server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
