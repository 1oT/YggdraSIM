# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""``/api/live/*`` -- hardware-adjacent routes (Milestone B-3).

This router wraps the live PC/SC + SGP.22 surface. Unlike the pure-
function routes in :mod:`.tools`, these endpoints touch real hardware
(reader enumeration) and a real network stack (SM-DP+). They are still
best-effort: if ``pyscard`` is not available, the reader list falls
back to ``[]`` with a descriptive status rather than 500-ing the whole
panel.

The download-profile flow runs the existing ``SGP22Orchestrator`` in a
background thread and tees stdout/stderr into the WebSocket so the GUI
can render a live progress log, so the GUI runs the real flow without
instrumentation inside the orchestrator.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import logging
import os
import sys
import threading
import traceback
from dataclasses import dataclass, field
from typing import Any

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect, status
from pydantic import BaseModel

from yggdrasim_common.gui_server.auth import (
    compare_tokens,
    token_id,
    websocket_accept_protocol,
    websocket_bearer,
)


_LOGGER = logging.getLogger("yggdrasim.gui.live")

# A stalled websocket client must not let a long-running flow grow its event
# queue without bound. Matches _QUEUE_CAP in routes/apdu_events.py.
_FLOW_QUEUE_CAP = 512

router = APIRouter(tags=["live"])


# --- reader enumeration (HTTP) -----------------------------------------


class ReaderInfo(BaseModel):
    name: str
    atr_hex: str
    status: str
    kind: str = "local"
    source_url: str = ""
    # True only for a row published by a live session rather than probed
    # from a reader. Such a row exists exactly as long as its session
    # does, so an empty ``atr_hex`` on it means "not cached yet", never
    # "no card" -- the reader bar has to tell the two apart before it
    # decides a card was removed. A remote *bridge* row is probed, so it
    # stays False and keeps the ordinary empty-ATR handling.
    session_backed: bool = False
    # Who is driving this card, when that is a consumer on another
    # machine. Nothing on this host holds a session for such a card,
    # so every local signal reads idle while the card is in fact busy.
    leased_by: str = ""


class ReadersResponse(BaseModel):
    backend: str
    readers: list[ReaderInfo]
    note: str


def _scp03_session_rows_by_reader_name() -> dict[str, list[dict[str, Any]]]:
    """Map reader-name to live SCP03 session rows."""
    mapping: dict[str, list[dict[str, Any]]] = {}
    try:
        from yggdrasim_common.gui_server.sessions import get_manager
    except Exception:  # noqa: BLE001 -- import-safe in the test sandbox
        return mapping
    try:
        for entry in get_manager().list():
            # A Remote Lab link reads the card's ATR at connect time and holds
            # it in its metadata; listing it here is what lets a connected
            # remote reader show a present card before any module has opened
            # a session on it.
            if entry.get("kind") not in ("scp03", "remote_lab_link"):
                continue
            md = entry.get("metadata") or {}
            reader_name = str(md.get("reader_name") or "").strip()
            if not reader_name or reader_name == "(default)":
                continue
            mapping.setdefault(reader_name, []).append(dict(entry))
    except Exception:  # noqa: BLE001
        return mapping
    return mapping


def _session_atr_by_reader_name() -> dict[str, str]:
    """Map reader-name → cached ATR from any live scp03 session.

    The reader-bar polls ``/api/live/readers`` every 5 s. Before this
    helper existed, the poll opened a *second* PC/SC handle to each
    reader, grabbed the ATR, and disconnected -- which pyscard
    translates to ``SCardDisconnect(hcard, SCARD_UNPOWER_CARD)`` by
    default. On ``SCARD_SHARE_SHARED`` setups that unpower is visible
    to the *first* handle (our live scan session): the card cold-
    resets behind the scan's back, its ``current_fid`` points at a
    DF that's no longer selected, and the next click in the file
    tree fails with 6A82 ("file not found").

    Symptoms the operator sees:
      * Every file click fails and triggers ``scp03.recover_session``
        (cold reset + rescan), so the tree "rescans on every click".
      * The preview briefly shows "reading...", then falls into the
        recovery banner, then eventually renders -- ~2 s per click
        wasted.

    The fix is two-pronged:
      1. Cache the ATR from the live SCP03 session so a transient
         sharing-layer probe error does not make an active card vanish.
      2. Probe with ``SCARD_LEAVE_CARD`` so the probe's ``disconnect()``
         doesn't power-cycle the card (see ``_probe_reader``). A real
         no-card probe result closes stale sessions for that reader.
    """
    mapping: dict[str, str] = {}
    for reader_name, rows in _scp03_session_rows_by_reader_name().items():
        for entry in rows:
            md = entry.get("metadata") or {}
            atr_hex = str(md.get("atr_hex") or "").strip().upper()
            if atr_hex:
                mapping[reader_name] = atr_hex
                break
    return mapping


# Session kinds that own a PC/SC handle. A SAIP authoring session holds
# only a decoded document, so idling it out frees nothing and costs the
# operator the package they were reading.
_READER_BOUND_SESSION_KINDS = frozenset({"scp03", "esim-card"})


def _holds_a_reader(session: Any) -> bool:
    """Return whether idling this session out would release a reader."""
    return str(getattr(session, "kind", "")) in _READER_BOUND_SESSION_KINDS


def _reap_idle_card_sessions() -> int:
    """Apply the idle timeout to card sessions on the reader poll.

    This route already closes sessions whose card has left the reader;
    a card left in an unattended reader keeps its handle held instead.
    The 5 s reader poll is the surface that owns reader liveness, so the
    idle sweep for card-holding kinds runs here rather than as a side
    effect of an unrelated subsystem's listing endpoint.
    """
    try:
        from yggdrasim_common.gui_server.sessions import get_manager
    except Exception:  # noqa: BLE001 -- import-safe in the test sandbox
        return 0
    try:
        closed = int(get_manager().reap_idle(select=_holds_a_reader))
    except Exception as error:  # noqa: BLE001 -- the listing must still answer
        _LOGGER.warning("idle card-session sweep failed: %s", error)
        return 0
    if closed:
        _LOGGER.info("closed %d idle card session(s) holding a reader", closed)
    return closed


def _close_scp03_sessions_for_reader_name(reader_name: str) -> int:
    """Close stale SCP03 sessions bound to ``reader_name``."""
    name = str(reader_name or "").strip()
    if len(name) == 0:
        return 0
    try:
        from yggdrasim_common.gui_server.sessions import get_manager
    except Exception:  # noqa: BLE001
        return 0
    manager = get_manager()
    closed = 0
    for entry in _scp03_session_rows_by_reader_name().get(name, []):
        session_id = str(entry.get("id") or "").strip()
        if session_id and manager.close(session_id):
            closed += 1
    if closed:
        _LOGGER.info("closed %d stale SCP03 session(s) for empty reader %s", closed, name)
    return closed


def _is_no_card_probe_error(error: BaseException) -> bool:
    """Return True for PC/SC errors that mean an empty reader slot."""
    name = type(error).__name__
    if name in ("NoCardException",):
        return True
    text = str(error)
    return "0x8010000C" in text or "No smart card inserted" in text


def _registered_remote_reader_rows(session_atrs: dict[str, str]) -> list[ReaderInfo]:
    """Return one row per registered remote reader.

    These are the readers a Remote Lab session publishes; no PC/SC
    enumeration can see them, so without a row here the reader bar has no
    probe to derive status from and renders them as offline. The ATR is
    read from the live session rather than fetched, because this route is
    polled every 5 s and the card sits behind a relay.
    """
    try:
        from yggdrasim_common.remote_readers import list_remote_readers
    except ImportError:
        return []
    rows: list[ReaderInfo] = []
    for binding in list_remote_readers():
        atr_hex = str(session_atrs.get(binding.name, "") or "").strip()
        rows.append(
            ReaderInfo(
                name=binding.name,
                atr_hex=atr_hex.upper(),
                status=(
                    "card present (remote lab)"
                    if len(atr_hex) > 0
                    else "remote lab session open (ATR not cached)"
                ),
                kind="remote",
                source_url=binding.relay_url,
                session_backed=True,
            )
        )
    return rows


def _probe_remote_bridge_reader() -> ReaderInfo | None:
    """Return a ``ReaderInfo`` row for the configured remote card bridge.

    Returns ``None`` when no bridge is configured. Always returns a
    populated row otherwise -- even an unreachable bridge gets a row so
    operators can see *why* it isn't usable without leaving the GUI.
    The probe shells out to ``GET /status`` on the bridge with a tight
    2 s timeout so we never wedge the reader poll on a stuck remote.
    """
    try:
        from yggdrasim_common.card_backend import (
            _resolve_card_relay_url,
            _resolve_card_relay_token,
        )
    except Exception:  # noqa: BLE001
        return None

    try:
        relay_url, _source = _resolve_card_relay_url()
    except Exception:  # noqa: BLE001
        return None
    if len(relay_url) == 0:
        return None

    base_url = relay_url
    if base_url.endswith("/apdu"):
        base_url = base_url[: -len("/apdu")]
    base_url = base_url.rstrip("/")

    display_name = f"\U0001F310 remote@{base_url}"

    try:
        token = _resolve_card_relay_token(allow_marker=True)
    except Exception:  # noqa: BLE001
        token = ""

    import urllib.error
    import urllib.request

    request = urllib.request.Request(f"{base_url}/status", method="GET")
    if len(token) > 0:
        request.add_header("Authorization", f"Bearer {token}")

    try:
        with urllib.request.urlopen(request, timeout=2.0) as response:
            payload_raw = response.read().decode("utf-8", errors="replace")
        try:
            payload = json.loads(payload_raw)
        except Exception:
            payload = {}
        if not isinstance(payload, dict):
            payload = {}
        atr_hex = str(payload.get("atrHex") or payload.get("atr") or "").strip()
        reader_name = str(payload.get("reader") or "").strip()
        if len(reader_name) > 0:
            display_name = f"\U0001F310 {reader_name} (remote@{base_url})"
        if len(atr_hex) > 0:
            return ReaderInfo(
                name=display_name,
                atr_hex=atr_hex.upper(),
                status="card present (remote bridge)",
                kind="remote",
                source_url=base_url,
            )
        return ReaderInfo(
            name=display_name,
            atr_hex="",
            status="remote bridge online (no card / ATR not reported)",
            kind="remote",
            source_url=base_url,
        )
    except urllib.error.HTTPError as error:
        if int(error.code) == 401:
            status_text = "remote bridge online but token rejected (HTTP 401)"
        else:
            status_text = f"remote bridge HTTP {error.code} ({error.reason})"
        return ReaderInfo(
            name=display_name,
            atr_hex="",
            status=status_text,
            kind="remote",
            source_url=base_url,
        )
    except (urllib.error.URLError, ConnectionError, TimeoutError, OSError) as error:
        return ReaderInfo(
            name=display_name,
            atr_hex="",
            status=f"remote bridge unreachable: {error.__class__.__name__}",
            kind="remote",
            source_url=base_url,
        )


def _remote_row_duplicates_local_reader(remote_row: ReaderInfo | None, local_names: list[str]) -> bool:
    """Return True when a remote bridge row represents a local PC/SC reader.

    HIL exposes the same physical reader twice while the APDU relay is
    configured: once as the local PC/SC reader and once as the remote
    relay status row. The top-bar session strip must not show both as
    independent reader sessions.
    """
    if remote_row is None:
        return False
    if remote_row.kind != "remote":
        return False
    remote_name = str(remote_row.name or "").casefold()
    for local_name in local_names:
        cleaned = str(local_name or "").strip()
        if len(cleaned) == 0:
            continue
        if cleaned.casefold() in remote_name:
            return True
    return False


def _pcsc_import_is_explicitly_stubbed() -> bool:
    """Return True when tests have injected an in-memory smartcard stub.

    A real missing pyscard install leaves ``smartcard`` absent from
    ``sys.modules`` until import time, and remote-only rows should still
    be shown. The route tests deliberately inject ``None`` or simple
    ``types.ModuleType`` objects, so suppress remote bridge discovery
    only for those explicit in-process stubs.
    """
    sentinel = object()
    smartcard_mod = sys.modules.get("smartcard", sentinel)
    system_mod = sys.modules.get("smartcard.System", sentinel)
    if smartcard_mod is None or system_mod is None:
        return True
    for mod in (smartcard_mod, system_mod):
        if mod is sentinel:
            continue
        if getattr(mod, "__file__", None) is None and getattr(mod, "__spec__", None) is None:
            return True
    return False


def _should_suppress_remote_rows_for_stubbed_pcsc() -> bool:
    if not _pcsc_import_is_explicitly_stubbed():
        return False
    try:
        from yggdrasim_common.card_backend import CARD_RELAY_URL_ENV
    except Exception:  # noqa: BLE001
        CARD_RELAY_URL_ENV = "YGGDRASIM_CARD_RELAY_URL"
    return len(str(os.environ.get(CARD_RELAY_URL_ENV, "") or "").strip()) == 0


def _local_bridge_card_leases() -> dict[str, str]:
    """Map reader name to lease holder for a Card Bridge running here.

    A card this machine serves to another one is busy, and no local
    signal says so: the consumer is a process on a different host, so
    nothing here holds a session and every local view calls the reader
    idle. The bridge knows, because it is the thing being asked.

    Best effort and quiet. This sits in the reader poll, so a bridge that
    is slow, gone, or older than the lease costs one short timeout and
    nothing else.
    """
    try:
        from pathlib import Path as _Path

        from yggdrasim_common.card_backend import _request_card_relay_json
        from yggdrasim_common.card_bridge_auth import (
            default_token_file_for_port,
            read_token_file,
        )
        from yggdrasim_common.gui_server.actions import card_bridge as _card_bridge
    except ImportError:
        return {}

    try:
        state = _card_bridge._load_remote_rig_state()
        port = int(state.get("local_card_bridge_port") or 0)
    except (AttributeError, OSError, TypeError, ValueError):
        return {}
    if port <= 0:
        return {}

    # The bridge names its own token file after the port it serves, so
    # that path is tried first: a recorded one can be left over from a
    # bridge on a different port, and reading it succeeds while the
    # request it authenticates does not. Whichever answers wins.
    candidates = [
        str(default_token_file_for_port(port)),
        str(state.get("local_card_bridge_token_file") or "").strip(),
    ]
    payload: dict[str, Any] | None = None
    for candidate in candidates:
        if len(candidate) == 0:
            continue
        try:
            token = read_token_file(_Path(candidate).expanduser())
        except OSError:
            continue
        if len(token) == 0:
            continue
        try:
            payload = _request_card_relay_json(
                f"http://127.0.0.1:{port}/status",
                method="GET",
                timeout_seconds=1,
                auth_token=token,
            )
        except Exception:  # noqa: BLE001 -- a reader poll never fails on this
            continue
        break
    if payload is None:
        return {}

    lease = payload.get("cardLease")
    if not isinstance(lease, dict) or bool(lease.get("held")) is False:
        return {}
    reader_name = str(payload.get("reader") or "").strip()
    holder = str(lease.get("holder") or "").strip()
    if len(reader_name) == 0 or len(holder) == 0:
        return {}
    return {reader_name: holder}


def _simulated_reader_row(session_atrs: dict[str, str]) -> ReaderInfo:
    """The simulated card as the one reader of the SIM backend."""
    from yggdrasim_common.card_backend import SIMULATED_READER_NAME

    atr_hex = session_atrs.get(SIMULATED_READER_NAME, "")
    status_text = "simulated card"
    if len(atr_hex) == 0:
        try:
            from SIMCARD.connection import SimulatedCardConnection

            atr_hex = bytes(SimulatedCardConnection().getATR()).hex().upper()
        except Exception as error:  # noqa: BLE001 -- any start-up failure is shown on the row.
            status_text = f"simulator unavailable: {error}"
    return ReaderInfo(name=SIMULATED_READER_NAME, atr_hex=atr_hex, status=status_text, kind="sim")


def _plugin_backend_reader_row(session_atrs: dict[str, str]) -> ReaderInfo | None:
    """A plugin's card backend as the one reader there is while it is selected.

    The ATR is the one a session holds, else the backend's ``atr`` answer,
    else the one a short connection reads (handles share the card and do not
    reset it); a backend that cannot start shows why on the row.
    """
    from yggdrasim_common.card_backend import active_plugin_card_backend, describe_card_backend

    backend = active_plugin_card_backend()
    if backend is None:
        return None
    atr_hex = session_atrs.get(backend.reader_name, "")
    status_text = describe_card_backend()
    if len(atr_hex) == 0:
        connection = None
        # Plugin contract: whatever the backend raises is shown on the row, never the route's error.
        try:
            if backend.atr is not None:
                atr_hex = bytes(backend.atr() or b"").hex().upper()
            else:
                connection = backend.connect(protocol=None, reader_name=backend.reader_name)
                atr_hex = bytes(connection.getATR()).hex().upper()
        except Exception as error:  # noqa: BLE001
            status_text = f"{backend.name} unavailable: {error}"
        finally:
            if connection is not None:
                try:
                    connection.disconnect()
                except Exception:  # noqa: BLE001 -- the row is what matters
                    pass
    return ReaderInfo(name=backend.reader_name, atr_hex=atr_hex, status=status_text, kind="sim")


@router.get("/api/live/readers", response_model=ReadersResponse)
def list_readers() -> ReadersResponse:
    """Return a JSON list of available PCSC readers and simulated-card backends."""
    from yggdrasim_common.card_backend import is_simulated_card_backend

    _reap_idle_card_sessions()
    if is_simulated_card_backend():
        # The SIM backend answers every connection from the simulated card,
        # whatever reader it names, so a PC/SC or remote row would be the
        # simulator under another reader's name.
        return ReadersResponse(
            backend="sim",
            readers=[_simulated_reader_row(_session_atr_by_reader_name())],
            note="card backend is SIM -- reader-backed surfaces use the simulated card.",
        )
    plugin_row = _plugin_backend_reader_row(_session_atr_by_reader_name())
    if plugin_row is not None:
        # A plugin's backend is one card behind one reader name, as the SIM backend is.
        from yggdrasim_common.card_backend import get_card_backend

        backend_name = get_card_backend()
        return ReadersResponse(
            backend=backend_name,
            readers=[plugin_row],
            note=f"card backend is {backend_name} -- reader-backed surfaces use its card.",
        )
    remote_row = None if _should_suppress_remote_rows_for_stubbed_pcsc() else _probe_remote_bridge_reader()
    session_atrs = _session_atr_by_reader_name()
    # Registered remote readers do not depend on PC/SC, so they are listed
    # even when the local enumeration is missing or failing.
    registered_remote_rows = _registered_remote_reader_rows(session_atrs)

    try:
        from smartcard.System import readers as list_pcsc_readers
    except ImportError:
        rows: list[ReaderInfo] = []
        if remote_row is not None:
            rows.append(remote_row)
        rows.extend(registered_remote_rows)
        if len(rows) > 0:
            return ReadersResponse(
                backend="remote-only",
                readers=rows,
                note="pyscard not installed locally -- only the configured remote card bridge is available.",
            )
        return ReadersResponse(
            backend="missing",
            readers=[],
            note="pyscard is not installed -- install it with `pip install pyscard` to enumerate PC/SC readers.",
        )

    try:
        reader_list = list_pcsc_readers()
    except Exception as error:  # pyscard raises SmartcardException on PCSC daemon issues
        rows = []
        if remote_row is not None:
            rows.append(remote_row)
        rows.extend(registered_remote_rows)
        return ReadersResponse(
            backend="error" if remote_row is None else "remote-only",
            readers=rows,
            note=f"PC/SC enumeration failed: {error}",
        )

    leases = _local_bridge_card_leases()
    rows: list[ReaderInfo] = []
    for reader in reader_list:
        cached_atr = session_atrs.get(str(reader), "")
        info = _probe_reader(reader, cached_atr=cached_atr)
        if cached_atr and len(info.atr_hex.strip()) == 0:
            _close_scp03_sessions_for_reader_name(str(reader))
        holder = leases.get(str(reader), "")
        if len(holder) > 0:
            info.leased_by = holder
        rows.append(info)

    local_names = [str(reader) for reader in reader_list]
    remote_duplicate = _remote_row_duplicates_local_reader(remote_row, local_names)

    if remote_row is not None and not remote_duplicate:
        rows.append(remote_row)

    local_count = len(rows) - (1 if remote_row is not None and not remote_duplicate else 0)
    listed_names = {row.name for row in rows}
    rows.extend(row for row in registered_remote_rows if row.name not in listed_names)
    if remote_row is not None and not remote_duplicate:
        note = f"found {local_count} local reader(s) + 1 remote bridge."
    elif remote_duplicate:
        note = f"found {local_count} local reader(s); remote bridge maps to an existing reader."
    else:
        note = "found " + str(local_count) + " reader(s)."
    if local_count == 0 and remote_row is None:
        note = "no readers detected -- check USB connection and pcscd service."
    return ReadersResponse(backend="pyscard", readers=rows, note=note)


class AtrProbeRequest(BaseModel):
    reader: str


@router.post("/api/live/atr", response_model=ReaderInfo)
def probe_single_atr(body: AtrProbeRequest) -> ReaderInfo:
    """Connect to one reader, read the ATR, and return a JSON summary."""
    from yggdrasim_common.card_backend import is_simulated_reader_name

    needle = body.reader.strip()
    if is_simulated_reader_name(needle):
        return _simulated_reader_row(_session_atr_by_reader_name())
    from yggdrasim_common.card_backend import is_virtual_reader_name

    if is_virtual_reader_name(needle):
        plugin_row = _plugin_backend_reader_row(_session_atr_by_reader_name())
        if plugin_row is not None:
            return plugin_row
    try:
        from smartcard.System import readers as list_pcsc_readers
    except ImportError:
        raise HTTPException(status_code=503, detail="pyscard not installed.")

    if len(needle) == 0:
        raise HTTPException(status_code=400, detail="reader name is required.")

    reader_list = list_pcsc_readers()
    for reader in reader_list:
        if str(reader) == needle:
            session_atrs = _session_atr_by_reader_name()
            cached_atr = session_atrs.get(str(reader), "")
            info = _probe_reader(reader, cached_atr=cached_atr)
            if cached_atr and len(info.atr_hex.strip()) == 0:
                _close_scp03_sessions_for_reader_name(str(reader))
            return info
    raise HTTPException(status_code=404, detail=f"reader not found: {needle}")


# --- eSIM Ports of a reader's card (the port strip) -----------------------


def _atr_hex_for_ports(reader_name: str) -> str:
    """The reader's ATR as the reader bar takes it (``/api/live/atr``): no APDU is sent."""
    try:
        return probe_single_atr(AtrProbeRequest(reader=reader_name)).atr_hex
    except HTTPException as missing:
        if missing.status_code != 404:
            raise
    for row in _registered_remote_reader_rows(_session_atr_by_reader_name()):
        if row.name == reader_name:
            return row.atr_hex
    raise HTTPException(status_code=404, detail=f"reader not found: {reader_name}")


@router.get("/api/live/ports")
def list_esim_ports(reader: str) -> dict[str, Any]:
    """The eSIM Ports of the card in ``reader`` (SGP.22 v3.1 clause 2.12), for the port strip.

    With a card session open in this process the answer is the session's: the LSI
    configuration agreed by MANAGE LSI (ETSI TS 102 221 v18.4 clause 11.1.25) and the
    ports opened. Without one it is the ATR's alone (Table 6.7): "none" or "offered",
    and no ports. This route never begins a card session; ``POST /api/live/ports/open``
    does, on the operator's act.
    """
    from yggdrasim_common.gui_server import esim_binding

    name = str(reader or "").strip()
    if len(name) == 0:
        raise HTTPException(status_code=400, detail="reader name is required.")
    esim_binding.prune_closed_card_sessions()
    esim_binding.adopt_open_card_sessions()
    card_session = esim_binding.open_card_session_for(name)
    if card_session is not None and card_session.begun:
        return esim_binding.ports_from_session(card_session, name)
    return esim_binding.ports_from_atr(name, _atr_hex_for_ports(name))


class PortsOpenRequest(BaseModel):
    reader: str
    # A pre-agreed LSI configuration ("A1:3"), for a reader that cannot
    # indicate LSIs (TS 102 221 v18.4 clause 7.5); empty sends configure LSIs.
    preagreed: str = ""


@router.post("/api/live/ports/open")
def open_esim_ports(body: PortsOpenRequest) -> dict[str, Any]:
    """Begin the card session of ``reader``'s card (the strip's "Open ports"), and answer as the GET does.

    The reader is claimed for the configure LSIs exchange, as an action claims it.
    A single-interface card gets no card session and the answer says why.
    """
    from yggdrasim_common import reader_claims
    from yggdrasim_common.esim_ports import EsimPortError
    from yggdrasim_common.gui_server import esim_binding

    name = str(body.reader or "").strip()
    if len(name) == 0:
        raise HTTPException(status_code=400, detail="reader name is required.")
    key = reader_claims.reader_key(name)
    try:
        token = reader_claims.claim(key, "eSIM card session: open ports")
    except reader_claims.ReaderBusyError as busy:
        raise HTTPException(status_code=409, detail=str(busy))
    try:
        _card_session, answer = esim_binding.begin_card_session(name, preagreed=body.preagreed)
    except (EsimPortError, RuntimeError, ValueError) as refused:
        raise HTTPException(status_code=409, detail=str(refused))
    finally:
        reader_claims.release(key, token)
    return answer


def _probe_reader(reader: Any, *, cached_atr: str = "") -> ReaderInfo:
    """Non-destructively probe a PC/SC reader for its card's ATR.

    Two critical non-obvious behaviours:

    * **Cached ATR is a fallback, not presence proof** -- if
      ``cached_atr`` is non-empty (populated from a live scp03
      session's metadata in the caller), we still validate the reader.
      Otherwise a removed card can stay green forever in the top bar.
      The cache is only reused for non-presence probe errors.

    * **``SCARD_LEAVE_CARD`` on disconnect** -- pyscard's
      ``CardConnection.connect()`` defaults ``disposition`` to
      ``SCARD_UNPOWER_CARD``, which is what ``disconnect()`` passes
      to ``SCardDisconnect``. On ``SCARD_SHARE_SHARED`` setups that
      unpower propagates to the card regardless of other handles --
      the card cold-resets between GUI polls. The explicit
      ``disposition=SCARD_LEAVE_CARD`` keeps the card powered up so
      the primary scan session's APDU state (selected DF, secure
      channel, etc.) survives the 5 s poll.

    Returns a descriptive status on error rather than raising, so the
    reader table can still list offline / empty readers.
    """
    name = str(reader)
    # Lazy-import the PC/SC constant so this module stays importable
    # in environments without pyscard (tests, headless sandboxes).
    leave_card = 0  # SCARD_LEAVE_CARD -- numeric default, overridden below
    try:
        from smartcard.scard import SCARD_LEAVE_CARD as _SCARD_LEAVE_CARD
        leave_card = _SCARD_LEAVE_CARD
    except Exception:  # noqa: BLE001
        pass
    connection = None
    try:
        connection = reader.createConnection()
        # pyscard's connect() accepts ``disposition`` as a keyword
        # and stashes it on the instance; disconnect() reads it back
        # when issuing SCardDisconnect. Passing it here is the
        # low-friction way to avoid monkey-patching ``connection.disposition``
        # after the fact.
        try:
            connection.connect(disposition=leave_card)
        except TypeError:
            # Older pyscard releases don't expose ``disposition`` as a
            # kwarg. Fall back to the default connect, then tweak the
            # instance attribute before disconnect.
            connection.connect()
            try:
                connection.disposition = leave_card
            except Exception:  # noqa: BLE001
                pass
        atr = connection.getATR() or []
        atr_hex = "".join("{:02X}".format(int(byte)) for byte in atr)
        return ReaderInfo(name=name, atr_hex=atr_hex, status="card present")
    except Exception as error:
        if cached_atr and not _is_no_card_probe_error(error):
            return ReaderInfo(
                name=name,
                atr_hex=cached_atr,
                status=f"card present (cached; probe error: {error})",
            )
        return ReaderInfo(name=name, atr_hex="", status=f"no card or error: {error}")
    finally:
        if connection is not None:
            try:
                connection.disconnect()
            except Exception:
                pass


# --- download-profile flow (WebSocket) ---------------------------------


@dataclass
class FlowContext:
    reader: str
    activation_code: str
    confirmation_code: str = ""
    dry_run: bool = False
    cancel_event: threading.Event = field(default_factory=threading.Event)


def _extract_token(websocket: WebSocket) -> str:
    return websocket_bearer(websocket)


def _expected_token(websocket: WebSocket) -> str:
    raw_token = getattr(websocket.app.state, "gui_token", None)
    if isinstance(raw_token, str) and raw_token:
        return raw_token
    return ""


@router.websocket("/api/flows/download-profile")
async def download_profile_flow(websocket: WebSocket) -> None:
    """Trigger a profile-download flow for the specified EID/reader and stream progress events."""
    expected = _expected_token(websocket)
    provided = _extract_token(websocket)
    if len(expected) == 0 or not compare_tokens(expected, provided):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="auth")
        return

    await websocket.accept(subprotocol=websocket_accept_protocol(websocket))
    _LOGGER.info("gui.flow.opened kind=download-profile token=%s", token_id(provided))

    event_queue: asyncio.Queue = asyncio.Queue(maxsize=_FLOW_QUEUE_CAP)
    loop = asyncio.get_running_loop()

    async def _emit(level: str, message: str, **extra: Any) -> None:
        event = {"level": level, "message": message, **extra}
        try:
            event_queue.put_nowait(event)
        except asyncio.QueueFull:
            # Drop the oldest event rather than blocking the flow on a client
            # that stopped reading; the newest tail is the useful part.
            try:
                event_queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
            try:
                event_queue.put_nowait(event)
            except asyncio.QueueFull:
                pass

    await _emit("info", "waiting for start payload...")

    # Wait for start payload.
    try:
        first = await websocket.receive_text()
    except WebSocketDisconnect:
        return
    try:
        start_msg = json.loads(first)
    except json.JSONDecodeError as error:
        await websocket.send_text(json.dumps({"level": "error", "message": f"bad payload: {error}"}))
        await websocket.close()
        return
    if str(start_msg.get("type") or "") != "start":
        await websocket.send_text(json.dumps({"level": "error", "message": "first frame must have type=start"}))
        await websocket.close()
        return

    ctx = FlowContext(
        reader=str(start_msg.get("reader") or ""),
        activation_code=str(start_msg.get("activation_code") or ""),
        confirmation_code=str(start_msg.get("confirmation_code") or ""),
        dry_run=bool(start_msg.get("dry_run") or False),
    )
    if len(ctx.reader) == 0 or len(ctx.activation_code) == 0:
        await websocket.send_text(
            json.dumps({"level": "error", "message": "reader and activation_code are required."})
        )
        await websocket.close()
        return

    # Spawn the orchestrator on a thread and bridge its stdout to the WS.
    worker = threading.Thread(
        target=_run_flow_worker,
        args=(ctx, loop, event_queue),
        name="yggdrasim-gui-download-flow",
        daemon=True,
    )
    worker.start()

    # Concurrent: forward event_queue to the WS, and listen for cancel messages.
    async def _forward_events() -> None:
        while True:
            event = await event_queue.get()
            if event is None:
                return
            try:
                await websocket.send_text(json.dumps(event))
            except Exception:
                return

    forward_task = asyncio.create_task(_forward_events())

    try:
        while worker.is_alive():
            try:
                message = await asyncio.wait_for(websocket.receive_text(), timeout=0.5)
            except asyncio.TimeoutError:
                continue
            except WebSocketDisconnect:
                ctx.cancel_event.set()
                break
            try:
                payload = json.loads(message)
            except json.JSONDecodeError:
                continue
            if str(payload.get("type") or "") == "cancel":
                ctx.cancel_event.set()
                await _emit("warn", "cancel requested -- orchestrator will stop at next phase boundary.")
    finally:
        # Let the worker finish emitting its final events, then close.
        worker.join(timeout=2.0)
        await event_queue.put(None)
        try:
            await forward_task
        except Exception:
            pass
        try:
            await websocket.close()
        except Exception:
            pass
        _LOGGER.info("gui.flow.closed kind=download-profile")


def _run_flow_worker(ctx: FlowContext, loop: asyncio.AbstractEventLoop, event_queue: asyncio.Queue) -> None:
    """Body of the background thread.

    Tees stdout/stderr into the WS, parses the activation code, and
    launches the SGP.22 orchestrator. Every emitted line is wrapped in
    a JSON event so the frontend can style levels.
    """

    def _post(level: str, message: str, **extra: Any) -> None:
        # Thread-safe scheduling back onto the asyncio loop.
        asyncio.run_coroutine_threadsafe(
            event_queue.put({"level": level, "message": message, **extra}),
            loop,
        )

    try:
        smdp, matching_id = _parse_activation_code(ctx.activation_code)
    except ValueError as error:
        _post("error", f"activation-code parse failed: {error}")
        _post("done", "flow aborted.")
        return

    _post("info", f"SM-DP+ address: {smdp}")
    _post("info", f"matching id:    {matching_id or '(auto)'}")
    _post("info", f"reader:         {ctx.reader}")
    if ctx.dry_run:
        _post("info", "dry-run: skipping GetBoundProfilePackage + install.")

    # The download holds its reader for as long as this thread runs, which
    # can be past the socket closing on a cancel (yggdrasim_common.reader_claims).
    from yggdrasim_common import reader_claims

    claim_key = reader_claims.reader_key(ctx.reader)
    try:
        claim_token = reader_claims.claim(claim_key, "Profile download", long_running=True)
    except reader_claims.ReaderBusyError as busy:
        _post("error", str(busy))
        _post("done", "flow aborted.")
        return

    try:
        _post("info", "connecting to reader...")
        reader_index = _resolve_reader_index(ctx.reader)

        # Use the SCP11 live PC/SC channel directly: it implements the
        # orchestrator-facing ``send(bytes, log_name) → bytes`` interface
        # and handles 61/6C retries. ``dataclasses.replace`` gives us a
        # cfg copy with the reader override so we don't touch the
        # frozen default singleton.
        from dataclasses import replace
        from SCP11.live.config import SGPConfig
        from SCP11.live.transport import PcscApduChannel
        from yggdrasim_common.gui_server.live_trace import configure_channel_trace

        cfg = replace(SGPConfig(), READER_INDEX=int(reader_index))
        apdu_channel = configure_channel_trace(
            PcscApduChannel(reader_index=int(reader_index), quiet_apdu_logging=True)
        )
        _post("info", "card connected; ATR capture complete.")

        if ctx.dry_run:
            try:
                apdu_channel._conn.disconnect()
            except Exception:
                pass
            _post("done", "dry-run success -- card reachable, flow not executed.")
            return

        _post("info", "loading SCP11 live orchestrator...")
        from SCP11.live.orchestrator import SGP22Orchestrator

        _post("info", "orchestrator ready; launching run_flow()")

        # Tee stdout/stderr into the event queue so the orchestrator's
        # native progress prints reach the GUI without invasive changes.
        capture = _CapturingStream(post=_post)
        with contextlib.redirect_stdout(capture), contextlib.redirect_stderr(capture):
            orchestrator = SGP22Orchestrator(cfg=cfg, apdu_channel=apdu_channel)
            if ctx.cancel_event.is_set():
                _post("warn", "cancelled before run_flow could start.")
            else:
                orchestrator.run_flow(matching_id=matching_id, smdp_address=smdp)

        try:
            apdu_channel._conn.disconnect()
        except Exception:
            pass

        _post("done", "run_flow completed.")
    except Exception as error:
        _post("error", f"{type(error).__name__}: {error}")
        _post("error", traceback.format_exc())
        _post("done", "flow aborted.")
    finally:
        reader_claims.release(claim_key, claim_token)


def _parse_activation_code(code: str) -> tuple[str, str]:
    """Split an SGP.22 activation code into ``(smdp_address, matching_id)``.

    Accepted shapes:

    * ``LPA:1$smdp.example.com$MATCHING`` (standard)
    * ``smdp.example.com$MATCHING`` (CLI-friendly shorthand)
    * bare ``smdp.example.com`` → empty matching id
    """
    text = (code or "").strip()
    if text.startswith("LPA:1$"):
        text = text[len("LPA:1$"):]
    parts = text.split("$")
    if len(parts) == 1:
        smdp = parts[0].strip()
        matching = ""
    else:
        smdp = parts[0].strip()
        matching = parts[1].strip() if len(parts) > 1 else ""
    if len(smdp) == 0:
        raise ValueError("SM-DP+ address is empty.")
    return smdp, matching


def _resolve_reader_index(reader_name: str) -> int:
    try:
        from smartcard.System import readers as list_pcsc_readers
    except ImportError as error:
        raise RuntimeError("pyscard not available") from error
    for idx, reader in enumerate(list_pcsc_readers()):
        if str(reader) == reader_name:
            return idx
    raise RuntimeError(f"reader not found: {reader_name}")


class _CapturingStream(io.TextIOBase):
    """Line-oriented ``io.TextIOBase`` proxy -- every newline-terminated
    chunk becomes a single WS event. Partial lines are buffered until
    the next ``\n`` so we don't flood the socket with per-character
    frames when the orchestrator uses ``\r`` to redraw progress bars.
    """

    def __init__(self, post) -> None:  # type: ignore[no-untyped-def]
        super().__init__()
        self._post = post
        self._buffer = ""

    def write(self, data: str) -> int:
        """Serialise and stream a live-session event to the WebSocket client."""
        self._buffer += data
        while "\n" in self._buffer:
            line, _, rest = self._buffer.partition("\n")
            self._buffer = rest
            if len(line) == 0:
                continue
            level = _infer_level(line)
            self._post(level, line)
        return len(data)

    def flush(self) -> None:
        if len(self._buffer) > 0:
            level = _infer_level(self._buffer)
            self._post(level, self._buffer)
            self._buffer = ""


def _infer_level(line: str) -> str:
    lowered = line.lower()
    if "[-]" in line or "error" in lowered or "failed" in lowered:
        return "error"
    if "warn" in lowered or "!" in line[:5]:
        return "warn"
    if "ok" in lowered or "[+]" in line or "✓" in line:
        return "info"
    return "info"
