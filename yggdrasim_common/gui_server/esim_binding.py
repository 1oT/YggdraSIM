# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""The GUI's side of a card with eSIM Ports: the port strip, port-bound actions, the card session.

A card whose ATR offers logical secure element interfaces (LSIs, ETSI TS 102 221 v18.4
clause 7.5 and Table 6.7) can be driven on several eSIM Ports at once (SGP.22 v3.1
clause 2.12). ``yggdrasim_common.esim_ports`` owns the card session; this module is what
the GUI process adds around it:

* the card session in the session store as kind ``esim-card``, with its own ceiling (the
  number of readers) and protected from the idle reaper while an SCP03 session works on
  one of its ports;
* the port strip's answer (``GET /api/live/ports``), from the card session when there is
  one and from the ATR alone when there is none, never beginning one;
* the port a card action runs on: the page sends the active tab as ``esim_port``, the
  route binds it for the run (``ACTION_ESIM_PORT``) and claims ``reader#P<n>``.
"""

from __future__ import annotations

import contextvars
import logging
from typing import Any, Final, Optional

_LOGGER = logging.getLogger("yggdrasim.gui.esim")

ESIM_CARD_SESSION_KIND: Final[str] = "esim-card"
# The key the page sends with a card action's inputs: the active port tab.
ESIM_PORT_INPUT: Final[str] = "esim_port"

try:  # One variable for the whole process once yggdrasim_common.esim_ports carries it.
    from yggdrasim_common.esim_ports import ACTION_ESIM_PORT  # type: ignore[attr-defined]
except ImportError:
    ACTION_ESIM_PORT: contextvars.ContextVar = contextvars.ContextVar(  # type: ignore[no-redef]
        "yggdrasim_gui_action_esim_port", default=None
    )


def action_esim_port() -> int | str | None:
    """The port the running GUI action is bound to: a number, "isdr", or None (today's connection)."""
    return ACTION_ESIM_PORT.get()


# ----------------------------------------------------------------------
# Which port an action runs on
# ----------------------------------------------------------------------


def resolve_action_port(spec: Any, coerced: dict[str, Any], raw_inputs: dict[str, Any]) -> int | str | None:
    """The port a card action runs on, from its own ``esim_port`` field or the page's tab.

    An action of scope ``isdr`` runs on the ISD-R whatever port tab is active (the
    ISD-R view finds its port: SGP.22 v3.1 clause 2.12). An action of scope ``port``
    given the ISD-R tab is refused: it works on one port's own file system or
    applications. No port is today's connection.
    """
    from yggdrasim_common.esim_ports import ISDR_PORT, parse_esim_port
    from yggdrasim_common.gui_server.actions.registry import (
        SCOPE_ISDR,
        action_scope,
        is_card_action,
    )

    declared = None
    for field in getattr(spec, "inputs", ()):
        if getattr(field, "kind", "") == "esim_port":
            declared = coerced.get(field.name)
            break
    if declared is None:
        if is_card_action(spec) is False:
            return None
        declared = parse_esim_port((raw_inputs or {}).get(ESIM_PORT_INPUT))
    if declared is None:
        return None
    if action_scope(spec) == SCOPE_ISDR:
        return ISDR_PORT
    if declared == ISDR_PORT:
        raise ValueError(
            f"{spec.id} works on one eSIM Port; pick a port tab, not the ISD-R tab "
            "(SGP.22 v3.1 clause 2.12)."
        )
    return declared


# ----------------------------------------------------------------------
# The card session in the session store
# ----------------------------------------------------------------------


class EsimCardHandle:
    """The session store's handle on a card session: what it holds and when it is protected."""

    def __init__(self, card_session: Any) -> None:
        self.card_session = card_session
        self.reader = str(getattr(card_session, "reader", "") or "")

    def auto_close_protected(self) -> bool:
        """True while an SCP03 session works on one of this card's ports (a port view is open).

        Asked by the store with its own lock held, so it reads the store's entries
        without taking that lock (``port_view_sessions`` would wait on it for ever).
        """
        from yggdrasim_common.gui_server.sessions import get_manager

        entries = get_manager()._sessions  # noqa: SLF001 -- the store's lock is held by the caller
        for _attempt in range(3):
            try:
                peers = tuple(entries.values())
                break
            except RuntimeError:  # changed size under the copy: copy again
                continue
        else:
            return True
        return any(_is_port_view_of(peer.kind, peer.metadata, self.reader) for peer in peers)


def _is_port_view_of(kind: str, metadata: dict[str, Any], reader: str) -> bool:
    if kind == ESIM_CARD_SESSION_KIND:
        return False
    if (metadata or {}).get("esim_port") is None:
        return False
    return _same_reader(str(metadata.get("esim_reader") or metadata.get("reader_name") or ""), reader)


def port_view_sessions(reader: str) -> list[dict[str, Any]]:
    """The store's sessions that hold a port view of *reader*'s card session."""
    from yggdrasim_common.gui_server.sessions import get_manager

    return [
        entry
        for entry in get_manager().list()
        if _is_port_view_of(str(entry.get("kind") or ""), entry.get("metadata") or {}, reader)
    ]


def _same_reader(left: str, right: str) -> bool:
    if left == right:
        return True
    try:
        from yggdrasim_common.card_backend import esim_session_key

        return esim_session_key(reader_name=left) == esim_session_key(reader_name=right)
    except Exception:  # noqa: BLE001 -- a name that cannot be resolved matches only itself
        return False


def reader_count() -> int:
    """How many readers this process can reach: the ceiling of ``esim-card`` sessions."""
    from yggdrasim_common.card_backend import virtual_reader_name

    if len(virtual_reader_name()) > 0:
        return 1
    try:
        from smartcard.System import readers as list_pcsc_readers

        count = len(list(list_pcsc_readers() or []))
    except Exception:  # noqa: BLE001 -- without PC/SC the ceiling is one card
        count = 0
    try:
        from yggdrasim_common.remote_readers import list_remote_readers

        count += len(list(list_remote_readers() or []))
    except Exception:  # noqa: BLE001 -- no Remote Lab bindings
        pass
    return max(1, count)


def store_entry_for(card_session: Any) -> Optional[Any]:
    """The store's ``esim-card`` session holding *card_session*, or None."""
    from yggdrasim_common.gui_server.sessions import get_manager

    manager = get_manager()
    for entry in manager.list():
        if entry.get("kind") != ESIM_CARD_SESSION_KIND:
            continue
        try:
            stored = manager.get(str(entry.get("id")))
        except KeyError:
            continue
        handle = stored.handle
        if isinstance(handle, EsimCardHandle) and handle.card_session is card_session:
            return stored
    return None


def prune_closed_card_sessions() -> int:
    """Drop the store's ``esim-card`` entries whose card session ended elsewhere (a shell, a reset)."""
    from yggdrasim_common.gui_server.sessions import get_manager

    manager = get_manager()
    dropped = 0
    for entry in manager.list():
        if entry.get("kind") != ESIM_CARD_SESSION_KIND:
            continue
        session_id = str(entry.get("id"))
        try:
            stored = manager.get(session_id)
        except KeyError:
            continue
        handle = stored.handle
        if isinstance(handle, EsimCardHandle) and bool(getattr(handle.card_session, "closed", False)):
            manager.close(session_id)
            dropped += 1
    return dropped


def register_card_session(card_session: Any) -> Any:
    """Put *card_session* in the session store as kind ``esim-card`` (once) and return the entry.

    Its ceiling is the number of readers and it stays out of the shared pool; the
    store's close (idle, or the operator's) closes the card session, which gives the
    reader back.
    """
    from yggdrasim_common.gui_server.sessions import get_manager

    prune_closed_card_sessions()
    existing = store_entry_for(card_session)
    if existing is not None:
        existing.touch()
        return existing
    handle = EsimCardHandle(card_session)
    return get_manager().open(
        kind=ESIM_CARD_SESSION_KIND,
        handle=handle,
        close=card_session.close,
        max_of_kind=reader_count(),
        metadata={"esim_reader": handle.reader},
    )


def adopt_open_card_sessions() -> int:
    """Register every card session this process has begun (an action on a port begins one)."""
    from yggdrasim_common.esim_ports import esim_card_sessions

    adopted = 0
    for card_session in esim_card_sessions().values():
        if bool(getattr(card_session, "closed", False)):
            continue
        if store_entry_for(card_session) is None:
            try:
                register_card_session(card_session)
                adopted += 1
            except Exception as refused:  # noqa: BLE001 -- an action's answer must not depend on this
                _LOGGER.warning("esim-card session not registered for %s: %s", card_session.reader, refused)
    return adopted


# ----------------------------------------------------------------------
# The port strip's answer
# ----------------------------------------------------------------------


def single_interface_reason(reader: str) -> str:
    return (
        f"{reader}: the card's ATR offers no LSIs (TS 102 221 v18.4 Table 6.7); "
        "it is a single-interface card"
    )


def ports_from_atr(reader: str, atr_hex: str) -> dict[str, Any]:
    """The strip's answer from an ATR alone: "none" or "offered", no ports, no APDU sent."""
    from SCP03.transport.card import atr_lsi_supported

    text = "".join(str(atr_hex or "").split())
    try:
        atr = bytes.fromhex(text)
    except ValueError:
        atr = b""
    if len(atr) == 0:
        status, reason = "none", f"{reader}: no card (no ATR)"
    elif atr_lsi_supported(atr):
        status, reason = "offered", ""
    else:
        status, reason = "none", single_interface_reason(reader)
    return {
        "reader": reader,
        "lsi": status,
        "reason": reason,
        "mode": "",
        "highest_lsi": 0,
        "enabled_max": 0,
        "isdr": {"command_port": 0},
        "ports": [],
        "session": False,
    }


def ports_from_session(card_session: Any, reader: str) -> dict[str, Any]:
    """The strip's answer from an open card session (``EsimCardSession.status``)."""
    payload = dict(card_session.status())
    payload["reader"] = reader
    payload.setdefault("isdr", {"command_port": 0})
    payload.setdefault("ports", [])
    payload["session"] = True
    return payload


def open_card_session_for(reader: str) -> Any:
    """The card session open for *reader* in this process, or None. Never begins one."""
    from yggdrasim_common.card_backend import esim_session_for

    return esim_session_for(reader_name=reader)


def begin_card_session(reader: str, *, preagreed: str = "") -> tuple[Any, dict[str, Any]]:
    """Begin (or find) the card session of *reader*'s card: the page's "Open ports".

    Returns ``(card_session or None, strip answer)``. A single-interface card gets no
    card session: its answer says so and the connection taken to read the ATR is put down.
    """
    from yggdrasim_common import card_backend
    from yggdrasim_common.esim_ports import ISDR_PORT

    existing = open_card_session_for(reader)
    if existing is not None:
        existing.ensure_begun()
        register_card_session(existing)
        return existing, ports_from_session(existing, reader)
    connection = card_backend.create_card_connection(
        reader_name=reader, esim_port=ISDR_PORT, esim_preagreed=preagreed
    )
    card_session = getattr(connection, "esim_session", None) or open_card_session_for(reader)
    if card_session is None:
        try:
            atr_hex = bytes(connection.getATR() or b"").hex().upper()
        finally:
            try:
                connection.disconnect()
            except Exception:  # noqa: BLE001 -- the answer is what matters
                pass
        return None, ports_from_atr(reader, atr_hex)
    register_card_session(card_session)
    return card_session, ports_from_session(card_session, reader)
