# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""SCP03 Command Center actions.

Registers two actions:

* ``scp03.scan`` -- connects to the first (or nominated) PC/SC reader,
  runs the live file-system scan, and returns a structured tree plus a
  ``session_id`` the GUI can reuse for follow-up calls. The underlying
  ``CardTransporter`` is parked in the session manager; it stays open
  until the GUI closes it or the idle reaper fires.
* ``scp03.read_selected`` -- given a ``session_id`` from the scan and a
  file path (``MF/ADF_USIM/EF_IMSI`` or a scan-cache index like ``"12"``),
  selects that file, returns the parsed FCP, and reads the full body:
  READ BINARY for transparent files (with ContentDecoder) or every
  record of a linear-fixed / cyclic file (each with hex + decoded).

Both dispatchers are synchronous; they run inside the FastAPI threadpool
and take ~1-2 s on real hardware. Longer flows (OTA, download-profile)
use the streaming path instead.
"""

from __future__ import annotations

import contextlib
import io
import logging
import os
from typing import Any

from yggdrasim_common.apdu_chunking import get_response_cla
from yggdrasim_common.command_log import log_flag_present

from .registry import ActionContext, ActionField, ActionSpec, get_registry


_LOGGER = logging.getLogger("yggdrasim.gui.actions.scp03")


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------


# Well-known prefix for error strings that the GUI treats specially --
# mainly "there is no card in the reader, don't launch the expensive
# recover-session loop, just tell the operator". We piggy-back on the
# existing ``ok=false`` error channel because the ActionRegistry route
# already routes any dispatcher exception into ``{ok:false, error:str}``.
# Keeping the sentinel in one place avoids scattering magic strings.
NO_CARD_ERROR_PREFIX = "no_card:"
SESSION_GONE_ERROR_PREFIX = "session_gone:"


def _is_no_card_error(error: BaseException) -> bool:
    """Return True for PC/SC errors that mean "card removed / absent".

    The user-visible symptoms are the same for several exception types
    (``NoCardException``, ``CardConnectionException`` with ``0x8010000C``
    as the hresult, ``SmartcardException`` with "Unable to connect" from
    certain pcscd versions). We match on ``type(error).__name__`` rather
    than ``isinstance`` so this function stays import-safe even on boxes
    where pyscard isn't installed (e.g. CI sandbox).
    """
    name = type(error).__name__
    if name in ("NoCardException",):
        return True
    # Some pyscard layers wrap the 0x8010000C hresult in a generic
    # CardConnectionException. The surest test is the error string,
    # since the hresult attribute isn't always populated.
    text = str(error) or ""
    if "No smart card" in text:
        return True
    if "0x8010000C" in text.upper() or "0X8010000C" in text.upper():
        return True
    return False


def _resolve_reader_binding(reader_name: str) -> tuple[int, str]:
    """Map an optional reader name to ``(reader_index, canonical_name)``.

    A registered remote reader resolves before the PC/SC enumeration is
    consulted: it has no ordinal there, and every scan, open and rescan
    re-resolves the name, so the lookup has to answer the same way each
    time for the session to stay bound. While the SIM backend or a plugin's
    card backend is selected, its reader (or no name) binds to that card
    under the backend's reader name, not the first PC/SC reader's.
    """
    from yggdrasim_common.card_backend import (
        is_virtual_card_backend,
        is_virtual_reader_name,
        virtual_reader_name,
    )
    from yggdrasim_common.remote_readers import (
        REMOTE_READER_INDEX,
        lookup_remote_reader,
    )

    cleaned = str(reader_name or "").strip()
    if is_virtual_reader_name(cleaned) or (len(cleaned) == 0 and is_virtual_card_backend()):
        return 0, virtual_reader_name()
    remote_binding = lookup_remote_reader(cleaned)
    if remote_binding is not None:
        return REMOTE_READER_INDEX, remote_binding.name
    if len(cleaned) == 0:
        try:
            from smartcard.System import readers as list_pcsc_readers
        except ImportError:
            return 0, ""
        try:
            reader_list = list(list_pcsc_readers() or [])
        except Exception:  # noqa: BLE001 -- scan/open will surface PC/SC faults.
            return 0, ""
        if len(reader_list) == 0:
            return 0, ""
        return 0, str(reader_list[0])
    try:
        from smartcard.System import readers as list_pcsc_readers
    except ImportError as error:
        raise RuntimeError("pyscard is not installed -- cannot pick reader by name.") from error
    for idx, reader in enumerate(list_pcsc_readers() or []):
        if str(reader) == cleaned:
            return idx, str(reader)
    raise RuntimeError(f"reader not found: {cleaned!r}")


def _resolve_reader_index(reader_name: str) -> int:
    """Map an optional reader name back to a ``reader_index``."""
    reader_index, _reader_name = _resolve_reader_binding(reader_name)
    return reader_index


def _open_card_transporter(reader_index: int, reader_name: str = "") -> Any:
    """Construct a ``CardTransporter`` using the chosen reader binding.

    ``CardTransporter.connect()`` hardcodes index 0 today; we side-step
    that by opening the raw PC/SC connection ourselves (respecting
    ``YGGDRASIM_CARD_*`` backend flags), then handing it to the transporter.
    *reader_name* carries the binding for a remote reader, which has no
    PC/SC ordinal for *reader_index* to express.
    """
    from yggdrasim_common import card_backend
    from SCP03.transport.card import CardTransporter

    # CardTransporter.__init__ eagerly calls connect(); we monkey-patch
    # our already-chosen connection in so its hardcoded index-0 doesn't
    # steal the wrong reader. This is the minimal surgical approach.
    from yggdrasim_common.gui_server.esim_binding import action_esim_port

    # The port tab the page ran this from (an eSIM Port of a card session), or
    # None for today's connection.
    esim_port = action_esim_port()
    port_kwargs = {} if esim_port is None else {"esim_port": esim_port}
    connection = card_backend.create_card_connection(
        reader_index=reader_index,
        reader_name=reader_name,
        **port_kwargs,
    )
    transporter = CardTransporter.__new__(CardTransporter)
    from SCP03.crypto.session import Scp03Session

    transporter.connection = connection
    transporter.session = Scp03Session({"kenc": b"", "kmac": b"", "dek": b""})
    transporter.verbose = False
    transporter.debug = False
    return transporter


def _close_transporter(transporter: Any) -> None:
    try:
        transporter.disconnect()
    except Exception:  # noqa: BLE001 -- best-effort cleanup
        try:
            if getattr(transporter, "connection", None) is not None:
                transporter.connection.disconnect()
        except Exception:
            pass


def _get_atr_hex(transporter: Any) -> str:
    try:
        atr = transporter.get_atr_bytes()
    except Exception:  # noqa: BLE001
        return ""
    return atr.hex().upper() if atr else ""


def _scan_transporter_to_session(
    transporter: Any,
    *,
    reader_index: int,
    reader_label: str,
    close_callback: Any = None,
    metadata_extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Scan an already-connected transport and adopt it as a GUI SCP03 session."""

    from SCP03.config import Config as Scp03Config
    from SCP03.logic.fs import FileSystemController
    from yggdrasim_common.gui_server.sessions import get_manager

    close_transport = close_callback or (
        lambda active_transporter=transporter: _close_transporter(active_transporter)
    )
    try:
        Scp03Config.initialize_workspace()
        fs_controller = FileSystemController(transporter)
        stdout_sink = io.StringIO()
        with contextlib.redirect_stdout(stdout_sink):
            structured = fs_controller.scan_tree(return_tree=True)

        atr_hex = _get_atr_hex(transporter)
        metadata = {
            "reader_index": int(reader_index),
            "reader_name": str(reader_label),
            "atr_hex": atr_hex,
        }
        metadata.update(dict(metadata_extra or {}))
        from yggdrasim_common.gui_server.esim_binding import action_esim_port

        if action_esim_port() is not None:
            # A port view of the reader's card session: the claim key and the
            # port strip's protection of the card session read it.
            metadata.setdefault("esim_port", action_esim_port())

        tree_payload = structured or {"tree": [], "scan_cache": {}}
        raw_tree = tree_payload.get("tree", [])
        promoted_tree = []
        adf_roots = []
        for node in raw_tree:
            if node.get("kind") == "mf" or node.get("name", "").upper() == "MF":
                mf_node = dict(node)
                kept_children = []
                for child in list(mf_node.get("children", [])):
                    if child.get("kind") == "adf":
                        adf_roots.append(dict(child))
                    else:
                        kept_children.append(child)
                mf_node["children"] = kept_children
                promoted_tree.append(mf_node)
            else:
                promoted_tree.append(node)
        promoted_tree.extend(adf_roots)

        new_cache: dict[str, Any] = {}
        next_index = [0]

        def _walk_cache(nodes: Any) -> None:
            for node in nodes:
                next_index[0] += 1
                new_cache[str(next_index[0])] = node.get("path", "")
                if node.get("children"):
                    _walk_cache(node["children"])

        _walk_cache(promoted_tree)
        manager = get_manager()
        session = manager.open(
            kind="scp03",
            handle={"transporter": transporter, "fs": fs_controller},
            close=close_transport,
            metadata=metadata,
        )
    except Exception:
        close_transport()
        raise

    return {
        "session_id": session.id,
        "reader_index": int(reader_index),
        "reader_name": str(reader_label),
        "atr_hex": atr_hex,
        "tree": promoted_tree,
        "scan_cache": new_cache,
        "raw_trace": stdout_sink.getvalue(),
    }


def _restore_fs_root_best_effort(session_or_transporter: Any) -> dict[str, Any]:
    """Leave the card on MF (3F00) + re-sync ``fs_controller.current_fid``.

    Dispatchers that route through sgp22 land the card on ISD-R
    (``A000000559...``) or another application. If the next thing the
    operator does is a file-tree click, the FS controller's internal
    ``current_fid`` disagrees with the card's real DF -- the path-walk
    still works thanks to ``_normalise_fs_path``, but the in-memory FS
    state is stale and UI breadcrumbs drift.

    This helper selects MF via raw APDU (``00A40004023F00`` -- SELECT by
    FID 3F00, P2 = first-or-only occurrence, falling back to the
    select-by-path-from-MF form when the card is parked inside an ADF)
    and resets the FS controller's bookkeeping. Errors are swallowed because this is a
    post-op cleanup -- the caller's response has already been assembled
    and the MF-restore is a best-effort nicety, not a correctness gate.

    Accepts either a ``session`` object (we pull ``handle["transporter"]``
    / ``handle["fs"]`` from it) or a bare transporter.
    """
    result: dict[str, Any] = {"ok": False, "sw": "", "fid": ""}
    transporter = None
    fs_controller = None

    handle = getattr(session_or_transporter, "handle", None)
    if isinstance(handle, dict):
        transporter = handle.get("transporter")
        fs_controller = handle.get("fs")
    else:
        transporter = session_or_transporter

    if transporter is None:
        return result

    secure_session = getattr(transporter, "session", None)
    session_open = secure_session is not None and getattr(secure_session, "is_authenticated", False) is True

    try:
        # TS 102 221 §11.1.1: P1=00 resolves the file ID against the current
        # DF, so once the card sits inside an ADF (ADF.USIM, ISD-R, ...) the
        # MF identifier is not visible from there and the card answers 6A82.
        # P1=08 ("select by path from MF") is context independent and is what
        # actually gets us home; the by-FID form is tried first because some
        # legacy cards only implement that one.
        _data, sw1, sw2 = transporter.transmit("00A40004023F00", silent=True)
        if not (sw1 == 0x90 or sw1 == 0x61):
            # P1=00 resolves the file ID against the current DF, so a card
            # parked inside an ADF may not see MF from there (TS 102 221
            # §11.1.1). Selecting by path from MF is context independent.
            _data, sw1, sw2 = transporter.transmit("00A40804023F00", silent=True)
        if not (sw1 == 0x90 or sw1 == 0x61):
            # Some cards refuse every by-FID SELECT with 6A86 once an
            # application (ECASD / ISD-R) has been selected on the basic
            # logical channel, and no SELECT form clears it -- only a card
            # reset does. Without this the card stays unreadable for the rest
            # of the session and every file click falls into the caller's
            # reset-and-rescan recovery path.
            if session_open:
                # A card reset ends the secure session (GPC v2.3.1 clause
                # 10.2.3); the operator's session outweighs the MF restore.
                channel = getattr(secure_session, "authenticated_channel", None)
                result["sw"] = f"{sw1:02X}{sw2:02X}"
                result["skipped"] = (
                    f"secure session open on channel {0 if channel is None else int(channel)}: "
                    "no card reset to reach the MF"
                )
                return result
            result["reset"] = True
            transporter.reset()
            _data, sw1, sw2 = transporter.transmit("00A40004023F00", silent=True)
        result["sw"] = f"{sw1:02X}{sw2:02X}"
        result["ok"] = sw1 == 0x90 or sw1 == 0x61
        result["fid"] = "3F00"
    except Exception as error:  # noqa: BLE001
        result["error"] = f"{type(error).__name__}: {error}"
        return result

    if fs_controller is not None:
        try:
            fs_controller.current_fid = "3F00"
        except Exception:  # noqa: BLE001
            pass
        try:
            fs_controller.current_path_hint = "MF"
        except Exception:  # noqa: BLE001
            pass

    return result


# ----------------------------------------------------------------------
# Dispatchers
# ----------------------------------------------------------------------


def _dispatch_scan(ctx: ActionContext, *, reader: Any = None) -> dict[str, Any]:
    requested_reader_name = str(reader or "")
    reader_index, resolved_reader_name = _resolve_reader_binding(requested_reader_name)
    reader_label = resolved_reader_name or requested_reader_name or "(default)"

    # Catch the "reader exists but slot is empty" class of errors here
    # instead of letting them bubble into the FastAPI 500 path. The GUI
    # used to see a raw traceback ("NoCardException: Unable to connect"),
    # fall into recover-session + rescan, fail that too, and chew a whole
    # extra second per file click. A well-known RuntimeError is raised instead,
    # whose message the route converts into ``{ok:false, error:...}`` --
    # the frontend pattern-matches ``no_card:`` and skips recovery.
    try:
        transporter = _open_card_transporter(reader_index, resolved_reader_name)
    except Exception as error:  # noqa: BLE001
        if _is_no_card_error(error):
            raise RuntimeError(
                f"{NO_CARD_ERROR_PREFIX} no smart card inserted in reader "
                f"{reader_label!r} (hresult 0x8010000C)"
            ) from error
        raise

    # A reader that resolved through the remote-reader registry is served by a
    # Remote Lab link. Tag the session with that identity so the sessions
    # sweep, the release route and the GUI can tell it belongs to the link --
    # the link, not this session, owns the relay.
    from yggdrasim_common.remote_readers import REMOTE_READER_INDEX, lookup_remote_reader

    metadata_extra: dict[str, Any] | None = None
    remote_lab_block: dict[str, Any] | None = None
    if reader_index == REMOTE_READER_INDEX:
        binding = lookup_remote_reader(resolved_reader_name)
        if binding is not None:
            metadata_extra = binding.session_metadata()
            remote_lab_block = {
                "device_id": binding.device_id,
                "rig_id": binding.rig_id,
                "agent": binding.agent,
                "remote_session_id": binding.remote_session_id,
                "expires_at": binding.expires_at,
            }
    try:
        result = _scan_transporter_to_session(
            transporter,
            reader_index=reader_index,
            reader_label=reader_label,
            metadata_extra=metadata_extra,
        )
    except Exception as error:  # noqa: BLE001
        if _is_no_card_error(error):
            raise RuntimeError(
                f"{NO_CARD_ERROR_PREFIX} card removed during scan on reader "
                f"{reader_label!r}"
            ) from error
        raise
    if remote_lab_block is not None:
        result["remote_lab"] = remote_lab_block
    return result



def _strip_ansi(text: str) -> str:
    """Drop ANSI colour escapes we captured from stdout."""
    import re

    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def _normalise_fs_path(path: str) -> str:
    """Ensure a file-system path is rooted at MF before it hits ``select()``.

    ETSI TS 102 221 allows P1=00 (SELECT by FID) with a scope that is
    implementation-defined; many cards only resolve it against children
    of the current DF. That means a bare path like ``"EF.ICCID"`` only
    succeeds if the card happens to be sitting on MF at that instant.

    After any prior SELECT (e.g. the scan walker landed on ADF.USIM,
    or the user navigated into a DF and then clicked a top-level EF),
    a bare select call against ``EF.ICCID`` / ``EF.DIR`` / etc. fails
    with 6A82. The workaround users hit organically was "click MF,
    then click the file".

    Normalising bare, non-hex, non-indexed paths to ``MF/<name>`` routes
    the request through ``FileSystemController.select()``'s path-walk
    branch, which explicitly pre-selects MF before walking segments --
    so GUI clicks always land on the right file in one shot.

    We deliberately do **not** touch:
      * Paths that already contain ``/`` (caller is explicit about
        the absolute path; select() pre-selects MF on its own).
      * Paths starting with ``MF`` (already anchored).
      * Bare hex FIDs (``3F00``, ``2F00``, ``2FE2``) -- these are
        fine for card-internal relative selection.
      * Pure numeric indices -- those resolve via ``scan_cache``.
      * AIDs (long hex strings) -- SELECT-by-AID already walks
        from MF on the card side.
    """
    cleaned = str(path or "").strip()
    if len(cleaned) == 0:
        return cleaned
    if "/" in cleaned:
        return cleaned
    upper = cleaned.upper()
    if upper == "MF" or upper.startswith("MF"):
        return cleaned
    # Hex-only identifiers (FIDs + AIDs) -- leave alone. The card
    # resolves hex FIDs relative to the current DF, and AIDs are
    # looked up globally via SELECT-by-AID.
    is_hex = all(c in "0123456789ABCDEFabcdef" for c in cleaned)
    if is_hex:
        return cleaned
    # Pure digit strings are scan-cache indices; ``select()`` will
    # resolve them internally.
    if cleaned.isdigit():
        return cleaned
    return "MF/" + cleaned


def _dispatch_read_selected(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    path: Any = None,
) -> dict[str, Any]:
    from yggdrasim_common.gui_server.sessions import get_manager

    session_id_s = str(session_id or "").strip()
    path_s = str(path or "").strip()
    if len(session_id_s) == 0:
        raise ValueError("session_id is required (run scp03.scan first).")
    if len(path_s) == 0:
        raise ValueError("path is required.")

    manager = get_manager()
    try:
        session = manager.get(session_id_s)
    except Exception as error:  # noqa: BLE001
        # The session may have been reaped (idle timeout) or the GUI is
        # running with a stale sessionId from localStorage. Surface a
        # well-known ``session_gone:`` marker so the frontend can
        # short-circuit recovery -- there's nothing to recover to.
        raise RuntimeError(
            f"{SESSION_GONE_ERROR_PREFIX} session {session_id_s!r} not found "
            f"(may have been reaped; re-scan to open a new one)"
        ) from error
    if session.kind != "scp03":
        raise ValueError(f"session is not an scp03 session (kind={session.kind!r})")

    fs_controller = session.handle["fs"]
    transporter = session.handle["transporter"]

    # Belt-and-suspenders: the scan walker now emits fully qualified
    # "MF/..." paths, but older cached trees or a hand-typed path may
    # still arrive as a bare name like "EF.ICCID". The helper prefixes
    # "MF/" for non-slash, non-hex, non-index names so select()'s
    # path-walk branch always pre-selects MF before the leaf.
    walked_path = _normalise_fs_path(path_s)

    # Hard-anchor to MF before MF-rooted FS reads. Prior dispatchers
    # (card-info probe, cert-info, raw SELECT-by-AID, sgp22 / sgp32
    # helpers, anything that punches into ISD-R or ECASD) leave the
    # card's current DF pointing away from MF. The fs_controller's
    # path-walk branch does a best-effort ``_select_single("MF")`` for
    # slash-rooted paths, but on a handful of cards we saw that
    # relative SELECT fail once the card had already been pushed into a
    # non-MF ADF several layers deep. Emitting a raw ``00A40004023F00``
    # here is unconditionally cheap (single APDU, no side-effects) and
    # guarantees the subsequent walk starts from a clean slate. This
    # closes the "FS → any AID → FS click no longer reads" regression.
    #
    if "/" in walked_path or walked_path.upper() == "MF":
        _restore_fs_root_best_effort(session)

    # SELECT -- capture the (noisy) CLI print so we can bubble the trace
    # back to the UI without polluting the server log. Any PC/SC layer
    # failure (card removed mid-session, reader unplugged) gets tagged
    # with the ``no_card:`` prefix so the frontend skips the expensive
    # recover-session retry.
    select_sink = io.StringIO()
    try:
        with contextlib.redirect_stdout(select_sink):
            success = fs_controller.select(walked_path, silent=False)
    except Exception as error:  # noqa: BLE001
        if _is_no_card_error(error):
            raise RuntimeError(
                f"{NO_CARD_ERROR_PREFIX} card removed during SELECT "
                f"{walked_path!r}"
            ) from error
        raise
    if success is False:
        return {
            "session_id": session_id_s,
            "path": path_s,
            "resolved_path": walked_path,
            "selected": False,
            "select_trace": _strip_ansi(select_sink.getvalue()),
            "fcp": {},
            "data": {},
        }

    fcp_raw = dict(fs_controller.current_fcp or {})

    # Serialise the FCP so JSON encoding is bulletproof (the
    # content-decoder occasionally stuffs bytes/tuples in there).
    fcp_clean = _sanitise_for_json(fcp_raw)

    structure = str(fcp_raw.get("structure") or "").strip().lower()
    data_payload = _read_payload_for_file(
        transporter,
        fs_controller,
        structure,
        path=path_s,
    )

    return {
        "session_id": session_id_s,
        "path": path_s,
        "resolved_path": walked_path,
        "selected": True,
        "select_trace": _strip_ansi(select_sink.getvalue()),
        "fid": str(fs_controller.current_fid or ""),
        "fcp": fcp_clean,
        "data": data_payload,
    }


def _read_payload_for_file(
    transporter: Any,
    fs_controller: Any,
    structure: str,
    *,
    path: str = "",
) -> dict[str, Any]:
    """Read the file's body with the right APDU shape, decoded + hex.

    * ``Transparent`` → READ BINARY (00B0 00 00 00), plus ContentDecoder.
    * ``Linear Fixed`` / ``Cyclic`` → iterate records 1..N (capped at 254),
      each with both hex and decoded, stop on SW 0x6A (record not found)
      or any non-0x90 response. Uses ``rec_len`` from the live FCP so
      short-file cards honour the actual record size.
    * Anything else (DF, MF, application ADF) → no data read, return an
      empty payload with an explanatory note.
    """
    fid = str(getattr(fs_controller, "current_fid", "") or "").strip().upper()
    context_path = str(path or "").strip()

    if structure == "transparent":
        data, sw1, sw2 = transporter.transmit("00B0000000", silent=True)
        hex_data = (data.hex().upper() if data else "")
        decoded = _decode_content_safely(fid, hex_data, context_path)
        return {
            "kind": "transparent",
            "sw": f"{sw1:02X}{sw2:02X}",
            "ok": sw1 == 0x90,
            "hex": hex_data,
            "length": len(data or b""),
            "decoded": decoded,
        }

    if structure in ("linear fixed", "linear-fixed", "linearfixed", "cyclic"):
        fcp = fs_controller.current_fcp or {}
        rec_len_int = 0
        try:
            rec_len_int = int(fcp.get("rec_len", 0) or 0)
        except (TypeError, ValueError):
            rec_len_int = 0
        le_byte = f"{rec_len_int:02X}" if 0 < rec_len_int < 0x100 else "00"

        records: list[dict[str, Any]] = []
        stop_reason = "end"
        non_empty = 0
        for record_number in range(1, 255):
            apdu = f"00B2{record_number:02X}04{le_byte}"
            data, sw1, sw2 = transporter.transmit(apdu, silent=True)
            sw_str = f"{sw1:02X}{sw2:02X}"
            # 0x6A xx / 0x6C xx retries: 0x6C means "wrong Le, correct is sw2".
            if sw1 == 0x6C and sw2 > 0:
                apdu = f"00B2{record_number:02X}04{sw2:02X}"
                data, sw1, sw2 = transporter.transmit(apdu, silent=True)
                sw_str = f"{sw1:02X}{sw2:02X}"
            if sw1 != 0x90:
                if sw1 == 0x6A:
                    stop_reason = "record_not_found"
                else:
                    stop_reason = f"sw_{sw_str}"
                # Record the terminating SW once for diagnostic transparency.
                records.append({
                    "record_number": record_number,
                    "sw": sw_str,
                    "ok": False,
                    "hex": "",
                    "length": 0,
                    "decoded": None,
                    "empty": True,
                })
                break
            hex_data = data.hex().upper() if data else ""
            is_empty_pattern = len(hex_data) > 0 and (
                all(ch == "F" for ch in hex_data) or all(ch == "0" for ch in hex_data)
            )
            decoded = None if is_empty_pattern else _decode_content_safely(
                fid, hex_data, context_path
            )
            records.append({
                "record_number": record_number,
                "sw": sw_str,
                "ok": True,
                "hex": hex_data,
                "length": len(data or b""),
                "decoded": decoded,
                "empty": is_empty_pattern,
            })
            if is_empty_pattern is False:
                non_empty += 1

        return {
            "kind": "records",
            "rec_len": rec_len_int,
            "record_count": len(records),
            "non_empty_count": non_empty,
            "stop_reason": stop_reason,
            "records": records,
            "note": (
                "Empty sentinel records (all-F / all-0) are kept for "
                "transparency but flagged as 'empty=true'."
            ),
        }

    return {
        "kind": "none",
        "note": f"No binary payload for structure={structure!r}; this looks like a directory/application.",
    }


def _decode_content_safely(fid: str, hex_data: str, context_path: str) -> Any:
    """Run ``ContentDecoder.decode_obj`` without letting a decoder bug
    break the whole response. Returns ``None`` on failure / empty input.
    """
    if len(hex_data) == 0:
        return None
    try:
        from SCP03.core.decoders import ContentDecoder
    except Exception:  # noqa: BLE001
        return None
    try:
        decoded = ContentDecoder.decode_obj(fid, hex_data, context_path=context_path)
    except Exception as error:  # noqa: BLE001
        return {"decoder_error": str(error)}
    if decoded is None:
        return None
    return _sanitise_for_json(decoded)


def _sanitise_for_json(obj: Any) -> Any:
    if obj is None:
        return None
    if isinstance(obj, (bytes, bytearray, memoryview)):
        try:
            return bytes(obj).hex().upper()
        except Exception:  # noqa: BLE001
            return str(obj)
    if isinstance(obj, dict):
        return {str(key): _sanitise_for_json(value) for key, value in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_sanitise_for_json(entry) for entry in obj]
    if isinstance(obj, (str, int, float, bool)):
        return obj
    return str(obj)


# ----------------------------------------------------------------------
# Spec registration
# ----------------------------------------------------------------------


SCAN_SPEC = ActionSpec(
    id="scp03.scan",
    subsystem="SCP03",
    title="Scan file system",
    description=(
        "Connect to the chosen PC/SC reader, walk the live UICC file "
        "system, and return a clickable tree. Leaves a session open so "
        "subsequent reads are fast."
    ),
    inputs=(
        ActionField(
            name="reader",
            label="Reader",
            kind="reader",
            required=False,
            default="",
            help="Pick a PC/SC reader by name, or leave empty to use the first one.",
        ),
    ),
    output_kind="tree",
    dispatcher=_dispatch_scan,
    requires_card=True,
    streams=False,
    tags=("scan", "fs", "uicc"),
)


READ_SELECTED_SPEC = ActionSpec(
    id="scp03.read_selected",
    subsystem="SCP03",
    title="Select + read file",
    description=(
        "Select a file by path or scan-cache index, parse the FCP, and "
        "read the full body: READ BINARY for transparent files, every "
        "record (with per-record hex + decoded view) for linear-fixed / "
        "cyclic files."
    ),
    inputs=(
        ActionField(name="session_id", label="Session", kind="string", required=True, help="Session id returned by scp03.scan."),
        ActionField(name="path", label="Path or index", kind="string", required=True, placeholder="MF/ADF_USIM/EF_IMSI or 12"),
    ),
    output_kind="fcp",
    dispatcher=_dispatch_read_selected,
    requires_card=True,
    streams=False,
    tags=("fcp", "read"),
)


# ----------------------------------------------------------------------
# Additional session-based actions
# ----------------------------------------------------------------------


def _dispatch_select_only(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    path: Any = None,
) -> dict[str, Any]:
    """SELECT a file but do not read the body. Returns path + FCP only."""
    from yggdrasim_common.gui_server.sessions import get_manager

    session_id_s = str(session_id or "").strip()
    path_s = str(path or "").strip()
    if len(session_id_s) == 0:
        raise ValueError("session_id is required (run scp03.scan first).")
    if len(path_s) == 0:
        raise ValueError("path is required.")

    manager = get_manager()
    session = manager.get(session_id_s)
    if session.kind != "scp03":
        raise ValueError(f"session is not an scp03 session (kind={session.kind!r})")
    fs_controller = session.handle["fs"]
    # See _dispatch_read_selected for the rationale behind normalising
    # bare names to "MF/<name>" before calling select(). Keeps SELECT-
    # by-path correct regardless of where the card's current DF sat.
    walked_path = _normalise_fs_path(path_s)

    # Mirror the pre-restore guard from _dispatch_read_selected:
    # re-anchor the card to MF before any MF-rooted SELECT so drift
    # from a prior ISD-R / ECASD / SELECT-by-AID action can't poison
    # the path walk. Only triggers when the path is already
    # slash-rooted -- bare FIDs stay card-state-aware on purpose.
    if "/" in walked_path:
        _restore_fs_root_best_effort(session)

    trace = io.StringIO()
    with contextlib.redirect_stdout(trace):
        success = fs_controller.select(walked_path, silent=False)
    if success is False:
        return {
            "session_id": session_id_s,
            "path": path_s,
            "resolved_path": walked_path,
            "selected": False,
            "select_trace": _strip_ansi(trace.getvalue()),
            "fcp": {},
        }
    return {
        "session_id": session_id_s,
        "path": path_s,
        "resolved_path": walked_path,
        "selected": True,
        "select_trace": _strip_ansi(trace.getvalue()),
        "fid": str(fs_controller.current_fid or ""),
        "fcp": _sanitise_for_json(dict(fs_controller.current_fcp or {})),
    }


def _dispatch_list_apps(
    ctx: ActionContext,
    *,
    session_id: Any = None,
) -> dict[str, Any]:
    """Probe EF.DIR and return the discovered application templates."""
    from yggdrasim_common.gui_server.sessions import get_manager

    session_id_s = str(session_id or "").strip()
    if len(session_id_s) == 0:
        raise ValueError("session_id is required (run scp03.scan first).")
    manager = get_manager()
    session = manager.get(session_id_s)
    if session.kind != "scp03":
        raise ValueError(f"session is not an scp03 session (kind={session.kind!r})")
    fs_controller = session.handle["fs"]
    apps = fs_controller._discover_ef_dir_applications()
    rows: list[dict[str, Any]] = []
    for entry in apps or []:
        if not isinstance(entry, dict):
            continue
        rows.append({
            "aid": str(entry.get("aid", "")),
            "label": str(entry.get("label", "")),
            "aliases": ", ".join(str(alias) for alias in entry.get("aliases", []) or []),
        })
    return {
        "session_id": session_id_s,
        "count": len(rows),
        "rows": rows,
    }


def _dispatch_close_session(
    ctx: ActionContext,
    *,
    session_id: Any = None,
) -> dict[str, Any]:
    """Explicitly close the active session (reader + FS controller)."""
    from yggdrasim_common.gui_server.sessions import get_manager

    session_id_s = str(session_id or "").strip()
    if len(session_id_s) == 0:
        raise ValueError("session_id is required.")
    manager = get_manager()
    closed = manager.close(session_id_s)
    return {
        "session_id": session_id_s,
        "closed": bool(closed),
    }


SELECT_SPEC = ActionSpec(
    id="scp03.select",
    subsystem="SCP03",
    title="Select file (no read)",
    description="SELECT a path on the active session and return just the parsed FCP.",
    inputs=(
        ActionField(name="session_id", label="Session", kind="string", required=True),
        ActionField(name="path", label="Path or index", kind="string", required=True, placeholder="MF/ADF_USIM/EF_DIR or 7"),
    ),
    output_kind="fcp",
    dispatcher=_dispatch_select_only,
    requires_card=True,
    tags=("select", "fcp"),
)


LIST_APPS_SPEC = ActionSpec(
    id="scp03.list_apps",
    subsystem="SCP03",
    title="List EF.DIR applications",
    description="Walk EF.DIR records on the active session and list every application template.",
    inputs=(
        ActionField(name="session_id", label="Session", kind="string", required=True),
    ),
    output_kind="table",
    dispatcher=_dispatch_list_apps,
    requires_card=True,
    tags=("ef-dir", "apps"),
)


CLOSE_SESSION_SPEC = ActionSpec(
    id="scp03.close_session",
    subsystem="SCP03",
    title="Close session",
    description="Disconnect the active SCP03 session (releases the reader).",
    inputs=(
        ActionField(name="session_id", label="Session", kind="string", required=True),
    ),
    output_kind="json",
    dispatcher=_dispatch_close_session,
    requires_card=False,
    tags=("session",),
)


# ----------------------------------------------------------------------
# C-1: Read-only card telemetry
# ----------------------------------------------------------------------


def _get_scp03_session(session_id: Any) -> tuple[Any, Any, str]:
    """Resolve a session id into (session, transporter, session_id_s).

    Raises ``ValueError`` on empty / wrong-kind sessions so every C-1
    dispatcher gets consistent error messaging.
    """
    from yggdrasim_common.gui_server.sessions import get_manager

    sid = str(session_id or "").strip()
    if len(sid) == 0:
        raise ValueError("session_id is required (run scp03.scan first).")
    session = get_manager().get(sid)
    if session.kind != "scp03":
        raise ValueError(f"session is not an scp03 session (kind={session.kind!r})")
    return session, session.handle["transporter"], sid


def _dispatch_atr(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    reset: Any = True,
) -> dict[str, Any]:
    """Return the raw ATR + ETSI/ISO decoded lines for the active session.

    Matches the CLI ``ATR`` command: a physical reset is issued before
    the ATR is read so the returned bytes reflect the card's actual
    answer-to-reset (not a cached value from initial connect that may
    be stale after prior APDU traffic). Pass ``reset=False`` to skip
    the reset and return the cached ATR -- useful when the caller only
    wants the parsed view without perturbing card state.

    The returned ``lines`` list strips the redundant ``ATR: <hex>``
    header that ``transporter.describe_atr()`` emits (to match the CLI
    screen dump). Since the GUI already surfaces the hex in a dedicated
    KV row (``atr_hex``), the duplicate line would only add visual
    noise -- and led to the "GUI shows ATR twice" parity complaint.
    """
    session, transporter, sid = _get_scp03_session(session_id)

    do_reset = bool(reset) if not isinstance(reset, str) else reset.strip().lower() not in ("false", "0", "no", "off", "")
    reset_ok = False
    if do_reset:
        try:
            reset_ok = bool(transporter.reset())
        except Exception:  # noqa: BLE001
            reset_ok = False
        if reset_ok:
            # A cold reset drops any secure-channel state; mirror the
            # CLI `_clear_prompt_context_tracking()` so the in-memory
            # FS view doesn't drift into "I'm still on ADF_USIM".
            try:
                transporter.reset_session_state()
            except Exception:  # noqa: BLE001
                pass
            _restore_fs_root_best_effort(session)

    raw = transporter.get_atr_bytes() or b""
    raw_hex = raw.hex().upper()
    try:
        described = list(transporter.describe_atr() or [])
    except Exception as error:  # noqa: BLE001
        described = [f"ATR parse error: {error}"]

    # The first describe_atr() line is always ``ATR: <hex>`` (matching
    # the CLI's top line). Drop it here so the GUI KV row + the lines
    # block don't duplicate the value.
    lines: list[str] = []
    for idx, entry in enumerate(described):
        text = str(entry)
        if idx == 0 and text.strip().startswith("ATR:"):
            continue
        lines.append(text)

    return {
        "session_id": sid,
        "atr_hex": raw_hex,
        "atr_length": len(raw),
        "lines": lines,
        "reset_requested": do_reset,
        "reset_ok": reset_ok,
    }


def _dispatch_ensure_fs_root(
    ctx: ActionContext, *, session_id: Any = None
) -> dict[str, Any]:
    """Re-select MF (3F00) on the card and re-sync the FS controller.

    The GUI calls this when the user navigates back to the **Files**
    ribbon tab after running an eUICC / ISD-R operation (which leaves
    the card sitting on the ISD-R AID). Without this, the next bare
    file-tree click would hit the wrong DF until ``_normalise_fs_path``
    promoted it to ``MF/...`` -- functionally correct but the internal
    ``fs_controller.current_fid`` bookkeeping stayed wrong.

    Safe to call at any time; idempotent; swallows errors.
    """
    session, _transporter, sid = _get_scp03_session(session_id)
    restore = _restore_fs_root_best_effort(session)
    return {
        "session_id": sid,
        "ok": bool(restore.get("ok")),
        "sw": restore.get("sw", ""),
        "fid": restore.get("fid", ""),
        "error": restore.get("error", ""),
    }


def _dispatch_reset(ctx: ActionContext, *, session_id: Any = None) -> dict[str, Any]:
    """Cold-reset the card via the PC/SC transporter and re-read the ATR."""
    _session, transporter, sid = _get_scp03_session(session_id)
    before = transporter.get_atr_bytes() or b""
    ok = bool(transporter.reset())
    try:
        transporter.reset_session_state()
    except Exception:  # noqa: BLE001 -- best-effort cleanup
        pass
    after = transporter.get_atr_bytes() or b""
    return {
        "session_id": sid,
        "ok": ok,
        "atr_before_hex": before.hex().upper(),
        "atr_after_hex": after.hex().upper(),
        "atr_changed": before != after,
    }


def _dispatch_recover_session(
    ctx: ActionContext, *, session_id: Any = None
) -> dict[str, Any]:
    """Cold-reset + re-walk MF so a stuck FS view can recover in place.

    Background. The "file-system → any AID → file-system" regression
    keeps surfacing on a handful of cards: even with the belt-and-
    suspenders MF-restore in ``_dispatch_read_selected`` (raw
    ``00A40004023F00`` before every slash-rooted read), some loaders
    park the card in a state where the next SELECT-by-FID still
    returns 6A82 until the card is power-cycled. The scan tree is
    also stale -- the in-memory copy the GUI rendered no longer
    matches the card's actual DF, and the ``FileSystemController``'s
    ``current_fcp`` / ``current_fid`` are pointing at something the
    card hasn't been told about for minutes.

    Rather than paper over it with more pre-restore retries, this
    dispatcher gives the GUI a clean "reset + rescan" primitive it
    can fire the instant a read fails (or pre-emptively, when the
    user hops back to the Files view after an eUICC side trip). The
    session handle stays the same so the existing ``session_id``
    remains valid across the recovery -- only the underlying state
    is refreshed.

    Sequence (all best-effort -- we want recovery to keep progressing
    even if individual steps hiccup):

      1. ``transporter.reset()`` -- cold ATR via PC/SC.
      2. ``transporter.reset_session_state()`` -- drop any SCP03
         secure-channel bookkeeping (keys, MAC chain, counters).
      3. Re-instantiate ``FileSystemController`` on the existing
         transporter and call ``scan_tree(return_tree=True)`` to walk
         MF + the standard ADF list fresh. stdout capture keeps the
         scan's tree-printing noise off the server log.
      4. Swap the new ``FileSystemController`` into ``session.handle["fs"]``
         so subsequent ``_dispatch_read_selected`` calls bind the
         correct controller.

    Returns a ``scp03.scan``-compatible shape (``tree`` / ``scan_cache``
    / ``atr_hex``) so the GUI can swap the refreshed tree into
    ``tab.scanData`` without a special-case renderer.
    """
    from SCP03.config import Config as Scp03Config
    from SCP03.logic.fs import FileSystemController
    from yggdrasim_common.gui_server.sessions import get_manager

    Scp03Config.initialize_workspace()
    manager = get_manager()
    sid_s = str(session_id or "").strip()
    if len(sid_s) == 0:
        raise ValueError("session_id is required.")

    session = manager.get(sid_s)
    if session.kind != "scp03":
        raise ValueError(f"session is not an scp03 session (kind={session.kind!r})")

    transporter = session.handle["transporter"]

    # PC/SC reset may itself fail if the operator pulled the card
    # between the failing read and the recovery attempt. Capture the
    # failure in ``reset_error`` so the frontend can distinguish
    # "recovery tried but card is gone" from "recovery succeeded but
    # rescan is still empty". Bubble a well-known ``no_card:`` marker
    # if that's what we hit -- the UI uses that to silence retry loops.
    before_atr = ""
    try:
        before_atr = (transporter.get_atr_bytes() or b"").hex().upper()
    except Exception:  # noqa: BLE001
        before_atr = ""
    reset_ok = False
    reset_error = ""
    no_card = False
    try:
        reset_ok = bool(transporter.reset())
    except Exception as error:  # noqa: BLE001
        reset_ok = False
        reset_error = f"{type(error).__name__}: {error}"
        if _is_no_card_error(error):
            no_card = True
    try:
        transporter.reset_session_state()
    except Exception:  # noqa: BLE001
        pass

    # Walk the tree again on a brand-new FS controller so we don't
    # carry any stale ``current_fcp`` / ``current_fid`` from the
    # previous walk. This also re-populates ``scan_cache`` so the
    # frontend tree index is consistent with the new walk.
    fs_controller = FileSystemController(transporter)
    scan_error: str | None = None
    stdout_sink = io.StringIO()
    structured: dict[str, Any] | None = None
    # Skip the rescan when we already know the card is gone -- saves ~1
    # s of wasted SELECTs that will all fail with the same PC/SC error,
    # and keeps the log dock readable.
    if no_card:
        scan_error = reset_error or "NoCardException: card absent"
    else:
        try:
            with contextlib.redirect_stdout(stdout_sink):
                structured = fs_controller.scan_tree(return_tree=True)
        except Exception as error:  # noqa: BLE001
            scan_error = f"{type(error).__name__}: {error}"
            if _is_no_card_error(error):
                no_card = True

    # Swap in the fresh controller so ``_dispatch_read_selected`` on
    # the same session_id uses the refreshed bookkeeping.
    try:
        session.handle["fs"] = fs_controller
    except Exception:  # noqa: BLE001
        pass

    after_atr = ""
    try:
        after_atr = (transporter.get_atr_bytes() or b"").hex().upper()
    except Exception:  # noqa: BLE001
        after_atr = ""
    tree_payload = structured or {"tree": [], "scan_cache": {}}

    return {
        "session_id": sid_s,
        "reset_ok": reset_ok,
        "reset_error": reset_error,
        "no_card": no_card,
        "scan_ok": scan_error is None,
        "scan_error": scan_error or "",
        "atr_before_hex": before_atr,
        "atr_after_hex": after_atr,
        "atr_changed": before_atr != after_atr,
        "tree": tree_payload.get("tree", []),
        "scan_cache": tree_payload.get("scan_cache", {}),
        "raw_trace": _strip_ansi(stdout_sink.getvalue()),
    }


def _dispatch_card_info(ctx: ActionContext, *, session_id: Any = None) -> dict[str, Any]:
    """Summarise ATR + ICCID + EID probe against the active reader.

    ``_probe_iccid`` selects EF.ICCID (under MF) and ``_probe_eid_and_standard``
    punches through to ECASD and ISD-R via raw SELECT-by-AID. Without the
    finally-block restore, the next FS click would arrive with the card
    sitting on ISD-R, fs_controller.current_fid stuck on 2FE2, and the
    breadcrumb lying about the current scope. Restoring MF here keeps
    the FS view consistent with the card's actual state.
    """
    session, transporter, sid = _get_scp03_session(session_id)

    reset_ok = False
    try:
        reset_ok = bool(transporter.reset())
    except Exception:  # noqa: BLE001
        reset_ok = False

    atr_raw = transporter.get_atr_bytes() or b""
    atr_hex = atr_raw.hex().upper()

    try:
        iccid = _probe_iccid(transporter)
        eid, standard = _probe_eid_and_standard(transporter)

        return {
            "session_id": sid,
            "reset_ok": reset_ok,
            "atr_hex": atr_hex,
            "iccid": iccid,
            "eid": eid,
            "standard": standard,
        }
    finally:
        _restore_fs_root_best_effort(session)


def _probe_iccid(transporter: Any) -> str:
    """Select EF.ICCID and return the BCD-decoded value, or ''."""
    try:
        transporter.transmit("00A40004023F00", silent=True)
        _data, sw1, _sw2 = transporter.transmit("00A40004022FE2", silent=True)
        if sw1 not in (0x90, 0x61, 0x9F):
            return ""
        data, sw1, _sw2 = transporter.transmit("00B000000A", silent=True)
        if sw1 != 0x90 or not data:
            return ""
        hex_value = bytes(data).hex().upper()
        digits: list[str] = []
        for index in range(0, len(hex_value), 2):
            pair = hex_value[index : index + 2]
            if len(pair) < 2:
                continue
            digits.append(pair[1])
            digits.append(pair[0])
        return "".join(digits).replace("F", "")
    except Exception:  # noqa: BLE001
        return ""


def _probe_eid_and_standard(transporter: Any) -> tuple[str, str]:
    """Report the EID (when readable) and which RSP applications the card has.

    The EID read and the standard classification are independent probes. A
    card can carry ISD-R -- making it an eUICC by definition -- while still
    refusing ``GET DATA 5A`` on ECASD with 6A88, because SGP.22 §5.7.20
    serves the EID over ES10c on a logical channel rather than from the
    basic channel. Deciding the standard from whether the EID came back
    therefore reports a working eUICC as a legacy card; presence of the
    applications is what the classification is allowed to depend on.
    """
    ecasd_aid = "A0000005591010FFFFFFFF8900000200"
    isdr_aid = "A0000005591010FFFFFFFF8900000100"
    eid_hex = ""
    ecasd_present = False
    isdr_present = False

    try:
        _data, sw1, _sw2 = transporter.transmit(
            f"00A4040010{ecasd_aid}", silent=True
        )
        ecasd_present = sw1 in (0x90, 0x61)

        if ecasd_present:
            data, sw1, _sw2 = transporter.transmit("80CA5A00", silent=True)
            if sw1 == 0x90 and data:
                eid_bytes = bytes(data)
                # The EID tag 5A may come wrapped in its TLV envelope; peel it.
                if len(eid_bytes) >= 2 and eid_bytes[0] == 0x5A:
                    length = eid_bytes[1]
                    eid_bytes = eid_bytes[2 : 2 + length]
                eid_hex = eid_bytes.hex().upper()

        _data, sw1, _sw2 = transporter.transmit(
            f"00A4040010{isdr_aid}", silent=True
        )
        isdr_present = sw1 in (0x90, 0x61)
    except Exception:  # noqa: BLE001
        # Keep whatever the probes established before the transport failed.
        pass

    if isdr_present:
        return eid_hex, "eUICC"
    if ecasd_present:
        return eid_hex, "UICC + ECASD"
    return eid_hex, "Legacy UICC"


ATR_SPEC = ActionSpec(
    id="scp03.atr",
    subsystem="SCP03",
    title="ATR details",
    description=(
        "Cold-reset the card and return the raw ATR plus a decoded "
        "interface-character summary (TS / T0 / TA(i) / TB(i) / TC(i) "
        "/ TD(i) / historical bytes). Matches the CLI ``ATR`` command "
        "byte-for-byte; pass ``reset=false`` to read the cached ATR "
        "without perturbing card state."
    ),
    inputs=(
        ActionField(name="session_id", label="Session", kind="string", required=True),
        ActionField(
            name="reset",
            label="Cold-reset before reading",
            kind="bool",
            required=False,
            default=True,
            help=(
                "When true (default, matches the CLI), issues a PC/SC reset "
                "so the returned ATR reflects the card's live answer-to-"
                "reset instead of a value cached at session-open time."
            ),
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_atr,
    requires_card=True,
    tags=("atr", "read-only"),
)


ENSURE_FS_ROOT_SPEC = ActionSpec(
    id="scp03.ensure_fs_root",
    subsystem="SCP03",
    title="Re-select MF (file-system root)",
    description=(
        "Select MF (3F00) on the card and re-sync the FS controller's "
        "``current_fid`` + ``current_path_hint``. Used by the GUI to "
        "bring the card back to a known DF after an ISD-R / eUICC "
        "operation drifted the current selection; safe to invoke at "
        "any time (idempotent)."
    ),
    inputs=(ActionField(name="session_id", label="Session", kind="string", required=True),),
    output_kind="json",
    dispatcher=_dispatch_ensure_fs_root,
    requires_card=True,
    tags=("fs", "context", "read-only"),
)


RESET_SPEC = ActionSpec(
    id="scp03.reset",
    subsystem="SCP03",
    title="Reset card",
    description=(
        "Cold-reset the card via the PC/SC transporter and re-read the "
        "ATR. Drops any in-memory secure-channel state on the session."
    ),
    inputs=(ActionField(name="session_id", label="Session", kind="string", required=True),),
    output_kind="json",
    dispatcher=_dispatch_reset,
    requires_card=True,
    tags=("reset", "lifecycle"),
)


RECOVER_SESSION_SPEC = ActionSpec(
    id="scp03.recover_session",
    subsystem="SCP03",
    title="Recover FS state (reset + rescan)",
    description=(
        "Cold-reset the card, drop any secure-channel state, then walk "
        "the file-system tree afresh and swap the new FileSystemController "
        "into the session. Used by the GUI to auto-heal the file view "
        "after an eUICC / ISD-R side trip leaves the card parked on a "
        "non-MF DF. Returns the same ``tree`` / ``scan_cache`` shape as "
        "``scp03.scan`` so the frontend can drop the payload straight "
        "into the cached scan data."
    ),
    inputs=(
        ActionField(name="session_id", label="Session", kind="string", required=True),
    ),
    output_kind="json",
    dispatcher=_dispatch_recover_session,
    requires_card=True,
    tags=("reset", "lifecycle", "fs", "recovery"),
)


CARD_INFO_SPEC = ActionSpec(
    id="scp03.card_info",
    subsystem="SCP03",
    title="Card info",
    description=(
        "Summarise the card: ATR, ICCID, EID (if ECASD responds), and "
        "an inferred standard label (Legacy UICC / UICC + ECASD / eUICC)."
    ),
    inputs=(ActionField(name="session_id", label="Session", kind="string", required=True),),
    output_kind="json",
    dispatcher=_dispatch_card_info,
    requires_card=True,
    tags=("info", "read-only"),
)


# -- scp03.decode ------------------------------------------------------


def _dispatch_decode(
    ctx: ActionContext,
    *,
    hex_data: Any = None,
    fid: Any = None,
    context_path: Any = None,
) -> dict[str, Any]:
    """Decode an arbitrary hex blob as BER-TLV, falling back to registry LV."""
    raw_text = str(hex_data or "").strip()
    if len(raw_text) == 0:
        raise ValueError("hex_data is required (raw hex, spaces tolerated).")
    compact = raw_text.replace(" ", "").replace("_", "").replace("-", "")
    if compact.lower().startswith("0x"):
        compact = compact[2:]
    try:
        data = bytes.fromhex(compact)
    except ValueError as error:
        raise ValueError(f"invalid hex string: {error}") from error

    from SCP03.core.utils import TlvParser

    parse_info = TlvParser.parse_detailed(data) or {}
    parsed = parse_info.get("parsed") or []
    complete = bool(parse_info.get("complete"))
    consumed = int(parse_info.get("consumed") or 0)
    error_note = parse_info.get("error") or ""

    fid_text = str(fid or "").strip().upper()
    path_text = str(context_path or "").strip()
    content_decoded: Any = None
    content_error = ""
    if len(fid_text) > 0 and len(path_text) > 0:
        try:
            content_decoded = _decode_content_safely(fid_text, compact.upper(), path_text)
        except Exception as error:  # noqa: BLE001
            content_error = str(error)

    result: dict[str, Any] = {
        "input_hex": compact.upper(),
        "byte_count": len(data),
        "complete": complete,
        "consumed": consumed,
        "error": str(error_note) if error_note else "",
        "parsed": _sanitise_for_json(parsed),
        "registry_stream": None,
        "content_decoded": content_decoded,
        "content_error": content_error,
    }

    if complete is False or len(parsed) == 0:
        registry_entries = _decode_registry_stream(data)
        if registry_entries is not None:
            result["registry_stream"] = registry_entries
            result["kind"] = "registry"
            return result
        result["kind"] = "incomplete"
        return result

    result["kind"] = "tlv"
    return result


def _decode_registry_stream(data: bytes) -> list[dict[str, Any]] | None:
    """Parse GP-style LV registry streams (AID-LEN | AID | STATE | EXTRA)."""
    entries: list[dict[str, Any]] = []
    index = 0
    while index < len(data):
        if index + 3 > len(data):
            return None
        aid_len = data[index]
        if aid_len < 5 or aid_len > 16:
            return None
        index += 1
        if index + aid_len + 2 > len(data):
            return None
        aid = data[index : index + aid_len]
        if len(aid) == 0 or aid[0] != 0xA0:
            return None
        index += aid_len
        state_byte = data[index]
        extra_byte = data[index + 1]
        index += 2
        entries.append(
            {
                "aid": aid.hex().upper(),
                "state": int(state_byte),
                "state_hex": f"{state_byte:02X}",
                "extra": int(extra_byte),
                "extra_hex": f"{extra_byte:02X}",
            }
        )
    if len(entries) == 0:
        return None
    return entries


DECODE_SPEC = ActionSpec(
    id="scp03.decode",
    subsystem="SCP03",
    title="Decode hex",
    description=(
        "Decode a raw hex blob. Tries BER-TLV first; falls back to the "
        "GP LV registry-stream shape if the bytes are not valid TLV."
    ),
    inputs=(
        ActionField(
            name="hex_data",
            label="Hex",
            kind="string",
            required=True,
            placeholder="A0 00 00 05 59 10 10 ...",
            help="Hex bytes to decode. Whitespace / 0x / dashes are stripped.",
        ),
        ActionField(
            name="fid",
            label="FID hint (optional)",
            kind="hex",
            required=False,
            placeholder="6F07",
            help="When set with context_path, also run ContentDecoder.decode_obj.",
        ),
        ActionField(
            name="context_path",
            label="Path hint (optional)",
            kind="string",
            required=False,
            placeholder="MF/ADF_USIM/EF_IMSI",
            help="Path used by the content decoder for table-specific decoding.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_decode,
    requires_card=False,
    tags=("decode", "tlv"),
)


# -- scp03.send_apdu ---------------------------------------------------


def _normalise_apdu_hex(raw: str) -> str:
    """Strip whitespace / 0x / dashes, upper-case, validate as hex."""
    text = str(raw or "").strip()
    if len(text) == 0:
        raise ValueError("apdu is required (hex string).")
    # ``split`` covers spaces, tabs, CR/LF, and other Unicode whitespace.
    # This matters for APDUs copied from multi-line traces: the browser
    # preview has always accepted them, so the backend must normalise the
    # exact same input rather than rejecting it after the operator presses
    # Send.
    compact = "".join(text.split()).replace("-", "").replace("_", "")
    if compact.lower().startswith("0x"):
        compact = compact[2:]
    if len(compact) % 2 != 0:
        raise ValueError("apdu must be an even-length hex string.")
    for ch in compact:
        if ch not in "0123456789abcdefABCDEF":
            raise ValueError(f"apdu contains non-hex character: {ch!r}")
    if len(compact) < 8:
        raise ValueError("apdu must be at least 4 bytes (CLA INS P1 P2).")
    return compact.upper()


def _parse_apdu_breakdown(apdu_hex: str) -> dict[str, Any]:
    """Classify a short or extended ISO 7816-4 command APDU.

    Short framing:

    * case 1:  ``CLA INS P1 P2``
    * case 2:  ``CLA INS P1 P2 Le``
    * case 3:  ``CLA INS P1 P2 Lc Data``
    * case 4:  ``CLA INS P1 P2 Lc Data Le``

    Extended framing uses the ISO marker byte ``00`` followed by a
    two-byte length and is labelled case ``2E`` / ``3E`` / ``4E``.
    An exact three-byte extended body is case 2E; elsewhere an extended
    ``Lc`` of zero is invalid. Extended case 4 has either zero or exactly
    two trailing Le bytes after Data (never one).

    Raw Le bytes are retained in ``le`` while ``le_value`` exposes their
    ISO meaning: short ``00`` = 256, extended ``0000`` = 65536. Malformed
    input is described rather than raised so the raw-APDU console can
    still transmit deliberately malformed frames without silently
    mislabelling their payload.
    """
    raw = bytes.fromhex(apdu_hex)
    total = len(raw)
    result: dict[str, Any] = {
        "cla": apdu_hex[0:2],
        "ins": apdu_hex[2:4],
        "p1": apdu_hex[4:6],
        "p2": apdu_hex[6:8],
        "lc": "",
        "data_hex": "",
        "data_length": 0,
        "le": "",
        "le_value": None,
        "case": "",
        "byte_count": total,
        "extended": False,
        "valid": True,
        "error": "",
    }

    def malformed(message: str, *, data_start: int = 5) -> dict[str, Any]:
        result["case"] = "malformed"
        result["valid"] = False
        result["error"] = message
        if total > data_start:
            result["data_hex"] = raw[data_start:].hex().upper()
            result["data_length"] = total - data_start
        return result

    if total == 4:
        result["case"] = "1"
        return result
    if total == 5:
        result["case"] = "2"
        result["le"] = apdu_hex[8:10]
        result["le_value"] = 256 if raw[4] == 0 else raw[4]
        return result

    first_length = raw[4]
    if first_length != 0:
        lc = first_length
        result["lc"] = f"{lc:02X}"
        data_end = 5 + lc
        if data_end > total:
            return malformed(
                f"short Lc={lc} exceeds supplied data ({max(total - 5, 0)} byte(s))"
            )
        trailing = total - data_end
        result["data_hex"] = raw[5:data_end].hex().upper()
        result["data_length"] = lc
        if trailing == 0:
            result["case"] = "3"
            return result
        if trailing == 1:
            result["case"] = "4"
            result["le"] = f"{raw[data_end]:02X}"
            result["le_value"] = 256 if raw[data_end] == 0 else raw[data_end]
            return result
        return malformed(
            f"short APDU has {trailing} trailing bytes after Data; expected 0 or 1",
            data_start=5,
        )

    result["extended"] = True
    if total < 7:
        return malformed(
            "extended APDU is missing the two-byte Lc/Le field",
            data_start=5,
        )

    extended_length = int.from_bytes(raw[5:7], "big", signed=False)
    if total == 7:
        result["case"] = "2E"
        result["le"] = raw[5:7].hex().upper()
        result["le_value"] = 65536 if extended_length == 0 else extended_length
        return result

    result["lc"] = raw[5:7].hex().upper()
    if extended_length == 0:
        return malformed(
            "extended Lc=0 is invalid outside exact case 2E framing",
            data_start=7,
        )

    data_end = 7 + extended_length
    if data_end > total:
        return malformed(
            f"extended Lc={extended_length} exceeds supplied data "
            f"({max(total - 7, 0)} byte(s))",
            data_start=7,
        )
    trailing = total - data_end
    result["data_hex"] = raw[7:data_end].hex().upper()
    result["data_length"] = extended_length
    if trailing == 0:
        result["case"] = "3E"
        return result
    if trailing == 2:
        result["case"] = "4E"
        result["le"] = raw[data_end:data_end + 2].hex().upper()
        raw_le = int.from_bytes(raw[data_end:data_end + 2], "big", signed=False)
        result["le_value"] = 65536 if raw_le == 0 else raw_le
        return result
    return malformed(
        f"extended APDU has {trailing} trailing bytes after Data; expected 0 or 2",
        data_start=7,
    )


def _apdu_with_corrected_le(apdu_hex: str, correct_le: int) -> str:
    """Return *apdu_hex* with Le corrected after a ``6Cxx`` response.

    Cards reply 0x6Cxx when the transmitted Le is wrong; the standard
    retry is to re-send the same header/body with Le = xx. Short APDUs
    use the one-byte SW2 value directly (``00`` means 256). Extended
    APDUs retain two-byte Le framing: ``xx`` becomes ``00xx`` and SW2
    ``00`` becomes ``0100`` because extended ``0000`` means 65536, not
    256.

    Malformed frames are rejected rather than "best effort" rewritten;
    replacing their final byte can corrupt command data.
    """
    if not isinstance(correct_le, int) or correct_le < 0 or correct_le > 0xFF:
        raise ValueError("correct_le must be a status-word byte in range 00..FF")

    breakdown = _parse_apdu_breakdown(apdu_hex)
    case = str(breakdown.get("case") or "")
    if case == "malformed":
        raise ValueError(
            "cannot apply 6Cxx Le correction to malformed APDU framing: "
            + str(breakdown.get("error") or "unknown framing error")
        )

    new_le = f"{correct_le:02X}"
    if case == "1":
        return apdu_hex + new_le
    if case == "2":
        return apdu_hex[:-2] + new_le
    if case == "3":
        return apdu_hex + new_le
    if case == "4":
        return apdu_hex[:-2] + new_le
    extended_le = "0100" if correct_le == 0 else f"00{correct_le:02X}"
    if case == "2E":
        return apdu_hex[:-4] + extended_le
    if case == "3E":
        return apdu_hex + extended_le
    if case == "4E":
        return apdu_hex[:-4] + extended_le
    raise ValueError(f"unsupported APDU case for Le correction: {case!r}")


def _get_response_cla(apdu_hex: str) -> int:
    """Return the GET RESPONSE class for the command *apdu_hex*.

    The rule is ``yggdrasim_common.apdu_chunking.get_response_cla``, which
    the SCP03 and SCP11 transports call too: the logical channel kept, a
    channel from 4 to 19 in the '4X' form whether the command was '4X' or
    'CX' (ETSI TS 102 221 v18.4 clause 10.1.1, Table 10.5), and a class
    'A0' command's '9Fxx' collected in class 'A0' (TS 51.011 v4.15 clause
    9.4.1).
    """
    return get_response_cla(int(apdu_hex[:2], 16))


def _ascii_preview(data: bytes) -> str:
    """Render printable ASCII for a response blob (non-printable → '.')."""
    if not data:
        return ""
    chars: list[str] = []
    for byte in data:
        if 0x20 <= byte <= 0x7E:
            chars.append(chr(byte))
        else:
            chars.append(".")
    return "".join(chars)


_SENSITIVE_COMMAND_INS = frozenset({0x20, 0x24, 0x26, 0x28, 0x2C, 0x82, 0xD8, 0xE2})
_SENSITIVE_RESPONSE_INS = frozenset({0x88, 0xE2})


def _redact_sensitive_apdu(apdu_hex: str) -> tuple[str, bool]:
    """Redact credential/personalisation data from a rendered C-APDU."""
    try:
        raw = bytes.fromhex(apdu_hex)
    except ValueError:
        return "[REDACTED MALFORMED APDU]", True
    if len(raw) < 5 or raw[1] not in _SENSITIVE_COMMAND_INS:
        return apdu_hex, False

    breakdown = _parse_apdu_breakdown(apdu_hex)
    data_length = int(breakdown.get("data_length") or 0)
    if data_length <= 0 and len(raw) <= 5:
        return apdu_hex, False
    prefix_bytes = 7 if bool(breakdown.get("extended")) and len(raw) >= 7 else 5
    return (
        f"{raw[:prefix_bytes].hex().upper()}"
        f"[REDACTED:{max(data_length, len(raw) - prefix_bytes)}B]",
        True,
    )


def _action_bool(value: Any, *, default: bool) -> bool:
    """Coerce an action input to bool without treating ``"false"`` as true."""
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().lower() not in ("false", "0", "no", "off", "")
    return bool(value)


def _trace_value(entry: Any, name: str, default: Any = None) -> Any:
    if isinstance(entry, dict):
        return entry.get(name, default)
    return getattr(entry, name, default)


def _render_transport_trace(
    trace: Any,
    *,
    response_redacted: bool,
) -> list[dict[str, Any]]:
    """Project transport trace objects into secret-safe JSON rows."""
    rows: list[dict[str, Any]] = []
    for entry in tuple(trace or ()):
        command_hex = str(_trace_value(entry, "command_hex", "") or "")
        rendered_command = ""
        command_redacted = False
        if command_hex:
            rendered_command, command_redacted = _redact_sensitive_apdu(command_hex)

        wire_command = str(_trace_value(entry, "wire_command_hex", "") or "")
        wire_response = str(_trace_value(entry, "wire_response_hex", "") or "")
        clear_response = str(_trace_value(entry, "clear_response_hex", "") or "")
        response_verified = _trace_value(entry, "response_verified")
        if command_redacted:
            wire_command = "[REDACTED]"
        if response_redacted or response_verified is False:
            wire_response = ""
            clear_response = ""

        sw1 = int(_trace_value(entry, "sw1", 0) or 0)
        sw2 = int(_trace_value(entry, "sw2", 0) or 0)
        phase = str(_trace_value(entry, "phase", "command") or "command")
        reason = {
            "command": "command",
            "correct-le": "retry with corrected Le",
            "get-response": "GET RESPONSE",
        }.get(phase, phase)
        rows.append({
            "sequence": int(_trace_value(entry, "sequence", len(rows) + 1) or 0),
            "phase": phase,
            "reason": reason,
            "apdu": rendered_command or f"[{reason}; bytes hidden]",
            "apdu_redacted": command_redacted,
            "command_length": int(_trace_value(entry, "command_length", 0) or 0),
            "wire_command_length": int(
                _trace_value(entry, "wire_command_length", 0) or 0
            ),
            "response_length": int(
                _trace_value(entry, "clear_response_length", 0) or 0
            ),
            "wire_response_length": int(
                _trace_value(entry, "response_length", 0) or 0
            ),
            "sw": f"{sw1:02X}{sw2:02X}",
            "sw1": f"{sw1:02X}",
            "sw2": f"{sw2:02X}",
            "secure_messaging": bool(
                _trace_value(entry, "secure_messaging", False)
            ),
            "response_verified": response_verified,
            "wire_apdu_hex": wire_command,
            "wire_response_hex": wire_response,
            "response_hex": clear_response,
            "response_redacted": response_redacted,
            "error": str(_trace_value(entry, "error", "") or ""),
        })
    return rows


def _dispatch_send_apdu_detailed(
    *,
    transporter: Any,
    sid: str,
    apdu_hex: str,
    breakdown: dict[str, Any],
    follow_61: bool,
    retry_6c: bool,
    include_wire_trace: bool,
) -> dict[str, Any]:
    """Use the secure-channel-aware logical transport for a raw GUI APDU."""
    from SCP03.transport.card import ApduTransportError, ApduTransportPolicy

    policy = ApduTransportPolicy(
        retry_wrong_length=retry_6c,
        follow_response_data=follow_61,
        max_followups=16,
        capture_apdu_bytes=include_wire_trace,
    )
    session = getattr(transporter, "session", None)
    authenticated_before = bool(
        session is not None and getattr(session, "is_authenticated", False)
    )
    result = None
    transport_error = ""
    cause_type = ""
    trace: Any = ()

    sink = io.StringIO()
    try:
        with contextlib.redirect_stdout(sink):
            result = transporter.transmit_detailed(apdu_hex, policy=policy)
        merged = bytes(result.data or b"")
        sw1, sw2 = int(result.sw1), int(result.sw2)
        trace = result.trace
    except ApduTransportError as error:
        # A local transport or secure-messaging failure is not a card SW.
        # Keep the card-side statuses in the metadata trace and expose a
        # deterministic local-failure status without returning unverified data.
        merged = b""
        sw1, sw2 = 0x6F, 0x00
        trace = error.trace
        transport_error = str(error)
        cause_type = str(error.cause_type or type(error).__name__)

    response_redacted = int(apdu_hex[2:4], 16) in _SENSITIVE_RESPONSE_INS
    trace_rows = _render_transport_trace(
        trace,
        response_redacted=response_redacted,
    )
    rendered_apdu, apdu_redacted = _redact_sensitive_apdu(apdu_hex)
    rendered_breakdown = dict(breakdown)
    if apdu_redacted and rendered_breakdown.get("data_hex"):
        rendered_breakdown["data_hex"] = (
            f"[REDACTED:{rendered_breakdown.get('data_length', 0)}B]"
        )

    session_invalidated = bool(
        result is not None and result.session_invalidated
    )
    invalidation_reason = (
        str(result.invalidation_reason or "") if result is not None else ""
    )
    authenticated_after = bool(
        session is not None and getattr(session, "is_authenticated", False)
    )
    if authenticated_before and not authenticated_after:
        session_invalidated = True
        if not invalidation_reason:
            invalidation_reason = (
                "The secure channel was invalidated after a transport or "
                "response-protection failure; re-authentication is required."
            )

    sw_hex = f"{sw1:02X}{sw2:02X}"
    try:
        from SCP03.core.utils import StatusWordTranslator
        sw_meaning = StatusWordTranslator.translate(sw1, sw2)
    except Exception:  # noqa: BLE001
        sw_meaning = ""
    if transport_error:
        sw_meaning = f"Local transport failure: {transport_error}"

    response_hex = "" if response_redacted else merged.hex().upper()
    return {
        "session_id": sid,
        "apdu": rendered_apdu,
        "apdu_redacted": apdu_redacted,
        "breakdown": rendered_breakdown,
        "response_hex": response_hex,
        "response_length": len(merged),
        "response_ascii": "[REDACTED]" if response_redacted else _ascii_preview(merged),
        "response_redacted": response_redacted,
        "sw": sw_hex,
        "sw1": f"{sw1:02X}",
        "sw2": f"{sw2:02X}",
        "sw_meaning": sw_meaning,
        "ok": not transport_error and sw1 == 0x90,
        "chain": trace_rows[1:],
        "transport_trace": trace_rows,
        "transport_error": transport_error,
        "transport_error_type": cause_type,
        "follow_61_enabled": follow_61,
        "retry_6c_enabled": retry_6c,
        "wire_trace_enabled": include_wire_trace,
        "retry_warning": "",
        "continuation_truncated": (
            bool(transport_error)
            and "too many APDU continuation" in transport_error
        ),
        "session_invalidated": session_invalidated,
        "session_invalidation_reason": invalidation_reason,
    }


def _dispatch_send_apdu(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    apdu: Any = None,
    follow_61: Any = True,
    retry_6c: Any = True,
    include_wire_trace: Any = False,
) -> dict[str, Any]:
    """Transmit an arbitrary hex APDU on the active session.

    Operator power tool. Does **not** go through ``fs_controller.select``
    so the card's current DF / AID is left exactly where the APDU put
    it -- the whole point of this action is to let engineers drive the
    card directly. The next FS-tree click will pre-restore MF via
    ``_dispatch_read_selected``, so the operator can mix raw APDU
    surgery with file-tree navigation without hunting for a separate
    "reset my view" button.

    Automatic chaining mirrors the CLI shell:

      * ``61xx`` / legacy SIM ``9Fxx`` (more data available) → issues
        GET RESPONSE on the same logical channel, concatenating returned
        bytes. Bounded to 16 follow-ups to avoid loops on bad cards.
      * ``6Cxx`` (wrong Le) → re-sends the original APDU once with the
        corrected Le byte. A second 6Cxx aborts the chain (that would
        indicate a card-side bug, not a usable retry).

    Returns the decoded breakdown, the fully-merged response data +
    ASCII preview, the final SW, a human-readable SW translation
    (via ``StatusWordTranslator.translate``), and a ``chain`` list so
    the UI can show the implicit follow-up APDUs alongside the one
    the operator typed.
    """
    session, transporter, sid = _get_scp03_session(session_id)

    apdu_hex = _normalise_apdu_hex(apdu)
    breakdown = _parse_apdu_breakdown(apdu_hex)

    follow_61_flag = _action_bool(follow_61, default=True)
    retry_6c_flag = _action_bool(retry_6c, default=True)
    include_wire_trace_flag = _action_bool(include_wire_trace, default=False)

    # CardTransporter owns all secure-messaging continuation exchanges.
    # Keeping 6C and GET RESPONSE inside one logical transport prevents
    # follow-ups from bypassing command wrapping or response-MAC checks.
    if callable(getattr(transporter, "transmit_detailed", None)):
        return _dispatch_send_apdu_detailed(
            transporter=transporter,
            sid=sid,
            apdu_hex=apdu_hex,
            breakdown=breakdown,
            follow_61=follow_61_flag,
            retry_6c=retry_6c_flag,
            include_wire_trace=include_wire_trace_flag,
        )

    # Initial transmit -- capture any stdout the transporter emits so
    # the secure-channel wrapper's own debug prints don't leak into
    # the server log. We don't surface that trace; the GUI's APDU
    # panel has its own pre/post view of the wire.
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink):
        data, sw1, sw2 = transporter.transmit(apdu_hex, silent=True)

    chain: list[dict[str, Any]] = []
    merged = bytes(data or b"")
    steps_budget = 16
    retry_6c_requested = retry_6c_flag
    retry_warning = ""
    continuation_cla = _get_response_cla(apdu_hex)
    last_wire_apdu = apdu_hex
    last_response_mode = "replace"
    last_chunk_length = len(merged)

    while steps_budget > 0:
        steps_budget -= 1
        if sw1 in (0x61, 0x9F) and follow_61_flag:
            length = sw2 if sw2 != 0 else 0x00
            get_resp = f"{continuation_cla:02X}C00000{length:02X}"
            chunk, sw1, sw2 = transporter.transmit(get_resp, silent=True)
            chunk_bytes = bytes(chunk or b"")
            merged = merged + chunk_bytes
            last_wire_apdu = get_resp
            last_response_mode = "append"
            last_chunk_length = len(chunk_bytes)
            chain.append({
                "apdu": get_resp,
                "reason": "GET RESPONSE",
                "response_hex": chunk_bytes.hex().upper(),
                "response_length": len(chunk_bytes),
                "sw": f"{sw1:02X}{sw2:02X}",
            })
            continue
        if sw1 == 0x6C and retry_6c_flag:
            try:
                retry_apdu = _apdu_with_corrected_le(last_wire_apdu, sw2)
            except ValueError as error:
                retry_warning = str(error)
                retry_6c_flag = False
                break
            chunk, sw1, sw2 = transporter.transmit(retry_apdu, silent=True)
            chunk_bytes = bytes(chunk or b"")
            if last_response_mode == "append":
                if last_chunk_length > 0:
                    merged = merged[:-last_chunk_length]
                merged = merged + chunk_bytes
            else:
                # An initial-command 6C retry replaces the failed response.
                merged = chunk_bytes
            last_wire_apdu = retry_apdu
            last_chunk_length = len(chunk_bytes)
            chain.append({
                "apdu": retry_apdu,
                "reason": "retry with corrected Le",
                "response_hex": chunk_bytes.hex().upper(),
                "response_length": len(chunk_bytes),
                "sw": f"{sw1:02X}{sw2:02X}",
            })
            # Only retry 6Cxx once -- a second short-read is a card bug.
            retry_6c_flag = False
            continue
        break

    continuation_truncated = bool(
        steps_budget == 0
        and follow_61_flag
        and sw1 in (0x61, 0x9F)
    )

    sw_hex = f"{sw1:02X}{sw2:02X}"
    try:
        from SCP03.core.utils import StatusWordTranslator
        sw_meaning = StatusWordTranslator.translate(sw1, sw2)
    except Exception:  # noqa: BLE001
        sw_meaning = ""

    response_hex = merged.hex().upper()
    rendered_apdu, apdu_redacted = _redact_sensitive_apdu(apdu_hex)
    rendered_breakdown = dict(breakdown)
    if apdu_redacted and rendered_breakdown.get("data_hex"):
        rendered_breakdown["data_hex"] = (
            f"[REDACTED:{rendered_breakdown.get('data_length', 0)}B]"
        )

    for step in chain:
        rendered_step_apdu, step_redacted = _redact_sensitive_apdu(
            str(step.get("apdu") or "")
        )
        step["apdu"] = rendered_step_apdu
        step["apdu_redacted"] = step_redacted

    response_redacted = int(apdu_hex[2:4], 16) in _SENSITIVE_RESPONSE_INS
    if response_redacted:
        response_hex = ""
        for step in chain:
            step["response_hex"] = ""
            step["response_redacted"] = True

    return {
        "session_id": sid,
        "apdu": rendered_apdu,
        "apdu_redacted": apdu_redacted,
        "breakdown": rendered_breakdown,
        "response_hex": response_hex,
        "response_length": len(merged),
        "response_ascii": "[REDACTED]" if response_redacted else _ascii_preview(merged),
        "response_redacted": response_redacted,
        "sw": sw_hex,
        "sw1": f"{sw1:02X}",
        "sw2": f"{sw2:02X}",
        "sw_meaning": sw_meaning,
        "ok": sw1 == 0x90,
        "chain": chain,
        "follow_61_enabled": follow_61_flag,
        "retry_6c_enabled": retry_6c_requested,
        "retry_warning": retry_warning,
        "continuation_truncated": continuation_truncated,
    }


SEND_APDU_SPEC = ActionSpec(
    id="scp03.send_apdu",
    subsystem="SCP03",
    title="Send APDU (raw)",
    description=(
        "Transmit an arbitrary hex APDU on the active session. Auto-"
        "follows ``61xx`` / ``9Fxx`` with GET RESPONSE and retries ``6Cxx`` with "
        "the card-suggested Le (including extended cases 2E/3E/4E). "
        "Does NOT restore MF afterwards -- the "
        "card's DF / AID is left exactly where your APDU put it."
    ),
    inputs=(
        ActionField(name="session_id", label="Session", kind="string", required=True),
        ActionField(
            name="apdu",
            label="APDU (hex)",
            kind="string",
            required=True,
            placeholder="00A40004023F00",
            help="Raw ISO 7816-4 APDU. Whitespace / 0x / dashes are stripped.",
        ),
        ActionField(
            name="follow_61",
            label="Auto-follow 61xx / 9Fxx (GET RESPONSE)",
            kind="bool",
            required=False,
            default=True,
            help=(
                "When the card returns 61xx or legacy SIM 9Fxx, issue "
                "GET RESPONSE on the same logical channel."
            ),
        ),
        ActionField(
            name="retry_6c",
            label="Auto-retry 6Cxx (wrong Le)",
            kind="bool",
            required=False,
            default=True,
            help="When the card returns 6Cxx, re-send the same APDU with Le = xx.",
        ),
        ActionField(
            name="include_wire_trace",
            label="Include APDU trace bytes",
            kind="bool",
            required=False,
            default=False,
            help=(
                "Advanced diagnostics. Include clear/wrapped APDU bytes in the "
                "result; credential and authentication payloads remain redacted."
            ),
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_send_apdu,
    requires_card=True,
    tags=("apdu", "raw", "operator"),
)


# -- scp03.read_binary + scp03.read_record -----------------------------


def _dispatch_read_binary(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    path: Any = None,
) -> dict[str, Any]:
    """Standalone READ BINARY. Optionally SELECTs a path first."""
    session, transporter, sid = _get_scp03_session(session_id)
    fs_controller = session.handle["fs"]

    path_text = str(path or "").strip()
    select_trace = ""
    if path_text:
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink):
            ok = fs_controller.select(path_text, silent=False)
        select_trace = _strip_ansi(sink.getvalue())
        if ok is False:
            return {
                "session_id": sid,
                "path": path_text,
                "selected": False,
                "select_trace": select_trace,
                "ok": False,
                "hex": "",
                "length": 0,
                "decoded": None,
                "sw": "0000",
            }

    structure = str((fs_controller.current_fcp or {}).get("structure") or "").strip()
    fid = str(fs_controller.current_fid or "").upper()

    data, sw1, sw2 = transporter.transmit("00B0000000", silent=True)
    hex_data = data.hex().upper() if data else ""
    ok = sw1 == 0x90
    decoded = _decode_content_safely(fid, hex_data, path_text) if ok else None

    return {
        "session_id": sid,
        "path": path_text,
        "selected": True if path_text else None,
        "select_trace": select_trace,
        "structure": structure,
        "fid": fid,
        "sw": f"{sw1:02X}{sw2:02X}",
        "ok": ok,
        "hex": hex_data,
        "length": len(data or b""),
        "decoded": decoded,
    }


def _dispatch_read_record(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    selector: Any = None,
    path: Any = None,
) -> dict[str, Any]:
    """Read records by number (``N``), range (``Start-End``), or ``ALL``."""
    session, transporter, sid = _get_scp03_session(session_id)
    fs_controller = session.handle["fs"]

    sel_text = str(selector or "").strip()
    if len(sel_text) == 0:
        raise ValueError("selector is required (N, ALL, or Start-End).")

    # Parse selector now so we reject bad syntax before touching the card.
    start, end = _parse_record_range(sel_text)

    path_text = str(path or "").strip()
    select_trace = ""
    if path_text:
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink):
            ok = fs_controller.select(path_text, silent=False)
        select_trace = _strip_ansi(sink.getvalue())
        if ok is False:
            return {
                "session_id": sid,
                "path": path_text,
                "selector": sel_text,
                "selected": False,
                "select_trace": select_trace,
                "records": [],
            }

    structure = str((fs_controller.current_fcp or {}).get("structure") or "").strip()
    if structure not in ("Linear Fixed", "Cyclic"):
        return {
            "session_id": sid,
            "path": path_text,
            "selector": sel_text,
            "structure": structure,
            "ok": False,
            "note": f"RECORD not allowed on {structure!r}; select a Linear Fixed or Cyclic EF.",
            "records": [],
        }

    fcp = fs_controller.current_fcp or {}
    rec_len = 0
    try:
        rec_len = int(fcp.get("rec_len", 0) or 0)
    except (TypeError, ValueError):
        rec_len = 0
    le_byte = f"{rec_len:02X}" if 0 < rec_len < 0x100 else "00"

    records: list[dict[str, Any]] = []
    fid = str(fs_controller.current_fid or "").upper()
    stop_reason = "end"
    record_number = start
    while True:
        if end is not None and record_number > end:
            break
        if record_number > 254:
            stop_reason = "max_records_reached"
            break
        apdu = f"00B2{record_number:02X}04{le_byte}"
        data, sw1, sw2 = transporter.transmit(apdu, silent=True)
        if sw1 == 0x6C and sw2 > 0:
            apdu = f"00B2{record_number:02X}04{sw2:02X}"
            data, sw1, sw2 = transporter.transmit(apdu, silent=True)
        sw_str = f"{sw1:02X}{sw2:02X}"
        if sw1 != 0x90:
            if sw1 == 0x6A:
                stop_reason = "record_not_found"
            else:
                stop_reason = f"sw_{sw_str}"
            if end is None:
                break
            records.append({
                "record_number": record_number,
                "sw": sw_str,
                "ok": False,
                "hex": "",
                "length": 0,
                "decoded": None,
                "empty": True,
            })
            record_number += 1
            continue
        hex_data = data.hex().upper() if data else ""
        is_empty = len(hex_data) > 0 and (
            all(ch == "F" for ch in hex_data) or all(ch == "0" for ch in hex_data)
        )
        decoded = None if is_empty else _decode_content_safely(fid, hex_data, path_text)
        records.append({
            "record_number": record_number,
            "sw": sw_str,
            "ok": True,
            "hex": hex_data,
            "length": len(data or b""),
            "decoded": decoded,
            "empty": is_empty,
        })
        record_number += 1

    return {
        "session_id": sid,
        "path": path_text,
        "selector": sel_text,
        "structure": structure,
        "rec_len": rec_len,
        "start": start,
        "end": end,
        "stop_reason": stop_reason,
        "record_count": len(records),
        "records": records,
    }


def _parse_record_range(text: str) -> tuple[int, int | None]:
    """Return (start, end-or-None) for ``N`` / ``ALL`` / ``Start-End``."""
    token = text.strip().upper()
    if token in ("ALL", "*"):
        return 1, None
    if "-" in token:
        parts = token.split("-", 1)
        try:
            start = int(parts[0].strip())
            end = int(parts[1].strip())
        except ValueError as error:
            raise ValueError(
                f"invalid record range {text!r} (expected N or Start-End or ALL)"
            ) from error
        if start < 1 or end < start:
            raise ValueError(f"invalid record range bounds: {start}-{end}")
        return start, end
    try:
        single = int(token)
    except ValueError as error:
        raise ValueError(
            f"invalid record selector {text!r} (expected N or Start-End or ALL)"
        ) from error
    if single < 1:
        raise ValueError(f"record number must be >= 1 (got {single})")
    return single, single


READ_BINARY_SPEC = ActionSpec(
    id="scp03.read_binary",
    subsystem="SCP03",
    title="Read binary",
    description=(
        "READ BINARY against the active session. Optionally SELECTs a "
        "path first. Returns the raw hex and the content-decoded view."
    ),
    inputs=(
        ActionField(name="session_id", label="Session", kind="string", required=True),
        ActionField(
            name="path",
            label="Path (optional)",
            kind="string",
            required=False,
            placeholder="MF/ADF_USIM/EF_IMSI or blank",
            help="Leave blank to read whatever is currently selected.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_read_binary,
    requires_card=True,
    tags=("read", "transparent"),
)


READ_RECORD_SPEC = ActionSpec(
    id="scp03.read_record",
    subsystem="SCP03",
    title="Read record(s)",
    description=(
        "READ RECORD against a Linear Fixed / Cyclic EF. Selector may "
        "be a single record number, a range ``Start-End``, or ``ALL``."
    ),
    inputs=(
        ActionField(name="session_id", label="Session", kind="string", required=True),
        ActionField(
            name="selector",
            label="Selector",
            kind="string",
            required=True,
            placeholder="1 / ALL / 1-5",
            help="Record number, range, or ALL.",
        ),
        ActionField(
            name="path",
            label="Path (optional)",
            kind="string",
            required=False,
            placeholder="MF/ADF_USIM/EF_SMS or blank",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_read_record,
    requires_card=True,
    tags=("read", "records"),
)


# -- scp03.arr + scp03.dump_fs -----------------------------------------


def _dispatch_arr(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    path: Any = None,
) -> dict[str, Any]:
    """Read EF.ARR and return the decoded security rules as captured lines."""
    session, _transporter, sid = _get_scp03_session(session_id)
    fs_controller = session.handle["fs"]
    path_text = str(path or "").strip() or None

    sink = io.StringIO()
    with contextlib.redirect_stdout(sink):
        try:
            fs_controller.get_arr(path=path_text)
        except Exception as error:  # noqa: BLE001
            print(f"[!] ARR error: {error}")
    trace = _strip_ansi(sink.getvalue())

    # Split into lines and flag success if we see the header we emit.
    lines = [line for line in trace.split("\n") if line.strip()]
    ok = any("--- ARR (" in line for line in lines)
    return {
        "session_id": sid,
        "path": path_text or "(current)",
        "ok": ok,
        "lines": lines,
        "raw_trace": trace,
    }


def _dispatch_dump_fs(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    output_dir: Any = None,
) -> dict[str, Any]:
    """Dump the full live FS to an ``<output_dir>/<ICCID>/`` tree."""
    import os as _os
    from pathlib import Path as _Path

    session, _transporter, sid = _get_scp03_session(session_id)
    fs_controller = session.handle["fs"]

    out_text = str(output_dir or "").strip()
    if len(out_text) == 0:
        out_text = str(_Path(_os.path.expanduser("~/Documents")) / "FS_DUMP")
    else:
        out_text = str(_Path(_os.path.expanduser(out_text)))

    if _os.path.basename(out_text) != "FS_DUMP":
        out_text = str(_Path(out_text) / "FS_DUMP")

    sink = io.StringIO()
    err: str = ""
    with contextlib.redirect_stdout(sink):
        try:
            fs_controller.dump_live_fs(out_text)
        except Exception as error:  # noqa: BLE001
            err = str(error)
    trace = _strip_ansi(sink.getvalue())

    # Try to surface the per-ICCID root directory that dump_live_fs created.
    created_root = ""
    try:
        root = _Path(out_text).resolve()
        if root.is_dir():
            subdirs = [p for p in root.iterdir() if p.is_dir()]
            subdirs.sort(key=lambda p: p.stat().st_mtime, reverse=True)
            if len(subdirs) > 0:
                created_root = str(subdirs[0])
    except Exception:  # noqa: BLE001
        created_root = ""

    return {
        "session_id": sid,
        "output_dir": out_text,
        "created_root": created_root,
        "ok": err == "" and len(trace) > 0,
        "error": err,
        "raw_trace": trace,
        "lines": [line for line in trace.split("\n") if line.strip()],
    }


ARR_SPEC = ActionSpec(
    id="scp03.arr",
    subsystem="SCP03",
    title="Read EF.ARR",
    description=(
        "Decode EF.ARR (access rules). If no path is supplied, uses "
        "whatever is currently selected and chooses between 2F06 "
        "(MF-scope) and 6F06 (ADF-scope) heuristically."
    ),
    inputs=(
        ActionField(name="session_id", label="Session", kind="string", required=True),
        ActionField(
            name="path",
            label="Path (optional)",
            kind="string",
            required=False,
            placeholder="MF / USIM / FID (leave blank = current)",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_arr,
    requires_card=True,
    tags=("arr", "security"),
)


DUMP_FS_SPEC = ActionSpec(
    id="scp03.dump_fs",
    subsystem="SCP03",
    title="Dump file system",
    description=(
        "Walk the live file system and dump every reachable DF/EF to "
        "disk under ``<output_dir>/FS_DUMP/<ICCID>/``. Per-file text "
        "files carry FCP + raw + decoded payload."
    ),
    inputs=(
        ActionField(name="session_id", label="Session", kind="string", required=True),
        ActionField(
            name="output_dir",
            label="Output dir",
            kind="directory",
            required=False,
            placeholder="~/Documents (default)",
            help="Parent directory; the dumper creates an FS_DUMP/<ICCID>/ tree inside. Double-click to browse.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_dump_fs,
    requires_card=True,
    tags=("dump", "fs"),
)


get_registry().register(SCAN_SPEC)
get_registry().register(READ_SELECTED_SPEC)
get_registry().register(SELECT_SPEC)
get_registry().register(LIST_APPS_SPEC)
get_registry().register(CLOSE_SESSION_SPEC)

get_registry().register(ATR_SPEC)
get_registry().register(ENSURE_FS_ROOT_SPEC)
get_registry().register(RESET_SPEC)
get_registry().register(RECOVER_SESSION_SPEC)
get_registry().register(CARD_INFO_SPEC)
get_registry().register(DECODE_SPEC)
get_registry().register(SEND_APDU_SPEC)
get_registry().register(READ_BINARY_SPEC)
get_registry().register(READ_RECORD_SPEC)
get_registry().register(ARR_SPEC)
get_registry().register(DUMP_FS_SPEC)


# ======================================================================
# C-2 -- auth + GP registry + profile telemetry
# ======================================================================
#
# Every C-2 dispatcher reuses the existing scp03 session (same transporter
# that ``scp03.scan`` parked in the session manager). GP-layer helpers
# (``GlobalPlatformManager``) are lazily instantiated per session and
# cached on ``session.handle["gp"]``; they survive as long as the tab.


def _load_workspace_gp_keys() -> dict[str, str]:
    """Load the canonical persisted SCP03/SCP02 key configuration."""
    from SCP03.config import Config as Scp03Config
    from SCP03.config import load_scp03_runtime_parser

    keys = dict(Scp03Config.DEFAULT_KEYS)
    parser = load_scp03_runtime_parser()
    if "KEYS" in parser:
        keys.update({str(key): str(value) for key, value in parser["KEYS"].items()})
    return keys


def _get_or_make_gp_ctrl(session: Any, *, refresh: bool = False) -> Any:
    """Return the cached ``GlobalPlatformManager`` or build one on demand.

    Keys come from the canonical workspace/inventory resolver. ``refresh``
    creates a fresh manager so per-attempt key/AID overrides can never
    become sticky across later authentication attempts.
    """
    gp = session.handle.get("gp")
    if gp is not None and not refresh:
        return gp
    from SCP03.logic.gp import GlobalPlatformManager

    keys = _load_workspace_gp_keys()
    transporter = session.handle["transporter"]
    # Silence any stderr banners the GP manager wants to push on boot --
    # ``pending_demo_keys_warning`` is surfaced via the response instead.
    gp = GlobalPlatformManager(transporter, keys)
    session.handle["gp"] = gp
    return gp


def _run_gp_quietly(gp: Any, fn_name: str, *args: Any, **kwargs: Any) -> tuple[Any, str]:
    """Run a GP manager method, capturing its stdout into a text blob."""
    fn = getattr(gp, fn_name)
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink):
        result = fn(*args, **kwargs)
    return result, _strip_ansi(sink.getvalue())


def _session_auth_status(transporter: Any) -> dict[str, Any]:
    """Snapshot the current secure session on a transporter, if any."""
    session = getattr(transporter, "session", None)
    if session is None:
        return {"authenticated": False, "protocol": None, "kvn": None}
    is_auth = bool(getattr(session, "is_authenticated", False))
    protocol = getattr(session, "protocol_name", None)
    sec_level = getattr(session, "sec_level", None)
    sec_level_hex = f"{sec_level:02X}" if isinstance(sec_level, int) else None
    return {
        "authenticated": is_auth,
        "protocol": protocol,
        "sec_level": sec_level_hex,
    }


def _apply_auth_key_overrides(
    gp: Any,
    protocol: str,
    *,
    kvn_override: str,
    enc_override: str,
    mac_override: str,
    dek_override: str,
) -> set[str]:
    """Swap the GP manager's keyset for this authenticate call.

    Returns the set of fields that were actually overridden so the
    response can tell the caller which key material took effect (the
    GUI's auth prompt surfaces this so operators know whether they hit
    the workspace default or a session-scoped override).

    All values are hex strings; empty / whitespace-only inputs mean
    "leave the underlying key untouched". Malformed hex raises
    ``ValueError`` -- the GP manager would otherwise crash downstream
    with a cryptography stack trace that's painful to decode at the
    action layer.
    """
    applied: set[str] = set()
    proto = str(protocol or "SCP03").strip().upper()

    def _clean(raw: Any, label: str) -> str:
        return _normalize_hex(raw, label=label, allow_empty=True)

    enc_hex = _clean(enc_override, "enc_key")
    mac_hex = _clean(mac_override, "mac_key")
    dek_hex = _clean(dek_override, "dek_key")
    kvn_hex = _clean(kvn_override, "kvn")
    if len(kvn_hex) > 0 and len(kvn_hex) != 2:
        raise ValueError(f"kvn must be a single byte (2 hex chars), got {kvn_override!r}")

    allowed_key_lengths = (16, 24) if proto == "SCP02" else (16, 24, 32)
    for label, value in (
        ("enc_key", enc_hex),
        ("mac_key", mac_hex),
        ("dek_key", dek_hex),
    ):
        if value and len(value) // 2 not in allowed_key_lengths:
            choices = " or ".join(str(length) for length in allowed_key_lengths)
            raise ValueError(
                f"{label} must be {choices} bytes for {proto} "
                f"(got {len(value) // 2})."
            )

    if proto == "SCP02":
        keyset = dict(getattr(gp, "scp02_keys", None) or {})
        if enc_hex:
            keyset["enc"] = bytes.fromhex(enc_hex)
            applied.add("enc_key")
        if mac_hex:
            keyset["mac"] = bytes.fromhex(mac_hex)
            applied.add("mac_key")
        if dek_hex:
            keyset["dek"] = bytes.fromhex(dek_hex)
            applied.add("dek_key")
        gp.scp02_keys = keyset
        if kvn_hex:
            gp.scp02_kvn = int(kvn_hex, 16)
            applied.add("kvn")
    else:
        keyset = dict(getattr(gp, "scp03_keys", None) or {})
        if enc_hex:
            keyset["kenc"] = bytes.fromhex(enc_hex)
            applied.add("enc_key")
        if mac_hex:
            keyset["kmac"] = bytes.fromhex(mac_hex)
            applied.add("mac_key")
        if dek_hex:
            keyset["dek"] = bytes.fromhex(dek_hex)
            applied.add("dek_key")
        gp.scp03_keys = keyset
        if kvn_hex:
            gp.scp03_kvn = int(kvn_hex, 16)
            applied.add("kvn")

    return applied


def _dispatch_auth(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    target_aid: Any = None,
    protocol: str = "SCP03",
    kvn: Any = None,
    enc_key: Any = None,
    mac_key: Any = None,
    dek_key: Any = None,
) -> dict[str, Any]:
    """Authenticate the active session to a Security Domain (SCP03/02).

    The optional ``kvn`` / ``enc_key`` / ``mac_key`` / ``dek_key`` hex
    overrides bypass the workspace config so the operator can authenticate
    against a card whose production keys aren't checked into the Workspace
    keybag. Empty / omitted values use the persisted workspace/inventory
    keyset for this attempt.
    """
    session, transporter, sid = _get_scp03_session(session_id)
    # Authentication overrides are request-scoped. Rebuild from persisted
    # workspace keys and the canonical target AID on every attempt.
    gp = _get_or_make_gp_ctrl(session, refresh=True)

    aid_text = str(target_aid or "").strip().upper().replace(" ", "")
    if len(aid_text) > 0:
        # Override the GP manager's target AID before authentication so the
        # session binds to the requested SD.
        try:
            gp.target_aid = bytes.fromhex(aid_text)
        except ValueError as error:
            raise ValueError(f"invalid target_aid hex: {error}") from error

    protocol_norm = str(protocol or "SCP03").strip().upper()
    if protocol_norm not in ("SCP03", "SCP02"):
        raise ValueError(f"unsupported protocol: {protocol_norm!r}")

    applied_overrides = _apply_auth_key_overrides(
        gp,
        protocol_norm,
        kvn_override=kvn,
        enc_override=enc_key,
        mac_override=mac_key,
        dek_override=dek_key,
    )

    ok, trace = _run_gp_quietly(gp, "authenticate", protocol_norm)

    status = _session_auth_status(transporter)
    kvn_hex = None
    if protocol_norm == "SCP03":
        kvn_hex = f"{gp.scp03_kvn:02X}"
    else:
        kvn_hex = f"{gp.scp02_kvn:02X}"
    warning = getattr(gp, "pending_demo_keys_warning", None)
    result = {
        "session_id": sid,
        "ok": bool(ok),
        "protocol": protocol_norm,
        "target_aid": gp.target_aid.hex().upper(),
        "kvn": kvn_hex,
        "authenticated": status.get("authenticated", False),
        "active_protocol": gp.get_active_protocol_name(),
        "sec_level": status.get("sec_level"),
        # Which override fields actually took effect (never includes the
        # key bytes themselves -- just the names, so the GUI can show a
        # "used custom keys" chip without leaking material into the log).
        "overrides_applied": sorted(applied_overrides),
        "trace": trace,
        "warning": str(warning) if warning else None,
    }
    if warning:
        gp.pending_demo_keys_warning = None
    return result


def _dispatch_auth_scp03(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    target_aid: Any = None,
    kvn: Any = None,
    enc_key: Any = None,
    mac_key: Any = None,
    dek_key: Any = None,
) -> dict[str, Any]:
    return _dispatch_auth(
        ctx,
        session_id=session_id,
        target_aid=target_aid,
        protocol="SCP03",
        kvn=kvn,
        enc_key=enc_key,
        mac_key=mac_key,
        dek_key=dek_key,
    )


def _dispatch_auth_scp02(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    target_aid: Any = None,
    kvn: Any = None,
    enc_key: Any = None,
    mac_key: Any = None,
    dek_key: Any = None,
) -> dict[str, Any]:
    return _dispatch_auth(
        ctx,
        session_id=session_id,
        target_aid=target_aid,
        protocol="SCP02",
        kvn=kvn,
        enc_key=enc_key,
        mac_key=mac_key,
        dek_key=dek_key,
    )


def _dispatch_auth_status(
    ctx: ActionContext,
    *,
    session_id: Any = None,
) -> dict[str, Any]:
    """Report the current secure-session state without touching the card.

    The GUI polls this when a tab is restored from ``localStorage`` -- the
    saved ``sessionId`` may still resolve to a live SCP session on the
    backend, in which case the operator shouldn't have to re-authenticate
    just because they reloaded the page. Purely observational; no APDUs
    are sent, no key material is dereferenced.
    """
    session, transporter, sid = _get_scp03_session(session_id)
    gp = session.handle.get("gp") if hasattr(session, "handle") else None
    status = _session_auth_status(transporter)
    target_aid_hex = ""
    active_protocol = status.get("protocol") or ""
    if gp is not None:
        try:
            target_aid_hex = bytes(getattr(gp, "target_aid", b"") or b"").hex().upper()
        except Exception:  # noqa: BLE001 -- best-effort, not a hard error
            target_aid_hex = ""
        try:
            active_protocol = active_protocol or gp.get_active_protocol_name()
        except Exception:  # noqa: BLE001
            pass
    return {
        "session_id": sid,
        "authenticated": bool(status.get("authenticated", False)),
        "protocol": active_protocol or "",
        "sec_level": status.get("sec_level") or "",
        "target_aid": target_aid_hex,
    }


def _dispatch_logout(ctx: ActionContext, *, session_id: Any = None) -> dict[str, Any]:
    """Close any live SCP03/02 session on the transporter (no reader release)."""
    _session, transporter, sid = _get_scp03_session(session_id)
    was_active = False
    try:
        was_active = bool(transporter.logout())
    except Exception:  # noqa: BLE001 -- surface failure but never raise
        was_active = False
    return {
        "session_id": sid,
        "was_active": was_active,
        "status": _session_auth_status(transporter),
    }


def _dispatch_keys(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    target_aid: Any = None,
) -> dict[str, Any]:
    """Return the GP key-info template (EXTENDED INFO, tag E0)."""
    session, _transporter, sid = _get_scp03_session(session_id)
    gp = _get_or_make_gp_ctrl(session)
    aid_text = str(target_aid or "").strip().upper().replace(" ", "") or None
    info = gp.get_keys_info_data(target_aid_hex=aid_text)
    return {
        "session_id": sid,
        "target_aid": aid_text or gp.target_aid.hex().upper(),
        "status": info.get("status", ""),
        "entries": info.get("entries", []),
        "raw_hex": info.get("raw_hex", ""),
    }


def _dispatch_registry(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    kind: str = "APPS",
) -> dict[str, Any]:
    """Dump the GP card registry for one of APPS / PACKAGES / SD."""
    session, _transporter, sid = _get_scp03_session(session_id)
    gp = _get_or_make_gp_ctrl(session)
    kind_norm = str(kind or "APPS").strip().upper()
    if kind_norm not in ("APPS", "PACKAGES", "SD"):
        raise ValueError(f"registry kind must be APPS | PACKAGES | SD (got {kind!r})")
    report = gp.get_registry_data(kind=kind_norm)
    return {
        "session_id": sid,
        "kind": kind_norm,
        "status": report.get("status", ""),
        "pages": report.get("pages", 0),
        "count": report.get("count", 0),
        "entries": report.get("entries", []),
        "raw_hex": report.get("raw_hex", ""),
    }


def _dispatch_registry_apps(ctx: ActionContext, *, session_id: Any = None) -> dict[str, Any]:
    return _dispatch_registry(ctx, session_id=session_id, kind="APPS")


def _dispatch_registry_pkgs(ctx: ActionContext, *, session_id: Any = None) -> dict[str, Any]:
    return _dispatch_registry(ctx, session_id=session_id, kind="PACKAGES")


def _dispatch_registry_sd(ctx: ActionContext, *, session_id: Any = None) -> dict[str, Any]:
    return _dispatch_registry(ctx, session_id=session_id, kind="SD")


def _parse_hex_byte(text: str, *, label: str) -> int:
    """Parse a single hex byte like ``'2F'`` / ``'0x80'`` / ``128``."""
    cleaned = str(text or "").strip().lower().removeprefix("0x")
    if len(cleaned) == 0:
        raise ValueError(f"{label} is required (hex byte, e.g. 2F)")
    try:
        value = int(cleaned, 16)
    except ValueError as error:
        raise ValueError(f"invalid {label}: {text!r}") from error
    if value < 0 or value > 0xFF:
        raise ValueError(f"{label} out of range 00..FF: {text!r}")
    return value


def _dispatch_get_data(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    p1: Any = None,
    p2: Any = None,
) -> dict[str, Any]:
    """GET DATA (80CA P1 P2 00) -- returns raw hex plus a TLV decode when parseable."""
    session, _transporter, sid = _get_scp03_session(session_id)
    gp = _get_or_make_gp_ctrl(session)

    p1_val = _parse_hex_byte(p1, label="P1")
    p2_val = _parse_hex_byte(p2, label="P2")

    data, sw1, sw2 = gp.get_data_raw(p1_val, p2_val)
    data_bytes = bytes(data or b"")
    decoded: Any = None
    decode_error: str | None = None
    if sw1 == 0x90 and len(data_bytes) > 0:
        try:
            from SCP03.core.utils import TlvParser

            parsed = TlvParser.parse(data_bytes)
            decoded = _tlv_parsed_to_json(parsed)
        except Exception as error:  # noqa: BLE001
            decode_error = str(error)

    return {
        "session_id": sid,
        "p1": f"{p1_val:02X}",
        "p2": f"{p2_val:02X}",
        "sw": f"{sw1:02X}{sw2:02X}",
        "length": len(data_bytes),
        "hex": data_bytes.hex().upper(),
        "decoded": decoded,
        "decode_error": decode_error,
    }


def _tlv_parsed_to_json(obj: Any) -> Any:
    """Convert the TlvParser tree (dict[int, bytes | dict | list]) into JSON-safe form."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for tag, value in obj.items():
            key = f"{tag:02X}" if isinstance(tag, int) else str(tag)
            out[key] = _tlv_parsed_to_json(value)
        return out
    if isinstance(obj, list):
        return [_tlv_parsed_to_json(item) for item in obj]
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return bytes(obj).hex().upper()
    return obj


def _dispatch_list_profiles(ctx: ActionContext, *, session_id: Any = None) -> dict[str, Any]:
    """Pull the SGP.22 profile list (BF2D00) and return structured rows."""
    session, _transporter, sid = _get_scp03_session(session_id)
    gp = _get_or_make_gp_ctrl(session)
    sgp22 = gp.sgp22

    try:
        sgp22._select_isd_r()
        data, sw1, sw2 = sgp22._send_store_data_with_retry_ladder("BF2D00")
        data_bytes = bytes(data or b"")
        profiles: list[dict[str, Any]] = []
        parse_error: str | None = None
        if sw1 == 0x90 and len(data_bytes) > 0:
            try:
                profiles = list(sgp22._profile_list_to_dicts(data_bytes))
            except Exception as error:  # noqa: BLE001
                parse_error = str(error)

        return {
            "session_id": sid,
            "sw": f"{sw1:02X}{sw2:02X}",
            "count": len(profiles),
            "profiles": profiles,
            "raw_hex": data_bytes.hex().upper(),
            "parse_error": parse_error,
        }
    finally:
        _restore_fs_root_best_effort(session)


def _dispatch_profile_scan(ctx: ActionContext, *, session_id: Any = None) -> dict[str, Any]:
    """Run the bundled SGP.22/SGP.32 retrieval set and return a structured report."""
    session, _transporter, sid = _get_scp03_session(session_id)
    gp = _get_or_make_gp_ctrl(session)
    sgp22 = gp.sgp22

    try:
        report = sgp22.get_euicc_report()
        return {
            "session_id": sid,
            "eid": report.get("eid", ""),
            "profiles": report.get("profiles", []),
            "euicc_info1": report.get("euicc_info1", {}),
            "euicc_info2": report.get("euicc_info2", {}),
            "euicc_configured_data": report.get("euicc_configured_data", {}),
            "euicc_info1_raw": report.get("euicc_info1_raw", ""),
            "euicc_info2_raw": report.get("euicc_info2_raw", ""),
            "euicc_configured_data_raw": report.get("euicc_configured_data_raw", ""),
        }
    finally:
        _restore_fs_root_best_effort(session)


def _dispatch_list_aids(ctx: ActionContext) -> dict[str, Any]:
    """Read the AID registry file and return a sorted list of aliases.

    This action does NOT require a session -- it reflects workspace state
    only (``Workspace/SCP03/aid.txt``). Available even when no reader is
    attached.
    """
    from SCP03.config import Config as Scp03Config

    Scp03Config.initialize_workspace()
    path = str(Scp03Config.AID_FILE)
    entries: list[dict[str, str]] = []
    read_error: str | None = None
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if len(line) == 0:
                    continue
                if line.startswith("#"):
                    continue
                parts = line.split(":", 2)
                if len(parts) < 2:
                    continue
                name = parts[0].strip().upper()
                aid = parts[1].strip().upper().replace(" ", "")
                role = parts[2].strip() if len(parts) >= 3 else ""
                if len(name) == 0 or len(aid) == 0:
                    continue
                entries.append({"name": name, "aid": aid, "role": role})
    except FileNotFoundError:
        read_error = f"aid.txt not found at {path}"
    except Exception as error:  # noqa: BLE001
        read_error = str(error)
    entries.sort(key=lambda row: row.get("name", ""))
    return {
        "path": path,
        "count": len(entries),
        "entries": entries,
        "error": read_error,
    }


# --- C-2 action specs --------------------------------------------------


_SESSION_FIELD = ActionField(
    name="session_id", label="Session", kind="string", required=True
)
_OPTIONAL_TARGET_AID_FIELD = ActionField(
    name="target_aid",
    label="Target AID",
    kind="hex",
    required=False,
    placeholder="A0000005591010FFFFFFFF8900000100",
    help="Security Domain AID to bind to. Leave blank to use ISD.",
)


# Optional key-override fields reused by both auth specs. Empty inputs
# fall through to the workspace keybag (``Config.DEFAULT_KEYS``); populated
# inputs override for this authenticate call only and are forgotten once
# the GP controller is rebuilt (rescan / reset). Never persisted.
_AUTH_KVN_FIELD = ActionField(
    name="kvn",
    label="KVN override",
    kind="hex",
    required=False,
    placeholder="e.g. 30",
    help="Optional key version number (1 byte). Blank = use the workspace default.",
)
_AUTH_ENC_FIELD = ActionField(
    name="enc_key",
    label="ENC key override",
    kind="hex",
    required=False,
    placeholder="SCP02: 16/24 bytes; SCP03: 16/24/32",
    help="Optional ENC/KENC key. Blank = use workspace key. Not persisted.",
    secret=True,
)
_AUTH_MAC_FIELD = ActionField(
    name="mac_key",
    label="MAC key override",
    kind="hex",
    required=False,
    placeholder="SCP02: 16/24 bytes; SCP03: 16/24/32",
    help="Optional MAC/KMAC key. Blank = use workspace key. Not persisted.",
    secret=True,
)
_AUTH_DEK_FIELD = ActionField(
    name="dek_key",
    label="DEK key override",
    kind="hex",
    required=False,
    placeholder="SCP02: 16/24 bytes; SCP03: 16/24/32",
    help="Optional DEK key. Blank = use workspace key. Not persisted.",
    secret=True,
)


AUTH_SCP03_SPEC = ActionSpec(
    id="scp03.auth_scp03",
    subsystem="SCP03",
    title="Authenticate SCP03",
    description=(
        "INITIALIZE UPDATE + EXTERNAL AUTHENTICATE against the target "
        "Security Domain. Defaults to the workspace SCP03 keys; supply "
        "KVN / ENC / MAC / DEK overrides for a session-scoped keyset."
    ),
    inputs=(
        _SESSION_FIELD,
        _OPTIONAL_TARGET_AID_FIELD,
        _AUTH_KVN_FIELD,
        _AUTH_ENC_FIELD,
        _AUTH_MAC_FIELD,
        _AUTH_DEK_FIELD,
    ),
    output_kind="json",
    dispatcher=_dispatch_auth_scp03,
    requires_card=True,
    tags=("auth", "scp03"),
)


AUTH_SCP02_SPEC = ActionSpec(
    id="scp03.auth_scp02",
    subsystem="SCP03",
    title="Authenticate SCP02",
    description=(
        "INITIALIZE UPDATE + EXTERNAL AUTHENTICATE against the target "
        "Security Domain. Defaults to the workspace SCP02 keys; supply "
        "KVN / ENC / MAC / DEK overrides for a session-scoped keyset."
    ),
    inputs=(
        _SESSION_FIELD,
        _OPTIONAL_TARGET_AID_FIELD,
        _AUTH_KVN_FIELD,
        _AUTH_ENC_FIELD,
        _AUTH_MAC_FIELD,
        _AUTH_DEK_FIELD,
    ),
    output_kind="json",
    dispatcher=_dispatch_auth_scp02,
    requires_card=True,
    tags=("auth", "scp02"),
)


AUTH_STATUS_SPEC = ActionSpec(
    id="scp03.auth_status",
    subsystem="SCP03",
    title="Secure-session status",
    description=(
        "Report whether the active session is authenticated, which "
        "protocol + Security Domain it's bound to, and the active "
        "security level. Read-only; never sends an APDU."
    ),
    inputs=(_SESSION_FIELD,),
    output_kind="json",
    dispatcher=_dispatch_auth_status,
    # Passive observational probe -- inspects the cached transporter /
    # GP state for the given session but never opens a new PC/SC
    # handle and never sends an APDU. We deliberately report
    # ``requires_card=False`` so the GUI can poll auth state after a
    # page reload without competing with the active scan for the
    # reader handle (pcsc-lite serialises connections per-reader).
    requires_card=False,
    tags=("auth", "status"),
)


LOGOUT_SPEC = ActionSpec(
    id="scp03.logout",
    subsystem="SCP03",
    title="Logout (close secure session)",
    description="Drop the current SCP03/02 secure session (reader stays attached).",
    inputs=(_SESSION_FIELD,),
    output_kind="json",
    dispatcher=_dispatch_logout,
    requires_card=True,
    tags=("auth", "logout"),
)


KEYS_SPEC = ActionSpec(
    id="scp03.keys",
    subsystem="SCP03",
    title="Keys (key-info template)",
    description=(
        "GET DATA tag E0 on the target Security Domain and decode the "
        "key template (KVN, ID, type, length)."
    ),
    inputs=(_SESSION_FIELD, _OPTIONAL_TARGET_AID_FIELD),
    output_kind="json",
    dispatcher=_dispatch_keys,
    requires_card=True,
    tags=("keys", "registry"),
)


REGISTRY_APPS_SPEC = ActionSpec(
    id="scp03.registry_apps",
    subsystem="SCP03",
    title="GP registry -- applications",
    description="GET STATUS P1=40 -- list installed applications and their LCS.",
    inputs=(_SESSION_FIELD,),
    output_kind="json",
    dispatcher=_dispatch_registry_apps,
    requires_card=True,
    tags=("registry", "apps"),
)


REGISTRY_PKGS_SPEC = ActionSpec(
    id="scp03.registry_pkgs",
    subsystem="SCP03",
    title="GP registry -- packages",
    description="GET STATUS P1=20 -- list loaded executable load files.",
    inputs=(_SESSION_FIELD,),
    output_kind="json",
    dispatcher=_dispatch_registry_pkgs,
    requires_card=True,
    tags=("registry", "packages"),
)


REGISTRY_SD_SPEC = ActionSpec(
    id="scp03.registry_sd",
    subsystem="SCP03",
    title="GP registry -- security domains",
    description="GET STATUS P1=80 -- list security domains.",
    inputs=(_SESSION_FIELD,),
    output_kind="json",
    dispatcher=_dispatch_registry_sd,
    requires_card=True,
    tags=("registry", "sd"),
)


GET_DATA_SPEC = ActionSpec(
    id="scp03.get_data",
    subsystem="SCP03",
    title="GET DATA (tag P1/P2)",
    description=(
        "Issue 80CA P1 P2 00 on the selected application and return the "
        "raw response plus a TLV decode when parseable."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(
            name="p1",
            label="P1",
            kind="hex",
            required=True,
            placeholder="2F",
            help="High tag byte (e.g. 9F for CPLC tag 9F7F).",
        ),
        ActionField(
            name="p2",
            label="P2",
            kind="hex",
            required=True,
            placeholder="00",
            help="Low tag byte (e.g. 7F for CPLC tag 9F7F).",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_get_data,
    requires_card=True,
    tags=("get-data", "tlv"),
)


LIST_PROFILES_SPEC = ActionSpec(
    id="scp03.list_profiles",
    subsystem="SCP03",
    title="List profiles (SGP.22 ES10c)",
    description=(
        "Select ISD-R and retrieve the profile list via ES10c "
        "(STORE DATA BF2D00), returning a structured rows view."
    ),
    inputs=(_SESSION_FIELD,),
    output_kind="json",
    dispatcher=_dispatch_list_profiles,
    requires_card=True,
    tags=("scope:isdr", "profiles", "sgp22"),
)


PROFILE_SCAN_SPEC = ActionSpec(
    id="scp03.profile_scan",
    subsystem="SCP03",
    title="Profile scan (SGP.22 + SGP.32)",
    description=(
        "Run the bundled ES10c/ES10b retrieval set (GetEID, GetProfilesInfo, "
        "GetConfiguredData, EuiccInfo1, EuiccInfo2) and return a structured "
        "euicc report."
    ),
    inputs=(_SESSION_FIELD,),
    output_kind="json",
    dispatcher=_dispatch_profile_scan,
    requires_card=True,
    tags=("profiles", "scan", "sgp22"),
)


LIST_AIDS_SPEC = ActionSpec(
    id="scp03.list_aids",
    subsystem="SCP03",
    title="List AID aliases (aid.txt)",
    description="Read the workspace AID registry and return every alias.",
    inputs=(),
    output_kind="json",
    dispatcher=_dispatch_list_aids,
    requires_card=False,
    tags=("aid", "registry"),
)


get_registry().register(AUTH_SCP03_SPEC)
get_registry().register(AUTH_SCP02_SPEC)
get_registry().register(AUTH_STATUS_SPEC)
get_registry().register(LOGOUT_SPEC)
get_registry().register(KEYS_SPEC)
get_registry().register(REGISTRY_APPS_SPEC)
get_registry().register(REGISTRY_PKGS_SPEC)
get_registry().register(REGISTRY_SD_SPEC)
get_registry().register(GET_DATA_SPEC)
get_registry().register(LIST_PROFILES_SPEC)
get_registry().register(PROFILE_SCAN_SPEC)
get_registry().register(LIST_AIDS_SPEC)


# ======================================================================
# C-3 -- mutation + validation + exports
# ======================================================================
#
# These dispatchers all live behind explicit ``confirm`` gates in the
# frontend -- the backend still executes whatever the caller asks.
# Authentication is the card's responsibility: any mutation that
# requires secure messaging returns 69 82 / 69 85 unless the session is
# already authenticated via ``scp03.auth_scp03`` / ``scp03.auth_scp02``.


def _require_auth_session(transporter: Any) -> None:
    """Raise if there is no live, authenticated SCP session on the card."""
    session = getattr(transporter, "session", None)
    if session is None or bool(getattr(session, "is_authenticated", False)) is False:
        raise ValueError(
            "no authenticated secure session -- run scp03.auth_scp03 / auth_scp02 first"
        )


def _dispatch_set_status(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    target_aid: Any = None,
    state_byte: Any = None,
) -> dict[str, Any]:
    """GP SET STATUS -- change an application's lifecycle state."""
    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)

    aid_text = str(target_aid or "").strip().upper().replace(" ", "")
    if len(aid_text) == 0:
        raise ValueError("target_aid is required.")
    try:
        bytes.fromhex(aid_text)
    except ValueError as error:
        raise ValueError(f"invalid target_aid hex: {error}") from error

    state_val = _parse_hex_byte(state_byte, label="state_byte")

    gp = _get_or_make_gp_ctrl(session)
    _result, trace = _run_gp_quietly(gp, "set_status", aid_text, state_val)

    return {
        "session_id": sid,
        "target_aid": aid_text,
        "state_byte": f"{state_val:02X}",
        "state_name": _SET_STATUS_STATE_NAMES.get(state_val, f"0x{state_val:02X}"),
        "trace": trace,
    }


# GPC v2.3.1 §11.1.1 Tables 11-4 / 11-5 (Application and Security Domain
# life cycle): b8 set means LOCKED; an SD locking another entity only uses b8
# (§11.10.2.2), so '80' is the lock request and '00' the unlock. 7F / FF are
# the card states of Table 11-6, reachable with status type '80' only.
_SET_STATUS_STATE_NAMES = {
    0x00: "UNLOCK (back to previous state)",
    0x01: "OP_READY (card)",
    0x03: "INSTALLED",
    0x07: "SELECTABLE",
    0x0F: "PERSONALIZED",
    0x7F: "CARD_LOCKED (card)",
    0x80: "LOCKED",
    0x83: "LOCKED (INSTALLED)",
    0x87: "LOCKED (SELECTABLE)",
    0x8F: "LOCKED (PERSONALIZED)",
    0xFF: "TERMINATED (card)",
}


def _dispatch_lock(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    target_aid: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    if bool(confirm) is False:
        raise ValueError("confirm must be true -- locking an application is irreversible on some cards.")
    return _dispatch_set_status(
        ctx,
        session_id=session_id,
        target_aid=target_aid,
        state_byte="80",
    )


def _dispatch_unlock(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    target_aid: Any = None,
) -> dict[str, Any]:
    return _dispatch_set_status(
        ctx,
        session_id=session_id,
        target_aid=target_aid,
        state_byte="07",
    )


def _dispatch_delete(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    target_aid: Any = None,
    recursive: bool = True,
) -> dict[str, Any]:
    """GP DELETE -- remove an application / package (optionally recursive)."""
    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)

    aid_text = str(target_aid or "").strip().upper().replace(" ", "")
    if len(aid_text) == 0:
        raise ValueError("target_aid is required.")
    try:
        bytes.fromhex(aid_text)
    except ValueError as error:
        raise ValueError(f"invalid target_aid hex: {error}") from error

    gp = _get_or_make_gp_ctrl(session)
    _result, trace = _run_gp_quietly(gp, "delete_object", aid_text, bool(recursive))

    return {
        "session_id": sid,
        "target_aid": aid_text,
        "recursive": bool(recursive),
        "trace": trace,
    }


def _dispatch_store_data(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    data: Any = None,
    p1: Any = None,
    p2: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    """GP STORE DATA -- hand-crafted or auto-chunked payload."""
    if bool(confirm) is False:
        raise ValueError("confirm must be true -- STORE DATA writes arbitrary data to the card.")
    hex_text = str(data or "").strip().upper().replace(" ", "")
    if len(hex_text) == 0:
        raise ValueError("data is required (hex string).")
    if len(hex_text) % 2 != 0:
        raise ValueError("data has odd length (expecting hex pairs).")
    try:
        bytes.fromhex(hex_text)
    except ValueError as error:
        raise ValueError(f"invalid data hex: {error}") from error

    p1_str = str(p1 or "").strip()
    p2_str = str(p2 or "").strip()
    p1_val = _parse_hex_byte(p1_str, label="P1") if p1_str else None
    p2_val = _parse_hex_byte(p2_str, label="P2") if p2_str else None
    if (p1_val is None) != (p2_val is None):
        raise ValueError("provide both P1 and P2 or neither (for auto-chunking).")

    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)

    gp = _get_or_make_gp_ctrl(session)
    _result, trace = _run_gp_quietly(gp, "store_data", hex_text, p1_val, p2_val)

    return {
        "session_id": sid,
        "bytes": len(hex_text) // 2,
        "p1": f"{p1_val:02X}" if p1_val is not None else None,
        "p2": f"{p2_val:02X}" if p2_val is not None else None,
        "trace": trace,
    }


def _dispatch_update_binary(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    hex_data: Any = None,
    path: Any = None,
    offset: Any = 0,
    confirm: Any = None,
) -> dict[str, Any]:
    """UPDATE BINARY (00D6 P1 P2) on the current or named EF.

    When ``path`` is supplied we SELECT it first (capturing the select
    trace). The underlying helper still targets offset 0x0000 unless the
    caller overrides ``offset`` (P1||P2).
    """
    if bool(confirm) is False:
        raise ValueError("confirm must be true -- UPDATE BINARY overwrites file content on the card.")
    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)
    fs_controller = session.handle["fs"]

    hex_text = _normalize_hex(hex_data, label="hex_data")
    payload = bytes.fromhex(hex_text)

    try:
        offset_int = int(str(offset or 0), 0)
    except (TypeError, ValueError) as error:
        raise ValueError(f"offset must be an integer in range 0..32767: {offset!r}") from error
    if offset_int < 0 or offset_int > 0x7FFF:
        raise ValueError(f"offset out of range 0..32767: {offset_int}")
    if offset_int + len(payload) > 0x8000:
        raise ValueError(
            "offset + payload length exceeds the 15-bit absolute-offset range "
            f"(offset={offset_int}, bytes={len(payload)})."
        )

    select_trace = ""
    path_text = str(path or "").strip()
    selected_path = ""
    if path_text:
        selected_path = _normalise_fs_path(path_text)
        if "/" in selected_path or selected_path.upper() == "MF":
            _restore_fs_root_best_effort(session)
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink):
            ok = fs_controller.select(selected_path, silent=False)
        select_trace = _strip_ansi(sink.getvalue())
        if ok is False:
            return {
                "session_id": sid,
                "path": path_text,
                "resolved_path": selected_path,
                "selected": False,
                "select_trace": select_trace,
                "ok": False,
                "sw": "0000",
                "bytes": 0,
                "bytes_written": 0,
                "offset": offset_int,
                "chunks": [],
                "trace": "",
            }

    # UPDATE BINARY uses a short command APDU, so split bodies above 255
    # bytes into consecutive absolute-offset commands. Validate the entire
    # range before transmitting so an impossible final chunk cannot leave
    # a partially written EF.
    chunks: list[dict[str, Any]] = []
    bytes_written = 0
    final_sw = ""
    final_status = ""
    ok = True
    for start in range(0, len(payload), 0xFF):
        chunk = payload[start:start + 0xFF]
        chunk_offset = offset_int + start
        p1 = (chunk_offset >> 8) & 0x7F
        p2 = chunk_offset & 0xFF
        apdu = (
            f"00D6{p1:02X}{p2:02X}{len(chunk):02X}"
            f"{chunk.hex().upper()}"
        )
        _data, sw1, sw2 = transporter.transmit(apdu, silent=True)
        chunk_ok, status = _classify_sw(sw1, sw2)
        final_sw = f"{sw1:02X}{sw2:02X}"
        final_status = status
        chunks.append({
            "offset": chunk_offset,
            "bytes": len(chunk),
            "sw": final_sw,
            "ok": chunk_ok,
            "status": status,
        })
        if not chunk_ok:
            ok = False
            break
        bytes_written += len(chunk)

    trace = "\n".join(
        "UPDATE BINARY "
        f"offset=0x{row['offset']:04X} bytes={row['bytes']} "
        f"SW={row['sw']} ({row['status']})"
        for row in chunks
    )

    return {
        "session_id": sid,
        "path": path_text,
        "resolved_path": selected_path or path_text,
        "selected": True if path_text else None,
        "select_trace": select_trace,
        "bytes": len(payload),
        "bytes_written": bytes_written,
        "offset": offset_int,
        "sw": final_sw,
        "status": final_status,
        "ok": ok,
        "chunk_count": len(chunks),
        "chunks": chunks,
        "trace": trace,
    }


def _extract_sw_from_trace(trace: str) -> str:
    """Pull the final 4-char SW out of a captured FS trace (best-effort)."""
    import re

    matches = re.findall(r"\b([0-9A-F]{2})([0-9A-F]{2})\b", str(trace or "").upper())
    if len(matches) == 0:
        return ""
    last = matches[-1]
    return last[0] + last[1]


def _dispatch_update_record(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    record: Any = None,
    hex_data: Any = None,
    path: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    """UPDATE RECORD (00DC REC 04 LC) on the current or named EF."""
    if bool(confirm) is False:
        raise ValueError("confirm must be true -- UPDATE RECORD overwrites record content on the card.")
    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)
    fs_controller = session.handle["fs"]

    rec_text = str(record or "").strip()
    if len(rec_text) == 0:
        raise ValueError("record is required (number, e.g. '1').")
    try:
        rec_int = int(rec_text, 10 if rec_text.isdigit() else 16)
    except ValueError as error:
        raise ValueError(f"invalid record: {rec_text!r}") from error
    if rec_int < 1 or rec_int > 0xFE:
        raise ValueError(f"record out of range 1..254: {rec_int}")

    hex_text = _normalize_hex(hex_data, label="hex_data")
    payload = bytes.fromhex(hex_text)
    if len(payload) > 0xFF:
        raise ValueError(
            f"hex_data is {len(payload)} bytes; UPDATE RECORD supports at most 255."
        )

    select_trace = ""
    path_text = str(path or "").strip()
    selected_path = ""
    if path_text:
        selected_path = _normalise_fs_path(path_text)
        if "/" in selected_path or selected_path.upper() == "MF":
            _restore_fs_root_best_effort(session)
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink):
            ok = fs_controller.select(selected_path, silent=False)
        select_trace = _strip_ansi(sink.getvalue())
        if ok is False:
            return {
                "session_id": sid,
                "path": path_text,
                "resolved_path": selected_path,
                "record": rec_int,
                "selected": False,
                "select_trace": select_trace,
                "ok": False,
                "sw": "0000",
                "bytes": 0,
                "trace": "",
            }

    apdu = f"00DC{rec_int:02X}04{len(payload):02X}{hex_text}"
    _data, sw1, sw2 = transporter.transmit(apdu, silent=True)
    ok, status = _classify_sw(sw1, sw2)
    sw = f"{sw1:02X}{sw2:02X}"
    trace = f"UPDATE RECORD record={rec_int} bytes={len(payload)} SW={sw} ({status})"

    return {
        "session_id": sid,
        "path": path_text,
        "resolved_path": selected_path or path_text,
        "selected": True if path_text else None,
        "select_trace": select_trace,
        "record": rec_int,
        "bytes": len(payload),
        "sw": sw,
        "status": status,
        "ok": ok,
        "trace": trace,
    }


def _dispatch_validate(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    scope: str = "ALL",
) -> dict[str, Any]:
    """Run ProfileValidator over the active session for a given scope."""
    session, _transporter, sid = _get_scp03_session(session_id)
    fs_controller = session.handle["fs"]

    scope_val = str(scope or "ALL").strip().upper()
    if scope_val not in ("ALL", "MF", "USIM", "ISIM"):
        raise ValueError(
            f"scope must be ALL | MF | USIM | ISIM (got {scope!r})"
        )

    from SCP03.logic.profile_validator import ProfileValidator

    validator = ProfileValidator(fs_controller, profile_metadata=None)
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink):
        try:
            validator.run(scope=scope_val)
        except Exception as error:  # noqa: BLE001 -- validator is best-effort
            return {
                "session_id": sid,
                "scope": scope_val,
                "ok": False,
                "error": str(error),
                "trace": _strip_ansi(sink.getvalue()),
            }
    trace = _strip_ansi(sink.getvalue())

    # Summarise counts by scanning the captured output for common markers.
    lines = trace.splitlines()
    passed = sum(1 for line in lines if "[+] PASS" in line or "[PASS]" in line)
    failed = sum(1 for line in lines if "[FAIL]" in line or "[-] FAIL" in line)
    warnings = sum(1 for line in lines if "[!]" in line or "[WARN" in line)

    return {
        "session_id": sid,
        "scope": scope_val,
        "ok": failed == 0,
        "passed": passed,
        "failed": failed,
        "warnings": warnings,
        "trace": trace,
    }


def _dispatch_cert_info(
    ctx: ActionContext,
    *,
    session_id: Any = None,
) -> dict[str, Any]:
    """Walk ECASD certificate tags (5A / 45 / 42 / E0 / 7F21) and return summaries.

    Selects ECASD (``A0000005591010FFFFFFFF8900000200``) via raw
    SELECT-by-AID and then GET DATAs each tag. That leaves the card
    sitting on ECASD, which confuses the next FS-tree click because
    ``fs_controller.current_fid`` still claims MF. The finally-block
    restore re-anchors MF so the operator can flip back to the **Files**
    ribbon tab and read any EF without a stale-state surprise.
    """
    session, transporter, sid = _get_scp03_session(session_id)
    from SCP03.core.decoders import AdvancedDecoders
    from SCP03.core.utils import TlvParser

    ECASD_AID = "A0000005591010FFFFFFFF8900000200"
    transporter.transmit(f"00A40400{len(ECASD_AID) // 2:02X}{ECASD_AID}", silent=True)

    cert_tags: list[tuple[str, str]] = [
        ("5A", "EID"),
        ("45", "CIN"),
        ("42", "IIN"),
        ("E0", "Key Info"),
        ("7F21", "Certificate"),
    ]

    try:
        rows: list[dict[str, Any]] = []
        for tag_hex, label in cert_tags:
            cmd = f"80CA{tag_hex}00"
            data, sw1, sw2 = transporter.transmit(cmd, silent=True)
            if sw1 not in (0x90, 0x61):
                rows.append({
                    "label": label,
                    "tag": tag_hex,
                    "sw": f"{sw1:02X}{sw2:02X}",
                    "present": False,
                    "hex": "",
                    "decoded": None,
                })
                continue
            raw_bytes = bytes(data or b"")
            inner = raw_bytes
            try:
                parsed = TlvParser.parse(raw_bytes)
                tag_int = int(tag_hex, 16)
                extracted = TlvParser.get_first(parsed, tag_int)
                if isinstance(extracted, (bytes, bytearray)):
                    inner = bytes(extracted)
            except Exception:  # noqa: BLE001
                pass

            decoded: Any = None
            if len(inner) >= 4 and inner[0] == 0x30:
                try:
                    info = AdvancedDecoders.decode_cert_der(inner)
                    if info:
                        decoded = dict(info)
                except Exception:  # noqa: BLE001
                    decoded = None

            rows.append({
                "label": label,
                "tag": tag_hex,
                "sw": f"{sw1:02X}{sw2:02X}",
                "present": True,
                "hex": inner.hex().upper(),
                "decoded": decoded,
            })

        return {
            "session_id": sid,
            "target_aid": ECASD_AID,
            "entries": rows,
        }
    finally:
        _restore_fs_root_best_effort(session)


def _dispatch_export_euicc(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    output_path: Any = None,
    standard: str = "SGP.32",
) -> dict[str, Any]:
    """Export the euicc report as YAML (mirrors shell EXPORT-EUICC)."""
    import datetime as _datetime

    session, _transporter, sid = _get_scp03_session(session_id)

    out = str(output_path or "").strip()
    if len(out) == 0:
        out = "euicc_report.yaml"
    if not (out.endswith(".yaml") or out.endswith(".yml")):
        out = out + ".yaml"

    std = str(standard or "SGP.32").strip().upper()
    if len(std) == 0:
        std = "SGP.32"
    if std not in ("SGP.22", "SGP.32"):
        raise ValueError(f"standard must be SGP.22 or SGP.32 (got {standard!r})")

    gp = _get_or_make_gp_ctrl(session)
    sgp22 = gp.sgp22

    try:
        report = sgp22.get_euicc_report_extended(standard=std) if hasattr(
            sgp22, "get_euicc_report_extended"
        ) else sgp22.get_euicc_report()

        cplc_hex = ""
        try:
            cplc_data, cplc_sw1, _cplc_sw2 = gp.get_cplc_data()
            if cplc_data and cplc_sw1 == 0x90:
                cplc_hex = bytes(cplc_data).hex().upper()
                report["cplc_hex"] = cplc_hex
        except Exception:  # noqa: BLE001
            pass

        report["generated"] = _datetime.datetime.now().isoformat()

        try:
            import yaml as _yaml

            with open(out, "w", encoding="utf-8") as handle:
                _yaml.dump(
                    report,
                    handle,
                    default_flow_style=False,
                    allow_unicode=True,
                    sort_keys=False,
                )
        except Exception as error:  # noqa: BLE001
            return {
                "session_id": sid,
                "output_path": out,
                "ok": False,
                "error": f"write failed: {error}",
            }

        return {
            "session_id": sid,
            "output_path": out,
            "standard": std,
            "ok": True,
            "cplc_hex": cplc_hex,
            "profiles": report.get("profiles", []),
            "eid": report.get("eid", ""),
        }
    finally:
        _restore_fs_root_best_effort(session)


def _dispatch_export_keybag(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    output_path: Any = None,
    label: str = "scp03-live",
) -> dict[str, Any]:
    """Export the active SCP03 session keys as a HIL keybag JSON."""
    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)

    out = str(output_path or "").strip()
    if len(out) == 0:
        out = "scp03_session.keys.json"

    label_text = str(label or "").strip()
    if len(label_text) == 0:
        label_text = "scp03-live"

    gp = _get_or_make_gp_ctrl(session)
    aid_hex = ""
    try:
        target_aid = bytes(getattr(gp, "target_aid", b"") or b"")
        if len(target_aid) > 0:
            aid_hex = target_aid.hex().upper()
    except Exception:  # noqa: BLE001
        aid_hex = ""

    try:
        from Tools.HilBridge.scp_keybag_export import (
            entry_from_scp03_session,
            write_keybag_file,
        )
    except ImportError as error:
        return {
            "session_id": sid,
            "ok": False,
            "error": f"keybag exporter unavailable: {error}",
        }

    try:
        entry = entry_from_scp03_session(
            transporter.session,
            label=label_text,
            match_aid_hex=aid_hex,
        )
    except RuntimeError as error:
        return {
            "session_id": sid,
            "ok": False,
            "error": str(error),
        }
    except Exception as error:  # noqa: BLE001
        return {
            "session_id": sid,
            "ok": False,
            "error": f"keybag snapshot failed: {error}",
        }

    try:
        written = write_keybag_file(out, [entry], merge_existing=True)
    except Exception as error:  # noqa: BLE001
        return {
            "session_id": sid,
            "ok": False,
            "error": f"keybag write failed: {error}",
        }

    return {
        "session_id": sid,
        "output_path": str(written),
        "label": label_text,
        "target_aid": aid_hex,
        "ok": True,
    }


# --- C-3 action specs --------------------------------------------------


_REQUIRED_TARGET_AID_FIELD = ActionField(
    name="target_aid",
    label="Target AID",
    kind="hex",
    required=True,
    placeholder="A00000015141434C00",
    help="Hex AID of the application / package to act on.",
)


SET_STATUS_SPEC = ActionSpec(
    id="scp03.set_status",
    subsystem="SCP03",
    title="Set status",
    description=(
        "GP SET STATUS -- change the lifecycle byte of an application. "
        "State bytes (GPC v2.3.1 Tables 11-4/11-5): 03=INSTALLED, 07=SELECTABLE, "
        "0F=PERSONALIZED, b8 set (80/83/87/8F)=LOCKED, 00=unlock; card states "
        "7F=CARD_LOCKED, FF=TERMINATED apply to the ISD only. Requires an "
        "authenticated session."
    ),
    inputs=(
        _SESSION_FIELD,
        _REQUIRED_TARGET_AID_FIELD,
        ActionField(
            name="state_byte",
            label="State",
            kind="hex",
            required=True,
            placeholder="07",
            help="Lifecycle byte, e.g. 80 for LOCKED.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_set_status,
    requires_card=True,
    requires_auth=True,
    tags=("destructive", "mutation", "lcs"),
)


LOCK_SPEC = ActionSpec(
    id="scp03.lock",
    subsystem="SCP03",
    title="Lock (LCS=80)",
    description="Shortcut for SET STATUS → LOCKED on the given AID. Irreversible on some cards -- requires confirm.",
    inputs=(
        _SESSION_FIELD,
        _REQUIRED_TARGET_AID_FIELD,
        ActionField(
            name="confirm",
            label="I understand this locks the application",
            kind="bool",
            required=True,
            default=False,
            help="Must be true to proceed.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_lock,
    requires_card=True,
    requires_auth=True,
    tags=("mutation", "lcs", "destructive"),
)


UNLOCK_SPEC = ActionSpec(
    id="scp03.unlock",
    subsystem="SCP03",
    title="Unlock (LCS=07)",
    description="Shortcut for SET STATUS → SELECTABLE on the given AID.",
    inputs=(_SESSION_FIELD, _REQUIRED_TARGET_AID_FIELD),
    output_kind="json",
    dispatcher=_dispatch_unlock,
    requires_card=True,
    requires_auth=True,
    tags=("destructive", "mutation", "lcs"),
)


DELETE_SPEC = ActionSpec(
    id="scp03.delete",
    subsystem="SCP03",
    title="Delete application / package",
    description=(
        "GP DELETE -- destroys the referenced instance (and child "
        "objects when recursive). Irreversible on real cards."
    ),
    inputs=(
        _SESSION_FIELD,
        _REQUIRED_TARGET_AID_FIELD,
        ActionField(
            name="recursive",
            label="Recursive",
            kind="bool",
            default=True,
            help="If true, also delete objects associated with the AID (P2=80).",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_delete,
    requires_card=True,
    requires_auth=True,
    tags=("mutation", "delete", "destructive"),
)


STORE_DATA_SPEC = ActionSpec(
    id="scp03.store_data",
    subsystem="SCP03",
    title="STORE DATA",
    description=(
        "GP STORE DATA (80E2). Leave P1/P2 blank to auto-chunk a large "
        "payload with GP block-index sequencing. Requires confirm -- writes "
        "arbitrary data to the card."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(
            name="data",
            label="Data",
            kind="hex",
            required=True,
            secret=True,
            help="Hex payload to store.",
        ),
        ActionField(
            name="p1",
            label="P1",
            kind="hex",
            required=False,
            placeholder="(auto)",
        ),
        ActionField(
            name="p2",
            label="P2",
            kind="hex",
            required=False,
            placeholder="(auto)",
            help="Provide BOTH P1 and P2 to send a single raw block.",
        ),
        ActionField(
            name="confirm",
            label="I understand this writes data to the card",
            kind="bool",
            required=True,
            default=False,
            help="Must be true to proceed.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_store_data,
    requires_card=True,
    requires_auth=True,
    tags=("mutation", "store-data"),
)


UPDATE_BINARY_SPEC = ActionSpec(
    id="scp03.update_binary",
    subsystem="SCP03",
    title="UPDATE BINARY",
    description=(
        "UPDATE BINARY (00D6) on the current or named transparent EF. "
        "Optionally SELECTs the target path first. Requires confirm -- "
        "overwrites file content on the card."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(
            name="hex_data",
            label="Data",
            kind="hex",
            required=True,
            help="Hex payload to write.",
        ),
        ActionField(
            name="path",
            label="Path",
            kind="string",
            required=False,
            placeholder="MF/EF_ICCID",
            help="Optional path to SELECT first. Blank = use current selection.",
        ),
        ActionField(
            name="offset",
            label="Offset",
            kind="int",
            required=False,
            default=0,
            min_value=0,
            max_value=0x7FFF,
            help="Absolute byte offset (decimal API value; GUI accepts hex and converts it).",
        ),
        ActionField(
            name="confirm",
            label="I understand this overwrites file content",
            kind="bool",
            required=True,
            default=False,
            help="Must be true to proceed.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_update_binary,
    requires_card=True,
    requires_auth=True,
    tags=("mutation", "update"),
)


UPDATE_RECORD_SPEC = ActionSpec(
    id="scp03.update_record",
    subsystem="SCP03",
    title="UPDATE RECORD",
    description=(
        "UPDATE RECORD (00DC REC 04 Lc Data) on the current or named "
        "linear-fixed / cyclic EF. Requires confirm -- overwrites record content on the card."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(
            name="record",
            label="Record",
            kind="int",
            required=True,
            min_value=1,
            max_value=254,
            placeholder="1",
        ),
        ActionField(
            name="hex_data",
            label="Data",
            kind="hex",
            required=True,
            help="Hex payload for the record.",
        ),
        ActionField(
            name="path",
            label="Path",
            kind="string",
            required=False,
            placeholder="MF/ADF_USIM/EF_MSISDN",
            help="Optional path to SELECT first. Blank = use current selection.",
        ),
        ActionField(
            name="confirm",
            label="I understand this overwrites record content",
            kind="bool",
            required=True,
            default=False,
            help="Must be true to proceed.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_update_record,
    requires_card=True,
    requires_auth=True,
    tags=("mutation", "update"),
)


# ---------------------------------------------------------------------------
# Service-table staging -- preview-only "what-if" encoder for bitmap EFs.
#
# Operators wanted a staging area where they can mock-toggle service flags on
# UST / IST / generic service-table EFs and *see* the resulting hex string
# before committing it to the card. This is pure local math -- no card I/O,
# no auth gate -- so the action is registered without ``requires_card`` /
# ``requires_auth`` and routes straight to the encoder helper.
# ---------------------------------------------------------------------------


def _dispatch_stage_service_table(
    ctx: ActionContext,
    *,
    active: Any = None,
    current_hex: Any = None,
    total_bytes: Any = None,
    table: Any = None,
) -> dict[str, Any]:
    """Compose a service-table EF body from a list of active service numbers.

    Pure offline encoder -- used by the GUI staging panel to preview the
    bytes that would be written by an UPDATE BINARY before the operator
    actually pushes them to the card. Returns the new hex *and* the
    decoded checklist preview so the panel can render the round-trip
    in one shot.
    """
    from SCP03.core.decoders import AdvancedDecoders, ContentDecoder

    if active is None:
        raise ValueError("active is required (list of service numbers).")
    if isinstance(active, str):
        text = active.strip()
        if len(text) == 0:
            bits: list[int] = []
        else:
            try:
                import json as _json
                bits = [int(x) for x in _json.loads(text)]
            except Exception as error:
                raise ValueError(f"invalid active payload: {error}") from error
    elif isinstance(active, (list, tuple, set)):
        bits = []
        for entry in active:
            try:
                bits.append(int(entry))
            except (TypeError, ValueError) as error:
                raise ValueError(
                    f"invalid service number {entry!r}: {error}"
                ) from error
    else:
        raise ValueError(
            f"active must be a list of integers (got {type(active).__name__})."
        )

    cur_text = ""
    if current_hex is not None:
        cur_text = str(current_hex).replace(" ", "").replace(":", "").strip().upper()
        if len(cur_text) > 0:
            if len(cur_text) % 2 != 0:
                raise ValueError("current_hex has odd length")
            try:
                bytes.fromhex(cur_text)
            except ValueError as error:
                raise ValueError(f"current_hex is not valid hex: {error}") from error

    total: int | None = None
    if total_bytes is not None and str(total_bytes).strip() != "":
        try:
            total = int(str(total_bytes), 0)
        except (TypeError, ValueError) as error:
            raise ValueError(
                f"total_bytes must be an integer: {error}"
            ) from error
        if total < 0 or total > 4096:
            raise ValueError(f"total_bytes out of sane range 0..4096: {total}")

    new_hex = AdvancedDecoders.encode_service_table(
        bits,
        total_bytes=total,
        current_hex=cur_text or None,
    )

    # Decode the newly-encoded bytes so the GUI can repaint the
    # checklist immediately. Reusing the existing per-table decoders
    # keeps the column labels (UST / IST / generic) identical to what
    # the operator already sees in the live FCP view.
    table_kind = str(table or "generic").strip().lower()
    decoded: dict[str, Any] | None
    if table_kind == "ust":
        decoded = AdvancedDecoders.decode_ust(new_hex)
    elif table_kind == "ist":
        decoded = ContentDecoder.decode_isim_ist(new_hex)
    else:
        decoded = ContentDecoder.decode_service_table_bits(new_hex)

    # Byte-level diff helper -- the GUI surfaces it as a chip strip so
    # the operator can quickly spot which byte indices changed.
    diff_bytes: list[dict[str, Any]] = []
    if cur_text:
        for i in range(0, max(len(cur_text), len(new_hex)), 2):
            old_byte = cur_text[i:i + 2] or "00"
            new_byte = new_hex[i:i + 2] or "00"
            if old_byte != new_byte:
                diff_bytes.append({
                    "index": i // 2,
                    "before": old_byte,
                    "after": new_byte,
                })

    return {
        "table": table_kind,
        "current_hex": cur_text,
        "new_hex": new_hex,
        "byte_count": len(new_hex) // 2,
        "active": sorted(set(bits)),
        "diff_bytes": diff_bytes,
        "decoded": decoded,
    }


STAGE_SERVICE_TABLE_SPEC = ActionSpec(
    id="scp03.stage_service_table",
    subsystem="SCP03",
    title="Stage service-table edit",
    description=(
        "Preview-only encoder for bitmap service-table EFs (EF.UST, "
        "EF.IST, generic). Computes the EF body that would result "
        "from a list of active service numbers -- does not touch the "
        "card. Use it to compose UPDATE BINARY payloads without "
        "doing the bit-math by hand."
    ),
    inputs=(
        # ``active`` is shipped as a JSON list from the staging popout;
        # the dispatcher coerces both list-objects and JSON-text inputs
        # so the action also works from a generic form / CLI.
        ActionField(
            name="active",
            label="Active service numbers (JSON list)",
            kind="json",
            required=True,
            help="JSON array of 1-indexed service numbers, e.g. [2, 10, 33].",
        ),
        ActionField(
            name="current_hex",
            label="Current EF hex (optional)",
            kind="hex",
            required=False,
            help=(
                "Existing body to use for sizing / diffing. Blank = "
                "auto-size from the highest active bit."
            ),
        ),
        ActionField(
            name="total_bytes",
            label="Total bytes (optional)",
            kind="int",
            required=False,
            min_value=0,
            max_value=4096,
            help="Override the EF body length. Wins over current_hex.",
        ),
        ActionField(
            name="table",
            label="Table kind",
            kind="enum",
            required=False,
            default="generic",
            choices=("ust", "ist", "generic"),
            help="Which name map to apply when re-decoding the result.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_stage_service_table,
    # Pure local math -- no card session needed and no auth gate to
    # cross. Tagged ``staging`` so the GUI can group it under the
    # mock-edit affordances rather than the live mutation list.
    requires_card=False,
    requires_auth=False,
    tags=("staging", "encode", "service-table"),
)


VALIDATE_SPEC = ActionSpec(
    id="scp03.validate",
    subsystem="SCP03",
    title="Validate profile",
    description=(
        "Run ProfileValidator over the live card -- asserts mandatory "
        "EFs, TLV structure, and ADF consistency for the chosen scope."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(
            name="scope",
            label="Scope",
            kind="enum",
            required=True,
            default="ALL",
            choices=("ALL", "MF", "USIM", "ISIM"),
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_validate,
    requires_card=True,
    tags=("validate", "profile"),
)


CERT_INFO_SPEC = ActionSpec(
    id="scp03.cert_info",
    subsystem="SCP03",
    title="ECASD cert info",
    description=(
        "Select ECASD and GET DATA for EID / CIN / IIN / key-info / "
        "certificate, decoding X.509 DER structures where present."
    ),
    inputs=(_SESSION_FIELD,),
    output_kind="json",
    dispatcher=_dispatch_cert_info,
    requires_card=True,
    tags=("validate", "certificate", "ecasd"),
)


EXPORT_EUICC_SPEC = ActionSpec(
    id="scp03.export_euicc",
    subsystem="SCP03",
    title="Export eUICC report (YAML)",
    description=(
        "Generate a YAML report covering profiles, euicc-info, "
        "configured-data, and CPLC."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(
            name="output_path",
            label="Output file",
            kind="save_path",
            required=False,
            placeholder="euicc_report.yaml",
            help="Blank = euicc_report.yaml in CWD. Double-click to browse.",
        ),
        ActionField(
            name="standard",
            label="Standard",
            kind="enum",
            required=True,
            default="SGP.32",
            choices=("SGP.22", "SGP.32"),
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_export_euicc,
    requires_card=True,
    tags=("scope:isdr", "export", "euicc", "yaml"),
)


EXPORT_KEYBAG_SPEC = ActionSpec(
    id="scp03.export_keybag",
    subsystem="SCP03",
    title="Export SCP03 keybag (HIL)",
    description=(
        "Dump the active SCP03 session keys into a HIL keybag JSON. "
        "Pair with a sibling .pcap for offline SM decryption in the HIL "
        "decode TUI."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(
            name="output_path",
            label="Output file",
            kind="save_path",
            required=False,
            placeholder="scp03_session.keys.json",
            help="Blank = scp03_session.keys.json in CWD. Double-click to browse.",
        ),
        ActionField(
            name="label",
            label="Label",
            kind="string",
            required=False,
            default="scp03-live",
            placeholder="scp03-live",
            help="Label stored alongside the keys (for multi-session bags).",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_export_keybag,
    requires_card=True,
    # Keybag export reads the derived SCP03 session keys off the live
    # ``Scp03Session`` -- pointless to call unless the session exists.
    requires_auth=True,
    tags=("export", "keybag", "hil"),
)


get_registry().register(SET_STATUS_SPEC)
get_registry().register(LOCK_SPEC)
get_registry().register(UNLOCK_SPEC)
get_registry().register(DELETE_SPEC)
get_registry().register(STORE_DATA_SPEC)
get_registry().register(UPDATE_BINARY_SPEC)
get_registry().register(UPDATE_RECORD_SPEC)
get_registry().register(STAGE_SERVICE_TABLE_SPEC)
get_registry().register(VALIDATE_SPEC)
get_registry().register(CERT_INFO_SPEC)
get_registry().register(EXPORT_EUICC_SPEC)
get_registry().register(EXPORT_KEYBAG_SPEC)


# ======================================================================
# C-4 -- eUICC telemetry + lifecycle, crypto helpers, gold-profile diff
# ======================================================================
#
# These dispatchers cover the read-only ES10 retrievals that the shell
# exposes via GET-EID / GET-CERTS / GET-CONFIG / GET-SGP32-ALL, plus the
# profile lifecycle trio (enable/disable/delete) that currently lives
# behind the MANAGE-PROFILE shell wizard. The crypto pair
# (``derive_opc`` / ``run_auth_test_vector``) is pure offline Milenage --
# no card session required.
#
# The gold-profile set mirrors SET-GOLD-PROFILE / GOLD-PROFILE /
# CLEAR-GOLD-PROFILE / PROFILE-DIFF. The shell persists these into the
# same SQLite-backed inventory state; we reuse that so shell + GUI read
# the same baseline.


def _run_sgp22_quietly(sgp22: Any, fn_name: str, *args: Any, **kwargs: Any) -> tuple[Any, str]:
    """Run an ``sgp22`` helper with stdout captured; returns (result, text)."""
    fn = getattr(sgp22, fn_name)
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink):
        result = fn(*args, **kwargs)
    return result, _strip_ansi(sink.getvalue())


def _resolve_profile_identifier(raw: Any) -> str:
    """Accept AID-hex or ICCID digits -- mirrors shell `_resolve_mixed_aid` intent."""
    text = str(raw or "").strip().upper().replace(" ", "").replace(":", "")
    if len(text) == 0:
        raise ValueError("identifier is required (AID hex or ICCID).")
    # ICCID: digits only (with optional F padding). AID: hex.
    iccid_ok = all(ch in "0123456789F" for ch in text)
    aid_ok = all(ch in "0123456789ABCDEF" for ch in text)
    if not (iccid_ok or aid_ok):
        raise ValueError(f"identifier {raw!r} is neither ICCID digits nor AID hex.")
    return text


# ---------------------------------------------------------------- eUICC
def _dispatch_get_eid(ctx: ActionContext, *, session_id: Any = None) -> dict[str, Any]:
    """ES10c.GetEID -- compact EID read.

    Returns the raw SW + extracted EID + a structured ``lines`` array
    (the same compact-print output the CLI emits, ANSI-stripped and
    blank-collapsed) so the GUI can render KV rows instead of dumping
    the terminal trace behind a disclosure triangle.
    """
    session, _transporter, sid = _get_scp03_session(session_id)
    gp = _get_or_make_gp_ctrl(session)
    sgp22 = gp.sgp22

    try:
        _result, trace = _run_sgp22_quietly(sgp22, "get_eid")
        # Re-derive the EID from the same response so the caller gets a
        # structured field instead of only the captured stdout; an answer
        # without an EID leaves it empty and the printer output names what
        # the card returned.
        data, sw1, sw2 = sgp22._retrieve_eid_response()
        eid_hex = sgp22._extract_eid_hex(bytes(data or b"")) if sw1 == 0x90 else ""
        return {
            "session_id": sid,
            "sw": f"{sw1:02X}{sw2:02X}",
            "eid": eid_hex,
            "lines": _sgp32_bulk_trace_lines(trace),
            "trace": trace,
        }
    finally:
        _restore_fs_root_best_effort(session)


def _build_get_certs_gui_decoded(data_bytes: bytes, sgp22: Any) -> dict[str, Any]:
    """Turn BF5600 bytes into a JSON-safe dict for ``renderDecodedBlock``.

    Mirrors the structured fields surfaced by ``_print_get_certs_compact_response``
    (``decode_get_certs_response`` + ``_summarize_cert_block``) instead of exposing
    only the monospace compact-printer transcript.
    """
    from SCP03.logic.sgp32_decode import decode_get_certs_response

    if len(data_bytes) == 0:
        return {}

    certs = decode_get_certs_response(data_bytes)
    err = certs.get("error")
    if err is not None:
        return {"error": str(err)}

    eum_cert = certs.get("eumCertificate")
    euicc_cert = certs.get("euiccCertificate")
    if not isinstance(eum_cert, bytes) and not isinstance(euicc_cert, bytes):
        fallback = sgp22._summarize_cert_block(data_bytes)
        if len(fallback) > 0:
            return {"certificateData": fallback}
        return {}

    out: dict[str, Any] = {}
    if isinstance(eum_cert, bytes):
        out["eumCertificate"] = sgp22._summarize_cert_block(eum_cert)
    if isinstance(euicc_cert, bytes):
        out["euiccCertificate"] = sgp22._summarize_cert_block(euicc_cert)
    return out


def _dispatch_get_euicc_certs(ctx: ActionContext, *, session_id: Any = None) -> dict[str, Any]:
    """ES10b.GetCerts -- ECASD cert chain."""
    session, _transporter, sid = _get_scp03_session(session_id)
    gp = _get_or_make_gp_ctrl(session)
    sgp22 = gp.sgp22

    try:
        _result, trace = _run_sgp22_quietly(sgp22, "get_euicc_certs")

        # Capture the raw bytes too, for the hex viewer on the frontend.
        sgp22._select_isd_r()
        data, sw1, sw2 = sgp22._send_store_data_with_retry_ladder("BF5600")
        data_bytes = bytes(data or b"")
        parse_error: str | None = None
        decoded: dict[str, Any] = {}
        try:
            decoded = _build_get_certs_gui_decoded(data_bytes, sgp22)
        except Exception as error:  # noqa: BLE001
            parse_error = str(error)
        return {
            "session_id": sid,
            "sw": f"{sw1:02X}{sw2:02X}",
            "raw_hex": data_bytes.hex().upper(),
            "lines": _sgp32_bulk_trace_lines(trace),
            "trace": trace,
            "decoded": decoded,
            "parse_error": parse_error,
        }
    finally:
        _restore_fs_root_best_effort(session)


def _dispatch_get_euicc_configured_data(
    ctx: ActionContext, *, session_id: Any = None
) -> dict[str, Any]:
    """ES10a.GetEuiccConfiguredData (BF3C00)."""
    session, _transporter, sid = _get_scp03_session(session_id)
    gp = _get_or_make_gp_ctrl(session)
    sgp22 = gp.sgp22

    try:
        _result, trace = _run_sgp22_quietly(sgp22, "get_euicc_configured_data")

        sgp22._select_isd_r()
        data, sw1, sw2 = sgp22._send_store_data_with_retry_ladder("BF3C00")
        data_bytes = bytes(data or b"")
        decoded: dict[str, Any] = {}
        parse_errors: list[str] = []
        try:
            from SCP03.core.utils import TlvParser

            parsed = TlvParser.parse(data_bytes) if len(data_bytes) > 0 else {}
            configured = TlvParser.get_first(parsed, 0xBF3C)
            if isinstance(configured, dict):
                smdp = TlvParser.get_first(configured, 0x80)
                smds = TlvParser.get_first(configured, 0x81)
                if isinstance(smdp, (bytes, bytearray)):
                    value, error = _decode_configured_address(bytes(smdp), "default_smdp")
                    decoded["default_smdp"] = value
                    if error:
                        parse_errors.append(error)
                if isinstance(smds, (bytes, bytearray)):
                    value, error = _decode_configured_address(
                        bytes(smds), "root_smds_primary"
                    )
                    decoded["root_smds_primary"] = value
                    if error:
                        parse_errors.append(error)
                pkids = TlvParser.get_first(configured, 0x84)
                if isinstance(pkids, bytes):
                    decoded["allowed_ci_pkid"] = [pkids.hex().upper()]
                elif isinstance(pkids, list):
                    decoded["allowed_ci_pkid"] = [
                        (bytes(p).hex().upper() if isinstance(p, (bytes, bytearray)) else str(p))
                        for p in pkids
                    ]
                additional = []
                for tag in (0x82, 0x83, 0x85, 0x86, 0x87, 0x88, 0x89):
                    val = TlvParser.get_first(configured, tag)
                    if isinstance(val, (bytes, bytearray)):
                        value, error = _decode_configured_address(
                            bytes(val), f"root_smds_additional tag {tag:02X}"
                        )
                        additional.append(value)
                        if error:
                            parse_errors.append(error)
                if additional:
                    decoded["root_smds_additional"] = additional
            elif len(data_bytes) > 0:
                parse_errors.append("BF3C configured-data template is missing or malformed.")
        except Exception as error:  # noqa: BLE001
            parse_errors.append(str(error))
        return {
            "session_id": sid,
            "sw": f"{sw1:02X}{sw2:02X}",
            "raw_hex": data_bytes.hex().upper(),
            "decoded": decoded,
            "lines": _sgp32_bulk_trace_lines(trace),
            "trace": trace,
            "parse_error": "; ".join(parse_errors) if parse_errors else None,
        }
    finally:
        _restore_fs_root_best_effort(session)


def _decode_configured_address(raw: bytes, label: str) -> tuple[str, str | None]:
    """Decode a configured SM-DP+/SM-DS address without hiding bad bytes."""
    value = bytes(raw)
    raw_hex = value.hex().upper()
    try:
        text = value.decode("utf-8")
    except UnicodeDecodeError as error:
        return raw_hex, f"{label} is not valid UTF-8 ({error}); showing raw hex."
    if (
        len(text) == 0
        or text != text.strip()
        or any(character.isspace() or not character.isprintable() for character in text)
    ):
        return raw_hex, f"{label} is not a non-empty printable address; showing raw hex."
    return text, None


def _sgp32_bulk_trace_lines(trace_text: str) -> list[str]:
    """Normalise a captured stdout blob into a clean, ASCII-only line list.

    The sgp22 helpers print with ANSI colour codes and the occasional
    leading whitespace. The GUI renders these via ``scp03RenderTextLines``
    which expects a list of stripped strings. Returning an empty list
    (not ``None``) keeps the frontend branch logic simple.
    """
    text = _strip_ansi(trace_text or "")
    if len(text) == 0:
        return []
    out: list[str] = []
    for raw in text.splitlines():
        stripped = raw.rstrip()
        if len(stripped) == 0:
            # Preserve a single blank line between paragraphs; suppress
            # runs so the structured renderer doesn't insert stray
            # heading breaks.
            if len(out) > 0 and out[-1] != "":
                out.append("")
            continue
        out.append(stripped)
    # Trim a trailing blank so the final output doesn't dangle.
    while len(out) > 0 and out[-1] == "":
        out.pop()
    return out


def _sgp32_run_section(
    sgp22: Any,
    *,
    key: str,
    title: str,
    es10_tag: str | None,
    printer_name: str | None,
    parser_mode: str,
) -> dict[str, Any]:
    """Run one SGP.32 retrieval + compact-print pair with isolated capture.

    ``parser_mode`` controls how the raw bytes are handed to the
    printer, since the three printer variants in ``sgp22`` take
    slightly different inputs:

    * ``"response"`` -- printer wants the raw response ``bytes`` and
      parses internally (``_print_rat_compact_response``,
      ``_print_eim_configuration_compact``,
      ``_print_get_certs_compact_response``).
    * ``"parsed"`` -- printer wants a pre-parsed TLV dict
      (``_print_notifications_list_compact``).

    Returns a section dict shaped for the GUI: status + hex + parsed
    text lines + raw per-section trace. Failures are swallowed and
    bubbled up via ``status="error"`` / ``note`` -- the bulk sweep must
    keep running even if one section fails so the operator still sees
    the rest.
    """
    section: dict[str, Any] = {
        "key": key,
        "title": title,
        "es10_tag": es10_tag or "",
        "status": "empty",
        "hex": "",
        "lines": [],
        "trace": "",
        "note": "",
    }

    printer_sink = io.StringIO()
    try:
        if es10_tag is None:
            raise ValueError("_sgp32_run_section requires es10_tag")

        # 1. Pull raw TLV bytes. _es10_retrieve_data already selects
        #    ISD-R itself, so repeating it here is wasted work.
        raw = bytes(sgp22._es10_retrieve_data(es10_tag) or b"")
        section["hex"] = raw.hex().upper()

        if len(raw) == 0:
            section["status"] = "empty"
            section["note"] = "No data returned (SW != 0x9000 or empty body)."
            return section

        # 2. Run the compact-printer for this section with stdout
        #    redirected -- captures a human-readable view we can show
        #    as parsed KV / section rows in the GUI.
        if printer_name is not None:
            printer = getattr(sgp22, printer_name, None)
            if printer is not None:
                try:
                    with contextlib.redirect_stdout(printer_sink):
                        if parser_mode == "response":
                            printer(raw)
                        elif parser_mode == "parsed":
                            from SCP03.core.utils import TlvParser

                            try:
                                parsed = TlvParser.parse(raw)
                            except Exception:
                                parsed = {}
                            printer(parsed if isinstance(parsed, dict) else {})
                        else:
                            raise ValueError(
                                f"unknown parser_mode: {parser_mode!r}"
                            )
                except Exception as printer_error:  # noqa: BLE001
                    section["note"] = (
                        f"printer {printer_name!r} raised "
                        f"{type(printer_error).__name__}: {printer_error}"
                    )
        section["status"] = "ok"
    except Exception as retrieve_error:  # noqa: BLE001
        section["status"] = "error"
        section["note"] = (
            f"retrieve failed: {type(retrieve_error).__name__}: {retrieve_error}"
        )
    finally:
        section["trace"] = _strip_ansi(printer_sink.getvalue())
        section["lines"] = _sgp32_bulk_trace_lines(section["trace"])
    return section


def _dispatch_get_sgp32_all_data(
    ctx: ActionContext, *, session_id: Any = None
) -> dict[str, Any]:
    """SGP.32 bulk telemetry one-shot -- scan + RAT + notifications + eIM cfg + certs.

    Returns a **structured** payload (``sections`` array) so the GUI can
    render each retrieval as its own labelled block instead of dumping
    the entire captured stdout into a terminal-style ``<pre>``. The
    legacy ``trace`` field is still populated for audit / debugging /
    scripts that grep the blob, but the frontend should prefer
    ``sections[*]`` whenever it's present.
    """
    session, _transporter, sid = _get_scp03_session(session_id)
    gp = _get_or_make_gp_ctrl(session)
    sgp22 = gp.sgp22

    overall_sink = io.StringIO()

    try:
        return _build_sgp32_bulk_report(sgp22, sid, overall_sink)
    finally:
        _restore_fs_root_best_effort(session)


def _build_sgp32_bulk_report(
    sgp22: Any, sid: str, overall_sink: Any
) -> dict[str, Any]:
    """Factored body of ``_dispatch_get_sgp32_all_data``.

    Split out so the outer dispatcher stays a thin try/finally shell
    that guarantees the card is re-pointed at MF on exit. Keeps the
    original section-building logic byte-compatible with the GUI.
    """
    # Step 1: the scan portion (run_sgp22_scan) is emitted inline by
    # sgp22 and has no single "compact printer" equivalent -- capture its
    # stdout as a dedicated section so the GUI can show it as structured
    # lines instead of a raw dump. We still keep the raw text in
    # ``overall_sink`` so the fallback ``trace`` field remains complete.
    scan_sink = io.StringIO()
    scan_status = "ok"
    scan_note = ""
    try:
        with contextlib.redirect_stdout(scan_sink):
            sgp22.run_sgp22_scan()
            sgp22._select_isd_r()
    except Exception as scan_error:  # noqa: BLE001
        scan_status = "error"
        scan_note = (
            f"scan failed: {type(scan_error).__name__}: {scan_error}"
        )
    scan_text = _strip_ansi(scan_sink.getvalue())
    overall_sink.write(scan_text)

    sections: list[dict[str, Any]] = [
        {
            "key": "scan",
            "title": "eUICC Scan (SGP.22 / SGP.32 bundle)",
            "es10_tag": "",
            "status": scan_status,
            "hex": "",
            "lines": _sgp32_bulk_trace_lines(scan_text),
            "trace": scan_text,
            "note": scan_note,
        },
    ]

    # Step 2: the four ES10 retrieval helpers, each with its own compact
    # printer. Order mirrors the original get_sgp32_all_data() method so
    # the visible trace remains a superset of the old output.
    plan = (
        {
            "key": "rat",
            "title": "GetRAT -- Rules Authorisation Table",
            "es10_tag": "BF4300",
            "printer_name": "_print_rat_compact_response",
            "parser_mode": "response",
        },
        {
            "key": "notifications",
            "title": "RetrieveNotificationsList",
            "es10_tag": "BF2B00",
            "printer_name": "_print_notifications_list_compact",
            "parser_mode": "parsed",
        },
        {
            "key": "eim_config",
            "title": "eIM Configuration Data",
            "es10_tag": "BF5500",
            "printer_name": "_print_eim_configuration_compact",
            "parser_mode": "response",
        },
        {
            "key": "certs",
            "title": "GetCerts -- eUICC certificate inventory",
            "es10_tag": "BF5600",
            "printer_name": "_print_get_certs_compact_response",
            "parser_mode": "response",
        },
    )
    for step in plan:
        section = _sgp32_run_section(
            sgp22,
            key=step["key"],
            title=step["title"],
            es10_tag=step["es10_tag"],
            printer_name=step["printer_name"],
            parser_mode=step["parser_mode"],
        )
        sections.append(section)
        overall_sink.write("\n")
        if section["trace"]:
            overall_sink.write(section["trace"])

    # Small rollup so the GUI can show an at-a-glance summary chip row.
    ok_count = sum(1 for s in sections if s["status"] == "ok")
    empty_count = sum(1 for s in sections if s["status"] == "empty")
    error_count = sum(1 for s in sections if s["status"] == "error")

    return {
        "session_id": sid,
        "standard": "SGP.32",
        "sections": sections,
        "summary": {
            "total": len(sections),
            "ok": ok_count,
            "empty": empty_count,
            "error": error_count,
        },
        # Full captured stdout kept for backwards-compat / audit callers.
        # New GUI code prefers ``sections[*]``; only fall back to this
        # blob if a caller doesn't know how to parse the structured form.
        "trace": overall_sink.getvalue(),
    }


# ------------------------------------------------------------- lifecycle
def _dispatch_profile_lifecycle(
    ctx: ActionContext,
    *,
    session_id: Any,
    target: Any,
    fn_name: str,
    label: str,
) -> dict[str, Any]:
    """Shared implementation for enable_profile / disable_profile / delete_profile."""
    identifier = _resolve_profile_identifier(target)
    session, _transporter, sid = _get_scp03_session(session_id)
    gp = _get_or_make_gp_ctrl(session)
    sgp22 = gp.sgp22

    try:
        result, trace = _run_sgp22_quietly(sgp22, fn_name, identifier)
        return {
            "session_id": sid,
            "action": label,
            "target": identifier,
            "ok": bool(result),
            "lines": _sgp32_bulk_trace_lines(trace),
            "trace": trace,
        }
    finally:
        _restore_fs_root_best_effort(session)


def _dispatch_enable_profile(
    ctx: ActionContext, *, session_id: Any = None, target: Any = None
) -> dict[str, Any]:
    return _dispatch_profile_lifecycle(
        ctx,
        session_id=session_id,
        target=target,
        fn_name="enable_profile",
        label="enable",
    )


def _dispatch_disable_profile(
    ctx: ActionContext, *, session_id: Any = None, target: Any = None
) -> dict[str, Any]:
    return _dispatch_profile_lifecycle(
        ctx,
        session_id=session_id,
        target=target,
        fn_name="disable_profile",
        label="disable",
    )


def _dispatch_delete_profile(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    target: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    """ES10c.DeleteProfile -- irrevocable, so ``confirm`` must match target."""
    identifier = _resolve_profile_identifier(target)
    confirm_text = str(confirm or "").strip().upper().replace(" ", "").replace(":", "")
    if confirm_text != identifier:
        raise ValueError(
            "confirm must equal the target (AID/ICCID) to prevent accidental deletion."
        )
    return _dispatch_profile_lifecycle(
        ctx,
        session_id=session_id,
        target=target,
        fn_name="delete_profile",
        label="delete",
    )


# ------------------------------------------------------------------ crypto
def _dispatch_derive_opc(
    ctx: ActionContext,
    *,
    ki: Any = None,
    op: Any = None,
) -> dict[str, Any]:
    """Derive OPc from Ki + OP (3GPP TS 35.206). No card required."""
    from SCP03.logic.security import SecurityController

    ki_text = str(ki or "").strip().upper().replace(" ", "")
    op_text = str(op or "").strip().upper().replace(" ", "")
    if len(ki_text) == 0 or len(op_text) == 0:
        raise ValueError("Ki and OP are required (32 hex chars each).")
    try:
        opc = SecurityController.derive_opc(ki_text, op_text)
    except ValueError as error:
        raise ValueError(f"OPc derivation rejected input: {error}") from error
    except RuntimeError as error:
        raise ValueError(str(error)) from error
    return {"opc": opc}


def _dispatch_run_auth_test_vector(ctx: ActionContext) -> dict[str, Any]:
    """Run the 3GPP TS 35.207 Milenage offline vector -- no card required."""
    from SCP03.logic.security import (
        AUTH_TEST_VECTOR,
        SecurityController,
    )

    report = SecurityController.build_auth_test_vector_report()
    exchange = SecurityController.build_auth_test_usim_exchange()

    def _row(label: str, derived: str, expected: str) -> dict[str, Any]:
        return {
            "label": label,
            "derived": derived,
            "expected": expected,
            "match": derived == expected,
        }

    rows = [
        _row("OPc", report.opc, AUTH_TEST_VECTOR["OPc"]),
        _row("RES", report.res, AUTH_TEST_VECTOR["RES"]),
        _row("CK", report.ck, AUTH_TEST_VECTOR["CK"]),
        _row("IK", report.ik, AUTH_TEST_VECTOR["IK"]),
        _row("Kc", report.kc, AUTH_TEST_VECTOR["Kc"]),
        _row("AUTN", exchange.autn, AUTH_TEST_VECTOR["AUTN"]),
        _row("USIM AUTH APDU", exchange.command_apdu, AUTH_TEST_VECTOR["USIM_AUTH_APDU"]),
        _row(
            "USIM AUTH RESPONSE",
            exchange.response_payload,
            AUTH_TEST_VECTOR["USIM_AUTH_RESPONSE"],
        ),
    ]
    mismatches = [row for row in rows if not row["match"]]
    return {
        "inputs": {
            "RAND": AUTH_TEST_VECTOR["RAND"],
            "Ki": AUTH_TEST_VECTOR["Ki"],
            "OP": AUTH_TEST_VECTOR["OP"],
            "SQN": AUTH_TEST_VECTOR["SQN"],
            "AMF": AUTH_TEST_VECTOR["AMF"],
        },
        "rows": rows,
        "all_match": len(mismatches) == 0,
        "mismatches": [row["label"] for row in mismatches],
    }


# --------------------------------------------------------- gold profile
_GOLD_STANDARDS = ("SGP.32", "SGP.22", "SGP.02")


def _read_gold_profile_state() -> dict[str, Any]:
    """Read the persisted gold-profile settings from the SCP03 inventory state."""
    from SCP03.config import Config as Scp03Config
    from yggdrasim_common.device_inventory import DeviceInventoryStore

    try:
        inv = DeviceInventoryStore()
        state = inv.get_module_state(Scp03Config.MODULE_STATE_NAME) or {}
    except Exception as error:  # noqa: BLE001 -- surface but don't crash
        return {
            "path": "",
            "standard": "SGP.32",
            "authenticate_sd": False,
            "error": f"inventory unavailable: {error}",
        }

    gp = state.get("GOLD_PROFILE", {}) or {}
    path_raw = str(gp.get("path", "") or "").strip()
    std_raw = str(gp.get("standard", "SGP.32") or "SGP.32").strip().upper()
    if std_raw not in _GOLD_STANDARDS:
        std_raw = "SGP.32"
    auth_raw = str(gp.get("authenticate_sd", "false") or "false").strip().lower()
    return {
        "path": os.path.expanduser(path_raw) if path_raw else "",
        "standard": std_raw,
        "authenticate_sd": auth_raw in ("1", "true", "yes", "on"),
    }


def _write_gold_profile_state(payload: dict[str, Any]) -> None:
    """Persist the gold-profile settings into the SCP03 inventory state."""
    from SCP03.config import Config as Scp03Config
    from yggdrasim_common.device_inventory import DeviceInventoryStore

    inv = DeviceInventoryStore()
    current = inv.get_module_state(Scp03Config.MODULE_STATE_NAME) or {}
    if not isinstance(current, dict):
        current = {}
    current.setdefault("KEYS", {})
    gp = dict(current.get("GOLD_PROFILE", {}) or {})
    gp.update({str(k): ("" if v is None else str(v)) for k, v in payload.items()})
    current["GOLD_PROFILE"] = gp
    inv.replace_module_state(Scp03Config.MODULE_STATE_NAME, current)


def _dispatch_set_gold_profile(
    ctx: ActionContext,
    *,
    path: Any = None,
    standard: Any = None,
    authenticate_sd: Any = None,
) -> dict[str, Any]:
    """Persist a gold-profile baseline (path + standard + auth flag) to inventory."""
    path_raw = str(path or "").strip()
    if len(path_raw) == 0:
        raise ValueError("path is required (YAML file saved from the shell REPORT wizard).")
    std_raw = str(standard or "SGP.32").strip().upper()
    if std_raw not in _GOLD_STANDARDS:
        raise ValueError(f"standard must be one of {list(_GOLD_STANDARDS)}.")
    auth_flag = authenticate_sd in (True, "true", "True", "TRUE", "1", 1, "yes", "YES", "Y", "y", "on")

    expanded = os.path.expanduser(path_raw)
    payload = {
        "path": expanded,
        "standard": std_raw,
        "authenticate_sd": "true" if auth_flag else "false",
    }
    _write_gold_profile_state(payload)
    result = dict(payload)
    result["authenticate_sd"] = auth_flag
    result["exists"] = os.path.isfile(expanded)
    return result


def _dispatch_show_gold_profile(ctx: ActionContext) -> dict[str, Any]:
    """Inspect the persisted gold-profile settings (no card required)."""
    settings = _read_gold_profile_state()
    path = settings.get("path") or ""
    settings["exists"] = bool(path) and os.path.isfile(path)
    return settings


def _dispatch_clear_gold_profile(ctx: ActionContext) -> dict[str, Any]:
    """Clear the persisted gold-profile path (keep standard + auth prefs)."""
    settings = _read_gold_profile_state()
    settings_to_write = {
        "path": "",
        "standard": settings.get("standard", "SGP.32"),
        "authenticate_sd": "true" if settings.get("authenticate_sd") else "false",
    }
    _write_gold_profile_state(settings_to_write)
    return {
        "cleared": True,
        "standard": settings_to_write["standard"],
        "authenticate_sd": settings.get("authenticate_sd", False),
    }


def _build_euicc_baseline(gp: Any, *, standard: str) -> dict[str, Any]:
    """Mirror of ``Scp03Shell._build_euicc_export_report`` without shell state."""
    import datetime

    sgp22 = gp.sgp22
    report = sgp22.get_euicc_report_extended(standard=standard)
    cplc_data, sw1, _sw2 = gp.get_cplc_data()
    if cplc_data and sw1 == 0x90:
        report["cplc_hex"] = bytes(cplc_data).hex().upper()
    report["generated"] = datetime.datetime.now().isoformat()
    return report


def _dispatch_profile_diff(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    gold_path: Any = None,
    standard: Any = None,
) -> dict[str, Any]:
    """Live-card eUICC report vs gold YAML (``euicc_report`` section).

    Scope is eUICC-only in this first pass. The shell's combined-profile
    diff also covers file-system + MNO-SD; those phases currently require
    a full ``Scp03Shell`` instance (repeated resets + ADM verify) and
    will land in a follow-up once the helpers are refactored to stand
    alone.
    """
    import yaml

    session, _transporter, sid = _get_scp03_session(session_id)
    gp = _get_or_make_gp_ctrl(session)

    settings = _read_gold_profile_state()
    gold = str(gold_path or "").strip() or settings.get("path", "")
    if len(gold) == 0:
        raise ValueError(
            "no gold YAML: provide gold_path or run scp03.set_gold_profile first."
        )
    gold_expanded = os.path.expanduser(gold)
    if not os.path.isfile(gold_expanded):
        raise ValueError(f"gold YAML not found: {gold_expanded}")

    std = str(standard or "").strip().upper() or settings.get("standard", "SGP.32")
    if std not in _GOLD_STANDARDS:
        raise ValueError(f"standard must be one of {list(_GOLD_STANDARDS)}.")

    with open(gold_expanded, "r", encoding="utf-8") as handle:
        gold_doc = yaml.safe_load(handle)
    if not isinstance(gold_doc, dict):
        raise ValueError("gold YAML must decode to a mapping.")

    gold_euicc = gold_doc.get("euicc_report")
    if not isinstance(gold_euicc, dict):
        raise ValueError(
            "gold YAML does not contain an 'euicc_report' section; "
            "was it produced by the shell REPORT wizard?"
        )

    live_euicc = _build_euicc_baseline(gp, standard=std)

    from SCP03.logic.profile_snapshot_diff import combined_profile_unified_diff

    ok, diff_text = combined_profile_unified_diff(
        {"euicc_report": gold_euicc},
        {"euicc_report": live_euicc},
        gold_label=f"gold:{gold_expanded}",
        live_label="live:pcsc",
    )
    return {
        "session_id": sid,
        "gold_path": gold_expanded,
        "standard": std,
        "scope": "euicc",
        "match": bool(ok),
        "diff": diff_text if not ok else "",
        "live_generated": live_euicc.get("generated", ""),
    }


# -------------------- action specs ------------------------------------

GET_EID_SPEC = ActionSpec(
    id="scp03.get_eid",
    subsystem="SCP03",
    title="Get EID",
    description="ES10c.GetEID -- compact EID read from ISD-R.",
    inputs=(_SESSION_FIELD,),
    output_kind="json",
    dispatcher=_dispatch_get_eid,
    requires_card=True,
    tags=("scope:isdr", "euicc", "eid", "read-only"),
)


GET_EUICC_CERTS_SPEC = ActionSpec(
    id="scp03.get_euicc_certs",
    subsystem="SCP03",
    title="GetCerts (eUICC)",
    description="ES10b.GetCerts -- ECASD / eUICC certificate chain retrieval.",
    inputs=(_SESSION_FIELD,),
    output_kind="json",
    dispatcher=_dispatch_get_euicc_certs,
    requires_card=True,
    tags=("scope:isdr", "euicc", "certs", "read-only"),
)


GET_EUICC_CONFIGURED_DATA_SPEC = ActionSpec(
    id="scp03.get_euicc_configured_data",
    subsystem="SCP03",
    title="GetEuiccConfiguredData",
    description="ES10a.GetEuiccConfiguredData / GetEuiccConfiguredAddresses (BF3C00).",
    inputs=(_SESSION_FIELD,),
    output_kind="json",
    dispatcher=_dispatch_get_euicc_configured_data,
    requires_card=True,
    tags=("scope:isdr", "euicc", "configured-data", "read-only"),
)


GET_SGP32_ALL_DATA_SPEC = ActionSpec(
    id="scp03.get_sgp32_all_data",
    subsystem="SCP03",
    title="SGP.32 bulk telemetry",
    description=(
        "Consolidated SGP.32 retrieval: scan + RAT + NotificationsList + "
        "eIM configuration + GetCerts. Runs the same sweep as the shell's "
        "GET-SGP32-ALL-DATA helper."
    ),
    inputs=(_SESSION_FIELD,),
    output_kind="json",
    dispatcher=_dispatch_get_sgp32_all_data,
    requires_card=True,
    tags=("scope:isdr", "euicc", "sgp32", "bulk", "read-only"),
)


ENABLE_PROFILE_SPEC = ActionSpec(
    id="scp03.enable_profile",
    subsystem="SCP03",
    title="Enable profile",
    description="ES10c.EnableProfile -- make the selected profile active.",
    inputs=(
        _SESSION_FIELD,
        ActionField(
            name="target",
            label="Target (AID / ICCID)",
            kind="string",
            required=True,
            placeholder="A0000005591010FFFFFFFF8900050200  or  89XXXXXXXXXXXXXXXXXF",
            help="AID hex or ICCID digits -- the shell accepts either.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_enable_profile,
    requires_card=True,
    tags=("scope:isdr", "destructive", "euicc", "profile", "lifecycle"),
)


DISABLE_PROFILE_SPEC = ActionSpec(
    id="scp03.disable_profile",
    subsystem="SCP03",
    title="Disable profile",
    description="ES10c.DisableProfile -- deactivate the selected profile.",
    inputs=(
        _SESSION_FIELD,
        ActionField(
            name="target",
            label="Target (AID / ICCID)",
            kind="string",
            required=True,
            placeholder="AID hex or ICCID digits",
            help="AID hex or ICCID digits.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_disable_profile,
    requires_card=True,
    tags=("scope:isdr", "destructive", "euicc", "profile", "lifecycle"),
)


DELETE_PROFILE_SPEC = ActionSpec(
    id="scp03.delete_profile",
    subsystem="SCP03",
    title="Delete profile",
    description=(
        "ES10c.DeleteProfile -- irreversible. The ``confirm`` field must "
        "match the target exactly before the dispatcher will proceed."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(
            name="target",
            label="Target (AID / ICCID)",
            kind="string",
            required=True,
            placeholder="AID hex or ICCID digits",
        ),
        ActionField(
            name="confirm",
            label="Type the target again to confirm",
            kind="string",
            required=True,
            placeholder="must match the target exactly",
            help="Typed back to guard against fat-finger deletions.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_delete_profile,
    requires_card=True,
    tags=("scope:isdr", "euicc", "profile", "lifecycle", "destructive"),
)


DERIVE_OPC_SPEC = ActionSpec(
    id="scp03.derive_opc",
    subsystem="SCP03",
    title="Derive OPc (Milenage)",
    description=(
        "Derive OPc from Ki and OP per 3GPP TS 35.206 -- OPc = AES128(Ki, OP) "
        "XOR OP. No card required."
    ),
    inputs=(
        ActionField(
            name="ki",
            label="Ki (hex)",
            kind="string",
            required=True,
            placeholder="32 hex chars",
            help="Subscriber authentication key Ki (16 bytes).",
            secret=True,
        ),
        ActionField(
            name="op",
            label="OP (hex)",
            kind="string",
            required=True,
            placeholder="32 hex chars",
            help="Operator Variant OP (16 bytes).",
            secret=True,
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_derive_opc,
    requires_card=False,
    tags=("crypto", "milenage", "offline"),
)


RUN_AUTH_TEST_VECTOR_SPEC = ActionSpec(
    id="scp03.run_auth_test_vector",
    subsystem="SCP03",
    title="Run auth test vector",
    description=(
        "Run the 3GPP TS 35.207 Milenage offline vector and compare derived "
        "OPc / RES / CK / IK / Kc / AUTN / APDU against the published expected "
        "values. No card required."
    ),
    inputs=(),
    output_kind="json",
    dispatcher=_dispatch_run_auth_test_vector,
    requires_card=False,
    tags=("crypto", "milenage", "test-vector", "offline"),
)


SET_GOLD_PROFILE_SPEC = ActionSpec(
    id="scp03.set_gold_profile",
    subsystem="SCP03",
    title="Set gold profile",
    description=(
        "Persist a gold-profile baseline (YAML from the shell REPORT "
        "wizard) into the SCP03 inventory state. PROFILE-DIFF will diff "
        "live card reads against this baseline."
    ),
    inputs=(
        ActionField(
            name="path",
            label="Gold YAML path",
            kind="path",
            required=True,
            placeholder="/path/to/gold_profile.yaml",
            help="YAML produced by REPORT (shell) -- contains euicc_report section. Double-click to browse.",
        ),
        ActionField(
            name="standard",
            label="Standard",
            kind="enum",
            required=False,
            default="SGP.32",
            choices=list(_GOLD_STANDARDS),
            help="Declared standard the gold snapshot was taken under.",
        ),
        ActionField(
            name="authenticate_sd",
            label="Authenticate SD",
            kind="bool",
            required=False,
            default=False,
            help="If True, PROFILE-DIFF will run SCP03 auth before collecting the MNO-SD report.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_set_gold_profile,
    requires_card=False,
    tags=("gold", "snapshot", "config"),
)


SHOW_GOLD_PROFILE_SPEC = ActionSpec(
    id="scp03.show_gold_profile",
    subsystem="SCP03",
    title="Show gold profile",
    description="Inspect the persisted gold-profile settings.",
    inputs=(),
    output_kind="json",
    dispatcher=_dispatch_show_gold_profile,
    requires_card=False,
    tags=("gold", "snapshot", "config"),
)


CLEAR_GOLD_PROFILE_SPEC = ActionSpec(
    id="scp03.clear_gold_profile",
    subsystem="SCP03",
    title="Clear gold profile",
    description="Clear the persisted gold-profile path (keeps standard + auth flag).",
    inputs=(),
    output_kind="json",
    dispatcher=_dispatch_clear_gold_profile,
    requires_card=False,
    tags=("gold", "snapshot", "config"),
)


PROFILE_DIFF_SPEC = ActionSpec(
    id="scp03.profile_diff",
    subsystem="SCP03",
    title="Profile diff (eUICC)",
    description=(
        "Diff the live card's eUICC report against a gold YAML. "
        "Scope is eUICC-only -- file-system + MNO-SD phases will land in "
        "a follow-up."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(
            name="gold_path",
            label="Gold YAML (override)",
            kind="path",
            required=False,
            placeholder="blank = use persisted gold_profile.path",
            help="Blank = fall back to the persisted gold-profile path. Double-click to browse.",
        ),
        ActionField(
            name="standard",
            label="Standard override",
            kind="enum",
            required=False,
            default="",
            choices=["", *_GOLD_STANDARDS],
            help="Blank = use persisted standard.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_profile_diff,
    requires_card=True,
    tags=("gold", "snapshot", "diff", "euicc"),
)


get_registry().register(GET_EID_SPEC)
get_registry().register(GET_EUICC_CERTS_SPEC)
get_registry().register(GET_EUICC_CONFIGURED_DATA_SPEC)
get_registry().register(GET_SGP32_ALL_DATA_SPEC)
get_registry().register(ENABLE_PROFILE_SPEC)
get_registry().register(DISABLE_PROFILE_SPEC)
get_registry().register(DELETE_PROFILE_SPEC)
get_registry().register(DERIVE_OPC_SPEC)
get_registry().register(RUN_AUTH_TEST_VECTOR_SPEC)
get_registry().register(SET_GOLD_PROFILE_SPEC)
get_registry().register(SHOW_GOLD_PROFILE_SPEC)
get_registry().register(CLEAR_GOLD_PROFILE_SPEC)
get_registry().register(PROFILE_DIFF_SPEC)


# ======================================================================
# C-4 Tier-3 -- Admin / configuration (show_config / set_aid_alias /
# set_defaults). These mirror the shell's SHOW-CONFIG, SET-AID-ALIAS, and
# SET-DEFAULTS commands, but work without a full ``Scp03Shell`` instance
# by talking directly to the SQLite inventory and the aid.txt registry.
# ======================================================================


_SECRET_KEY_SLOTS = (
    "scp03_kenc",
    "scp03_kmac",
    "scp03_dek",
    "scp02_enc",
    "scp02_mac",
    "scp02_dek",
    "adm",
)


def _mask_secret_value(key_name: str, value: str, *, mask: bool) -> str:
    """Return value unchanged for non-secrets or when ``mask`` is False.

    For secret slots we keep the length readable but redact the body,
    so operators can still tell "something is set" vs "empty".
    """
    if not mask:
        return value
    if key_name.lower() not in _SECRET_KEY_SLOTS:
        return value
    cleaned = str(value or "").strip()
    if len(cleaned) == 0:
        return ""
    return f"****{len(cleaned)}ch****"


def _dispatch_show_config(
    ctx: ActionContext,
    *,
    mask_secrets: Any = False,
) -> dict[str, Any]:
    """Read the persisted SCP03 state (inventory + AID registry) and return it."""
    from SCP03.config import Config as Scp03Config
    from yggdrasim_common.device_inventory import DeviceInventoryStore

    Scp03Config.initialize_workspace()
    mask = bool(mask_secrets) if not isinstance(mask_secrets, str) else (
        str(mask_secrets).lower() in ("1", "true", "yes", "on")
    )

    # Inventory-backed module state (KEYS + GOLD_PROFILE).
    inventory_error: str | None = None
    keys: dict[str, str] = {}
    gold: dict[str, str] = {}
    try:
        inv = DeviceInventoryStore()
        state = inv.get_module_state(Scp03Config.MODULE_STATE_NAME) or {}
    except Exception as error:  # noqa: BLE001
        inventory_error = str(error)
        state = {}
    if isinstance(state, dict):
        raw_keys = state.get("KEYS", {})
        if isinstance(raw_keys, dict):
            for slot_name, slot_value in raw_keys.items():
                keys[str(slot_name)] = str(slot_value or "")
        raw_gold = state.get("GOLD_PROFILE", {})
        if isinstance(raw_gold, dict):
            for gold_key, gold_value in raw_gold.items():
                gold[str(gold_key)] = str(gold_value or "")

    # Fall back to DEFAULT_KEYS entries so operators see a complete row list.
    for default_key, default_value in Scp03Config.DEFAULT_KEYS.items():
        if default_key not in keys:
            keys[default_key] = str(default_value or "")

    masked_keys = {
        slot_name: _mask_secret_value(slot_name, slot_value, mask=mask)
        for slot_name, slot_value in sorted(keys.items())
    }

    # aid.txt registry (fresh read -- same path the shell uses).
    aid_path = str(Scp03Config.AID_FILE)
    aid_entries: list[dict[str, str]] = []
    aid_error: str | None = None
    try:
        with open(aid_path, "r", encoding="utf-8") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if len(line) == 0 or line.startswith("#"):
                    continue
                parts = line.split(":", 2)
                if len(parts) < 2:
                    continue
                aid_entries.append(
                    {
                        "name": parts[0].strip().upper(),
                        "aid": parts[1].strip().upper().replace(" ", ""),
                        "role": parts[2].strip() if len(parts) >= 3 else "",
                    }
                )
    except FileNotFoundError:
        aid_error = f"aid.txt not found at {aid_path}"
    except Exception as error:  # noqa: BLE001
        aid_error = str(error)
    aid_entries.sort(key=lambda row: row.get("name", ""))

    return {
        "ini_file": str(Scp03Config.INI_FILE),
        "module_state_name": Scp03Config.MODULE_STATE_NAME,
        "inventory_error": inventory_error,
        "keys_masked": mask,
        "keys": masked_keys,
        "gold_profile": gold,
        "aid_file": aid_path,
        "aid_count": len(aid_entries),
        "aid_entries": aid_entries,
        "aid_error": aid_error,
    }


def _valid_aid_alias_name(name: str) -> bool:
    """Alias names must be alphanumeric / underscore / hyphen, 1-16 chars."""
    cleaned = str(name or "").strip()
    if len(cleaned) == 0 or len(cleaned) > 16:
        return False
    for ch in cleaned:
        if not (ch.isalnum() or ch in ("_", "-")):
            return False
    return True


def _rewrite_aid_file(entries: dict[str, str]) -> None:
    """Rewrite the aid.txt registry atomically with the provided alias map."""
    from SCP03.config import Config as Scp03Config

    Scp03Config.initialize_workspace()
    path = str(Scp03Config.AID_FILE)
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as handle:
        for name in sorted(entries.keys()):
            handle.write(f"{name}:{entries[name]}\n")
    os.replace(tmp_path, path)


def _dispatch_set_aid_alias(
    ctx: ActionContext,
    *,
    name: Any = None,
    aid: Any = None,
    delete: Any = None,
) -> dict[str, Any]:
    """Add / update / delete an entry in the AID registry (aid.txt)."""
    from SCP03.config import Config as Scp03Config

    Scp03Config.initialize_workspace()
    name_text = str(name or "").strip().upper()
    if not _valid_aid_alias_name(name_text):
        raise ValueError(
            "name must be 1-16 chars of [A-Z0-9_-]; case is normalized to upper."
        )
    delete_flag = delete in (True, "true", "True", "TRUE", "1", 1, "yes", "YES", "on")

    aid_text = str(aid or "").strip().upper().replace(" ", "").replace(":", "")
    if not delete_flag:
        if len(aid_text) == 0:
            raise ValueError("aid is required unless delete=true.")
        if len(aid_text) % 2 != 0:
            raise ValueError("aid must contain an even number of hex chars.")
        try:
            bytes.fromhex(aid_text)
        except ValueError as error:
            raise ValueError(f"aid is not valid hex: {error}") from error

    # Read existing registry first so we don't drop unrelated aliases.
    path = str(Scp03Config.AID_FILE)
    current: dict[str, str] = {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if len(line) == 0 or line.startswith("#"):
                    continue
                parts = line.split(":", 2)
                if len(parts) < 2:
                    continue
                current[parts[0].strip().upper()] = parts[1].strip().upper().replace(" ", "")
    except FileNotFoundError:
        current = {}

    had_entry = name_text in current
    if delete_flag:
        if not had_entry:
            raise ValueError(f"no alias named {name_text!r} to delete.")
        del current[name_text]
    else:
        current[name_text] = aid_text

    _rewrite_aid_file(current)

    return {
        "path": path,
        "action": "delete" if delete_flag else ("update" if had_entry else "add"),
        "name": name_text,
        "aid": "" if delete_flag else aid_text,
        "count": len(current),
    }


def _dispatch_set_defaults(
    ctx: ActionContext,
    *,
    confirm: Any = None,
) -> dict[str, Any]:
    """Reset the persisted SCP03 KEYS back to the shipped demo defaults.

    Requires the operator to pass ``confirm="RESET"`` -- this is a
    destructive settings change that invalidates live secure sessions.
    """
    from SCP03.config import Config as Scp03Config
    from yggdrasim_common.device_inventory import DeviceInventoryStore
    from yggdrasim_common.gui_server.sessions import get_manager

    confirm_text = str(confirm or "").strip().upper()
    if confirm_text != "RESET":
        raise ValueError('confirm must equal "RESET" (case-insensitive) to reset defaults.')

    # Read existing state so we preserve GOLD_PROFILE.
    inv = DeviceInventoryStore()
    state = inv.get_module_state(Scp03Config.MODULE_STATE_NAME) or {}
    if not isinstance(state, dict):
        state = {}

    default_keys = {str(k): str(v) for k, v in Scp03Config.DEFAULT_KEYS.items()}
    if "adm" not in default_keys:
        default_keys["adm"] = "0000000000000000"

    state["KEYS"] = default_keys
    state.setdefault("GOLD_PROFILE", {})
    inv.replace_module_state(Scp03Config.MODULE_STATE_NAME, state)

    # Invalidate cached GlobalPlatformManager instances on any live SCP03
    # sessions so the next auth call rebuilds with the fresh keys. We go
    # through each session_id reported by the manager and claim() it so
    # the session's handle dict is reachable without touching private
    # internals.
    invalidated = 0
    controllers_reloaded = 0
    try:
        manager = get_manager()
        snapshot = manager.list()
        for row in snapshot:
            if row.get("kind") != "scp03":
                continue
            session_id = row.get("id")
            if not session_id:
                continue
            try:
                handle = manager.claim(str(session_id))
            except KeyError:
                continue
            if not isinstance(handle, dict):
                continue
            if handle.get("gp") is not None:
                handle["gp"] = None
                controllers_reloaded += 1
            transporter = handle.get("transporter")
            secure_session = getattr(transporter, "session", None)
            was_authenticated = bool(
                getattr(secure_session, "is_authenticated", False)
            )
            reset_method = getattr(transporter, "reset_session_state", None)
            if callable(reset_method):
                reset_method()
            elif secure_session is not None:
                session_reset = getattr(secure_session, "reset_state", None)
                if callable(session_reset):
                    session_reset()
            if was_authenticated:
                invalidated += 1
    except Exception:  # noqa: BLE001 -- best-effort
        pass

    return {
        "reset": True,
        "key_count": len(default_keys),
        "sessions_invalidated": invalidated,
        "gp_controllers_reloaded": controllers_reloaded,
        "module_state_name": Scp03Config.MODULE_STATE_NAME,
    }


SHOW_CONFIG_SPEC = ActionSpec(
    id="scp03.show_config",
    subsystem="SCP03",
    title="Show config",
    description=(
        "Inspect the persisted SCP03 state: KEYS (in full unless masked), "
        "GOLD_PROFILE, and the AID registry file. No card required."
    ),
    inputs=(
        ActionField(
            name="mask_secrets",
            label="Mask key material",
            kind="bool",
            required=False,
            default=False,
            help="Off by default; hides the key slots (scp03_k* / scp02_* / adm) behind their length.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_show_config,
    requires_card=False,
    tags=("config", "inventory", "read-only"),
)


SET_AID_ALIAS_SPEC = ActionSpec(
    id="scp03.set_aid_alias",
    subsystem="SCP03",
    title="Set AID alias",
    description=(
        "Add / update / remove a named AID entry in the aid.txt registry. "
        "Names are normalized to upper-case, 1-16 chars of [A-Z0-9_-]."
    ),
    inputs=(
        ActionField(
            name="name",
            label="Alias name",
            kind="string",
            required=True,
            placeholder="ISD",
            help="1-16 chars of letters / digits / underscore / hyphen.",
        ),
        ActionField(
            name="aid",
            label="AID (hex)",
            kind="string",
            required=False,
            placeholder="A0000005591010FFFFFFFF8900000100",
            help="Required unless delete=true.",
        ),
        ActionField(
            name="delete",
            label="Delete existing",
            kind="bool",
            required=False,
            default=False,
            help="If true, remove the alias instead of adding / updating.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_set_aid_alias,
    requires_card=False,
    tags=("config", "aid", "registry"),
)


SET_DEFAULTS_SPEC = ActionSpec(
    id="scp03.set_defaults",
    subsystem="SCP03",
    title="Reset key defaults",
    description=(
        "Reset the persisted KEYS to the shipped demo placeholders. "
        "Requires confirm=\"RESET\" and invalidates any cached "
        "GlobalPlatformManager instances on live SCP03 sessions."
    ),
    inputs=(
        ActionField(
            name="confirm",
            label="Confirm",
            kind="string",
            required=True,
            placeholder="type RESET to proceed",
            help="Destructive -- wipes current KEYS from inventory.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_set_defaults,
    requires_card=False,
    tags=("config", "keys", "destructive"),
)


get_registry().register(SHOW_CONFIG_SPEC)
get_registry().register(SET_AID_ALIAS_SPEC)
get_registry().register(SET_DEFAULTS_SPEC)


# ======================================================================
# C-5 -- Mutation depth: PUT KEY / INSTALL / FS-ADMIN / MANAGE-PIN /
# MANAGE-CHANNEL / RUN-AUTH (live). All of these talk to the active SCP03
# session, mutate card state, and are gated behind ``_require_auth_session``
# unless the operation explicitly does not need a secure channel
# (e.g. VERIFY PIN on a freshly selected ADF).
# ======================================================================


def _capture_method(target: Any, method_name: str, *args: Any, **kwargs: Any) -> tuple[Any, str]:
    """Run ``target.method_name(*args, **kwargs)`` while capturing stdout.

    Returns ``(return_value, trace_text)``. ANSI codes are stripped so the
    GUI can render the trace verbatim into a ``<pre>``.
    """
    fn = getattr(target, method_name)
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink):
        result = fn(*args, **kwargs)
    return result, _strip_ansi(sink.getvalue())


def _normalize_hex(value: Any, *, label: str, allow_empty: bool = False) -> str:
    cleaned = "".join(str(value or "").split())
    cleaned = cleaned.replace(":", "").replace("-", "").replace("_", "")
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    cleaned = cleaned.upper()
    if len(cleaned) == 0:
        if allow_empty:
            return ""
        raise ValueError(f"{label} is required.")
    if len(cleaned) % 2 != 0:
        raise ValueError(f"{label} must be even-length hex.")
    try:
        bytes.fromhex(cleaned)
    except ValueError as error:
        raise ValueError(f"{label} is not valid hex: {error}") from error
    return cleaned


def _classify_sw(sw1: int, sw2: int) -> tuple[bool, str]:
    """Return ``(ok, label)`` for an APDU status word pair."""
    if sw1 == 0x90 and sw2 == 0x00:
        return True, "OK"
    if sw1 == 0x61:
        return True, f"OK (61{sw2:02X} more bytes available)"
    if sw1 == 0x63 and (sw2 & 0xF0) == 0xC0:
        return False, f"PIN failed -- {sw2 & 0x0F} attempt(s) remaining"
    if sw1 == 0x69 and sw2 == 0x82:
        return False, "Security status not satisfied"
    if sw1 == 0x69 and sw2 == 0x83:
        return False, "Authentication blocked"
    if sw1 == 0x69 and sw2 == 0x84:
        return False, "Reference data invalidated"
    if sw1 == 0x69 and sw2 == 0x85:
        return False, "Conditions of use not satisfied"
    if sw1 == 0x6A and sw2 == 0x80:
        return False, "Incorrect data parameters"
    if sw1 == 0x6A and sw2 == 0x82:
        return False, "File not found"
    if sw1 == 0x6A and sw2 == 0x84:
        return False, "Not enough memory"
    if sw1 == 0x6A and sw2 == 0x86:
        return False, "Incorrect P1/P2"
    if sw1 == 0x6D and sw2 == 0x00:
        return False, "INS not supported"
    if sw1 == 0x6E and sw2 == 0x00:
        return False, "CLA not supported"
    return False, f"Card error {sw1:02X}{sw2:02X}"


# --- C-5: PUT KEY -----------------------------------------------------


def _dispatch_put_key(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    new_kvn: Any = None,
    new_key_id: Any = None,
    old_kvn: Any = "00",
    enc_key: Any = None,
    mac_key: Any = None,
    dek_key: Any = None,
    algorithm: Any = "AES",
    confirm: Any = None,
) -> dict[str, Any]:
    """GP PUT KEY (GPCS 11.8) -- install or replace a keyset on the active SD."""
    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)

    confirm_text = str(confirm or "").strip().upper()
    if confirm_text != "PUT-KEY":
        raise ValueError(
            "confirm=\"PUT-KEY\" is required -- overwriting keys can brick the card."
        )

    new_kvn_int = _parse_hex_byte(new_kvn, label="new_kvn")
    new_kid_int = _parse_hex_byte(new_key_id, label="new_key_id")
    old_kvn_int = _parse_hex_byte(old_kvn or "00", label="old_kvn")

    enc_hex = _normalize_hex(enc_key, label="enc_key")
    mac_hex = _normalize_hex(mac_key, label="mac_key")
    dek_hex = _normalize_hex(dek_key, label="dek_key")

    algo_norm = str(algorithm or "AES").strip().upper()
    if algo_norm in ("AES", "AES-128", "AES-192", "AES-256"):
        key_type = 0x88
        allowed_lengths = (16, 24, 32)
    elif algo_norm in ("3DES", "DES", "TDES"):
        key_type = 0x82
        allowed_lengths = (16, 24)
    elif algo_norm.startswith("0X"):
        try:
            key_type = int(algo_norm, 16)
        except ValueError as error:
            raise ValueError(f"invalid algorithm hex override: {error}") from error
        if key_type < 0 or key_type > 0xFF:
            raise ValueError("algorithm key-type override must be one byte (00..FF).")
        allowed_lengths = (16, 24, 32)
    else:
        raise ValueError(f"unsupported algorithm: {algo_norm!r}")

    # GP key lengths: AES-128/192/256 = 16/24/32 bytes; 3DES is
    # double- or triple-length only. Accepting a 32-byte 3DES key gets
    # as far as cryptography.TripleDES before failing after the operator
    # has already authenticated, so validate the chosen algorithm first.
    expected_lengths = " / ".join(str(length) for length in allowed_lengths)
    for label, hex_val in (
        ("enc_key", enc_hex),
        ("mac_key", mac_hex),
        ("dek_key", dek_hex),
    ):
        n_bytes = len(hex_val) // 2
        if n_bytes not in allowed_lengths:
            raise ValueError(
                f"{label} length {n_bytes} bytes invalid for {algo_norm} -- "
                f"expected {expected_lengths}."
            )

    gp = _get_or_make_gp_ctrl(session)
    success, trace = _capture_method(
        gp,
        "put_key",
        old_kvn_int,
        new_kid_int,
        new_kvn_int,
        [enc_hex, mac_hex, dek_hex],
        key_type,
    )

    return {
        "session_id": sid,
        "ok": bool(success),
        "old_kvn": f"{old_kvn_int:02X}",
        "new_kvn": f"{new_kvn_int:02X}",
        "new_key_id": f"{new_kid_int:02X}",
        "key_type": f"{key_type:02X}",
        "algorithm": algo_norm,
        "trace": trace,
    }


# --- C-5: INSTALL [for load + install + make-selectable] ---------------


def _dispatch_install_cap(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    cap_path: Any = None,
    privileges: Any = "00",
    install_params: Any = "C900",
    instantiate: Any = True,
    target_app_aid: Any = None,
    target_module_aid: Any = None,
    load_chunk_size: Any = None,
) -> dict[str, Any]:
    """GP INSTALL [for load] + LOAD + INSTALL [for install] in one go."""
    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)

    path_text = str(cap_path or "").strip()
    if len(path_text) == 0:
        raise ValueError("cap_path is required.")
    if not os.path.exists(path_text):
        raise ValueError(f"CAP file not found: {path_text}")

    priv_hex = _normalize_hex(privileges or "00", label="privileges")
    params_hex = _normalize_hex(install_params or "C900", label="install_params", allow_empty=False)

    target_app = None
    if target_app_aid is not None:
        text = str(target_app_aid).strip()
        if len(text) > 0:
            target_app = _normalize_hex(text, label="target_app_aid")

    target_module = None
    if target_module_aid is not None:
        text = str(target_module_aid).strip()
        if len(text) > 0:
            target_module = _normalize_hex(text, label="target_module_aid")

    chunk_int = None
    if load_chunk_size is not None:
        try:
            cleaned = str(load_chunk_size).strip()
            if len(cleaned) > 0:
                chunk_int = int(cleaned)
                if chunk_int <= 0 or chunk_int > 255:
                    raise ValueError("load_chunk_size must be 1..255.")
        except (TypeError, ValueError) as error:
            raise ValueError(f"invalid load_chunk_size: {error}") from error

    instantiate_bool = bool(instantiate)
    if isinstance(instantiate, str):
        instantiate_bool = instantiate.strip().lower() in ("1", "true", "yes", "y")

    gp = _get_or_make_gp_ctrl(session)
    _result, trace = _capture_method(
        gp,
        "install_cap_file",
        path_text,
        privileges=priv_hex,
        install_params=params_hex,
        instantiate=instantiate_bool,
        target_app_aid=target_app,
        target_module_aid=target_module,
        load_chunk_size=chunk_int,
    )

    # install_cap_file returns None; success heuristics live in the trace.
    trace_lower = trace.lower()
    has_failure = ("[-]" in trace) or ("fail" in trace_lower)
    return {
        "session_id": sid,
        "ok": not has_failure,
        "cap_path": path_text,
        "privileges": priv_hex,
        "install_params": params_hex,
        "instantiate": instantiate_bool,
        "target_app_aid": target_app,
        "target_module_aid": target_module,
        "load_chunk_size": chunk_int,
        "trace": trace,
    }


def _dispatch_build_install_script(
    ctx: ActionContext,
    *,
    cap_path: Any = None,
    privileges: Any = "00",
    install_params: Any = "C900",
    adf_aids: Any = "",
    uicc_toolkit: Any = True,
    target_app_aid: Any = None,
    target_module_aid: Any = None,
    transport: Any = "ota",
    ota_cipher: Any = "AES",
    output_path: Any = None,
    overwrite: Any = False,
) -> dict[str, Any]:
    """Plan the CAP install sequence as a script file, without a card.

    SCP03 shell wizard 8 uses the same builder, so both surfaces write the
    same file: ``#`` comments and one APDU per line, each LOAD block sized
    for one SCP80 SMS (``ota``) or for the ISO path (``iso``).
    """
    from SCP03.core import install_script
    from SCP03.core.cap import CapFileParser

    path_text = str(cap_path or "").strip()
    if len(path_text) == 0:
        raise ValueError("cap_path is required.")
    if not os.path.isfile(path_text):
        raise ValueError(f"CAP file not found: {path_text}")

    transport_text = str(transport or "ota").strip().lower()
    if transport_text not in ("ota", "iso"):
        raise ValueError("transport must be 'ota' or 'iso'.")
    is_ota = transport_text == "ota"
    cipher_mode = "AES"
    if is_ota:
        cipher_mode = install_script.normalize_cipher_mode(ota_cipher or "AES")

    priv_hex = _normalize_hex(privileges or "00", label="privileges")
    params_hex = _normalize_hex(install_params or "C900", label="install_params")

    # ETSI TS 102 226 V19.0.0 clause 8.2.1.3.2.2.2: a listed ADF AID becomes a
    # tag 81 entry beside the shared UICC file system entry, wrapped in an EA
    # object with the tag 80 toolkit parameters unless the switch is off.
    aids = install_script.parse_aid_list(adf_aids)
    uicc_params_hex = ""
    if len(aids) > 0:
        toolkit_bool = bool(uicc_toolkit)
        if isinstance(uicc_toolkit, str):
            toolkit_bool = uicc_toolkit.strip().lower() in ("1", "true", "yes", "y", "on")
        uicc_params = install_script.build_uicc_system_parameters(aids, toolkit=toolkit_bool)
        params_hex = install_script.add_uicc_system_parameters(
            bytes.fromhex(params_hex), uicc_params
        ).hex().upper()
        uicc_params_hex = uicc_params.hex().upper()

    try:
        parsed = CapFileParser.parse_with_metadata(path_text)
    except Exception as error:  # noqa: BLE001 -- any parse failure is one message
        raise ValueError(f"CAP parse error: {error}") from error

    applet_hex = _normalize_hex(target_app_aid or "", label="target_app_aid", allow_empty=True)
    if len(applet_hex) == 0:
        if len(parsed.applet_aids) == 0:
            raise ValueError("The CAP declares no applet AID; set target_app_aid.")
        applet_hex = bytes(parsed.applet_aids[0]).hex().upper()
    module_hex = _normalize_hex(
        target_module_aid or "", label="target_module_aid", allow_empty=True
    )
    if len(module_hex) == 0:
        module_hex = applet_hex

    try:
        plan = install_script.plan_install_sequence(
            parsed,
            applet_aid_hex=applet_hex,
            module_aid_hex=module_hex,
            privileges_hex=priv_hex,
            install_params_hex=params_hex,
            ota=is_ota,
            cipher_mode=cipher_mode,
        )
    except ValueError as error:
        raise ValueError(f"chunk plan error: {error}") from error
    lines = install_script.render_install_script(plan, path_text)
    script_text = "\n".join(lines) + "\n"

    out_text = os.path.expanduser(str(output_path or "").strip())
    overwrite_bool = bool(overwrite)
    if isinstance(overwrite, str):
        overwrite_bool = overwrite.strip().lower() in ("1", "true", "yes", "y")
    written = False
    note = "not written: no script file given."
    if len(out_text) > 0:
        problem = install_script.script_path_error(out_text)
        if problem is not None:
            raise ValueError(problem)
        if os.path.exists(out_text) and not overwrite_bool:
            note = f"{out_text} exists and was kept; tick Overwrite to replace it."
        else:
            try:
                install_script.write_install_script(out_text, lines)
            except OSError as error:
                raise ValueError(f"could not write {out_text}: {error}") from error
            written = True
            note = f"script written to {out_text}"

    return {
        "ok": True,
        "cap_path": path_text,
        "package_aid": plan.package_aid,
        "applet_aid": plan.applet_aid,
        "module_aid": plan.module_aid,
        "privileges": plan.privileges,
        "install_params": plan.install_params,
        "adf_aids": [aid.hex().upper() for aid in aids],
        "uicc_system_parameters": uicc_params_hex,
        "transport": transport_text,
        "cipher_mode": plan.cipher_mode,
        "chunk_size": plan.chunk_size,
        "block_count": len(plan.load_apdus),
        "apdus": list(plan.apdus),
        "script": script_text,
        "script_path": out_text,
        "written": written,
        "note": note,
        "run_hint": plan.run_hint,
    }


def _dispatch_install_app(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    package_aid: Any = None,
    applet_aid: Any = None,
    module_aid: Any = None,
    privileges: Any = "00",
    install_params: Any = "C900",
    make_selectable: Any = True,
) -> dict[str, Any]:
    """GP INSTALL [for install] (P1=04) / [for install + make selectable] (P1=0C)."""
    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)

    pkg_hex = _normalize_hex(package_aid, label="package_aid")
    app_hex = _normalize_hex(applet_aid, label="applet_aid")
    mod_hex = None
    if module_aid is not None and len(str(module_aid).strip()) > 0:
        mod_hex = _normalize_hex(module_aid, label="module_aid")
    priv_hex = _normalize_hex(privileges or "00", label="privileges")
    params_hex = _normalize_hex(install_params or "C900", label="install_params")

    make_sel_bool = bool(make_selectable)
    if isinstance(make_selectable, str):
        make_sel_bool = make_selectable.strip().lower() in ("1", "true", "yes", "y")

    gp = _get_or_make_gp_ctrl(session)
    _result, trace = _capture_method(
        gp,
        "install_app",
        pkg_hex,
        app_hex,
        mod_aid_hex=mod_hex,
        privileges=priv_hex,
        params=params_hex,
        make_selectable=make_sel_bool,
    )
    has_failure = ("[-]" in trace) or ("fail" in trace.lower())
    return {
        "session_id": sid,
        "ok": not has_failure,
        "package_aid": pkg_hex,
        "applet_aid": app_hex,
        "module_aid": mod_hex,
        "privileges": priv_hex,
        "install_params": params_hex,
        "make_selectable": make_sel_bool,
        "p1": "0C" if make_sel_bool else "04",
        "trace": trace,
    }


def _dispatch_install_make_selectable(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    aid: Any = None,
    privileges: Any = "00",
    params: Any = "",
    token: Any = "",
) -> dict[str, Any]:
    """GP INSTALL [for make selectable] (P1=08)."""
    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)

    aid_hex = _normalize_hex(aid, label="aid")
    priv_hex = _normalize_hex(privileges or "00", label="privileges")
    params_hex = _normalize_hex(params or "", label="params", allow_empty=True)
    token_hex = _normalize_hex(token or "", label="token", allow_empty=True)

    gp = _get_or_make_gp_ctrl(session)
    _result, trace = _capture_method(
        gp,
        "install_make_selectable",
        aid_hex,
        privileges=priv_hex,
        params=params_hex,
        token=token_hex,
    )
    has_failure = ("[-]" in trace) or ("fail" in trace.lower())
    return {
        "session_id": sid,
        "ok": not has_failure,
        "aid": aid_hex,
        "privileges": priv_hex,
        "params": params_hex,
        "token": token_hex,
        "trace": trace,
    }


def _dispatch_install_extradition(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    aid: Any = None,
    sd_aid: Any = None,
    token: Any = "",
) -> dict[str, Any]:
    """GP INSTALL [for extradition] (P1=10) -- re-bind an instance to a target SD."""
    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)

    aid_hex = _normalize_hex(aid, label="aid")
    sd_hex = _normalize_hex(sd_aid, label="sd_aid")
    token_hex = _normalize_hex(token or "", label="token", allow_empty=True)

    gp = _get_or_make_gp_ctrl(session)
    _result, trace = _capture_method(
        gp,
        "install_extradition",
        aid_hex,
        sd_hex,
        token=token_hex,
    )
    has_failure = ("[-]" in trace) or ("fail" in trace.lower())
    return {
        "session_id": sid,
        "ok": not has_failure,
        "aid": aid_hex,
        "sd_aid": sd_hex,
        "token": token_hex,
        "trace": trace,
    }


def _dispatch_install_personalization(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    aid: Any = None,
) -> dict[str, Any]:
    """GP INSTALL [for personalization] (P1=20) -- open perso channel for STORE DATA."""
    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)

    aid_hex = _normalize_hex(aid, label="aid")

    gp = _get_or_make_gp_ctrl(session)
    _result, trace = _capture_method(gp, "install_personalization", aid_hex)
    has_failure = ("[-]" in trace) or ("fail" in trace.lower())
    return {
        "session_id": sid,
        "ok": not has_failure,
        "aid": aid_hex,
        "trace": trace,
    }


def _dispatch_install_registry_update(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    aid: Any = None,
    privileges: Any = "00",
    params: Any = "",
) -> dict[str, Any]:
    """GP INSTALL [for registry update] (P1=40) -- change privileges / params."""
    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)

    aid_hex = _normalize_hex(aid, label="aid")
    priv_hex = _normalize_hex(privileges or "00", label="privileges")
    params_hex = _normalize_hex(params or "", label="params", allow_empty=True)

    gp = _get_or_make_gp_ctrl(session)
    _result, trace = _capture_method(
        gp,
        "install_registry_update",
        aid_hex,
        privileges=priv_hex,
        params=params_hex,
    )
    has_failure = ("[-]" in trace) or ("fail" in trace.lower())
    return {
        "session_id": sid,
        "ok": not has_failure,
        "aid": aid_hex,
        "privileges": priv_hex,
        "params": params_hex,
        "trace": trace,
    }


# --- C-5: FS-ADMIN -----------------------------------------------------


def _select_path_chain(transporter: Any, parent_path_hex: str) -> list[dict[str, Any]]:
    """Walk a hex path two bytes at a time and return the SELECT trace."""
    trace_rows: list[dict[str, Any]] = []
    if len(parent_path_hex) == 0:
        return trace_rows
    if len(parent_path_hex) % 4 != 0:
        raise ValueError("parent_path must be 2-byte aligned (each FID = 4 hex chars).")
    offset = 0
    while offset < len(parent_path_hex):
        chunk = parent_path_hex[offset:offset + 4]
        apdu = f"00A4000402{chunk}"
        _data, sw1, sw2 = transporter.transmit(apdu, silent=True)
        ok, label = _classify_sw(sw1, sw2)
        trace_rows.append({"fid": chunk, "sw": f"{sw1:02X}{sw2:02X}", "ok": ok, "status": label})
        if not ok:
            raise ValueError(f"SELECT {chunk} failed: {label}")
        offset += 4
    return trace_rows


# ETSI TS 102 222 §6 -- file type selector enum shared by the FCP builder
# below and the ``scp03.fs_build_fcp`` GUI wizard. Values are the labels
# the GUI drop-down exposes and the strings the wizard step emits.
_FS_TYPE_DF = "DF_ADF"
_FS_TYPE_TRANSPARENT_EF = "TRANSPARENT_EF"
_FS_TYPE_LINEAR_FIXED_EF = "LINEAR_FIXED_EF"
_FS_TYPE_CYCLIC_EF = "CYCLIC_EF"
_FS_TYPE_BER_TLV_EF = "BER_TLV_EF"
_FS_FILE_TYPES = (
    _FS_TYPE_DF,
    _FS_TYPE_TRANSPARENT_EF,
    _FS_TYPE_LINEAR_FIXED_EF,
    _FS_TYPE_CYCLIC_EF,
    _FS_TYPE_BER_TLV_EF,
)
# TS 102 221 v18.4 §11.1.1.4.3 Table 11.5 file descriptor byte, shareable
# working EF: b3-b1 carries the structure, b6-b4 the file type.
_FS_RECORD_DESCRIPTOR_BYTES = {
    _FS_TYPE_LINEAR_FIXED_EF: 0x42,
    _FS_TYPE_CYCLIC_EF: 0x46,
}


def _validate_encoded_tlv(
    hex_value: str,
    *,
    label: str,
    allowed_tags: tuple[int, ...],
) -> bytes:
    """Validate one complete definite-length BER-TLV value."""
    raw = bytes.fromhex(hex_value)
    if len(raw) < 2:
        raise ValueError(f"{label} must contain a complete tag and length.")
    if raw[0] not in allowed_tags:
        expected = " / ".join(f"{tag:02X}" for tag in allowed_tags)
        raise ValueError(
            f"{label} must start with tag {expected} (got {raw[0]:02X})."
        )
    first_length = raw[1]
    header_length = 2
    if first_length == 0x80:
        raise ValueError(f"{label} uses unsupported indefinite BER length.")
    if first_length & 0x80:
        length_octets = first_length & 0x7F
        if length_octets == 0 or length_octets > 3:
            raise ValueError(f"{label} has an invalid BER length field.")
        if len(raw) < 2 + length_octets:
            raise ValueError(f"{label} has a truncated BER length field.")
        declared_length = int.from_bytes(
            raw[2:2 + length_octets],
            "big",
            signed=False,
        )
        header_length += length_octets
    else:
        declared_length = first_length
    actual_length = len(raw) - header_length
    if declared_length != actual_length:
        raise ValueError(
            f"{label} declares {declared_length} value byte(s), "
            f"but contains {actual_length}."
        )
    return raw


def _encode_ber_length(length: int) -> str:
    """Return the canonical definite BER length for a card TLV value."""
    if length < 0:
        raise ValueError("BER length cannot be negative.")
    if length < 0x80:
        return f"{length:02X}"
    if length <= 0xFF:
        return f"81{length:02X}"
    if length <= 0xFFFF:
        return f"82{length:04X}"
    raise ValueError(
        f"BER value is {length} bytes; this workflow supports at most 65535."
    )


def _encode_case3_apdu(header_hex: str, data_hex: str) -> str:
    """Build a short or extended case-3 APDU without truncating Lc."""
    try:
        header = bytes.fromhex(header_hex)
        data = bytes.fromhex(data_hex)
    except ValueError as error:
        raise ValueError(f"invalid internal APDU hex: {error}") from error
    if len(header) != 4:
        raise ValueError("case-3 APDU header must be exactly 4 bytes.")
    if len(data) == 0:
        raise ValueError("case-3 APDU data must not be empty.")
    if len(data) <= 0xFF:
        return f"{header.hex()}{len(data):02X}{data.hex()}".upper()
    if len(data) <= 0xFFFF:
        return f"{header.hex()}00{len(data):04X}{data.hex()}".upper()
    raise ValueError(
        f"APDU data is {len(data)} bytes; extended Lc supports at most 65535."
    )


def _positive_u16_hex(value: str, *, label: str) -> tuple[int, str]:
    """Parse positive hex and return its canonical two-byte encoding."""
    cleaned = _normalize_hex(value, label=label)
    parsed = int(cleaned, 16)
    if parsed <= 0 or parsed > 0xFFFF:
        raise ValueError(f"{label} must encode a value in range 1..65535.")
    return parsed, f"{parsed:04X}"


# TS 102 221 v18.4 §11.1.1.4.1 and §11.1.1.4.6.7 both give the file size and the
# maximum file size as "length X, X >= 2", so a value wider than two bytes is
# allowed. Four bytes covers any card in the field and keeps the encoding short.
_MAX_FILE_SIZE_BYTES = 4


def _file_size_hex(value: str, *, label: str, allow_zero: bool = False) -> tuple[int, str]:
    """Parse a file-size value and return its shortest legal encoding.

    The value field is at least two bytes and grows with the value, most
    significant byte first (§11.1.1.4.1).
    """
    cleaned = _normalize_hex(value, label=label)
    parsed = int(cleaned, 16)
    ceiling = (1 << (8 * _MAX_FILE_SIZE_BYTES)) - 1
    if parsed > ceiling:
        raise ValueError(
            f"{label} must encode a value of at most {_MAX_FILE_SIZE_BYTES} bytes."
        )
    if parsed == 0 and not allow_zero:
        raise ValueError(f"{label} must encode a value in range 1..{ceiling}.")
    width = max(2, (max(parsed, 1).bit_length() + 7) // 8)
    return parsed, f"{parsed:0{width * 2}X}"


def _resize_u16_hex(value: str, *, label: str, allow_zero: bool) -> tuple[int, str]:
    """Parse a RESIZE FILE size, admitting zero only when the caller confirmed it.

    ETSI TS 102 222 v17.1 §6.10.2.1: a transparent EF resized to '00' keeps its
    structural information but loses all content, and the MF or a DF/ADF may be
    resized to '00' only while it holds no file. Emptying a file is not
    recoverable, so it needs the explicit confirmation rather than a bare zero.
    """
    return _file_size_hex(value, label=label, allow_zero=allow_zero)


def _build_fcp_template_fields(
    *,
    file_type: str,
    full_path: str,
    sec_attr_hex: str = "",
    file_size_hex: str = "",
    aid_hex: str = "",
    c6_hex: str = "",
    sfi_hex: str = "",
    rec_len_hex: str = "",
    num_rec_hex: str = "",
    file_details_hex: str = "",
    max_file_size_hex: str = "",
    prop_a5_hex: str = "",
) -> dict[str, Any]:
    """Build an ETSI TS 102 222 FCP template from structured fields.

    Port of ``SCP03.interface.shell_wizards._build_fcp_template`` -- the
    CLI wizard operators have been using since v1. The GUI needs the same
    byte-for-byte FCP wire so the CLI and GUI drive identical CREATE FILE
    APDUs, and to keep a single source of truth for TS 102 222 layout.

    ``breakdown`` is a per-tag annotation list used by the wizard preview
    panel to render an operator-readable summary of what will hit the
    card -- every CREATE FILE request is destructive, so a review step
    before firing ``00E0`` is non-negotiable.

    Parameters are strings because the GUI dispatcher forwards raw form
    values; empty strings are valid for optional slots (the CLI wizard
    uses ``"SKIP"`` for the same purpose). All hex is upper-cased and
    space-stripped via :func:`_normalize_hex`.

    Returns::

        {
            "fcp_hex":      "62...",          # full template incl. 62<len>
            "fid":          "<4 hex>",        # inner FID (tag 83 payload)
            "parent_path":  "<hex>",          # everything before the FID
            "file_size":    <int bytes>,
            "rec_len":      <int bytes, 0 when not record structured>,
            "num_rec":      <int, 0 when not record structured>,
            "file_type":    "DF_ADF" | ...,
            "breakdown":    [ {tag, hex, description}, ... ],
        }

    Raises ``ValueError`` on any invalid input -- the dispatcher layer
    propagates that to the API error channel unchanged.
    """
    ft = str(file_type or "").strip().upper()
    if ft not in _FS_FILE_TYPES:
        raise ValueError(
            f"file_type must be one of {_FS_FILE_TYPES}, got {file_type!r}.")

    path = _normalize_hex(full_path, label="full_path")
    if len(path) < 4:
        raise ValueError("full_path must include at least a 2-byte FID.")
    if len(path) % 4 != 0:
        raise ValueError("full_path must be 2-byte aligned (4 hex chars per FID).")

    fid = path[-4:]
    parent = path[:-4]

    # Tag 83 -- File identifier (always 2 bytes).
    tag_83 = f"8302{fid}"
    # Tag 8A -- Life Cycle Status Integer = 0x05 (operational activated).
    # CLI wizard hard-codes this; we match the wire exactly. Operators
    # who need another LCS can use raw-FCP mode via fs_create_file.
    tag_8a = "8A0105"

    sec = _normalize_hex(sec_attr_hex, label="sec_attr_hex", allow_empty=True)
    if sec:
        _validate_encoded_tlv(
            sec,
            label="sec_attr_hex",
            allowed_tags=(0x8B, 0x8C, 0xAB),
        )

    tag_82 = ""
    tag_80_81 = ""
    tag_c6 = ""
    tag_88 = ""
    tag_84 = ""
    tag_a5 = ""

    file_size_int = 0
    rec_len_int = 0
    num_rec_int = 0

    if ft == _FS_TYPE_DF:
        # File descriptor 78 21: TS 102 221 v18.4 Table 11.5 -- shareable (b7),
        # DF or ADF (b6-b4 = 111), no structure information, coding byte 21.
        tag_82 = "82027821"

        file_size_int, size_text = _file_size_hex(
            file_size_hex,
            label="file_size_hex",
        )
        # DF uses tag 81 (total file size / memory quota).
        tag_80_81 = f"81{len(size_text) // 2:02X}{size_text}"

        aid = _normalize_hex(aid_hex, label="aid_hex", allow_empty=True)
        if len(aid) > 0:
            aid_length = len(aid) // 2
            if aid_length < 5 or aid_length > 16:
                raise ValueError(
                    f"aid_hex must be 5..16 bytes (got {aid_length})."
                )
            tag_84 = f"84{len(aid) // 2:02X}{aid}"

        c6 = _normalize_hex(c6_hex, label="c6_hex", allow_empty=True)
        if len(c6) == 0:
            raise ValueError(
                "c6_hex (PIN Status Template DO) is required for DF/ADF.")
        _validate_encoded_tlv(c6, label="c6_hex", allowed_tags=(0xC6,))
        # Caller hands us the complete C6 TLV -- the CLI wizard does the
        # same so we don't have to second-guess the inner layout.
        tag_c6 = c6

    elif ft == _FS_TYPE_TRANSPARENT_EF:
        # Transparent EF descriptor: 41 21.
        tag_82 = "82024121"

        file_size_int, size_text = _file_size_hex(
            file_size_hex,
            label="file_size_hex",
        )
        tag_80_81 = f"80{len(size_text) // 2:02X}{size_text}"

    elif ft == _FS_TYPE_BER_TLV_EF:
        # TS 102 221 v18.4 Table 11.5: b6-b1 = '111001' is the BER-TLV
        # structure; '79' adds the shareable bit. No record length applies.
        tag_82 = "82027921"

        # TS 102 222 v17.1 §6.3.2.2.2 Table 4 and page 14: for a BER-TLV EF
        # tag '80' reserves body bytes including the administrative overhead
        # needed to store the TLV objects.
        file_size_int, size_text = _file_size_hex(
            file_size_hex,
            label="file_size_hex",
        )
        tag_80_81 = f"80{len(size_text) // 2:02X}{size_text}"

    elif ft in _FS_RECORD_DESCRIPTOR_BYTES:
        rec_len_int, rec_len_text = _positive_u16_hex(
            rec_len_hex,
            label="rec_len_hex",
        )
        num_rec_clean = _normalize_hex(num_rec_hex, label="num_rec_hex")
        num_rec_int = int(num_rec_clean, 16)
        if num_rec_int <= 0 or num_rec_int > 0xFF:
            raise ValueError("num_rec_hex must encode a value in range 1..255.")
        # TS 102 222 v17.1 §6.3.2.2.2 Table 4: the CREATE FILE descriptor is
        # '02' or '04' bytes -- descriptor byte, coding byte '21' and the
        # two-byte record length. The record count is not part of it; the
        # card derives it from tag '80' (record length x number of records).
        # Note 1 makes the record length mandatory for linear fixed and
        # cyclic files, and applicable to no other structure.
        tag_82 = f"8204{_FS_RECORD_DESCRIPTOR_BYTES[ft]:02X}21{rec_len_text}"

        file_size_int = rec_len_int * num_rec_int
        if file_size_int > 0xFFFF:
            raise ValueError(
                "rec_len × num_rec exceeds the supported two-byte file "
                f"size (got {file_size_int})."
            )
        size_text = f"{file_size_int:04X}"
        tag_80_81 = f"80{len(size_text) // 2:02X}{size_text}"

    # Short File Identifier (tag 88) -- EF only. TS 102 222 v17.1 §6.3.2.2.2:
    # tag absent = the EF takes the low five bits of its FID as SFI; present
    # and empty = SFI not supported; one byte = SFI in b8-b4, b3-b1 = 000
    # (TS 102 221 v18.4 §11.1.1.4.8). ``sfi_hex`` is the SFI number 01-1E,
    # 00 disables the SFI and an empty value leaves the tag out.
    sfi_number = 0
    if ft != _FS_TYPE_DF:
        sfi = _normalize_hex(sfi_hex, label="sfi_hex", allow_empty=True)
        if len(sfi) == 0:
            tag_88 = ""
        elif len(sfi) != 2:
            raise ValueError("sfi_hex must be exactly 1 byte (2 hex chars).")
        else:
            sfi_number = int(sfi, 16)
            if sfi_number == 0:
                tag_88 = "8800"
            elif sfi_number > 0x1E:
                raise ValueError("sfi_hex must be an SFI in range 01..1E, or 00 for none.")
            else:
                tag_88 = f"8801{sfi_number << 3:02X}"

    # Tag A5 -- Proprietary Info. TS 102 222 v17.1 §6.3.2.2.2 Table 4a: a
    # BER-TLV structured EF must carry tag '84' File Details (note 3) and may
    # carry tag '86' Maximum File Size (note 2); both live inside this one
    # template, ahead of whatever private objects the caller adds.
    a5_content = ""
    file_details_number = 0
    max_file_size_int = 0
    if ft == _FS_TYPE_BER_TLV_EF:
        details = _normalize_hex(
            file_details_hex,
            label="file_details_hex",
            allow_empty=True,
        )
        if len(details) == 0:
            # TS 102 221 v18.4 §11.1.1.4.6.5: b1 = "DER coding only is
            # supported"; the object is mandatory, so default it rather than
            # emitting an A5 without it.
            details = "01"
        if len(details) != 2:
            raise ValueError("file_details_hex must be exactly 1 byte (2 hex chars).")
        file_details_number = int(details, 16)
        a5_content += f"8401{details}"

        max_size = _normalize_hex(
            max_file_size_hex,
            label="max_file_size_hex",
            allow_empty=True,
        )
        if len(max_size) > 0:
            max_file_size_int, max_size_text = _file_size_hex(
                max_size,
                label="max_file_size_hex",
            )
            if max_file_size_int < file_size_int:
                raise ValueError(
                    "max_file_size_hex must not be below the reserved file "
                    "size in tag 80."
                )
            a5_content += f"86{len(max_size_text) // 2:02X}{max_size_text}"
    elif len(str(file_details_hex or "").strip()) > 0 or len(
        str(max_file_size_hex or "").strip()
    ) > 0:
        # Table 4a notes 2 and 3 scope both objects to BER-TLV EFs only.
        raise ValueError(
            "file_details_hex / max_file_size_hex apply to "
            f"{_FS_TYPE_BER_TLV_EF} only."
        )

    prop = _normalize_hex(prop_a5_hex, label="prop_a5_hex", allow_empty=True)
    a5_content += prop
    if len(a5_content) > 0:
        tag_a5 = f"A5{_encode_ber_length(len(a5_content) // 2)}{a5_content}"

    # TS 102 222 v17.1 §6.3.2.2.1 Table 3 / §6.3.2.2.2 Table 4: exactly one
    # security attribute TLV is mandatory for every file. Checked after the
    # structural fields so a malformed field is reported first.
    if len(sec) == 0:
        raise ValueError(
            "sec_attr_hex is required: TS 102 222 CREATE FILE needs one "
            "security attribute TLV (tag 8C, AB or 8B)."
        )

    # TS 102 222 v17.1 §6.2: mandatory TLVs follow the order of Tables 3 / 4
    # (82 83 [84] 8A security 80/81 [88] [C6] [A5]), which the CLI wizard
    # emits as well.
    fcp_content = (
        tag_82
        + tag_83
        + tag_84
        + tag_8a
        + sec
        + tag_80_81
        + tag_88
        + tag_c6
        + tag_a5
    )
    fcp_len = len(fcp_content) // 2
    fcp_length_hex = _encode_ber_length(fcp_len)
    fcp_hex = f"62{fcp_length_hex}{fcp_content}"
    if len(fcp_hex) // 2 > 0xFFFF:
        raise ValueError(
            "Encoded FCP exceeds the 65535-byte extended APDU data limit."
        )

    breakdown: list[dict[str, str]] = []
    if tag_82:
        breakdown.append({
            "tag": "82",
            "hex": tag_82,
            "description": "File descriptor byte(s)",
        })
    breakdown.append({
        "tag": "83",
        "hex": tag_83,
        "description": f"File identifier = {fid}",
    })
    if tag_84:
        breakdown.append({
            "tag": "84",
            "hex": tag_84,
            "description": "ADF AID",
        })
    breakdown.append({
        "tag": "8A",
        "hex": tag_8a,
        "description": "Life Cycle Status = 05 (operational / activated)",
    })
    if sec:
        breakdown.append({
            "tag": sec[:2] if len(sec) >= 2 else "??",
            "hex": sec,
            "description": "Security attribute TLV (pass-through)",
        })
    if tag_80_81:
        hdr = tag_80_81[:2]
        descr = "Total file / DF memory size"
        if hdr == "80":
            descr = "EF body size (reserved file size)"
        breakdown.append({"tag": hdr, "hex": tag_80_81, "description": descr})
    if tag_88:
        sfi_text = "not supported by the EF"
        if sfi_number > 0:
            sfi_text = f"{sfi_number:02X} coded in b8-b4"
        breakdown.append({
            "tag": "88",
            "hex": tag_88,
            "description": f"Short File Identifier = {sfi_text}",
        })
    if tag_c6:
        breakdown.append({
            "tag": "C6",
            "hex": tag_c6,
            "description": "PIN Status Template DO",
        })
    if ft == _FS_TYPE_BER_TLV_EF:
        breakdown.append({
            "tag": "A5/84",
            "hex": f"8401{file_details_number:02X}",
            "description": "File Details (b1 = DER coding only)",
        })
        if max_file_size_int > 0:
            breakdown.append({
                "tag": "A5/86",
                "hex": f"86{len(max_size_text) // 2:02X}{max_size_text}",
                "description": f"Maximum file size = {max_file_size_int} bytes",
            })
    if tag_a5:
        breakdown.append({
            "tag": "A5",
            "hex": tag_a5,
            "description": "Proprietary Information",
        })

    return {
        "fcp_hex": fcp_hex,
        "fid": fid,
        "parent_path": parent,
        "file_size": file_size_int,
        "rec_len": rec_len_int,
        "num_rec": num_rec_int,
        "file_type": ft,
        "breakdown": breakdown,
    }


def _dispatch_fs_build_fcp(
    ctx: ActionContext,
    *,
    file_type: Any = None,
    full_path: Any = None,
    sec_attr_hex: Any = None,
    file_size_hex: Any = None,
    aid_hex: Any = None,
    c6_hex: Any = None,
    sfi_hex: Any = None,
    rec_len_hex: Any = None,
    num_rec_hex: Any = None,
    file_details_hex: Any = None,
    max_file_size_hex: Any = None,
    prop_a5_hex: Any = None,
) -> dict[str, Any]:
    """Build an ETSI TS 102 222 FCP template offline (no card transmit).

    The GUI CREATE FILE wizard calls this to render a preview of the TLV
    wire-format + a per-tag breakdown before the operator confirms the
    destructive ``00E0`` CREATE FILE APDU. No session or card is needed.
    """
    return _build_fcp_template_fields(
        file_type=str(file_type or ""),
        full_path=str(full_path or ""),
        sec_attr_hex=str(sec_attr_hex or ""),
        file_size_hex=str(file_size_hex or ""),
        aid_hex=str(aid_hex or ""),
        c6_hex=str(c6_hex or ""),
        sfi_hex=str(sfi_hex or ""),
        rec_len_hex=str(rec_len_hex or ""),
        num_rec_hex=str(num_rec_hex or ""),
        file_details_hex=str(file_details_hex or ""),
        max_file_size_hex=str(max_file_size_hex or ""),
        prop_a5_hex=str(prop_a5_hex or ""),
    )


def _dispatch_fs_create_file(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    fcp_hex: Any = None,
    parent_path: Any = None,
) -> dict[str, Any]:
    """ETSI TS 102 222 CREATE FILE (00E0) with raw FCP template."""
    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)

    fcp = _normalize_hex(fcp_hex, label="fcp_hex")
    _validate_encoded_tlv(
        fcp,
        label="fcp_hex",
        allowed_tags=(0x62,),
    )
    select_trace: list[dict[str, Any]] = []
    if parent_path is not None and len(str(parent_path).strip()) > 0:
        parent_hex = _normalize_hex(parent_path, label="parent_path")
        select_trace = _select_path_chain(transporter, parent_hex)

    apdu = _encode_case3_apdu("00E00000", fcp)
    data, sw1, sw2 = transporter.transmit(apdu, silent=True)
    ok, label = _classify_sw(sw1, sw2)
    return {
        "session_id": sid,
        "ok": ok,
        "status": label,
        "sw": f"{sw1:02X}{sw2:02X}",
        "apdu": apdu,
        "fcp": fcp,
        "parent_select_trace": select_trace,
        "response_hex": (data or b"").hex().upper(),
    }


def _dispatch_fs_delete_file(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    fid: Any = None,
    parent_path: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    """ETSI TS 102 222 DELETE FILE (00E4) -- destroys EF/DF identified by FID."""
    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)

    confirm_text = str(confirm or "").strip().upper()
    if confirm_text != "DELETE":
        raise ValueError("confirm=\"DELETE\" is required -- DELETE FILE is irreversible.")

    fid_hex = _normalize_hex(fid, label="fid")
    if len(fid_hex) != 4:
        raise ValueError("fid must be exactly 2 bytes (4 hex chars).")

    select_trace: list[dict[str, Any]] = []
    if parent_path is not None and len(str(parent_path).strip()) > 0:
        parent_hex = _normalize_hex(parent_path, label="parent_path")
        select_trace = _select_path_chain(transporter, parent_hex)

    apdu = f"00E4000002{fid_hex}"
    _data, sw1, sw2 = transporter.transmit(apdu, silent=True)
    ok, label = _classify_sw(sw1, sw2)
    return {
        "session_id": sid,
        "ok": ok,
        "status": label,
        "sw": f"{sw1:02X}{sw2:02X}",
        "apdu": apdu,
        "fid": fid_hex,
        "parent_select_trace": select_trace,
    }


def _dispatch_fs_resize(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    target_fid: Any = None,
    new_file_size: Any = None,
    new_total_size: Any = None,
    filling_pattern_hex: Any = None,
    repeat_pattern_hex: Any = None,
    max_file_size_hex: Any = None,
    parent_path: Any = None,
    confirm_empty: Any = None,
) -> dict[str, Any]:
    """ETSI TS 102 222 RESIZE FILE (80D4).

    The data field follows §6.10.2.1 Table 17: tag '83' names the file, then
    exactly one size object -- tag '80' for an EF, tag '81' for the MF or a
    DF/ADF -- and an optional tag 'A5' proprietary template holding the
    Table 18 objects.
    """
    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)

    fid_hex = _normalize_hex(target_fid, label="target_fid")
    if len(fid_hex) != 4:
        raise ValueError("target_fid must be exactly 2 bytes (4 hex chars).")

    tag_83 = f"8302{fid_hex}"
    tag_80 = ""
    tag_81 = ""
    # §6.10.2.1 allows a size of '00', which empties a transparent EF or an
    # already empty MF/DF/ADF. That is not recoverable, so it is gated.
    allow_zero = str(confirm_empty or "").strip().upper() == "EMPTY"
    empty_requested = False

    if new_file_size is not None and len(str(new_file_size).strip()) > 0:
        size_int, size_text = _resize_u16_hex(
            new_file_size,
            label="new_file_size",
            allow_zero=allow_zero,
        )
        empty_requested = empty_requested or size_int == 0
        tag_80 = f"8002{size_text}"

    if new_total_size is not None and len(str(new_total_size).strip()) > 0:
        size_int, size_text = _resize_u16_hex(
            new_total_size,
            label="new_total_size",
            allow_zero=allow_zero,
        )
        empty_requested = empty_requested or size_int == 0
        tag_81 = f"8102{size_text}"

    if len(tag_80) == 0 and len(tag_81) == 0:
        raise ValueError("at least one of new_file_size (tag 80) or new_total_size (tag 81) is required.")
    if len(tag_80) > 0 and len(tag_81) > 0:
        # §6.10.2.1: tag '80' "shall only be provided if an EF is resized",
        # tag '81' only "if the MF or a DF/ADF is resized" -- a single file is
        # never both.
        raise ValueError(
            "new_file_size (tag 80) resizes an EF and new_total_size (tag 81) "
            "the MF or a DF/ADF; pass one, not both."
        )

    # Table 18: the proprietary template initialises the newly allocated space
    # (tag 'C1' or tag 'C2', never both) and carries the new maximum file size
    # of a BER-TLV structured EF (tag '86').
    a5_content = ""
    patterns = (
        ("C1", "filling_pattern_hex", filling_pattern_hex),
        ("C2", "repeat_pattern_hex", repeat_pattern_hex),
    )
    supplied_patterns: list[str] = []
    for pattern_tag, pattern_label, pattern_value in patterns:
        pattern = _normalize_hex(pattern_value, label=pattern_label, allow_empty=True)
        if len(pattern) == 0:
            continue
        supplied_patterns.append(pattern_label)
        a5_content += f"{pattern_tag}{_encode_ber_length(len(pattern) // 2)}{pattern}"

    if len(supplied_patterns) > 1:
        raise ValueError(
            "filling_pattern_hex (tag C1) and repeat_pattern_hex (tag C2) "
            "cannot both be present in one RESIZE."
        )

    max_size_hex = _normalize_hex(
        max_file_size_hex,
        label="max_file_size_hex",
        allow_empty=True,
    )
    if len(max_size_hex) > 0:
        _max_int, max_size_text = _file_size_hex(
            max_size_hex,
            label="max_file_size_hex",
        )
        a5_content += f"86{len(max_size_text) // 2:02X}{max_size_text}"

    tag_a5 = ""
    if len(a5_content) > 0:
        tag_a5 = f"A5{_encode_ber_length(len(a5_content) // 2)}{a5_content}"

    select_trace: list[dict[str, Any]] = []
    if parent_path is not None and len(str(parent_path).strip()) > 0:
        parent_hex = _normalize_hex(parent_path, label="parent_path")
        select_trace = _select_path_chain(transporter, parent_hex)

    fcp_content = tag_83 + tag_80 + tag_81 + tag_a5
    fcp_hex = f"62{_encode_ber_length(len(fcp_content) // 2)}{fcp_content}"
    apdu = _encode_case3_apdu("80D40000", fcp_hex)
    data, sw1, sw2 = transporter.transmit(apdu, silent=True)
    ok, label = _classify_sw(sw1, sw2)
    return {
        "session_id": sid,
        "ok": ok,
        "status": label,
        "sw": f"{sw1:02X}{sw2:02X}",
        "apdu": apdu,
        "fcp": fcp_hex,
        "target_fid": fid_hex,
        "tag_80": tag_80,
        "tag_81": tag_81,
        "tag_a5": tag_a5,
        "empties_file": empty_requested,
        "parent_select_trace": select_trace,
        "response_hex": (data or b"").hex().upper(),
    }


def _dispatch_fs_lifecycle(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    op: Any = None,
    fid: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    """Single dispatcher for ACTIVATE / DEACTIVATE / TERMINATE-DF / TERMINATE-EF."""
    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)

    op_norm = str(op or "").strip().upper()
    op_map = {
        "ACTIVATE": ("00440000", False),
        "DEACTIVATE": ("00040000", False),
        "TERMINATE_DF": ("00E60000", True),
        "TERMINATE_EF": ("00E80000", True),
    }
    if op_norm not in op_map:
        raise ValueError(f"unsupported op={op_norm!r}; expected one of {sorted(op_map)}.")

    head, irreversible = op_map[op_norm]
    if irreversible:
        confirm_text = str(confirm or "").strip().upper()
        if confirm_text != "TERMINATE":
            raise ValueError(
                "confirm=\"TERMINATE\" is required -- TERMINATE-DF / TERMINATE-EF is irreversible."
            )

    fid_hex = ""
    if fid is not None and len(str(fid).strip()) > 0:
        fid_hex = _normalize_hex(fid, label="fid")
        if len(fid_hex) != 4:
            raise ValueError("fid must be exactly 2 bytes (4 hex chars).")

    if len(fid_hex) > 0:
        apdu = f"{head[:6]}02{fid_hex}"
    else:
        apdu = head + "00"

    _data, sw1, sw2 = transporter.transmit(apdu, silent=True)
    ok, label = _classify_sw(sw1, sw2)
    return {
        "session_id": sid,
        "ok": ok,
        "status": label,
        "sw": f"{sw1:02X}{sw2:02X}",
        "apdu": apdu,
        "op": op_norm,
        "fid": fid_hex,
    }


def _dispatch_fs_search_record(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    target: Any = None,
    search_hex: Any = None,
) -> dict[str, Any]:
    """ETSI TS 102 221 SEARCH RECORD (00A2) -- find record matching needle."""
    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)

    from SCP03.logic.fs import FileSystemController

    needle = _normalize_hex(search_hex, label="search_hex")
    select_trace: list[dict[str, Any]] = []
    target_hex = ""
    if target is not None and len(str(target).strip()) > 0:
        target_hex = _normalize_hex(target, label="target")
        select_trace = _select_path_chain(transporter, target_hex)

    # TS 102 221 v18.4 §11.1.7.2: with an empty Le the card returns no record
    # numbers, so the command is built as case 4 exactly as the shell builds it.
    fs_controller = FileSystemController(transporter)
    apdu = fs_controller._build_case4_apdu("00A20104", needle, "SEARCH RECORD")
    data, sw1, sw2 = transporter.transmit(apdu, silent=True)
    ok, label = _classify_sw(sw1, sw2)
    body = bytes(data or b"")
    return {
        "session_id": sid,
        "ok": ok,
        "status": label,
        "sw": f"{sw1:02X}{sw2:02X}",
        "apdu": apdu,
        "search_hex": needle,
        "target": target_hex,
        "select_trace": select_trace,
        "response_hex": body.hex().upper(),
        "record_numbers": list(body),
    }


def _dispatch_fs_suspend_uicc(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    """SUSPEND UICC, P1 '00' (TS 102 221 v18.4 §11.1.22.2.3).

    The command carries the proposed minimum and maximum suspension
    duration (2 + 2 bytes) and Le '0A'; the card answers with the negotiated
    maximum duration and the 8-byte resume token that SUSPEND UICC P1 '01'
    needs later. The shell's FileSystemController builds the APDU so both
    surfaces send the same bytes.
    """
    session, transporter, sid = _get_scp03_session(session_id)
    _require_auth_session(transporter)

    confirm_text = str(confirm or "").strip().upper()
    if confirm_text != "SUSPEND":
        raise ValueError("confirm=\"SUSPEND\" is required -- UICC will go to low-power state.")

    from SCP03.logic.fs import FileSystemController

    fs_controller = FileSystemController(transporter)
    (payload, sw1, sw2), trace = _run_gp_quietly(fs_controller, "suspend_uicc")
    ok, label = _classify_sw(sw1, sw2)
    result: dict[str, Any] = {
        "session_id": sid,
        "ok": ok,
        "status": label,
        "sw": f"{sw1:02X}{sw2:02X}",
        "apdu": "8076000004000102010A",
        "response_hex": bytes(payload or b"").hex().upper(),
        "trace": trace,
    }
    body = bytes(payload or b"")
    if ok and len(body) >= 10:
        result["negotiated_duration"] = body[0:2].hex().upper()
        result["resume_token"] = body[2:10].hex().upper()
    return result


# --- C-5: MANAGE-PIN --------------------------------------------------


def _pad_pin_ascii(pin: str, *, label: str = "PIN") -> str:
    """Encode a 1..8-byte ASCII PIN and pad it with ``FF`` to 8 bytes.

    Silently truncating an over-length PIN changes the credential sent
    to the card and can consume retry counters for a value the operator
    never intended. Reject it before any APDU is transmitted instead.
    """
    text = str(pin or "")
    try:
        raw = text.encode("ascii")
    except UnicodeEncodeError as error:
        raise ValueError(f"{label} must contain ASCII characters only.") from error
    if len(raw) == 0:
        raise ValueError(f"{label} is required.")
    if len(raw) > 8:
        raise ValueError(f"{label} must be at most 8 ASCII bytes (got {len(raw)}).")
    return (raw + b"\xFF" * (8 - len(raw))).hex().upper()


def _dispatch_manage_pin(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    op: Any = None,
    pin_ref: Any = "01",
    pin: Any = None,
    new_pin: Any = None,
    puk: Any = None,
    confirm: Any = None,
) -> dict[str, Any]:
    """VERIFY / CHANGE / DISABLE / ENABLE / UNBLOCK PIN -- single dispatcher."""
    session, transporter, sid = _get_scp03_session(session_id)

    op_norm = str(op or "").strip().upper()
    if op_norm not in ("VERIFY", "CHANGE", "DISABLE", "ENABLE", "UNBLOCK"):
        raise ValueError(f"unsupported op={op_norm!r}; expected VERIFY/CHANGE/DISABLE/ENABLE/UNBLOCK.")
    if op_norm in ("DISABLE", "UNBLOCK") and bool(confirm) is False:
        raise ValueError(f"confirm must be true -- {op_norm} can block the PIN.")

    ref_byte = _parse_hex_byte(pin_ref or "01", label="pin_ref")

    if op_norm == "VERIFY":
        payload = _pad_pin_ascii(pin, label="pin")
        apdu = f"002000{ref_byte:02X}08{payload}"
    elif op_norm == "CHANGE":
        payload = (
            _pad_pin_ascii(pin, label="pin")
            + _pad_pin_ascii(new_pin, label="new_pin")
        )
        apdu = f"002400{ref_byte:02X}10{payload}"
    elif op_norm == "DISABLE":
        payload = _pad_pin_ascii(pin, label="pin")
        apdu = f"002600{ref_byte:02X}08{payload}"
    elif op_norm == "ENABLE":
        payload = _pad_pin_ascii(pin, label="pin")
        apdu = f"002800{ref_byte:02X}08{payload}"
    else:  # UNBLOCK
        payload = (
            _pad_pin_ascii(puk, label="puk")
            + _pad_pin_ascii(new_pin, label="new_pin")
        )
        apdu = f"002C00{ref_byte:02X}10{payload}"

    _data, sw1, sw2 = transporter.transmit(apdu, silent=True)
    ok, label = _classify_sw(sw1, sw2)

    attempts_remaining: int | None = None
    if sw1 == 0x63 and (sw2 & 0xF0) == 0xC0:
        attempts_remaining = sw2 & 0x0F
    elif ok and op_norm == "VERIFY":
        attempts_remaining = None  # card resets the counter on success

    return {
        "session_id": sid,
        "ok": ok,
        "status": label,
        "sw": f"{sw1:02X}{sw2:02X}",
        # Never return the credential-bearing command. Action responses
        # are rendered, cached, copied, and sometimes logged by the GUI.
        # The header + Lc remains useful for diagnostics without exposing
        # PIN/PUK/new-PIN bytes.
        "apdu": f"{apdu[:10]}[REDACTED:{len(payload) // 2}B]",
        "payload_redacted": True,
        "payload_length": len(payload) // 2,
        "op": op_norm,
        "pin_ref": f"{ref_byte:02X}",
        "attempts_remaining": attempts_remaining,
    }


# --- C-5: MANAGE-CHANNEL ----------------------------------------------


def _dispatch_manage_channel(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    op: Any = None,
    channel: Any = None,
) -> dict[str, Any]:
    """GP MANAGE CHANNEL (0070) -- open or close a logical channel."""
    session, transporter, sid = _get_scp03_session(session_id)

    op_norm = str(op or "").strip().upper()
    if op_norm == "OPEN":
        apdu = "0070000001"
    elif op_norm == "CLOSE":
        if channel is None or len(str(channel).strip()) == 0:
            raise ValueError("channel is required for CLOSE.")
        ch_byte = _parse_hex_byte(channel, label="channel")
        if ch_byte < 1 or ch_byte > 19:
            raise ValueError(
                f"channel must identify an open logical channel in range 1..19 (got {ch_byte})."
            )
        apdu = f"007080{ch_byte:02X}00"
    else:
        raise ValueError(f"unsupported op={op_norm!r}; expected OPEN or CLOSE.")

    data, sw1, sw2 = transporter.transmit(apdu, silent=True)
    ok, label = _classify_sw(sw1, sw2)

    assigned_channel = None
    if op_norm == "OPEN" and ok:
        response = bytes(data or b"")
        if len(response) != 1 or response[0] < 1 or response[0] > 19:
            ok = False
            label = (
                "Malformed MANAGE CHANNEL response: expected one channel "
                f"byte in range 01..13, got {response.hex().upper() or '(empty)'}"
            )
        else:
            assigned_channel = f"{response[0]:02X}"

    return {
        "session_id": sid,
        "ok": ok,
        "status": label,
        "sw": f"{sw1:02X}{sw2:02X}",
        "apdu": apdu,
        "op": op_norm,
        "assigned_channel": assigned_channel,
    }


# --- C-5: RUN-AUTH (live AUTHENTICATE) --------------------------------


def _decode_umts_auth_response(data: bytes) -> dict[str, Any]:
    """Parse a USIM/ISIM/GSM AUTHENTICATE response defensively.

    Every embedded LV must fit completely inside the response. Partial
    slices are never exposed as valid RES/CK/IK/Kc/AUTS values.
    """
    raw = bytes(data or b"")
    out: dict[str, Any] = {"raw_hex": raw.hex().upper(), "valid": False}
    if len(raw) == 0:
        out["status"] = "(empty)"
        out["parse_warning"] = "Empty AUTHENTICATE response."
        return out

    if raw[0] == 0xDC:
        out["status"] = "Synchronization failure (AUTS)"
        if len(raw) < 2:
            out["parse_warning"] = "Truncated AUTS response: missing length byte."
            return out
        auts_len = raw[1]
        available = len(raw) - 2
        if auts_len != available:
            out["parse_warning"] = (
                f"AUTS declares {auts_len} byte(s), but {available} byte(s) are present."
            )
            return out
        if auts_len != 14:
            out["parse_warning"] = (
                f"AUTS must be 14 bytes for Milenage resynchronization (got {auts_len})."
            )
            return out
        out["auts"] = raw[2:].hex().upper()
        out["valid"] = True
        return out

    if raw[0] == 0xDB:
        out["status"] = "Authentication successful"
        idx = 1
        for field_name in ("res", "ck", "ik"):
            if idx >= len(raw):
                out["parse_warning"] = (
                    f"Truncated UMTS response: missing {field_name.upper()} length."
                )
                return out
            field_length = raw[idx]
            idx += 1
            if field_length == 0:
                out["parse_warning"] = (
                    f"UMTS response declares an empty {field_name.upper()} value."
                )
                return out
            if field_name == "res" and not 4 <= field_length <= 16:
                out["parse_warning"] = (
                    f"RES length must be 4..16 bytes (got {field_length})."
                )
                return out
            if field_name in ("ck", "ik") and field_length != 16:
                out["parse_warning"] = (
                    f"{field_name.upper()} length must be 16 bytes "
                    f"(got {field_length})."
                )
                return out
            end = idx + field_length
            if end > len(raw):
                out["parse_warning"] = (
                    f"{field_name.upper()} declares {field_length} byte(s), "
                    f"but only {len(raw) - idx} byte(s) remain."
                )
                return out
            out[field_name] = raw[idx:end].hex().upper()
            idx = end

        # Kc is optional in UMTS AKA responses. If present it is another LV.
        if idx < len(raw):
            kc_length = raw[idx]
            idx += 1
            end = idx + kc_length
            if kc_length != 8 or end > len(raw):
                out["parse_warning"] = (
                    f"Kc must declare 8 byte(s) (got {kc_length}); "
                    f"{len(raw) - idx} byte(s) remain."
                )
                return out
            out["kc"] = raw[idx:end].hex().upper()
            idx = end
        if idx != len(raw):
            out["parse_warning"] = (
                f"UMTS response has {len(raw) - idx} unexpected trailing byte(s)."
            )
            return out
        out["valid"] = True
        return out

    if len(raw) == 14 and raw[0] == 0x04 and raw[5] == 0x08:
        out["status"] = "GSM SRES + Kc"
        out["sres"] = raw[1:5].hex().upper()
        out["kc"] = raw[6:14].hex().upper()
        out["valid"] = True
        return out

    out["status"] = f"Unknown response ({len(raw)} bytes)"
    out["parse_warning"] = (
        "Expected DB-tagged UMTS success, DC-tagged AUTS, or exactly "
        "14 bytes of LV-encoded GSM SRES+Kc."
    )
    return out


def _dispatch_run_auth_live(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    context: Any = "USIM",
    rand: Any = None,
    autn: Any = None,
) -> dict[str, Any]:
    """Live AUTHENTICATE (0088) on USIM/ISIM/GSM with RAND (+ AUTN for UMTS)."""
    session, transporter, sid = _get_scp03_session(session_id)

    ctx_norm = str(context or "USIM").strip().upper()
    if ctx_norm not in ("GSM", "USIM", "ISIM"):
        raise ValueError(f"context must be GSM / USIM / ISIM (got {ctx_norm!r}).")

    rand_hex = _normalize_hex(rand, label="rand")
    if len(rand_hex) != 32:
        raise ValueError("rand must be 16 bytes (32 hex chars).")

    autn_hex = ""
    if ctx_norm in ("USIM", "ISIM"):
        if autn is None or len(str(autn).strip()) == 0:
            raise ValueError(f"autn is required for {ctx_norm} AUTHENTICATE.")
        autn_hex = _normalize_hex(autn, label="autn")
        if len(autn_hex) != 32:
            raise ValueError("autn must be 16 bytes (32 hex chars).")
        payload = f"10{rand_hex}10{autn_hex}"
        apdu = f"00880081{len(payload) // 2:02X}{payload}00"
    else:
        apdu = f"0088008010{rand_hex}00"

    data, sw1, sw2 = transporter.transmit(apdu, silent=True)
    sw_ok, label = _classify_sw(sw1, sw2)
    parsed: dict[str, Any] = {}
    if data is not None:
        parsed = _decode_umts_auth_response(data)
    response_valid = bool(parsed.get("valid", False))
    ok = sw_ok and response_valid
    if sw_ok and not response_valid:
        label = "Malformed AUTHENTICATE response"
    return {
        "session_id": sid,
        "ok": ok,
        "status": label,
        "sw": f"{sw1:02X}{sw2:02X}",
        "apdu": apdu,
        "context": ctx_norm,
        "rand": rand_hex,
        "autn": autn_hex or None,
        "response": parsed,
    }


# --- C-5 ActionSpecs ---------------------------------------------------


PUT_KEY_SPEC = ActionSpec(
    id="scp03.put_key",
    subsystem="SCP03",
    title="PUT KEY",
    description=(
        "GP PUT KEY (GPCS 11.8) -- install or replace a keyset on the active "
        "Security Domain. Wrong KVN/KID overwrites the wrong keyset and can "
        "permanently brick the card. Requires confirm=\"PUT-KEY\"."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(name="new_kvn", label="New KVN (hex)", kind="hex", required=True,
                    placeholder="01", help="KVN of the new keyset (1 byte)."),
        ActionField(name="new_key_id", label="New Key ID (hex)", kind="hex", required=True,
                    placeholder="01", help="First Key ID in the new triplet (1 byte)."),
        ActionField(name="old_kvn", label="Old KVN (hex)", kind="hex", required=False,
                    default="00", help="KVN to replace; 00 = add new."),
        ActionField(name="enc_key", label="ENC key (hex)", kind="hex", required=True,
                    secret=True,
                    help="32 / 48 / 64 hex chars (16 / 24 / 32 bytes)."),
        ActionField(name="mac_key", label="MAC key (hex)", kind="hex", required=True,
                    secret=True,
                    help="32 / 48 / 64 hex chars (16 / 24 / 32 bytes)."),
        ActionField(name="dek_key", label="DEK key (hex)", kind="hex", required=True,
                    secret=True,
                    help="32 / 48 / 64 hex chars (16 / 24 / 32 bytes)."),
        ActionField(name="algorithm", label="Algorithm", kind="enum",
                    choices=("AES", "3DES"), default="AES",
                    help="AES = 0x88 key-type byte; 3DES = 0x82."),
        ActionField(name="confirm", label="Confirm", kind="string", required=True,
                    placeholder="type PUT-KEY", help="Type PUT-KEY to proceed."),
    ),
    output_kind="json",
    dispatcher=_dispatch_put_key,
    requires_card=True,
    requires_auth=True,
    tags=("mutation", "keys", "destructive"),
)


INSTALL_CAP_SPEC = ActionSpec(
    id="scp03.install_cap",
    subsystem="SCP03",
    title="Install CAP file",
    description=(
        "GP INSTALL [for load] + LOAD + INSTALL [for install]. Parses the "
        "CAP file, walks every required block, and instantiates the first "
        "applet (or a custom AID via target_app_aid)."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(name="cap_path", label="CAP file path", kind="path", required=True,
                    help="Absolute path to the .cap / .ijc file."),
        ActionField(name="privileges", label="Privileges (hex)", kind="hex",
                    default="00", help="GP privileges byte(s) for the new applet."),
        ActionField(name="install_params", label="Install params (hex)", kind="hex",
                    default="C900",
                    help="GP install parameters TLV (default C900 = empty)."),
        ActionField(name="instantiate", label="Instantiate after load", kind="bool",
                    default=True, help="Untick to LOAD only (library packages)."),
        ActionField(name="target_app_aid", label="Override applet AID (hex)", kind="hex",
                    required=False,
                    help="Use a different applet AID than the first one in the CAP."),
        ActionField(name="target_module_aid", label="Override module AID (hex)", kind="hex",
                    required=False),
        ActionField(name="load_chunk_size", label="LOAD chunk size", kind="int",
                    required=False, placeholder="240",
                    help="Bytes per LOAD block (1..255). Auto-clamped to 239 under SCP secure-load."),
    ),
    output_kind="json",
    dispatcher=_dispatch_install_cap,
    requires_card=True,
    requires_auth=True,
    tags=("mutation", "install", "destructive"),
)


BUILD_INSTALL_SCRIPT_SPEC = ActionSpec(
    id="scp03.build_install_script",
    subsystem="SCP03",
    title="Install script",
    description=(
        "INSTALL [for load] + LOAD + INSTALL [for install] for a CAP/IJC as "
        "a script file, without a card: # comments and one APDU per line, "
        "each LOAD block sized for one SCP80 SMS (OTA) or for the ISO path. "
        "SCP03 shell wizard 8 writes the same file."
    ),
    inputs=(
        ActionField(name="cap_path", label="CAP file path", kind="path", required=True,
                    help="Absolute path to the .cap / .ijc file."),
        ActionField(name="privileges", label="Privileges (hex)", kind="hex",
                    default="00", help="GP privileges byte(s) for the new applet."),
        ActionField(name="install_params", label="Install params (hex)", kind="hex",
                    default="C900",
                    help="GP install parameters TLV (default C900 = empty)."),
        ActionField(name="adf_aids", label="ADF AIDs granted file access (hex, comma separated)",
                    kind="string", required=False,
                    placeholder="A0000000871002FFFFFFFF8988000001",
                    help="ETSI TS 102 226 Tag EA/81: full access to the shared UICC file "
                         "system and each listed ADF. Blank = no UICC access parameters."),
        ActionField(name="uicc_toolkit", label="Add UICC toolkit parameters (Tag 80)",
                    kind="bool", default=True,
                    help="Priority 01, no timers, menus or channels; added with the ADF AIDs."),
        ActionField(name="target_app_aid", label="Override applet AID (hex)", kind="hex",
                    required=False, help="Blank = the first applet AID in the CAP."),
        ActionField(name="target_module_aid", label="Override module AID (hex)", kind="hex",
                    required=False, help="Blank = same as the applet AID."),
        ActionField(name="transport", label="Format", kind="enum",
                    choices=["ota", "iso"], default="ota",
                    help="ota: SCP80 compact remote format, one SMS per LOAD block, "
                         "no Le. iso: Le 00 and 240-octet LOAD blocks."),
        ActionField(name="ota_cipher", label="OTA keyset cipher", kind="enum",
                    choices=["AES", "3DES"], default="AES",
                    help="Sizes each LOAD block to one SMS for the KIc/KID cipher."),
        ActionField(name="output_path", label="Script file", kind="save_path",
                    required=False,
                    placeholder="<cap stem>_install.txt beside the CAP",
                    help="Blank = show only. Double-click to browse."),
        ActionField(name="overwrite", label="Overwrite existing file", kind="bool",
                    default=False),
    ),
    output_kind="json",
    dispatcher=_dispatch_build_install_script,
    requires_card=False,
    tags=("install", "ota", "script"),
)

INSTALL_APP_SPEC = ActionSpec(
    id="scp03.install_app",
    subsystem="SCP03",
    title="Install applet (already loaded)",
    description=(
        "GP INSTALL [for install] (P1=04) / [for install + make selectable] (P1=0C)."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(name="package_aid", label="Package AID", kind="hex", required=True),
        ActionField(name="applet_aid", label="Applet AID", kind="hex", required=True),
        ActionField(name="module_aid", label="Module AID", kind="hex", required=False,
                    help="Defaults to applet_aid when blank."),
        ActionField(name="privileges", label="Privileges (hex)", kind="hex", default="00"),
        ActionField(name="install_params", label="Install params (hex)", kind="hex",
                    default="C900"),
        ActionField(name="make_selectable", label="Make selectable", kind="bool", default=True),
    ),
    output_kind="json",
    dispatcher=_dispatch_install_app,
    requires_card=True,
    requires_auth=True,
    tags=("destructive", "mutation", "install"),
)


INSTALL_MAKE_SELECTABLE_SPEC = ActionSpec(
    id="scp03.install_make_selectable",
    subsystem="SCP03",
    title="Install [for make selectable]",
    description="GP INSTALL [for make selectable] (P1=08) -- unlock instance for SELECT.",
    inputs=(
        _SESSION_FIELD,
        ActionField(name="aid", label="AID", kind="hex", required=True),
        ActionField(name="privileges", label="Privileges (hex)", kind="hex", default="00"),
        ActionField(name="params", label="Params (hex)", kind="hex", required=False),
        ActionField(name="token", label="Token (hex)", kind="hex", required=False),
    ),
    output_kind="json",
    dispatcher=_dispatch_install_make_selectable,
    requires_card=True,
    requires_auth=True,
    tags=("destructive", "mutation", "install"),
)


INSTALL_EXTRADITION_SPEC = ActionSpec(
    id="scp03.install_extradition",
    subsystem="SCP03",
    title="Install [for extradition]",
    description="GP INSTALL [for extradition] (P1=10) -- re-bind instance to a target SD.",
    inputs=(
        _SESSION_FIELD,
        ActionField(name="aid", label="Instance AID", kind="hex", required=True),
        ActionField(name="sd_aid", label="Target SD AID", kind="hex", required=True),
        ActionField(name="token", label="Token (hex)", kind="hex", required=False),
    ),
    output_kind="json",
    dispatcher=_dispatch_install_extradition,
    requires_card=True,
    requires_auth=True,
    tags=("destructive", "mutation", "install"),
)


INSTALL_PERSONALIZATION_SPEC = ActionSpec(
    id="scp03.install_personalization",
    subsystem="SCP03",
    title="Install [for personalization]",
    description=(
        "GP INSTALL [for personalization] (P1=20) -- open personalization "
        "channel for follow-up STORE DATA traffic."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(name="aid", label="AID", kind="hex", required=True),
    ),
    output_kind="json",
    dispatcher=_dispatch_install_personalization,
    requires_card=True,
    requires_auth=True,
    tags=("destructive", "mutation", "install", "perso"),
)


INSTALL_REGISTRY_UPDATE_SPEC = ActionSpec(
    id="scp03.install_registry_update",
    subsystem="SCP03",
    title="Install [for registry update]",
    description="GP INSTALL [for registry update] (P1=40) -- change privileges / params.",
    inputs=(
        _SESSION_FIELD,
        ActionField(name="aid", label="AID", kind="hex", required=True),
        ActionField(name="privileges", label="Privileges (hex)", kind="hex", default="00"),
        ActionField(name="params", label="Params (hex)", kind="hex", required=False),
    ),
    output_kind="json",
    dispatcher=_dispatch_install_registry_update,
    requires_card=True,
    requires_auth=True,
    tags=("destructive", "mutation", "registry"),
)


FS_BUILD_FCP_SPEC = ActionSpec(
    id="scp03.fs_build_fcp",
    subsystem="SCP03",
    title="FS -- build FCP template (preview)",
    description=(
        "Offline builder for ETSI TS 102 222 FCP templates. Accepts the "
        "same structured fields the CLI wizard asks for "
        "(``_build_fcp_template``) and returns the composed hex + a "
        "per-tag breakdown. No card transmit -- used by the GUI CREATE "
        "FILE wizard to render a preview before the destructive 00E0 "
        "APDU is fired."
    ),
    inputs=(
        ActionField(name="file_type", label="File type", kind="enum",
                    required=True,
                    choices=("DF_ADF", "TRANSPARENT_EF", "LINEAR_FIXED_EF",
                             "CYCLIC_EF", "BER_TLV_EF")),
        ActionField(name="full_path", label="Full hex path", kind="hex",
                    required=True, placeholder="3F007F105F01",
                    help="Last 2 bytes = new FID; preceding bytes = parent "
                         "path (walked by SELECT before CREATE)."),
        ActionField(name="sec_attr_hex", label="Security attribute TLV",
                    kind="hex", required=True,
                    help="Fully-encoded tag 8C / 8B / AB TLV. Mandatory for "
                         "every CREATE FILE (ETSI TS 102 222 §6.3.2.2, "
                         "Tables 3 and 4); coding per ETSI TS 102 221 §9.2."),
        ActionField(name="file_size_hex", label="File size (hex bytes)",
                    kind="hex", required=False,
                    help="DF: memory quota (tag 81). "
                         "Transparent EF: body size (tag 80). "
                         "BER-TLV EF: reserved file size (tag 80). "
                         "Linear / cyclic EF: computed as rec_len × num_rec."),
        ActionField(name="aid_hex", label="ADF AID (tag 84)", kind="hex",
                    required=False,
                    help="DF/ADF only. Leave empty for a plain DF."),
        ActionField(name="c6_hex", label="PIN Status Template DO (tag C6)",
                    kind="hex", required=False,
                    help="DF/ADF only. REQUIRED for DF/ADF -- hand the "
                         "entire TLV (C6 <len> <value>)."),
        ActionField(name="sfi_hex", label="Short File Identifier (hex)",
                    kind="hex", required=False,
                    help="EF only. SFI number 01-1E (encoded in b8-b4 per "
                         "TS 102 222 §6.3.2.2.2); 00 = SFI not supported "
                         "(88 00); empty = tag omitted, the EF uses the low "
                         "five bits of its FID."),
        ActionField(name="rec_len_hex", label="Record length (hex)",
                    kind="hex", required=False,
                    help="Linear Fixed / Cyclic EF only. Bytes per record "
                         "(ETSI TS 102 222 §6.3.2.2.2 Table 4 note 1)."),
        ActionField(name="num_rec_hex", label="Number of records (hex)",
                    kind="hex", required=False,
                    help="Linear Fixed / Cyclic EF only."),
        ActionField(name="file_details_hex", label="File details (A5 tag 84)",
                    kind="hex", required=False, placeholder="01",
                    help="BER-TLV EF only, one byte, mandatory inside the A5 "
                         "template (ETSI TS 102 222 §6.3.2.2.2 Table 4a "
                         "note 3). 01 = DER coding only; defaults to 01."),
        ActionField(name="max_file_size_hex",
                    label="Maximum file size (A5 tag 86)",
                    kind="hex", required=False, placeholder="0800",
                    help="BER-TLV EF only, optional (Table 4a note 2). Upper "
                         "bound the file body may never exceed."),
        ActionField(name="prop_a5_hex", label="Proprietary info (tag A5)",
                    kind="hex", required=False,
                    help="Optional A5 inner bytes (without outer tag/length)."),
    ),
    output_kind="json",
    dispatcher=_dispatch_fs_build_fcp,
    requires_card=False,
    tags=("fs", "builder", "offline", "wizard"),
)


FS_CREATE_FILE_SPEC = ActionSpec(
    id="scp03.fs_create_file",
    subsystem="SCP03",
    title="FS -- CREATE FILE",
    description=(
        "ETSI TS 102 222 CREATE FILE (00E0). Pass a complete FCP template "
        "(starting with tag 62) and an optional parent path to walk first. "
        "The GUI wizard composes the FCP via ``scp03.fs_build_fcp`` -- raw "
        "mode here stays available for scripting / pasted templates."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(name="fcp_hex", label="FCP template (hex)", kind="hex", required=True,
                    placeholder="62198202412183020001A50FC10101...",
                    help="Full TLV-encoded FCP including outer tag 62."),
        ActionField(name="parent_path", label="Parent path (hex, 2-byte FIDs)",
                    kind="hex", required=False,
                    placeholder="3F007F10",
                    help="Optional path to SELECT before sending CREATE."),
    ),
    output_kind="json",
    dispatcher=_dispatch_fs_create_file,
    requires_card=True,
    requires_auth=True,
    tags=("mutation", "fs", "destructive"),
)


FS_DELETE_FILE_SPEC = ActionSpec(
    id="scp03.fs_delete_file",
    subsystem="SCP03",
    title="FS -- DELETE FILE",
    description="ETSI TS 102 222 DELETE FILE (00E4). Requires confirm=\"DELETE\".",
    inputs=(
        _SESSION_FIELD,
        ActionField(name="fid", label="Target FID (4 hex)", kind="hex", required=True,
                    placeholder="6F07"),
        ActionField(name="parent_path", label="Parent path (hex, optional)", kind="hex",
                    required=False, placeholder="3F007F10"),
        ActionField(name="confirm", label="Confirm", kind="string", required=True,
                    placeholder="type DELETE"),
    ),
    output_kind="json",
    dispatcher=_dispatch_fs_delete_file,
    requires_card=True,
    requires_auth=True,
    tags=("mutation", "fs", "destructive"),
)


FS_RESIZE_SPEC = ActionSpec(
    id="scp03.fs_resize",
    subsystem="SCP03",
    title="FS -- RESIZE FILE",
    description=(
        "ETSI TS 102 222 RESIZE FILE (80D4) -- change a file size in place. "
        "Tag 80 resizes an EF, tag 81 the MF or a DF/ADF, and the optional "
        "A5 template carries the §6.10.2.1 Table 18 objects."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(name="target_fid", label="Target FID (4 hex)", kind="hex", required=True,
                    placeholder="6F07"),
        ActionField(name="new_file_size", label="New file size (hex)", kind="hex",
                    required=False, placeholder="0040",
                    help="Tag 80 -- new body size in bytes (0001..FFFF)."),
        ActionField(name="new_total_size", label="New total size (hex)", kind="hex",
                    required=False, placeholder="0080",
                    help="Tag 81 -- new total size of the MF or a DF/ADF in "
                         "bytes (0001..FFFF). Exclusive with tag 80."),
        ActionField(name="filling_pattern_hex", label="Filling pattern (A5 tag C1)",
                    kind="hex", required=False, placeholder="FF",
                    help="Initialises the newly allocated space (ETSI "
                         "TS 102 222 §6.10.2.1 Table 18). Exclusive with C2."),
        ActionField(name="repeat_pattern_hex", label="Repeat pattern (A5 tag C2)",
                    kind="hex", required=False, placeholder="00FF",
                    help="Repeated over the newly allocated space. Exclusive "
                         "with C1; neither applies to a BER-TLV EF."),
        ActionField(name="max_file_size_hex",
                    label="New maximum file size (A5 tag 86)",
                    kind="hex", required=False, placeholder="0800",
                    help="BER-TLV structured EFs only (Table 18 note 2)."),
        ActionField(name="parent_path", label="Parent path (hex, optional)", kind="hex",
                    required=False),
        ActionField(name="confirm_empty", label='Type EMPTY to allow size 0000',
                    kind="string", required=False, placeholder="",
                    help="ETSI TS 102 222 §6.10.2.1 allows a new size of '00', "
                         "which removes all content of a transparent EF. The "
                         "confirmation is required for that value only."),
    ),
    output_kind="json",
    dispatcher=_dispatch_fs_resize,
    requires_card=True,
    requires_auth=True,
    tags=("mutation", "fs", "destructive"),
)


FS_LIFECYCLE_SPEC = ActionSpec(
    id="scp03.fs_lifecycle",
    subsystem="SCP03",
    title="FS -- lifecycle (activate / deactivate / terminate)",
    description=(
        "ETSI TS 102 221 / 222 lifecycle commands: ACTIVATE (0044), "
        "DEACTIVATE (0004), TERMINATE-DF (00E6), TERMINATE-EF (00E8). "
        "TERMINATE operations require confirm=\"TERMINATE\"."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(name="op", label="Operation", kind="enum", required=True,
                    choices=("ACTIVATE", "DEACTIVATE", "TERMINATE_DF", "TERMINATE_EF")),
        ActionField(name="fid", label="Target FID (4 hex, optional for current EF)",
                    kind="hex", required=False),
        ActionField(name="confirm", label="Confirm (for TERMINATE)", kind="string",
                    required=False, placeholder="type TERMINATE for terminate ops"),
    ),
    output_kind="json",
    dispatcher=_dispatch_fs_lifecycle,
    requires_card=True,
    requires_auth=True,
    tags=("mutation", "fs", "lcs"),
)


FS_SEARCH_RECORD_SPEC = ActionSpec(
    id="scp03.fs_search_record",
    subsystem="SCP03",
    title="FS -- SEARCH RECORD",
    description="ETSI TS 102 221 SEARCH RECORD (00A2) -- find record matching a hex needle.",
    inputs=(
        _SESSION_FIELD,
        ActionField(name="target", label="Target EF path (hex, optional)", kind="hex",
                    required=False, help="Walk this path before searching."),
        ActionField(name="search_hex", label="Search needle (hex)", kind="hex",
                    required=True),
    ),
    output_kind="json",
    dispatcher=_dispatch_fs_search_record,
    requires_card=True,
    requires_auth=True,
    tags=("fs", "search"),
)


FS_SUSPEND_UICC_SPEC = ActionSpec(
    id="scp03.fs_suspend_uicc",
    subsystem="SCP03",
    title="FS -- SUSPEND UICC",
    description="ETSI TS 102 221 SUSPEND UICC (8076). Requires confirm=\"SUSPEND\".",
    inputs=(
        _SESSION_FIELD,
        ActionField(name="confirm", label="Confirm", kind="string", required=True,
                    placeholder="type SUSPEND"),
    ),
    output_kind="json",
    dispatcher=_dispatch_fs_suspend_uicc,
    requires_card=True,
    requires_auth=True,
    tags=("fs", "lcs", "destructive"),
)


MANAGE_PIN_SPEC = ActionSpec(
    id="scp03.manage_pin",
    subsystem="SCP03",
    title="Manage PIN",
    description=(
        "PIN lifecycle: VERIFY (0020) / CHANGE (0024) / DISABLE (0026) / "
        "ENABLE (0028) / UNBLOCK (002C). PINs are ASCII-padded with 0xFF. "
        "DISABLE and UNBLOCK require confirm -- they can block the PIN."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(name="op", label="Operation", kind="enum", required=True,
                    choices=("VERIFY", "CHANGE", "DISABLE", "ENABLE", "UNBLOCK")),
        ActionField(name="pin_ref", label="PIN reference (hex)", kind="hex",
                    default="01", help="01 = PIN1, 81 = PIN2, 0A = ADM1, ..."),
        ActionField(name="pin", label="PIN (ASCII)", kind="string", required=False,
                    placeholder="1234", secret=True),
        ActionField(name="new_pin", label="New PIN (ASCII)", kind="string", required=False,
                    placeholder="(for CHANGE / UNBLOCK)", secret=True),
        ActionField(name="puk", label="PUK (ASCII)", kind="string", required=False,
                    placeholder="(for UNBLOCK)", secret=True),
        ActionField(
            name="confirm",
            label="I understand DISABLE/UNBLOCK can block the PIN",
            kind="bool",
            required=False,
            default=False,
            help="Required when the operation is DISABLE or UNBLOCK.",
        ),
    ),
    output_kind="json",
    dispatcher=_dispatch_manage_pin,
    requires_card=True,
    tags=("pin", "auth"),
)


MANAGE_CHANNEL_SPEC = ActionSpec(
    id="scp03.manage_channel",
    subsystem="SCP03",
    title="MANAGE CHANNEL",
    description=(
        "GP MANAGE CHANNEL (0070) -- open a new logical channel (P1=00, "
        "Le=01) or close an existing one (P1=80, P2=channel 01..13 hex)."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(name="op", label="Operation", kind="enum", required=True,
                    choices=("OPEN", "CLOSE")),
        ActionField(name="channel", label="Channel (hex, for CLOSE)", kind="hex",
                    required=False),
    ),
    output_kind="json",
    dispatcher=_dispatch_manage_channel,
    requires_card=True,
    tags=("channel",),
)


RUN_AUTH_LIVE_SPEC = ActionSpec(
    id="scp03.run_auth_live",
    subsystem="SCP03",
    title="Run AUTHENTICATE (live)",
    description=(
        "Live AUTHENTICATE (0088) on USIM (P2=81) / ISIM (P2=81) / GSM "
        "(P2=80). Pass RAND (16 bytes) and AUTN (16 bytes for USIM/ISIM). "
        "Response is parsed into RES / CK / IK / Kc or AUTS on resync."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(name="context", label="Context", kind="enum", required=True,
                    choices=("USIM", "ISIM", "GSM"), default="USIM"),
        ActionField(name="rand", label="RAND (32 hex)", kind="hex", required=True),
        ActionField(name="autn", label="AUTN (32 hex, for USIM/ISIM)", kind="hex",
                    required=False),
    ),
    output_kind="json",
    dispatcher=_dispatch_run_auth_live,
    requires_card=True,
    tags=("auth", "milenage", "3gpp"),
)


get_registry().register(PUT_KEY_SPEC)
get_registry().register(INSTALL_CAP_SPEC)
get_registry().register(BUILD_INSTALL_SCRIPT_SPEC)
get_registry().register(INSTALL_APP_SPEC)
get_registry().register(INSTALL_MAKE_SELECTABLE_SPEC)
get_registry().register(INSTALL_EXTRADITION_SPEC)
get_registry().register(INSTALL_PERSONALIZATION_SPEC)
get_registry().register(INSTALL_REGISTRY_UPDATE_SPEC)
get_registry().register(FS_BUILD_FCP_SPEC)
get_registry().register(FS_CREATE_FILE_SPEC)
get_registry().register(FS_DELETE_FILE_SPEC)
get_registry().register(FS_RESIZE_SPEC)
get_registry().register(FS_LIFECYCLE_SPEC)
get_registry().register(FS_SEARCH_RECORD_SPEC)
get_registry().register(FS_SUSPEND_UICC_SPEC)
get_registry().register(MANAGE_PIN_SPEC)
get_registry().register(MANAGE_CHANNEL_SPEC)
get_registry().register(RUN_AUTH_LIVE_SPEC)


# =====================================================================
# C-7 -- Quality of life + adjacent functionality
# =====================================================================
#
# * scp03.run_script   -- feed a semicolon- or newline-separated command
#                        list to the SCP03 engine in-process and return
#                        captured stdout. Mirrors ``SCP03 --cmd`` and the
#                        ``[S] Run SCP03 with a prepared script`` launcher
#                        entry, but without spawning a subprocess.
# * scp03.fs_report    -- call ``FileSystemController.generate_report`` on
#                        the active session and save a YAML report to a
#                        caller-chosen filename. Returns captured stdout
#                        plus the absolute path of the written report.
# * scp03.guide_list   -- enumerate the ShellGuides topics.
# * scp03.guide_show   -- capture the printed text for a single topic
#                        (no interactive ``[Press Enter]`` loop).
# ---------------------------------------------------------------------


_GUIDE_TOPICS: tuple[tuple[str, str, str], ...] = (
    ("GP", "GlobalPlatform", "_print_gp_guide"),
    ("ETSI", "ETSI / 3GPP FS", "_print_etsi_guide"),
    ("GSMA", "GSMA eSIM / eUICC", "_print_gsma_guide"),
    ("INSTALL", "Install & APDU", "_print_install_guide"),
    ("SECURITY", "Crypto & Security", "_print_security_guide"),
    ("OTA", "SCP80 / OTA", "_print_ota_guide"),
    ("CONFIG", "Config & persistence", "_print_config_guide"),
    ("SAIP", "SAIP Tool", "_print_saip_guide"),
    ("SUCI", "SUCI Key Tool", "_print_suci_guide"),
    ("CLI", "CLI & piping", "_print_cli_guide"),
)


def _dispatch_run_script(
    ctx: ActionContext,
    *,
    script_path: Any = None,
    script_text: Any = None,
    yaml_out: Any = None,
) -> dict[str, Any]:
    """Run a script (inline text or a file path) through ``SCP03.main.entry_cmd``.

    Either ``script_path`` or ``script_text`` must be provided; if both
    are supplied ``script_text`` wins. Commands may be separated by
    newlines, ``;`` or both; the backend normalises to a single
    ``;``-joined line before calling the engine.
    """
    text_raw = str(script_text or "").strip()
    path_raw = str(script_path or "").strip()
    if len(text_raw) == 0 and len(path_raw) == 0:
        raise ValueError("provide a script file (script_path) or inline text (script_text).")

    if len(text_raw) == 0:
        expanded = os.path.expanduser(path_raw)
        if not os.path.isfile(expanded):
            raise ValueError(f"script file not found: {expanded}")
        try:
            with open(expanded, "r", encoding="utf-8") as handle:
                text_raw = handle.read()
        except OSError as error:
            raise ValueError(f"cannot read script file: {error}") from error
        source = expanded
    else:
        source = "<inline>"

    commands: list[str] = []
    for raw_line in text_raw.replace(";", "\n").splitlines():
        stripped = raw_line.strip()
        if len(stripped) == 0:
            continue
        if stripped.startswith("#"):
            continue
        commands.append(stripped)
    if len(commands) == 0:
        raise ValueError("script contained no executable lines.")
    # The SCP03 shell's line executor honours ``--log <file>`` and TRACE,
    # both of which write a file on the server host. Like the SCP11
    # console's GUI path, a web request refuses them before any line runs.
    for command in commands:
        words = command.split()
        if log_flag_present(command) or words[0].upper() == "TRACE":
            raise ValueError(
                f"{words[0]}: --log and TRACE are read from a terminal command line only."
            )

    yaml_path: str | None = None
    if yaml_out is not None:
        yaml_text = str(yaml_out).strip()
        if len(yaml_text) > 0:
            yaml_path = os.path.expanduser(yaml_text)

    from SCP03.main import entry_cmd

    from yggdrasim_common.command_log import refuse_command_logs

    sink = io.StringIO()
    err: str = ""
    try:
        with contextlib.redirect_stdout(sink):
            with contextlib.redirect_stderr(sink):
                # The check above reads the request's own lines; a RUN file's
                # lines are refused by the shell under this scope.
                with refuse_command_logs("read from a terminal command line only."):
                    entry_cmd("; ".join(commands), yaml_out=yaml_path)
    except SystemExit:
        pass
    except Exception as error:  # noqa: BLE001 -- surface engine failure
        err = f"{type(error).__name__}: {error}"

    raw = _strip_ansi(sink.getvalue())
    lines = [line for line in raw.split("\n") if line.strip()]

    return {
        "source": source,
        "command_count": len(commands),
        "commands": commands,
        "yaml_out": yaml_path or "",
        "ok": len(err) == 0,
        "error": err,
        "raw_trace": raw,
        "lines": lines,
    }


def _dispatch_fs_report(
    ctx: ActionContext,
    *,
    session_id: Any = None,
    filename: Any = None,
) -> dict[str, Any]:
    """Run ``FileSystemController.generate_report`` on the active session."""
    session, _transporter, sid = _get_scp03_session(session_id)
    fs_controller = session.handle.get("fs")
    if fs_controller is None:
        raise ValueError("session has no active FileSystemController (rescan first).")

    raw_name = str(filename or "").strip()
    if len(raw_name) == 0:
        raw_name = "scan_report.yaml"
    expanded = os.path.expanduser(raw_name)
    # When a bare filename is supplied, park the report next to the
    # working directory so the operator can locate it without hunting.
    if not os.path.isabs(expanded):
        expanded = os.path.abspath(expanded)

    sink = io.StringIO()
    err: str = ""
    try:
        with contextlib.redirect_stdout(sink):
            fs_controller.generate_report(expanded)
    except Exception as error:  # noqa: BLE001
        err = f"{type(error).__name__}: {error}"

    raw = _strip_ansi(sink.getvalue())
    lines = [line for line in raw.split("\n") if line.strip()]
    size = 0
    if os.path.isfile(expanded):
        try:
            size = os.path.getsize(expanded)
        except OSError:
            size = 0

    return {
        "session_id": sid,
        "filename": expanded,
        "file_size": size,
        "ok": len(err) == 0 and size > 0,
        "error": err,
        "raw_trace": raw,
        "lines": lines,
    }


def _dispatch_guide_list(ctx: ActionContext) -> dict[str, Any]:
    """Enumerate available ShellGuides topics without invoking any."""
    return {
        "topics": [
            {"code": code, "title": title}
            for (code, title, _method) in _GUIDE_TOPICS
        ],
        "count": len(_GUIDE_TOPICS),
    }


def _dispatch_guide_show(ctx: ActionContext, *, topic: Any = None) -> dict[str, Any]:
    """Render a single guide topic by invoking the printer classmethod."""
    raw = str(topic or "").strip().upper()
    if len(raw) == 0:
        raise ValueError("topic is required (see scp03.guide_list).")
    match: tuple[str, str, str] | None = None
    for entry in _GUIDE_TOPICS:
        if entry[0] == raw:
            match = entry
            break
    if match is None:
        allowed = ", ".join(code for (code, _t, _m) in _GUIDE_TOPICS)
        raise ValueError(f"unknown topic {raw!r}; pick one of [{allowed}]")

    from SCP03.interface.guides import ShellGuides

    method = getattr(ShellGuides, match[2], None)
    if method is None:
        raise ValueError(f"guide backend is missing method {match[2]!r}")

    sink = io.StringIO()
    try:
        with contextlib.redirect_stdout(sink):
            method()
    except Exception as error:  # noqa: BLE001
        raise ValueError(f"guide rendering failed: {error}") from error

    raw_text = _strip_ansi(sink.getvalue())
    lines = raw_text.split("\n")
    return {
        "topic": match[0],
        "title": match[1],
        "raw_trace": raw_text,
        "lines": lines,
        "line_count": len(lines),
    }


RUN_SCRIPT_SPEC = ActionSpec(
    id="scp03.run_script",
    subsystem="SCP03",
    title="Run script",
    description=(
        "Feed a shell script (file or inline text) to the SCP03 engine "
        "in-process and return captured stdout. Accepts newline- or "
        "semicolon-separated commands; lines starting with '#' are "
        "treated as comments."
    ),
    inputs=(
        ActionField(name="script_path", label="Script file", kind="path",
                    required=False,
                    help="Optional. Path to a .txt/.scp03/.sh-style command list."),
        ActionField(name="script_text", label="Inline commands", kind="text",
                    required=False, multiline=True,
                    placeholder="SCP03-SD\nLIST\nQ",
                    help="Optional. Overrides script_path when supplied."),
        ActionField(name="yaml_out", label="YAML report path", kind="save_path",
                    required=False,
                    help="Optional. Passed as --out to entry_cmd."),
    ),
    output_kind="json",
    dispatcher=_dispatch_run_script,
    requires_card=False,
    tags=("automation", "scripting"),
)


FS_REPORT_SPEC = ActionSpec(
    id="scp03.fs_report",
    subsystem="SCP03",
    title="FS report (YAML)",
    description=(
        "Run a deep filesystem scan on the active session and write a "
        "structured YAML report to the chosen path. Records, EF content, "
        "and ETSI decoders are all included. Large cards can take 60+ "
        "seconds; the GUI streams nothing, so expect the response to "
        "block until the write completes."
    ),
    inputs=(
        _SESSION_FIELD,
        ActionField(name="filename", label="Report path", kind="save_path",
                    required=True, default="scan_report.yaml",
                    help="Absolute or workspace-relative YAML path."),
    ),
    output_kind="json",
    dispatcher=_dispatch_fs_report,
    requires_card=True,
    tags=("report", "fs", "yaml"),
)


GUIDE_LIST_SPEC = ActionSpec(
    id="scp03.guide_list",
    subsystem="SCP03",
    title="Guide topics",
    description="List the SCP03 ShellGuides topics available to scp03.guide_show.",
    inputs=(),
    output_kind="json",
    dispatcher=_dispatch_guide_list,
    requires_card=False,
    tags=("help", "guides"),
)


GUIDE_SHOW_SPEC = ActionSpec(
    id="scp03.guide_show",
    subsystem="SCP03",
    title="Guide show",
    description=(
        "Render a single ShellGuides topic (GP / ETSI / GSMA / INSTALL / "
        "SECURITY / OTA / CONFIG / SAIP / SUCI / CLI) as captured "
        "plain-text output."
    ),
    inputs=(
        ActionField(
            name="topic",
            label="Topic",
            kind="enum",
            required=True,
            choices=[code for (code, _t, _m) in _GUIDE_TOPICS],
            default="GP",
        ),
    ),
    output_kind="markdown",
    dispatcher=_dispatch_guide_show,
    requires_card=False,
    tags=("help", "guides"),
)


get_registry().register(RUN_SCRIPT_SPEC)
get_registry().register(FS_REPORT_SPEC)
get_registry().register(GUIDE_LIST_SPEC)
get_registry().register(GUIDE_SHOW_SPEC)
